package tunnel

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/lgwacker/colab-tunnel/core/internal/bundle"
	"github.com/lgwacker/colab-tunnel/core/internal/colab"
	"github.com/lgwacker/colab-tunnel/core/internal/r2crypt"
	"github.com/lgwacker/colab-tunnel/core/internal/sshclient"
)

// ---------------------------------------------------------------------------
// Key / SSH server / echo test infrastructure
// ---------------------------------------------------------------------------

type testKeyPair struct {
	signer     ssh.Signer
	privatePEM string
	publicKey  string
}

func newTestKeyPair(t *testing.T) testKeyPair {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	return testKeyPair{
		signer:     signer,
		privatePEM: string(pem.EncodeToMemory(block)),
		publicKey:  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))),
	}
}

type forwardReqPayload struct {
	Addr string
	Port uint32
}

type directTCPIPPayload struct {
	Host       string
	Port       uint32
	OriginHost string
	OriginPort uint32
}

type forwardedTCPPayload struct {
	Addr       string
	Port       uint32
	OriginAddr string
	OriginPort uint32
}

type testSSHServer struct {
	addr          string
	ln            net.Listener
	clientAuthKey ssh.PublicKey

	mu              sync.Mutex
	hostSigner      ssh.Signer
	conns           map[ssh.Conn]struct{}
	forwardLns      map[string]net.Listener
	forwardAddrs    map[string]string
	lastForwardAddr string
	directCalls     int

	wg        sync.WaitGroup
	closed    chan struct{}
	closeOnce sync.Once
}

func startTestSSHServer(t *testing.T, clientKey ssh.PublicKey) *testSSHServer {
	t.Helper()
	hostKP := newTestKeyPair(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen test ssh server: %v", err)
	}
	s := &testSSHServer{
		addr:          ln.Addr().String(),
		ln:            ln,
		clientAuthKey: clientKey,
		hostSigner:    hostKP.signer,
		conns:         make(map[ssh.Conn]struct{}),
		forwardLns:    make(map[string]net.Listener),
		forwardAddrs:  make(map[string]string),
		closed:        make(chan struct{}),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	t.Cleanup(s.Close)
	return s
}

func (s *testSSHServer) HostPublicKey() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.hostSigner.PublicKey())))
}

func (s *testSSHServer) RotateHostKey(t *testing.T) {
	t.Helper()
	kp := newTestKeyPair(t)
	s.mu.Lock()
	s.hostSigner = kp.signer
	s.mu.Unlock()
}

func (s *testSSHServer) ForwardAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastForwardAddr
}

func (s *testSSHServer) ForwardAddrForPort(port int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.forwardAddrs[net.JoinHostPort("127.0.0.1", strconv.Itoa(port))]
}

func (s *testSSHServer) DirectCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.directCalls
}

func (s *testSSHServer) DropConnections() {
	s.mu.Lock()
	conns := make([]ssh.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *testSSHServer) Close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.ln.Close()
		s.mu.Lock()
		conns := make([]ssh.Conn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		lns := make([]net.Listener, 0, len(s.forwardLns))
		for _, ln := range s.forwardLns {
			lns = append(lns, ln)
		}
		s.forwardLns = make(map[string]net.Listener)
		s.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		for _, ln := range lns {
			_ = ln.Close()
		}
		s.wg.Wait()
	})
}

func (s *testSSHServer) acceptLoop() {
	defer s.wg.Done()
	for {
		nc, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleConn(nc)
		}()
	}
}

func (s *testSSHServer) handleConn(nc net.Conn) {
	defer nc.Close()
	s.mu.Lock()
	hostSigner := s.hostSigner
	s.mu.Unlock()

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if s.clientAuthKey != nil && bytes.Equal(pub.Marshal(), s.clientAuthKey.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized public key")
		},
	}
	cfg.AddHostKey(hostSigner)

	sconn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.conns[sconn] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, sconn)
		s.mu.Unlock()
		_ = sconn.Close()
	}()

	chDone := make(chan struct{})
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer close(chDone)
		s.handleChannels(chans)
	}()
	s.handleGlobalRequests(sconn, reqs)
	_ = sconn.Close()
	<-chDone
}

func (s *testSSHServer) handleChannels(chans <-chan ssh.NewChannel) {
	for newCh := range chans {
		switch newCh.ChannelType() {
		case "direct-tcpip":
			var p directTCPIPPayload
			if err := ssh.Unmarshal(newCh.ExtraData(), &p); err != nil {
				_ = newCh.Reject(ssh.ConnectionFailed, "bad direct-tcpip payload")
				continue
			}
			s.mu.Lock()
			s.directCalls++
			s.mu.Unlock()
			target := net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port)))
			up, err := net.DialTimeout("tcp", target, 5*time.Second)
			if err != nil {
				_ = newCh.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			ch, chReqs, err := newCh.Accept()
			if err != nil {
				_ = up.Close()
				continue
			}
			go ssh.DiscardRequests(chReqs)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				relayTwo(up, ch)
			}()
		default:
			_ = newCh.Reject(ssh.UnknownChannelType, "unsupported channel")
		}
	}
}

func (s *testSSHServer) handleGlobalRequests(sconn *ssh.ServerConn, reqs <-chan *ssh.Request) {
	var mu sync.Mutex
	var bound []net.Listener
	defer func() {
		mu.Lock()
		for _, ln := range bound {
			_ = ln.Close()
		}
		mu.Unlock()
	}()
	for req := range reqs {
		switch req.Type {
		case "tcpip-forward":
			var p forwardReqPayload
			if err := ssh.Unmarshal(req.Payload, &p); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			// The harness binds an ephemeral loopback port and serves it as
			// the VM-side listener; the client address/port stay the requested
			// ones so x/crypto/ssh's forward table matches the forwarded-tcpip
			// channel.
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			actualPort := uint32(ln.Addr().(*net.TCPAddr).Port)
			key := net.JoinHostPort(p.Addr, strconv.Itoa(int(p.Port)))
			s.mu.Lock()
			s.forwardLns[key] = ln
			s.forwardAddrs[key] = ln.Addr().String()
			s.lastForwardAddr = ln.Addr().String()
			s.mu.Unlock()
			mu.Lock()
			bound = append(bound, ln)
			mu.Unlock()
			if req.WantReply {
				if p.Port == 0 {
					_ = req.Reply(true, ssh.Marshal(&struct{ Port uint32 }{actualPort}))
				} else {
					_ = req.Reply(true, nil)
				}
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.forwardAcceptLoop(sconn, ln, p)
			}()
		case "cancel-tcpip-forward":
			var p forwardReqPayload
			if err := ssh.Unmarshal(req.Payload, &p); err == nil {
				key := net.JoinHostPort(p.Addr, strconv.Itoa(int(p.Port)))
				s.mu.Lock()
				ln := s.forwardLns[key]
				delete(s.forwardLns, key)
				delete(s.forwardAddrs, key)
				s.mu.Unlock()
				if ln != nil {
					_ = ln.Close()
				}
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "keepalive@openssh.com":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (s *testSSHServer) forwardAcceptLoop(sconn *ssh.ServerConn, ln net.Listener, requested forwardReqPayload) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer c.Close()
			originPort := uint32(1)
			if tcpAddr, ok := c.RemoteAddr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
				originPort = uint32(tcpAddr.Port)
			}
			payload := forwardedTCPPayload{
				Addr:       requested.Addr,
				Port:       requested.Port,
				OriginAddr: "127.0.0.1",
				OriginPort: originPort,
			}
			ch, chReqs, err := sconn.OpenChannel("forwarded-tcpip", ssh.Marshal(&payload))
			if err != nil {
				return
			}
			go ssh.DiscardRequests(chReqs)
			relayTwo(c, ch)
		}()
	}
}

func relayTwo(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	copyDir := func(dst, src io.ReadWriteCloser) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go copyDir(a, b)
	go copyDir(b, a)
	<-done
	<-done
	_ = a.Close()
	_ = b.Close()
}

type echoServer struct {
	addr      string
	ln        net.Listener
	wg        sync.WaitGroup
	closeOnce sync.Once
}

func startEchoServer(t *testing.T) *echoServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo server: %v", err)
	}
	e := &echoServer{addr: ln.Addr().String(), ln: ln}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			e.wg.Add(1)
			go func() {
				defer e.wg.Done()
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	t.Cleanup(e.Close)
	return e
}

func (e *echoServer) Close() {
	e.closeOnce.Do(func() {
		_ = e.ln.Close()
		e.wg.Wait()
	})
}

// ---------------------------------------------------------------------------
// Mock control plane / fake clock / test environment
// ---------------------------------------------------------------------------

type mockControlPlane struct {
	mu           sync.Mutex
	session      *r2crypt.SessionEntry
	raw          map[string]any
	sessionErr   error
	control      *r2crypt.ControlState
	controlErr   error
	lease        *r2crypt.LeaseState
	leaseErr     error
	quotas       []byte
	quotasErr    error
	sessionCalls int
	controlCalls int
	leaseCalls   int
	quotasCalls  int
}

func cloneAnyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	data, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil
	}
	return out
}

func (m *mockControlPlane) GetSession(_ context.Context, _ string) (*r2crypt.SessionEntry, map[string]any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessionCalls++
	if m.sessionErr != nil {
		return nil, nil, m.sessionErr
	}
	if m.session == nil {
		return nil, nil, r2crypt.ErrNotFound
	}
	cp := *m.session
	return &cp, cloneAnyMap(m.raw), nil
}

func (m *mockControlPlane) GetControlState(_ context.Context, _ string) (*r2crypt.ControlState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.controlCalls++
	if m.controlErr != nil {
		return nil, m.controlErr
	}
	if m.control == nil {
		return nil, r2crypt.ErrNotFound
	}
	cp := *m.control
	return &cp, nil
}

func (m *mockControlPlane) GetLease(_ context.Context, _ string) (*r2crypt.LeaseState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.leaseCalls++
	if m.leaseErr != nil {
		return nil, m.leaseErr
	}
	if m.lease == nil {
		return nil, r2crypt.ErrNotFound
	}
	cp := *m.lease
	return &cp, nil
}

func (m *mockControlPlane) ReadQuotas(_ context.Context) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.quotasCalls++
	if m.quotasErr != nil {
		return nil, m.quotasErr
	}
	if m.quotas == nil {
		return nil, r2crypt.ErrNotFound
	}
	return append([]byte(nil), m.quotas...), nil
}

func (m *mockControlPlane) setControl(c *r2crypt.ControlState) {
	m.mu.Lock()
	m.control = c
	m.controlErr = nil
	m.mu.Unlock()
}

func (m *mockControlPlane) setLease(l *r2crypt.LeaseState) {
	m.mu.Lock()
	m.lease = l
	m.leaseErr = nil
	m.mu.Unlock()
}

func (m *mockControlPlane) setSession(s *r2crypt.SessionEntry, raw map[string]any) {
	m.mu.Lock()
	m.session = s
	m.raw = raw
	m.sessionErr = nil
	m.mu.Unlock()
}

func (m *mockControlPlane) updateRaw(key string, value any) {
	m.mu.Lock()
	if m.raw == nil {
		m.raw = make(map[string]any)
	}
	m.raw[key] = value
	m.mu.Unlock()
}

func (m *mockControlPlane) counts() (session, control, lease int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessionCalls, m.controlCalls, m.leaseCalls
}

func (m *mockControlPlane) setQuotas(data []byte) {
	m.mu.Lock()
	if data == nil {
		m.quotas = nil
	} else {
		m.quotas = append([]byte(nil), data...)
	}
	m.quotasErr = nil
	m.mu.Unlock()
}

func (m *mockControlPlane) setQuotasErr(err error) {
	m.mu.Lock()
	m.quotasErr = err
	m.mu.Unlock()
}

func (m *mockControlPlane) quotasCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.quotasCalls
}

// parallelBarrierControlPlane blocks each of the three cold-path R2 reads until
// all three have entered concurrently. It proves true parallel fetching rather
// than sequential short-circuiting.
type parallelBarrierControlPlane struct {
	*mockControlPlane
	entered chan string
	release chan struct{}
}

func newParallelBarrierControlPlane(base *mockControlPlane) *parallelBarrierControlPlane {
	return &parallelBarrierControlPlane{
		mockControlPlane: base,
		entered:          make(chan string, 3),
		release:          make(chan struct{}),
	}
}

func (p *parallelBarrierControlPlane) gate(ctx context.Context, label string) error {
	select {
	case p.entered <- label:
	default:
	}
	select {
	case <-p.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *parallelBarrierControlPlane) GetControlState(ctx context.Context, sessionName string) (*r2crypt.ControlState, error) {
	if err := p.gate(ctx, "control"); err != nil {
		return nil, err
	}
	return p.mockControlPlane.GetControlState(ctx, sessionName)
}

func (p *parallelBarrierControlPlane) GetLease(ctx context.Context, sessionName string) (*r2crypt.LeaseState, error) {
	if err := p.gate(ctx, "lease"); err != nil {
		return nil, err
	}
	return p.mockControlPlane.GetLease(ctx, sessionName)
}

func (p *parallelBarrierControlPlane) GetSession(ctx context.Context, sessionName string) (*r2crypt.SessionEntry, map[string]any, error) {
	if err := p.gate(ctx, "session"); err != nil {
		return nil, nil, err
	}
	return p.mockControlPlane.GetSession(ctx, sessionName)
}

func defaultTestSession(runtimeURL, token string) (*r2crypt.SessionEntry, map[string]any) {
	sess := &r2crypt.SessionEntry{
		Name:         "work",
		URL:          runtimeURL,
		Token:        token,
		Endpoint:     "cpu-endpoint-1",
		Variant:      "default",
		Accelerator:  "NONE",
		MachineShape: "cpu",
		KernelID:     "kernel-1",
	}
	raw := map[string]any{
		"name":             "work",
		"url":              runtimeURL,
		"token":            token,
		"endpoint":         "cpu-endpoint-1",
		"variant":          "default",
		"accelerator":      "NONE",
		"machine_shape":    "cpu",
		"kernel_id":        "kernel-1",
		"token_expires_at": 12345.0,
	}
	return sess, raw
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Unix(1700000000, 0)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type testEnv struct {
	t      *testing.T
	cfg    *bundle.Payload
	opts   Options
	keys   testKeyPair
	sshSrv *testSSHServer
	echo   *echoServer
	cp     *mockControlPlane

	stateDir string
	engine   *Engine

	mu             sync.Mutex
	dialCalls      int
	dialTimes      []time.Time
	dialDelay      time.Duration
	dialFail       func(attempt int) error
	lastDialSess   *r2crypt.SessionEntry
	lastDialToken  string
	refreshCalls   int
	refreshErr     error
	listCalls      int
	assignments    []colab.Assignment
	assignmentsErr error
	cleanupCalls   int
	cleanupURL     string
	cleanupToken   string
	cleanupKernel  string
	cleanupErr     error
	statuses       []Status
	statusCh       chan Status
}

// newTestEnv builds a fully wired test environment. tweak(env) runs after the
// default config/options are prepared and before NewEngine is called.
func newTestEnv(t *testing.T, tweak func(env *testEnv), clocks ...*fakeClock) *testEnv {
	t.Helper()
	keys := newTestKeyPair(t)
	echo := startEchoServer(t)
	sshSrv := startTestSSHServer(t, keys.signer.PublicKey())
	sess, raw := defaultTestSession("http://127.0.0.1:9", "session-token")
	cp := &mockControlPlane{session: sess, raw: raw}

	echoHost, echoPortStr, err := net.SplitHostPort(echo.addr)
	if err != nil {
		t.Fatalf("split echo addr: %v", err)
	}
	echoPort, err := strconv.Atoi(echoPortStr)
	if err != nil {
		t.Fatalf("parse echo port: %v", err)
	}

	cfg := &bundle.Payload{
		Version:          1,
		SessionName:      "work",
		SSHPrivateKeyPEM: keys.privatePEM,
		SSHPublicKey:     keys.publicKey,
		OAuth: bundle.OAuthConfig{
			ClientID:     "client-id",
			ClientSecret: "client-secret",
			RefreshToken: "refresh-token",
			TokenURI:     "https://oauth2.example.invalid/token",
		},
		R2Crypt: bundle.R2CryptConfig{
			Endpoint:           "https://r2.example.invalid",
			Bucket:             "bucket",
			Prefix:             "prefix",
			AccessKeyID:        "ak",
			SecretAccessKey:    "sk",
			CryptPassword:      "cp",
			FilenameEncryption: "standard",
		},
		Forwards: []bundle.ForwardRule{
			{Name: "t3", Enabled: true, LocalPort: 0, RemoteHost: echoHost, RemotePort: echoPort},
			{Name: "opencode", Enabled: true, LocalPort: 0, RemoteHost: echoHost, RemotePort: echoPort},
		},
		ReverseSocksPort:   0,
		IdleTimeoutSeconds: 300,
	}

	env := &testEnv{
		t:        t,
		cfg:      cfg,
		keys:     keys,
		sshSrv:   sshSrv,
		echo:     echo,
		cp:       cp,
		stateDir: t.TempDir(),
		statusCh: make(chan Status, 1024),
	}
	env.opts = Options{
		ControlPlane:           cp,
		DialSSHTransport:       env.dialTransport,
		CleanupSSHD:            env.cleanupSSHD,
		RefreshOAuth:           env.refreshOAuth,
		ListAssignments:        env.listAssignments,
		ConflictFastRetryDelay: 5 * time.Millisecond,
		IdleCheckInterval:      10 * time.Millisecond,
		KeepAliveInterval:      time.Hour,
		KeepAliveMaxCount:      2,
		ListenAddr:             "127.0.0.1",
		OnStatus:               env.recordStatus,
	}
	if len(clocks) > 0 && clocks[0] != nil {
		clk := clocks[0]
		env.opts.Now = clk.Now
	}
	if tweak != nil {
		tweak(env)
	}
	eng, err := NewEngine(env.cfg, env.stateDir, env.opts)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	env.engine = eng
	t.Cleanup(func() {
		_ = eng.Stop()
	})
	return env
}

func (env *testEnv) dialTransport(ctx context.Context, sess *r2crypt.SessionEntry, proxyToken string) (sshclient.Transport, error) {
	env.mu.Lock()
	env.dialCalls++
	env.dialTimes = append(env.dialTimes, time.Now())
	attempt := env.dialCalls
	delay := env.dialDelay
	failFn := env.dialFail
	if sess != nil {
		cp := *sess
		env.lastDialSess = &cp
	}
	env.lastDialToken = proxyToken
	env.mu.Unlock()

	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if failFn != nil {
		if err := failFn(attempt); err != nil {
			return nil, err
		}
	}
	addr := env.sshSrv.addr
	return sshclient.TransportFunc{
		Name: "test-ssh",
		Fn: func(dialCtx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dialCtx, "tcp", addr)
		},
	}, nil
}

func (env *testEnv) refreshOAuth(_ context.Context) (string, error) {
	env.mu.Lock()
	defer env.mu.Unlock()
	env.refreshCalls++
	if env.refreshErr != nil {
		return "", env.refreshErr
	}
	return "test-access-token", nil
}

func (env *testEnv) listAssignments(_ context.Context, _ string) ([]colab.Assignment, error) {
	env.mu.Lock()
	defer env.mu.Unlock()
	env.listCalls++
	if env.assignmentsErr != nil {
		return nil, env.assignmentsErr
	}
	if env.assignments != nil {
		out := make([]colab.Assignment, len(env.assignments))
		copy(out, env.assignments)
		return out, nil
	}
	return []colab.Assignment{{
		Endpoint:    "cpu-endpoint-1",
		Accelerator: "NONE",
		Variant:     0,
	}}, nil
}

func (env *testEnv) cleanupSSHD(_ context.Context, runtimeURL, proxyToken, kernelID string) (string, error) {
	env.mu.Lock()
	env.cleanupCalls++
	env.cleanupURL = runtimeURL
	env.cleanupToken = proxyToken
	env.cleanupKernel = kernelID
	cleanupErr := env.cleanupErr
	env.mu.Unlock()
	if cleanupErr != nil {
		return "", cleanupErr
	}
	return "killed=4242", nil
}

func (env *testEnv) recordStatus(st Status) {
	env.mu.Lock()
	env.statuses = append(env.statuses, st)
	env.mu.Unlock()
	select {
	case env.statusCh <- st:
	default:
	}
}

func (env *testEnv) counts() (dial, refresh, list, cleanup int) {
	env.mu.Lock()
	defer env.mu.Unlock()
	return env.dialCalls, env.refreshCalls, env.listCalls, env.cleanupCalls
}

func (env *testEnv) setDialDelay(d time.Duration) {
	env.mu.Lock()
	env.dialDelay = d
	env.mu.Unlock()
}

func (env *testEnv) setDialFail(fn func(attempt int) error) {
	env.mu.Lock()
	env.dialFail = fn
	env.mu.Unlock()
}

func (env *testEnv) setRefreshErr(err error) {
	env.mu.Lock()
	env.refreshErr = err
	env.mu.Unlock()
}

func (env *testEnv) setAssignments(assignments []colab.Assignment, err error) {
	env.mu.Lock()
	env.assignments = assignments
	env.assignmentsErr = err
	env.mu.Unlock()
}

func (env *testEnv) dialTimesSnapshot() []time.Time {
	env.mu.Lock()
	defer env.mu.Unlock()
	out := make([]time.Time, len(env.dialTimes))
	copy(out, env.dialTimes)
	return out
}

func startConnected(t *testing.T, env *testEnv) {
	t.Helper()
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
}

func isTimeoutError(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func statusSnapshotContains(statuses []Status, want func(Status) bool) bool {
	for _, st := range statuses {
		if want(st) {
			return true
		}
	}
	return false
}

func (env *testEnv) lastDial() (*r2crypt.SessionEntry, string) {
	env.mu.Lock()
	defer env.mu.Unlock()
	if env.lastDialSess == nil {
		return nil, env.lastDialToken
	}
	cp := *env.lastDialSess
	return &cp, env.lastDialToken
}

func (env *testEnv) cleanupDetails() (int, string, string, string) {
	env.mu.Lock()
	defer env.mu.Unlock()
	return env.cleanupCalls, env.cleanupURL, env.cleanupToken, env.cleanupKernel
}

func (env *testEnv) statusSnapshot() []Status {
	env.mu.Lock()
	defer env.mu.Unlock()
	out := make([]Status, len(env.statuses))
	copy(out, env.statuses)
	return out
}

// ---------------------------------------------------------------------------
// Wait / network helpers
// ---------------------------------------------------------------------------

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func waitForState(t *testing.T, e *Engine, want string, timeout time.Duration) Status {
	t.Helper()
	var last Status
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		last = e.GetStatus()
		if last.State == want {
			return last
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for state %s; last state=%+v", want, last)
	return last
}

func waitForTxRx(t *testing.T, e *Engine, channel string, minTx, minRx int64) {
	t.Helper()
	waitForCondition(t, 3*time.Second, "channel byte accounting", func() bool {
		ch := e.GetStatus().Channels[channel]
		return ch.TxBytes >= minTx && ch.RxBytes >= minRx
	})
}

func localAddr(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func echoThrough(t *testing.T, addr string, payload []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write %s: %v", addr, err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo from %s: %v", addr, err)
	}
	return got
}

// holdActiveT3Conn opens a forwarded TCP connection through the t3 channel,
// performs a 1-byte echo handshake, and waits until the engine accounts for the
// expected number of active connections and handshake bytes. The caller owns
// the returned conn and must close it.
func holdActiveT3Conn(t *testing.T, env *testEnv, t3Addr string, wantActive int) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", t3Addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial active conn %s: %v", t3Addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := conn.Write([]byte("x")); err != nil {
		_ = conn.Close()
		t.Fatalf("write active conn handshake: %v", err)
	}
	one := make([]byte, 1)
	if _, err := io.ReadFull(conn, one); err != nil {
		_ = conn.Close()
		t.Fatalf("read active conn handshake echo: %v", err)
	}
	_ = conn.SetDeadline(time.Time{})
	waitForCondition(t, 3*time.Second, "active connection accounting", func() bool {
		st := env.engine.GetStatus()
		ch := st.Channels["t3"]
		return st.ActiveConnections == wantActive &&
			ch.Active == wantActive &&
			ch.TxBytes >= int64(wantActive) &&
			ch.RxBytes >= int64(wantActive)
	})
	return conn
}

func waitForwardAddr(t *testing.T, srv *testSSHServer) string {
	t.Helper()
	var addr string
	waitForCondition(t, 3*time.Second, "SSH tcpip-forward listener", func() bool {
		addr = srv.ForwardAddr()
		return addr != ""
	})
	return addr
}

func waitForwardAddrForPort(t *testing.T, srv *testSSHServer, port int) string {
	t.Helper()
	var addr string
	waitForCondition(t, 3*time.Second, fmt.Sprintf("SSH tcpip-forward listener on port %d", port), func() bool {
		addr = srv.ForwardAddrForPort(port)
		return addr != ""
	})
	return addr
}

// socks5Connect performs the SOCKS5 greeting + CONNECT request and returns the
// reply code after consuming the bound address.
func socks5Connect(t *testing.T, conn net.Conn, atyp byte, host string, port uint16) byte {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("socks greeting write: %v", err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(conn, method); err != nil {
		t.Fatalf("socks greeting read: %v", err)
	}
	if method[0] != 0x05 || method[1] != 0x00 {
		t.Fatalf("unexpected method selection: %v", method)
	}
	req := []byte{0x05, 0x01, 0x00, atyp}
	switch atyp {
	case 0x01:
		ip4 := net.ParseIP(host).To4()
		if ip4 == nil {
			t.Fatalf("bad ipv4 %q", host)
		}
		req = append(req, ip4...)
	case 0x03:
		if len(host) == 0 || len(host) > 255 {
			t.Fatalf("bad domain %q", host)
		}
		req = append(req, byte(len(host)))
		req = append(req, host...)
	default:
		t.Fatalf("unsupported atyp %d", atyp)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("socks connect write: %v", err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		t.Fatalf("socks reply header read: %v", err)
	}
	if hdr[0] != 0x05 {
		t.Fatalf("unexpected socks reply version %d", hdr[0])
	}
	switch hdr[3] {
	case 0x01:
		buf := make([]byte, 4+2)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("socks reply ipv4 read: %v", err)
		}
	case 0x04:
		buf := make([]byte, 16+2)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("socks reply ipv6 read: %v", err)
		}
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			t.Fatalf("socks reply domain len: %v", err)
		}
		buf := make([]byte, int(lb[0])+2)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("socks reply domain read: %v", err)
		}
	default:
		t.Fatalf("unexpected socks reply atyp %d", hdr[3])
	}
	return hdr[1]
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestStandbyBindsLoopbackWithoutSSH(t *testing.T) {
	env := newTestEnv(t, func(env *testEnv) {
		env.cfg.Forwards = append(env.cfg.Forwards, bundle.ForwardRule{
			Name: "disabled", Enabled: false, LocalPort: 49390, RemoteHost: "127.0.0.1", RemotePort: 22,
		})
	})

	if got := env.engine.GetStatus(); got.State != StateStopped {
		t.Fatalf("initial state = %q, want %q", got.State, StateStopped)
	}

	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	st := env.engine.GetStatus()
	if st.State != StateStandby {
		t.Fatalf("state after StartStandby = %q, want %q", st.State, StateStandby)
	}
	if !st.ScreenOn || st.IdleTimeoutSeconds != 300 || st.SessionName != "work" {
		t.Fatalf("unexpected status defaults: %+v", st)
	}
	if st.Channels["t3"].Port <= 0 || !st.Channels["t3"].Enabled {
		t.Fatalf("t3 channel not bound: %+v", st.Channels["t3"])
	}
	if st.Channels["opencode"].Port <= 0 || !st.Channels["opencode"].Enabled {
		t.Fatalf("opencode channel not bound: %+v", st.Channels["opencode"])
	}
	if st.Channels["disabled"].Enabled || st.Channels["disabled"].Port != 49390 {
		t.Fatalf("disabled channel unexpected: %+v", st.Channels["disabled"])
	}
	if st.Channels["socks5"].Enabled {
		t.Fatalf("socks5 should be disabled with reverse_socks_port=0: %+v", st.Channels["socks5"])
	}

	// Verify actual listeners are strictly loopback and match reported ports.
	env.engine.mu.Lock()
	for i := range env.engine.forwards {
		fr := &env.engine.forwards[i]
		if !fr.rule.Enabled {
			if fr.ln != nil {
				t.Fatalf("disabled forward %s has a listener", fr.rule.Name)
			}
			continue
		}
		if fr.ln == nil {
			t.Fatalf("enabled forward %s has no listener", fr.rule.Name)
		}
		tcpAddr, ok := fr.ln.Addr().(*net.TCPAddr)
		if !ok || !tcpAddr.IP.IsLoopback() || tcpAddr.IP.String() != "127.0.0.1" {
			t.Fatalf("forward %s bound to non-loopback addr %v", fr.rule.Name, fr.ln.Addr())
		}
		if st.Channels[fr.rule.Name].Port != tcpAddr.Port {
			t.Fatalf("forward %s status port=%d, actual=%d", fr.rule.Name, st.Channels[fr.rule.Name].Port, tcpAddr.Port)
		}
	}
	env.engine.mu.Unlock()

	// No timers/polling/SSH while in STANDBY.
	time.Sleep(30 * time.Millisecond)
	dial, refresh, list, cleanup := env.counts()
	if dial != 0 || refresh != 0 || list != 0 || cleanup != 0 {
		t.Fatalf("STANDBY performed network activity: dial=%d refresh=%d list=%d cleanup=%d", dial, refresh, list, cleanup)
	}
	sc, cc, lc := env.cp.counts()
	if sc != 0 || cc != 0 || lc != 0 {
		t.Fatalf("STANDBY hit control plane: session=%d control=%d lease=%d", sc, cc, lc)
	}
	if got := env.engine.GetStatus().State; got != StateStandby {
		t.Fatalf("state drifted in STANDBY: %q", got)
	}

	// StartStandby is idempotent.
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("second StartStandby: %v", err)
	}
}

func TestListenAddrStrictlyLoopback(t *testing.T) {
	keys := newTestKeyPair(t)
	sess, raw := defaultTestSession("http://127.0.0.1:9", "token")
	_ = sess
	cfg := &bundle.Payload{
		Version:          1,
		SessionName:      "work",
		SSHPrivateKeyPEM: keys.privatePEM,
		SSHPublicKey:     keys.publicKey,
		OAuth:            bundle.OAuthConfig{ClientID: "c", RefreshToken: "r"},
		R2Crypt:          bundle.R2CryptConfig{Endpoint: "https://e.invalid", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s", CryptPassword: "p"},
		Forwards:         []bundle.ForwardRule{{Name: "t3", Enabled: true, LocalPort: 49378, RemoteHost: "127.0.0.1", RemotePort: 22}},
	}
	cp := &mockControlPlane{session: sess, raw: raw}
	bad := []string{"0.0.0.0", "0.0.0.0:0", "192.168.0.10", "::", "127.0.0.1:49378", ":49378", "example.com"}
	for _, addr := range bad {
		if _, err := NewEngine(cfg, t.TempDir(), Options{ControlPlane: cp, ListenAddr: addr}); err == nil {
			t.Errorf("ListenAddr %q accepted, want error", addr)
		}
	}
	for _, addr := range []string{"", "127.0.0.1", "localhost", "::1", "127.0.0.1:0", ":0"} {
		if _, err := NewEngine(cfg, t.TempDir(), Options{ControlPlane: cp, ListenAddr: addr}); err != nil {
			t.Errorf("ListenAddr %q rejected: %v", addr, err)
		}
	}
	if _, err := NewEngine(nil, t.TempDir(), Options{}); err == nil {
		t.Error("nil config accepted")
	}
	if _, err := NewEngine(cfg, "", Options{ControlPlane: cp}); err == nil {
		t.Error("empty stateDir accepted")
	}
}

func TestSocketActivationSingleflightAndByteAccounting(t *testing.T) {
	env := newTestEnv(t, func(env *testEnv) {
		env.dialDelay = 120 * time.Millisecond
	})
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	st := env.engine.GetStatus()
	t3Port := st.Channels["t3"].Port
	opencodePort := st.Channels["opencode"].Port

	const clients = 6
	payloads := make([][]byte, clients)
	for i := range payloads {
		payloads[i] = []byte(fmt.Sprintf("client-%d:%s", i, strings.Repeat("x", 100+i)))
	}
	var wg sync.WaitGroup
	errCh := make(chan error, clients)
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", localAddr(t3Port), 2*time.Second)
			if err != nil {
				errCh <- fmt.Errorf("dial: %w", err)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Write(payloads[i]); err != nil {
				errCh <- fmt.Errorf("write: %w", err)
				return
			}
			got := make([]byte, len(payloads[i]))
			if _, err := io.ReadFull(conn, got); err != nil {
				errCh <- fmt.Errorf("read: %w", err)
				return
			}
			if !bytes.Equal(got, payloads[i]) {
				errCh <- fmt.Errorf("echo mismatch: got %q want %q", got, payloads[i])
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent client failed: %v", err)
	}

	dial, refresh, list, _ := env.counts()
	if dial != 1 {
		t.Fatalf("SSH dial calls = %d, want 1 (singleflight)", dial)
	}
	if refresh != 1 || list != 1 {
		t.Fatalf("oauth/assignments calls = %d/%d, want 1/1", refresh, list)
	}

	var total int64
	for _, p := range payloads {
		total += int64(len(p))
	}
	waitForCondition(t, 5*time.Second, "t3 channel accounting", func() bool {
		s := env.engine.GetStatus()
		ch := s.Channels["t3"]
		return s.State == StateConnected && ch.Active == 0 && ch.TxBytes == total && ch.RxBytes == total && s.ActiveConnections == 0
	})
	final := env.engine.GetStatus()
	if final.ConnectedSinceUnix == 0 || final.LastActivityUnix == 0 {
		t.Fatalf("connected_since/last_activity not set: %+v", final)
	}
	if final.Channels["opencode"].TxBytes != 0 || final.Channels["opencode"].RxBytes != 0 {
		t.Fatalf("opencode should have zero bytes before use: %+v", final.Channels["opencode"])
	}

	// Using the second local listener reuses the live SSH connection.
	opencodePayload := []byte("opencode-channel-payload")
	if got := echoThrough(t, localAddr(opencodePort), opencodePayload); !bytes.Equal(got, opencodePayload) {
		t.Fatalf("opencode echo mismatch")
	}
	waitForCondition(t, 5*time.Second, "opencode channel accounting", func() bool {
		ch := env.engine.GetStatus().Channels["opencode"]
		n := int64(len(opencodePayload))
		return ch.Active == 0 && ch.TxBytes == n && ch.RxBytes == n
	})
	if dial, _, _, _ := env.counts(); dial != 1 {
		t.Fatalf("SSH dial calls = %d after opencode reuse, want 1", dial)
	}
}

func TestControlPlaneVMStoppedAndRecycling(t *testing.T) {
	t.Run("control_stopped_blocks_connect", func(t *testing.T) {
		env := newTestEnv(t, nil)
		env.cp.setControl(&r2crypt.ControlState{Status: "stopped", TS: 1700000000})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded with control.json stopped")
		}
		st := env.engine.GetStatus()
		if st.State != StateVMStopped {
			t.Fatalf("state = %q, want %q", st.State, StateVMStopped)
		}
		if st.Detail != "VM parada intencionalmente (control.json)" {
			t.Fatalf("detail = %q", st.Detail)
		}
		if st.LastError != "" {
			t.Fatalf("last_error = %q, want empty", st.LastError)
		}
		dial, refresh, list, _ := env.counts()
		if dial != 0 || refresh != 0 || list != 0 {
			t.Fatalf("blocked connect performed network work: dial=%d refresh=%d list=%d", dial, refresh, list)
		}
		sc, cc, lc := env.cp.counts()
		if sc != 1 || cc != 1 || lc != 1 {
			t.Fatalf("R2 calls = session:%d control:%d lease:%d, want 1/1/1 (parallel fetch)", sc, cc, lc)
		}

		// Socket activation into VM_STOPPED also must not dial SSH.
		t3Port := st.Channels["t3"].Port
		conn, err := net.DialTimeout("tcp", localAddr(t3Port), 2*time.Second)
		if err != nil {
			t.Fatalf("dial local listener: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1)
		if _, err := conn.Read(buf); err == nil {
			t.Fatal("expected local connection closed while VM_STOPPED")
		}
		_ = conn.Close()
		if dial, _, _, _ := env.counts(); dial != 0 {
			t.Fatalf("VM_STOPPED dialed SSH: %d", dial)
		}
		waitForState(t, env.engine, StateVMStopped, time.Second)

		// After control.json is cleared the next wake connects normally.
		env.cp.setControl(&r2crypt.ControlState{Status: "running", TS: 1700000001})
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow after running: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		if dial, _, _, _ := env.counts(); dial != 1 {
			t.Fatalf("dial calls = %d, want 1", dial)
		}
	})

	t.Run("active_lease_blocks_connect", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, nil, clk)
		env.cp.setLease(&r2crypt.LeaseState{
			Owner:     "github-actions",
			RunID:     "run-42",
			Op:        "recycle",
			ExpiresTS: float64(clk.Now().Unix() + 600),
		})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded with active lease")
		}
		st := env.engine.GetStatus()
		if st.State != StateVMRecycling {
			t.Fatalf("state = %q, want %q", st.State, StateVMRecycling)
		}
		if st.Detail != "VM em reciclagem por github-actions" {
			t.Fatalf("detail = %q", st.Detail)
		}
		dial, refresh, list, _ := env.counts()
		if dial != 0 || refresh != 0 || list != 0 {
			t.Fatalf("recycling connect performed network work: dial=%d refresh=%d list=%d", dial, refresh, list)
		}

		// expires_ts == now is NOT active (strictly greater required).
		env.cp.setLease(&r2crypt.LeaseState{Owner: "github-actions", ExpiresTS: float64(clk.Now().Unix())})
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow with expires_ts == now: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		if dial, _, _, _ := env.counts(); dial != 1 {
			t.Fatalf("dial calls = %d, want 1", dial)
		}
	})

	t.Run("empty_assignments_control_running_vm_stopped_socket_and_rewake", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.assignments = []colab.Assignment{}
		}, clk)
		env.cp.setControl(&r2crypt.ControlState{Status: "running", TS: clk.Now().Unix()})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded with empty assignments and running control.json")
		}
		st := env.engine.GetStatus()
		if st.State != StateVMStopped {
			t.Fatalf("state = %q, want %q", st.State, StateVMStopped)
		}
		if st.Detail != "Nenhuma VM Colab ativa no momento" {
			t.Fatalf("detail = %q", st.Detail)
		}
		if st.LastError != "" {
			t.Fatalf("last_error = %q, want empty", st.LastError)
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on empty assignments")
		}
		if dial, refresh, list, _ := env.counts(); dial != 0 || refresh != 1 || list != 1 {
			t.Fatalf("dial/refresh/list = %d/%d/%d, want 0/1/1", dial, refresh, list)
		}

		// Socket activation from VM_STOPPED must not dial SSH: the local
		// connection closes and the engine stays in VM_STOPPED.
		t3Port := st.Channels["t3"].Port
		conn, err := net.DialTimeout("tcp", localAddr(t3Port), 2*time.Second)
		if err != nil {
			t.Fatalf("dial local listener: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1)
		if _, err := conn.Read(buf); err == nil {
			t.Fatal("expected local connection closed while VM_STOPPED")
		}
		_ = conn.Close()
		if dial, _, _, _ := env.counts(); dial != 0 {
			t.Fatalf("VM_STOPPED socket activation dialed SSH: %d", dial)
		}
		waitForState(t, env.engine, StateVMStopped, time.Second)
		if st := env.engine.GetStatus(); st.Detail != "Nenhuma VM Colab ativa no momento" || st.LastError != "" {
			t.Fatalf("status after socket activation = %+v", st)
		}

		// Once a CPU assignment appears, the next explicit wake connects.
		env.setAssignments([]colab.Assignment{{
			Endpoint:    "cpu-endpoint-1",
			Accelerator: "NONE",
			Variant:     0,
		}}, nil)
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow after CPU assignment appeared: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		if dial, _, _, _ := env.counts(); dial != 1 {
			t.Fatalf("dial calls = %d, want 1", dial)
		}
		if env.engine.loadWarmCache() == nil {
			t.Fatal("warm cache not populated after successful cold connect")
		}
	})

	t.Run("empty_assignments_with_prepopulated_stale_warm_cache_clears_cache", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.assignments = []colab.Assignment{}
		}, clk)
		env.cp.setControl(&r2crypt.ControlState{Status: "running", TS: clk.Now().Unix()})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		env.engine.mu.Lock()
		env.engine.warmCache = &warmSession{
			runtimeURL:         "http://127.0.0.1:9",
			proxyToken:         "session-token",
			kernelID:           "kernel-1",
			endpoint:           "cpu-endpoint-1",
			sessionFingerprint: "fp-1",
			verifiedAt:         clk.Now(),
		}
		env.engine.mu.Unlock()
		if env.engine.loadWarmCache() == nil {
			t.Fatal("failed to pre-populate warm cache")
		}
		clk.Advance(16 * time.Minute)
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded with empty assignments and expired warm cache")
		}
		st := env.engine.GetStatus()
		if st.State != StateVMStopped {
			t.Fatalf("state = %q, want %q", st.State, StateVMStopped)
		}
		if st.Detail != "Nenhuma VM Colab ativa no momento" {
			t.Fatalf("detail = %q", st.Detail)
		}
		if st.LastError != "" {
			t.Fatalf("last_error = %q, want empty", st.LastError)
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("pre-populated warm cache not cleared on empty assignments")
		}
		if dial, refresh, list, _ := env.counts(); dial != 0 || refresh != 1 || list != 1 {
			t.Fatalf("dial/refresh/list = %d/%d/%d, want 0/1/1", dial, refresh, list)
		}
	})

	t.Run("preferred_endpoint_missing_with_other_cpu_vm_stopped", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.assignments = []colab.Assignment{{
				Endpoint:    "cpu-endpoint-other",
				Accelerator: "NONE",
				Variant:     0,
			}}
		}, clk)
		env.cp.setControl(&r2crypt.ControlState{Status: "running", TS: clk.Now().Unix()})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded for missing preferred endpoint with another CPU assignment")
		}
		st := env.engine.GetStatus()
		if st.State != StateVMStopped {
			t.Fatalf("state = %q, want %q", st.State, StateVMStopped)
		}
		wantDetail := fmt.Sprintf("Sessão %s não encontrada no Colab (VM parada)", env.cfg.SessionName)
		if st.Detail != wantDetail {
			t.Fatalf("detail = %q, want %q", st.Detail, wantDetail)
		}
		if st.LastError != "" {
			t.Fatalf("last_error = %q, want empty", st.LastError)
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on missing preferred endpoint")
		}
		if dial, refresh, list, _ := env.counts(); dial != 0 || refresh != 1 || list != 1 {
			t.Fatalf("dial/refresh/list = %d/%d/%d, want 0/1/1 (no fallback to other CPU assignment)", dial, refresh, list)
		}
	})
}

func TestAssignmentsEnforceCPUOnly(t *testing.T) {
	t.Run("only_gpu_assignment_fails_closed", func(t *testing.T) {
		env := newTestEnv(t, func(env *testEnv) {
			env.assignments = []colab.Assignment{{
				Endpoint:    "cpu-endpoint-1",
				Accelerator: "T4",
				Variant:     1,
			}}
		})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded with GPU assignment")
		}
		st := env.engine.GetStatus()
		if st.State != StateError {
			t.Fatalf("state = %q, want ERROR", st.State)
		}
		if !strings.Contains(strings.ToLower(st.LastError), "cpu-only") {
			t.Fatalf("last_error = %q, want CPU-only policy error", st.LastError)
		}
		if dial, refresh, list, _ := env.counts(); dial != 0 || refresh != 1 || list != 1 {
			t.Fatalf("dial/refresh/list = %d/%d/%d, want 0/1/1", dial, refresh, list)
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on CPU policy error")
		}
	})

	t.Run("no_assignments_fails_closed", func(t *testing.T) {
		env := newTestEnv(t, func(env *testEnv) {
			env.assignments = []colab.Assignment{}
		})
		env.cp.setControl(&r2crypt.ControlState{Status: "running", TS: 1700000000})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded with no CPU assignment")
		}
		st := env.engine.GetStatus()
		if st.State != StateVMStopped {
			t.Fatalf("state = %q, want %q", st.State, StateVMStopped)
		}
		if st.Detail != "Nenhuma VM Colab ativa no momento" {
			t.Fatalf("detail = %q, want %q", st.Detail, "Nenhuma VM Colab ativa no momento")
		}
		if st.LastError != "" {
			t.Fatalf("last_error = %q, want empty", st.LastError)
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on empty assignments")
		}
		if dial, refresh, list, _ := env.counts(); dial != 0 || refresh != 1 || list != 1 {
			t.Fatalf("dial/refresh/list = %d/%d/%d, want 0/1/1", dial, refresh, list)
		}
	})

	t.Run("preferred_endpoint_is_gpu_while_other_cpu_exists", func(t *testing.T) {
		env := newTestEnv(t, func(env *testEnv) {
			env.assignments = []colab.Assignment{
				{Endpoint: "cpu-endpoint-1", Accelerator: "A100", Variant: 1},
				{Endpoint: "cpu-endpoint-2", Accelerator: "NONE", Variant: 0},
			}
		})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded for GPU preferred endpoint")
		}
		st := env.engine.GetStatus()
		if st.State != StateError {
			t.Fatalf("state = %q, want ERROR (never VM_STOPPED for GPU preferred endpoint)", st.State)
		}
		if !strings.Contains(strings.ToLower(st.LastError), "cpu-only") {
			t.Fatalf("last_error = %q, want CPU-only policy error", st.LastError)
		}
		if dial, _, _, _ := env.counts(); dial != 0 {
			t.Fatalf("dial calls = %d, want 0", dial)
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on GPU preferred endpoint policy error")
		}
	})

	t.Run("gpu_and_tpu_only_without_sessions_json_fails_closed", func(t *testing.T) {
		cases := []colab.Assignment{
			{Endpoint: "gpu-endpoint-1", Accelerator: "T4", Variant: 1},
			{Endpoint: "tpu-endpoint-1", Accelerator: "TPU_V2", Variant: 1},
			{Endpoint: "tpu-endpoint-2", Accelerator: "NONE", Variant: 1},
		}
		for _, assignment := range cases {
			assignment := assignment
			env := newTestEnv(t, func(env *testEnv) {
				env.assignments = []colab.Assignment{assignment}
				// sessions.json absent -> preferredEndpoint stays empty and the
				// engine must scan all assignments only to reject them as non-CPU.
				env.cp.setSession(nil, nil)
			})
			env.cp.setControl(&r2crypt.ControlState{Status: "running", TS: 1700000000})
			if err := env.engine.StartStandby(); err != nil {
				t.Fatalf("StartStandby: %v", err)
			}
			if err := env.engine.WakeNow(); err == nil {
				t.Fatalf("WakeNow succeeded for GPU/TPU-only assignment %+v", assignment)
			}
			st := env.engine.GetStatus()
			if st.State != StateError {
				t.Fatalf("assignment %+v: state = %q, want ERROR (never VM_STOPPED)", assignment, st.State)
			}
			if st.State == StateVMStopped {
				t.Fatalf("assignment %+v: policy violation mapped to VM_STOPPED", assignment)
			}
			if !strings.Contains(strings.ToLower(st.LastError), "cpu-only") {
				t.Fatalf("assignment %+v: last_error = %q, want CPU-only policy error", assignment, st.LastError)
			}
			if env.engine.loadWarmCache() != nil {
				t.Fatalf("assignment %+v: warm cache not cleared on policy error", assignment)
			}
			if dial, refresh, list, _ := env.counts(); dial != 0 || refresh != 1 || list != 1 {
				t.Fatalf("assignment %+v: dial/refresh/list = %d/%d/%d, want 0/1/1", assignment, dial, refresh, list)
			}
		}
	})
}

func TestFreshRuntimeProxyInfoIsUsed(t *testing.T) {
	env := newTestEnv(t, func(env *testEnv) {
		env.assignments = []colab.Assignment{{
			Endpoint:    "cpu-endpoint-1",
			Accelerator: "NONE",
			Variant:     0,
			RuntimeProxyInfo: colab.RuntimeProxyInfo{
				Token: "fresh-proxy-token",
				URL:   "http://fresh-runtime.example:8080",
			},
		}}
	})
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	sess, token := env.lastDial()
	if sess == nil {
		t.Fatal("dial transport never received a session")
	}
	if sess.URL != "http://fresh-runtime.example:8080" {
		t.Fatalf("runtime URL = %q, want fresh RuntimeProxyInfo URL", sess.URL)
	}
	if token != "fresh-proxy-token" || sess.Token != "fresh-proxy-token" {
		t.Fatalf("token = %q / %q, want fresh-proxy-token", token, sess.Token)
	}
}

func TestReverseSOCKS5OverSSH(t *testing.T) {
	clk := newFakeClock()
	var dialMu sync.Mutex
	var dialedTargets []string
	env := newTestEnv(t, func(env *testEnv) {
		env.cfg.ReverseSocksPort = 49379
		env.opts.Now = clk.Now
		env.opts.SocksOptions.LookupIP = func(_ context.Context, _, host string) ([]net.IP, error) {
			switch host {
			case "example.com":
				return []net.IP{net.ParseIP("93.184.216.34")}, nil
			case "internal.example":
				return []net.IP{net.ParseIP("10.0.0.5")}, nil
			default:
				return nil, fmt.Errorf("unexpected lookup %q", host)
			}
		}
		env.opts.SocksOptions.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialMu.Lock()
			dialedTargets = append(dialedTargets, addr)
			dialMu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, network, env.echo.addr)
		}
	})
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	vmForwardAddr := waitForwardAddrForPort(t, env.sshSrv, env.cfg.ReverseSocksPort)

	st := env.engine.GetStatus()
	if !st.Channels["socks5"].Enabled || st.Channels["socks5"].Port != 49379 {
		t.Fatalf("socks5 channel status = %+v", st.Channels["socks5"])
	}

	// Public domain target -> allowed and relayed through SSH -R.
	conn, err := net.DialTimeout("tcp", vmForwardAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial VM forward listener: %v", err)
	}
	rep := socks5Connect(t, conn, 0x03, "example.com", 80)
	if rep != 0x00 {
		t.Fatalf("public SOCKS CONNECT rep = 0x%02x, want 0x00", rep)
	}
	payload := []byte("hello through reverse socks")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("socks write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("socks read echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("socks echo = %q, want %q", got, payload)
	}
	_ = conn.Close()

	waitForCondition(t, 5*time.Second, "socks5 byte accounting", func() bool {
		ch := env.engine.GetStatus().Channels["socks5"]
		n := int64(len(payload))
		return ch.Active == 0 && ch.TxBytes == n && ch.RxBytes == n
	})
	dialMu.Lock()
	if len(dialedTargets) != 1 || dialedTargets[0] != "93.184.216.34:80" {
		t.Fatalf("socks dial targets = %v, want [93.184.216.34:80]", dialedTargets)
	}
	dialMu.Unlock()
	if st := env.engine.GetStatus(); st.LastActivityUnix != clk.Now().Unix() {
		t.Fatalf("last_activity_unix = %d, want %d after socks bytes", st.LastActivityUnix, clk.Now().Unix())
	}

	// Private IPv4 target -> rejected with 0x02.
	blockedConn, err := net.DialTimeout("tcp", vmForwardAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial VM forward listener (blocked): %v", err)
	}
	if rep := socks5Connect(t, blockedConn, 0x01, "127.0.0.1", 80); rep != 0x02 {
		t.Fatalf("private IPv4 SOCKS rep = 0x%02x, want 0x02", rep)
	}
	_ = blockedConn.Close()

	// Domain resolving to a private IP -> rejected with 0x02.
	blockedDomainConn, err := net.DialTimeout("tcp", vmForwardAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial VM forward listener (blocked domain): %v", err)
	}
	if rep := socks5Connect(t, blockedDomainConn, 0x03, "internal.example", 443); rep != 0x02 {
		t.Fatalf("private domain SOCKS rep = 0x%02x, want 0x02", rep)
	}
	_ = blockedDomainConn.Close()

	dialMu.Lock()
	if len(dialedTargets) != 1 {
		t.Fatalf("blocked targets reached dialer: %v", dialedTargets)
	}
	dialMu.Unlock()
}

// ---------------------------------------------------------------------------
// Reverse device control HTTP server over SSH
// ---------------------------------------------------------------------------

const deviceControlDisarmedBody = `{"code":"DISARMED","error":"Controle remoto desarmado no dispositivo. Arme pelo Quick Settings Tile ou app."}`

func newDeviceControlHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	tr := &http.Transport{Proxy: nil}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func openDeviceControlRawKeepAlive(t *testing.T, addr, path, body string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial device control forward %s: %v", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	req := fmt.Sprintf(
		"POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s",
		path, addr, len(body), body,
	)
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		t.Fatalf("write device control request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read device control response: %v", err)
	}
	respBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read device control response body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		t.Fatalf("device control status = %d, want 200 (body=%s)", resp.StatusCode, respBody)
	}
	if string(respBody) != `{"ok":true}` {
		_ = conn.Close()
		t.Fatalf("device control body = %q, want {\"ok\":true}", respBody)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn
}

func waitGoroutinesAtMost(t *testing.T, max int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		got := runtime.NumGoroutine()
		if got <= max {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine count = %d, want <= %d (possible leak)", got, max)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDeviceControlDisarmedFastReject(t *testing.T) {
	clk := newFakeClock()
	env := newTestEnv(t, nil, clk)
	var calls atomic.Int32
	env.engine.SetDeviceControlHandler(func(_ context.Context, _, _ string, _ []byte) (DeviceControlResponse, error) {
		calls.Add(1)
		return DeviceControlResponse{StatusCode: http.StatusOK, Body: []byte(`{"ok":true}`)}, nil
	})
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)

	before := env.engine.GetStatus()
	if before.DeviceControlArmed {
		t.Fatalf("device_control_armed default = true, want false")
	}
	ch := before.Channels["device_control"]
	if !ch.Enabled || ch.Port != bundle.DefaultDeviceControlPort {
		t.Fatalf("device_control channel = %+v, want enabled port %d", ch, bundle.DefaultDeviceControlPort)
	}
	if before.LastActivityUnix == 0 {
		t.Fatal("last_activity_unix = 0 after connect")
	}
	dcAddr := waitForwardAddrForPort(t, env.sshSrv, bundle.DefaultDeviceControlPort)
	client := newDeviceControlHTTPClient(t)

	// Advance the fake clock so any accidental lastActivity update is visible.
	clk.Advance(7 * time.Second)
	resp, err := client.Post("http://"+dcAddr+"/mcp/tools", "application/json", strings.NewReader(`{"tool":"x"}`))
	if err != nil {
		t.Fatalf("disarmed request: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read disarmed response: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disarmed status = %d, want 403", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("disarmed Content-Type = %q, want application/json", got)
	}
	if string(body) != deviceControlDisarmedBody {
		t.Fatalf("disarmed body = %q, want %q", body, deviceControlDisarmedBody)
	}
	if calls.Load() != 0 {
		t.Fatalf("disarmed request invoked handler %d times, want 0", calls.Load())
	}
	after := env.engine.GetStatus()
	if after.LastActivityUnix != before.LastActivityUnix {
		t.Fatalf("last_activity_unix = %d after disarmed request, want unchanged %d", after.LastActivityUnix, before.LastActivityUnix)
	}
	if after.ActiveConnections != 0 || after.Channels["device_control"].Active != 0 {
		t.Fatalf("disarmed request left active connections: %+v", after)
	}
	if ch := after.Channels["device_control"]; ch.TxBytes != 0 || ch.RxBytes != 0 {
		t.Fatalf("disarmed request changed device_control bytes: %+v", ch)
	}

	// Armed with no handler installed must still fail closed with 403.
	env.engine.SetDeviceControlHandler(nil)
	env.engine.SetDeviceControlArmed(true)
	if st := env.engine.GetStatus(); !st.DeviceControlArmed {
		t.Fatalf("device_control_armed = false after SetDeviceControlArmed(true)")
	}
	resp, err = client.Post("http://"+dcAddr+"/mcp/tools", "application/json", strings.NewReader(`{"tool":"x"}`))
	if err != nil {
		t.Fatalf("armed nil-handler request: %v", err)
	}
	body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read nil-handler response: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden || string(body) != deviceControlDisarmedBody {
		t.Fatalf("nil-handler response = %d %q, want 403 %q", resp.StatusCode, body, deviceControlDisarmedBody)
	}
	if calls.Load() != 0 {
		t.Fatalf("nil-handler request invoked handler %d times, want 0", calls.Load())
	}
}

func TestDeviceControlArmedKeepAliveAndStats(t *testing.T) {
	clk := newFakeClock()
	env := newTestEnv(t, nil, clk)

	type receivedReq struct {
		method string
		path   string
		body   string
	}
	var reqMu sync.Mutex
	var received []receivedReq
	var first atomic.Bool
	entered := make(chan struct{})
	release := make(chan struct{})
	env.engine.SetDeviceControlHandler(func(_ context.Context, method, path string, body []byte) (DeviceControlResponse, error) {
		reqMu.Lock()
		received = append(received, receivedReq{method: method, path: path, body: string(body)})
		reqMu.Unlock()
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		switch path {
		case "/mcp/first?x=1":
			return DeviceControlResponse{
				StatusCode:  http.StatusCreated,
				ContentType: "application/json; charset=utf-8",
				Body:        []byte(`{"n":1}`),
			}, nil
		case "/mcp/second":
			return DeviceControlResponse{Body: []byte(`{"n":2}`)}, nil
		default:
			return DeviceControlResponse{}, fmt.Errorf("unexpected path %q", path)
		}
	})

	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	env.engine.SetDeviceControlArmed(true)
	st := env.engine.GetStatus()
	if !st.DeviceControlArmed {
		t.Fatal("device_control_armed = false after SetDeviceControlArmed(true)")
	}
	if ch := st.Channels["device_control"]; !ch.Enabled || ch.Port != bundle.DefaultDeviceControlPort {
		t.Fatalf("device_control channel = %+v, want enabled port %d", ch, bundle.DefaultDeviceControlPort)
	}
	dcAddr := waitForwardAddrForPort(t, env.sshSrv, bundle.DefaultDeviceControlPort)
	tr := &http.Transport{Proxy: nil}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	var gotConnCalls, newConns, reusedConns atomic.Int32
	traceFor := func() *httptrace.ClientTrace {
		return &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				gotConnCalls.Add(1)
				if info.Reused {
					reusedConns.Add(1)
				} else {
					newConns.Add(1)
				}
			},
		}
	}

	const firstReqBody = `{"hello":"world"}`
	req1, err := http.NewRequest(http.MethodPost, "http://"+dcAddr+"/mcp/first?x=1", strings.NewReader(firstReqBody))
	if err != nil {
		t.Fatalf("NewRequest first: %v", err)
	}
	req1 = req1.WithContext(httptrace.WithClientTrace(req1.Context(), traceFor()))
	type doResult struct {
		resp *http.Response
		body string
		err  error
	}
	res1Ch := make(chan doResult, 1)
	go func() {
		resp, err := client.Do(req1)
		if err != nil {
			res1Ch <- doResult{err: err}
			return
		}
		respBody, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			res1Ch <- doResult{err: readErr}
			return
		}
		res1Ch <- doResult{resp: resp, body: string(respBody)}
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("device control handler was not invoked")
	}
	waitForCondition(t, 2*time.Second, "in-flight device control request accounting", func() bool {
		s := env.engine.GetStatus()
		return s.ActiveConnections == 1 && s.Channels["device_control"].Active == 1
	})
	close(release)
	var res1 doResult
	select {
	case res1 = <-res1Ch:
	case <-time.After(5 * time.Second):
		t.Fatal("first device control response timed out")
	}
	if res1.err != nil {
		t.Fatalf("first device control request: %v", res1.err)
	}
	if res1.resp.StatusCode != http.StatusCreated {
		t.Fatalf("first status = %d, want 201", res1.resp.StatusCode)
	}
	if got := res1.resp.Header.Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("first Content-Type = %q", got)
	}
	if res1.body != `{"n":1}` {
		t.Fatalf("first body = %q, want {\"n\":1}", res1.body)
	}

	// The connection stays open (HTTP/1.1 keep-alive) but is idle between
	// requests: it must not keep active_connections > 0.
	waitForCondition(t, 3*time.Second, "idle keep-alive connection releases active count", func() bool {
		s := env.engine.GetStatus()
		return s.ActiveConnections == 0 && s.Channels["device_control"].Active == 0
	})

	clk.Advance(15 * time.Second)
	const secondReqBody = `{"second":true}`
	req2, err := http.NewRequest(http.MethodPut, "http://"+dcAddr+"/mcp/second", strings.NewReader(secondReqBody))
	if err != nil {
		t.Fatalf("NewRequest second: %v", err)
	}
	req2 = req2.WithContext(httptrace.WithClientTrace(req2.Context(), traceFor()))
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("second device control request: %v", err)
	}
	resp2Body, err := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if err != nil {
		t.Fatalf("read second response: %v", err)
	}
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("second default status = %d, want 200", resp2.StatusCode)
	}
	if got := resp2.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("second default Content-Type = %q, want application/json", got)
	}
	if string(resp2Body) != `{"n":2}` {
		t.Fatalf("second body = %q, want {\"n\":2}", resp2Body)
	}
	if gotConnCalls.Load() != 2 || newConns.Load() != 1 || reusedConns.Load() != 1 {
		t.Fatalf("HTTP connections got=%d new=%d reused=%d, want 2/1/1 (single keep-alive connection)",
			gotConnCalls.Load(), newConns.Load(), reusedConns.Load())
	}

	reqMu.Lock()
	gotReqs := append([]receivedReq(nil), received...)
	reqMu.Unlock()
	if len(gotReqs) != 2 {
		t.Fatalf("handler received %d requests, want 2", len(gotReqs))
	}
	wantReqs := []receivedReq{
		{method: http.MethodPost, path: "/mcp/first?x=1", body: firstReqBody},
		{method: http.MethodPut, path: "/mcp/second", body: secondReqBody},
	}
	for i, want := range wantReqs {
		if gotReqs[i] != want {
			t.Fatalf("handler request[%d] = %+v, want %+v", i, gotReqs[i], want)
		}
	}

	wantTx := int64(len(`{"n":1}`) + len(`{"n":2}`))
	wantRx := int64(len(firstReqBody) + len(secondReqBody))
	waitForCondition(t, 3*time.Second, "device_control channel stats", func() bool {
		s := env.engine.GetStatus()
		ch := s.Channels["device_control"]
		return ch.Active == 0 && s.ActiveConnections == 0 && ch.TxBytes == wantTx && ch.RxBytes == wantRx
	})
	if st := env.engine.GetStatus(); st.LastActivityUnix != clk.Now().Unix() {
		t.Fatalf("last_activity_unix = %d, want %d after armed requests", st.LastActivityUnix, clk.Now().Unix())
	}
}

func TestDeviceControlBodyLimitAndHandlerErrors(t *testing.T) {
	env := newTestEnv(t, nil)
	var calls atomic.Int32
	var gotBodyLen atomic.Int64
	env.engine.SetDeviceControlHandler(func(_ context.Context, _ string, path string, body []byte) (DeviceControlResponse, error) {
		calls.Add(1)
		if path == "/error" {
			return DeviceControlResponse{}, errors.New("boom")
		}
		gotBodyLen.Store(int64(len(body)))
		return DeviceControlResponse{Body: []byte(`{"ok":true}`)}, nil
	})
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	env.engine.SetDeviceControlArmed(true)
	dcAddr := waitForwardAddrForPort(t, env.sshSrv, bundle.DefaultDeviceControlPort)
	client := newDeviceControlHTTPClient(t)

	if deviceControlMaxBodyBytes != 256*1024 {
		t.Fatalf("deviceControlMaxBodyBytes = %d, want 262144", deviceControlMaxBodyBytes)
	}

	// Body one byte over 256 KiB -> 413 JSON without invoking the handler.
	oversized := bytes.Repeat([]byte("a"), deviceControlMaxBodyBytes+1)
	resp, err := client.Post("http://"+dcAddr+"/mcp", "application/json", bytes.NewReader(oversized))
	if err != nil {
		t.Fatalf("oversized request: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read oversized response: %v", err)
	}
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d, want 413", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("oversized Content-Type = %q, want application/json", got)
	}
	const tooLargeBody = `{"code":"BODY_TOO_LARGE","error":"Request body exceeds 256 KiB limit"}`
	if string(body) != tooLargeBody {
		t.Fatalf("oversized body = %q, want %q", body, tooLargeBody)
	}
	if calls.Load() != 0 {
		t.Fatalf("oversized request invoked handler %d times, want 0", calls.Load())
	}

	// Exactly 256 KiB is accepted and forwarded to the handler.
	exact := bytes.Repeat([]byte("b"), deviceControlMaxBodyBytes)
	resp, err = client.Post("http://"+dcAddr+"/mcp", "application/json", bytes.NewReader(exact))
	if err != nil {
		t.Fatalf("boundary request: %v", err)
	}
	body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read boundary response: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != `{"ok":true}` {
		t.Fatalf("boundary response = %d %q, want 200 {\"ok\":true}", resp.StatusCode, body)
	}
	if calls.Load() != 1 || gotBodyLen.Load() != deviceControlMaxBodyBytes {
		t.Fatalf("boundary handler calls=%d bodyLen=%d, want 1/%d", calls.Load(), gotBodyLen.Load(), deviceControlMaxBodyBytes)
	}

	// Handler error -> 500 INTERNAL_ERROR JSON.
	resp, err = client.Post("http://"+dcAddr+"/error", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("error-path request: %v", err)
	}
	body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read error-path response: %v", err)
	}
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("handler error status = %d, want 500", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("handler error Content-Type = %q, want application/json", got)
	}
	const internalErrorBody = `{"code":"INTERNAL_ERROR","error":"boom"}`
	if string(body) != internalErrorBody {
		t.Fatalf("handler error body = %q, want %q", body, internalErrorBody)
	}
	if calls.Load() != 2 {
		t.Fatalf("handler calls = %d, want 2", calls.Load())
	}
}

func TestDeviceControlBatchPassthroughAndWriteTimeout(t *testing.T) {
	if deviceControlWriteTimeout != 300*time.Second {
		t.Fatalf("deviceControlWriteTimeout = %v, want 300s", deviceControlWriteTimeout)
	}
	if deviceControlIdleTimeout != 5*time.Minute {
		t.Fatalf("deviceControlIdleTimeout = %v, want 5m", deviceControlIdleTimeout)
	}

	env := newTestEnv(t, nil)
	type receivedReq struct {
		method string
		path   string
		body   string
	}
	var reqMu sync.Mutex
	var received []receivedReq
	const (
		batchReqBody  = `{"batch":[{"tool":"tap","x":10},{"tool":"swipe","y":20}]}`
		batchRespBody = `{"accepted":true,"queued":2}`
		batchStatus   = http.StatusAccepted
	)
	env.engine.SetDeviceControlHandler(func(_ context.Context, method, path string, body []byte) (DeviceControlResponse, error) {
		reqMu.Lock()
		received = append(received, receivedReq{method: method, path: path, body: string(body)})
		reqMu.Unlock()
		return DeviceControlResponse{
			StatusCode:  batchStatus,
			ContentType: "application/json",
			Body:        []byte(batchRespBody),
		}, nil
	})

	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)

	env.engine.mu.Lock()
	server := env.engine.deviceControlServer
	env.engine.mu.Unlock()
	if server == nil {
		t.Fatal("active deviceControlServer is nil after connect")
	}
	if server.WriteTimeout != deviceControlWriteTimeout {
		t.Fatalf("deviceControlServer.WriteTimeout = %v, want %v", server.WriteTimeout, deviceControlWriteTimeout)
	}
	if server.IdleTimeout != deviceControlIdleTimeout {
		t.Fatalf("deviceControlServer.IdleTimeout = %v, want %v", server.IdleTimeout, deviceControlIdleTimeout)
	}

	env.engine.SetDeviceControlArmed(true)
	dcAddr := waitForwardAddrForPort(t, env.sshSrv, bundle.DefaultDeviceControlPort)
	client := newDeviceControlHTTPClient(t)

	resp, err := client.Post("http://"+dcAddr+"/v1/batch", "application/json", strings.NewReader(batchReqBody))
	if err != nil {
		t.Fatalf("POST /v1/batch: %v", err)
	}
	respBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read /v1/batch response: %v", err)
	}
	if resp.StatusCode != batchStatus {
		t.Fatalf("/v1/batch status = %d, want %d (body=%s)", resp.StatusCode, batchStatus, respBody)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("/v1/batch Content-Type = %q, want application/json", got)
	}
	if string(respBody) != batchRespBody {
		t.Fatalf("/v1/batch body = %q, want %q", respBody, batchRespBody)
	}

	reqMu.Lock()
	gotReqs := append([]receivedReq(nil), received...)
	reqMu.Unlock()
	if len(gotReqs) != 1 {
		t.Fatalf("handler received %d requests, want 1", len(gotReqs))
	}
	want := receivedReq{method: http.MethodPost, path: "/v1/batch", body: batchReqBody}
	if gotReqs[0] != want {
		t.Fatalf("handler request = %+v, want %+v", gotReqs[0], want)
	}
}

func TestDeviceControlCustomPort(t *testing.T) {
	const customPort = 49412
	env := newTestEnv(t, func(env *testEnv) {
		env.cfg.DeviceControlPort = customPort
	})
	env.engine.SetDeviceControlHandler(func(_ context.Context, _, _ string, _ []byte) (DeviceControlResponse, error) {
		return DeviceControlResponse{Body: []byte(`{"ok":true}`)}, nil
	})
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if ch := env.engine.GetStatus().Channels["device_control"]; !ch.Enabled || ch.Port != customPort {
		t.Fatalf("device_control channel = %+v, want enabled port %d", ch, customPort)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	dcAddr := waitForwardAddrForPort(t, env.sshSrv, customPort)
	if dcAddr == "" {
		t.Fatalf("device control reverse listener not opened on custom port %d", customPort)
	}
	env.engine.SetDeviceControlArmed(true)
	client := newDeviceControlHTTPClient(t)
	resp, err := client.Post("http://"+dcAddr+"/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("custom port request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"ok":true}` {
		t.Fatalf("custom port response = %d %q", resp.StatusCode, body)
	}
}

func TestDeviceControlIdleSleepPausedWhileArmed(t *testing.T) {
	clk := newFakeClock()
	env := newTestEnv(t, func(env *testEnv) {
		env.cfg.IdleTimeoutSeconds = 60
	}, clk)
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)

	env.engine.SetDeviceControlArmed(true)
	env.engine.NotifyScreenState(false)
	st := env.engine.GetStatus()
	if !st.DeviceControlArmed || st.ScreenOn || st.ActiveConnections != 0 {
		t.Fatalf("status after arming with screen off = %+v, want armed, screen off, 0 active", st)
	}

	// Even after 10x idle timeout with screen off and zero active connections,
	// an armed device control session must never enter idle sleep.
	clk.Advance(600 * time.Second)
	time.Sleep(30 * time.Millisecond)
	st = env.engine.GetStatus()
	if st.State != StateConnected {
		t.Fatalf("state while armed after 10x idle timeout = %q, want CONNECTED", st.State)
	}
	if st.LastSleepUnix != 0 {
		t.Fatalf("last_sleep_unix = %d while armed, want 0", st.LastSleepUnix)
	}
	if !st.DeviceControlArmed {
		t.Fatal("device_control_armed = false while still armed")
	}

	// Disarming resets the idle countdown to start cleanly from now.
	disarmAt := clk.Now()
	env.engine.SetDeviceControlArmed(false)
	st = env.engine.GetStatus()
	if st.DeviceControlArmed {
		t.Fatal("device_control_armed = true after SetDeviceControlArmed(false)")
	}
	if st.State != StateConnected {
		t.Fatalf("state right after disarm = %q, want CONNECTED", st.State)
	}
	if st.LastActivityUnix != disarmAt.Unix() {
		t.Fatalf("last_activity_unix = %d after disarm, want %d", st.LastActivityUnix, disarmAt.Unix())
	}
	if st.IdleRemainingSeconds != 60 {
		t.Fatalf("idle_remaining_seconds = %d after disarm, want 60", st.IdleRemainingSeconds)
	}
	time.Sleep(30 * time.Millisecond)
	if st := env.engine.GetStatus(); st.State != StateConnected || st.LastSleepUnix != 0 {
		t.Fatalf("status right after disarm = %+v, want CONNECTED with last_sleep_unix=0", st)
	}

	clk.Advance(59 * time.Second)
	time.Sleep(30 * time.Millisecond)
	if st := env.engine.GetStatus(); st.State != StateConnected {
		t.Fatalf("state 59s after disarm = %q, want CONNECTED", st.State)
	}
	clk.Advance(2 * time.Second) // 61s after disarm
	st = waitForState(t, env.engine, StateStandby, 2*time.Second)
	if st.LastSleepUnix <= 0 || st.LastSleepUnix != clk.Now().Unix() {
		t.Fatalf("last_sleep_unix = %d after resumed idle sleep, want %d", st.LastSleepUnix, clk.Now().Unix())
	}
	if dial, _, _, _ := env.counts(); dial != 1 {
		t.Fatalf("idle sleep dialed SSH again: %d", dial)
	}
}

func TestDeviceControlShutdownAndGoroutineLeaks(t *testing.T) {
	t.Run("sleep_now_closes_keepalive_and_cleans_up", func(t *testing.T) {
		env := newTestEnv(t, nil)
		baseline := runtime.NumGoroutine()
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		standbyBaseline := runtime.NumGoroutine()
		env.engine.SetDeviceControlHandler(func(_ context.Context, _, _ string, _ []byte) (DeviceControlResponse, error) {
			return DeviceControlResponse{Body: []byte(`{"ok":true}`)}, nil
		})
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		env.engine.SetDeviceControlArmed(true)
		dcAddr := waitForwardAddrForPort(t, env.sshSrv, bundle.DefaultDeviceControlPort)
		rawConn := openDeviceControlRawKeepAlive(t, dcAddr, "/mcp/hold", `{"hold":true}`)
		defer rawConn.Close()

		if err := env.engine.SleepNow(); err != nil {
			t.Fatalf("SleepNow: %v", err)
		}
		waitForState(t, env.engine, StateStandby, 2*time.Second)

		// The server must close both the idle keep-alive socket and the reverse
		// SSH listener.
		_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1)
		if _, err := rawConn.Read(buf); err == nil {
			t.Fatal("device control keep-alive connection still open after SleepNow")
		}
		_ = rawConn.Close()
		waitForCondition(t, 3*time.Second, "device control reverse listener closed after SleepNow", func() bool {
			c, err := net.DialTimeout("tcp", dcAddr, 200*time.Millisecond)
			if err == nil {
				_ = c.Close()
				return false
			}
			return true
		})
		waitGoroutinesAtMost(t, standbyBaseline, 4*time.Second)

		if err := env.engine.Stop(); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if st := env.engine.GetStatus(); st.State != StateStopped || st.ActiveConnections != 0 {
			t.Fatalf("status after Stop = %+v, want STOPPED with 0 active connections", st)
		}
		waitGoroutinesAtMost(t, baseline, 4*time.Second)
	})

	t.Run("stop_closes_keepalive_and_cleans_up", func(t *testing.T) {
		env := newTestEnv(t, nil)
		baseline := runtime.NumGoroutine()
		env.engine.SetDeviceControlHandler(func(_ context.Context, _, _ string, _ []byte) (DeviceControlResponse, error) {
			return DeviceControlResponse{Body: []byte(`{"ok":true}`)}, nil
		})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		env.engine.SetDeviceControlArmed(true)
		dcAddr := waitForwardAddrForPort(t, env.sshSrv, bundle.DefaultDeviceControlPort)
		rawConn := openDeviceControlRawKeepAlive(t, dcAddr, "/mcp/hold", `{"hold":true}`)
		defer rawConn.Close()

		if err := env.engine.Stop(); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if st := env.engine.GetStatus(); st.State != StateStopped || st.ActiveConnections != 0 {
			t.Fatalf("status after Stop = %+v, want STOPPED with 0 active connections", st)
		}
		_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1)
		if _, err := rawConn.Read(buf); err == nil {
			t.Fatal("device control keep-alive connection still open after Stop")
		}
		_ = rawConn.Close()
		waitForCondition(t, 3*time.Second, "device control reverse listener closed after Stop", func() bool {
			c, err := net.DialTimeout("tcp", dcAddr, 200*time.Millisecond)
			if err == nil {
				_ = c.Close()
				return false
			}
			return true
		})
		waitGoroutinesAtMost(t, baseline, 4*time.Second)
	})
}

func TestSmartIdleSleepAndRewake(t *testing.T) {
	clk := newFakeClock()
	env := newTestEnv(t, func(env *testEnv) {
		env.cfg.IdleTimeoutSeconds = 300
	}, clk)
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)

	// Hold an active TCP connection: screen on with active connections pauses
	// the idle timer, so it stays connected past the idle timeout.
	activeConn := holdActiveT3Conn(t, env, t3Addr, 1)
	defer activeConn.Close()
	t3Bytes := int64(1) // 1-byte echo handshake on activeConn
	clk.Advance(600 * time.Second)
	time.Sleep(30 * time.Millisecond)
	if st := env.engine.GetStatus(); st.State != StateConnected {
		t.Fatalf("state with screen on after timeout = %q, want CONNECTED", st.State)
	}
	if st := env.engine.GetStatus(); st.IdleRemainingSeconds != 0 {
		t.Fatalf("idle_remaining_seconds = %d, want 0 when elapsed > timeout", st.IdleRemainingSeconds)
	}
	if dial, _, _, _ := env.counts(); dial != 1 {
		t.Fatalf("dial calls = %d, want 1", dial)
	}

	// Screen off with an active connection starts a fresh idleTimeout grace
	// period: it must not sleep immediately even though the fake clock was
	// already past idleTimeout.
	env.engine.NotifyScreenState(false)
	time.Sleep(30 * time.Millisecond)
	if st := env.engine.GetStatus(); st.State != StateConnected || st.ScreenOn {
		t.Fatalf("state right after screen off = %+v, want CONNECTED with screen_on=false", st)
	}
	if st := env.engine.GetStatus(); st.LastActivityUnix != clk.Now().Unix() {
		t.Fatalf("last_activity_unix = %d right after screen off, want %d", st.LastActivityUnix, clk.Now().Unix())
	}
	if st := env.engine.GetStatus(); st.LastSleepUnix != 0 {
		t.Fatalf("last_sleep_unix = %d before any sleep, want 0", st.LastSleepUnix)
	}
	clk.Advance(301 * time.Second)
	st := waitForState(t, env.engine, StateStandby, 2*time.Second)
	if st.ScreenOn {
		t.Fatal("status.ScreenOn = true after NotifyScreenState(false)")
	}
	if st.ConnectedSinceUnix != 0 {
		t.Fatalf("connected_since_unix = %d after idle sleep", st.ConnectedSinceUnix)
	}
	if st.LastSleepUnix == 0 {
		t.Fatalf("last_sleep_unix = 0 after idle sleep, want > 0")
	}
	if dial, _, _, _ := env.counts(); dial != 1 {
		t.Fatalf("idle sleep dialed SSH again: %d", dial)
	}

	// Close the held connection cleanly before re-waking.
	_ = activeConn.Close()
	waitForCondition(t, 3*time.Second, "active connection released after idle sleep", func() bool {
		s := env.engine.GetStatus()
		return s.ActiveConnections == 0 && s.Channels["t3"].Active == 0
	})

	// Local listeners stay open; next TCP request re-wakes SSH transparently.
	reWakePayload := []byte("rewake-after-idle-sleep")
	if got := echoThrough(t, t3Addr, reWakePayload); !bytes.Equal(got, reWakePayload) {
		t.Fatalf("rewake echo mismatch: %q", got)
	}
	t3Bytes += int64(len(reWakePayload))
	waitForTxRx(t, env.engine, "t3", t3Bytes, t3Bytes)
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	if dial, _, _, _ := env.counts(); dial != 2 {
		t.Fatalf("dial calls after rewake = %d, want 2", dial)
	}

	// Real burst bytes (>= noise threshold) keep advancing lastActivity so an
	// active transfer is never interrupted while the screen is off.
	clk.Advance(200 * time.Second)
	activityPayload := bytes.Repeat([]byte("k"), 1500) // tx+rx = 3000 >= 2048
	if got := echoThrough(t, t3Addr, activityPayload); !bytes.Equal(got, activityPayload) {
		t.Fatalf("activity echo mismatch")
	}
	t3Bytes += int64(len(activityPayload))
	waitForTxRx(t, env.engine, "t3", t3Bytes, t3Bytes)
	clk.Advance(200 * time.Second) // 200s since last byte (< 300s), 400s since connect
	time.Sleep(30 * time.Millisecond)
	if st := env.engine.GetStatus(); st.State != StateConnected {
		t.Fatalf("state after recent bytes = %q, want CONNECTED", st.State)
	}
	clk.Advance(101 * time.Second) // 301s since last byte
	waitForState(t, env.engine, StateStandby, 2*time.Second)

	// An open idle TCP socket with zero bytes must not prevent idle sleep.
	clk.Advance(10 * time.Second)
	idleConn, err := net.DialTimeout("tcp", t3Addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial during rewake: %v", err)
	}
	// Immediately closing would not test an open socket; send one byte and read
	// echo so the connection is established, then keep the socket open.
	_ = idleConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := idleConn.Write([]byte("x")); err != nil {
		t.Fatalf("write idle conn: %v", err)
	}
	one := make([]byte, 1)
	if _, err := io.ReadFull(idleConn, one); err != nil {
		t.Fatalf("read idle conn echo: %v", err)
	}
	t3Bytes++
	waitForCondition(t, 3*time.Second, "idle conn byte accounting", func() bool {
		ch := env.engine.GetStatus().Channels["t3"]
		return ch.Active == 1 && ch.TxBytes >= t3Bytes && ch.RxBytes >= t3Bytes
	})
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	clk.Advance(400 * time.Second)
	waitForState(t, env.engine, StateStandby, 2*time.Second)
	_ = idleConn.Close()

	// idle_timeout_seconds == 0 disables automatic sleep entirely.
	env.engine.UpdateIdleTimeoutSeconds(0)
	if st := env.engine.GetStatus(); st.IdleTimeoutSeconds != 0 || st.IdleRemainingSeconds != 0 {
		t.Fatalf("disabled idle timeout status: %+v", st)
	}
	clk.Advance(time.Second)
	if got := echoThrough(t, t3Addr, []byte("no-timeout")); string(got) != "no-timeout" {
		t.Fatalf("echo with timeout disabled failed")
	}
	t3Bytes += int64(len("no-timeout"))
	waitForTxRx(t, env.engine, "t3", t3Bytes, t3Bytes)
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	clk.Advance(24 * time.Hour)
	time.Sleep(30 * time.Millisecond)
	if st := env.engine.GetStatus(); st.State != StateConnected {
		t.Fatalf("state with timeout=0 = %q, want CONNECTED", st.State)
	}

	// Re-enabling a short timeout resumes idle sleep.
	env.engine.UpdateIdleTimeoutSeconds(1)
	clk.Advance(2 * time.Second)
	waitForState(t, env.engine, StateStandby, 2*time.Second)
}

func TestSmartIdleNoiseFloor(t *testing.T) {
	t.Run("a_tiny_periodic_frames_sleep_after_idle_timeout", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.cfg.IdleTimeoutSeconds = 60
		}, clk)
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		wakeAt := clk.Now()
		env.engine.NotifyScreenState(false)

		// Periodic tiny WebSocket ping/pong frames every 10s (32 tx + 32 rx =
		// 64 B). Each 30s noise window accumulates at most 3 frames = 192 B,
		// well below the 2048 B threshold, so lastActivity must not advance,
		// while UI byte counters still accumulate.
		var wantBytes int64
		for i := 0; i < 5; i++ {
			clk.Advance(10 * time.Second)
			env.engine.addBytes("t3", 32, 32)
			wantBytes += 32
			st := env.engine.GetStatus()
			if st.State != StateConnected {
				t.Fatalf("state after frame %d = %q, want CONNECTED", i+1, st.State)
			}
			if st.LastActivityUnix != wakeAt.Unix() {
				t.Fatalf("last_activity_unix = %d after frame %d, want %d", st.LastActivityUnix, i+1, wakeAt.Unix())
			}
			ch := st.Channels["t3"]
			if ch.TxBytes != wantBytes || ch.RxBytes != wantBytes {
				t.Fatalf("t3 counters after frame %d = tx %d rx %d, want %d/%d", i+1, ch.TxBytes, ch.RxBytes, wantBytes, wantBytes)
			}
		}
		time.Sleep(30 * time.Millisecond)
		if st := env.engine.GetStatus(); st.State != StateConnected {
			t.Fatalf("state at 50s idle = %q, want CONNECTED", st.State)
		}
		clk.Advance(61 * time.Second)
		st := waitForState(t, env.engine, StateStandby, 2*time.Second)
		if st.LastSleepUnix <= 0 || st.LastSleepUnix != clk.Now().Unix() {
			t.Fatalf("last_sleep_unix = %d, want %d", st.LastSleepUnix, clk.Now().Unix())
		}
		ch := st.Channels["t3"]
		if ch.TxBytes != wantBytes || ch.RxBytes != wantBytes {
			t.Fatalf("t3 counters after sleep = tx %d rx %d, want %d/%d", ch.TxBytes, ch.RxBytes, wantBytes, wantBytes)
		}
	})

	t.Run("b_real_burst_keeps_connected", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.cfg.IdleTimeoutSeconds = 60
		}, clk)
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		env.engine.NotifyScreenState(false)
		burst := bytes.Repeat([]byte("b"), 1200) // tx+rx = 2400 >= 2048
		var t3Bytes int64
		sendBurst := func() {
			t.Helper()
			if got := echoThrough(t, t3Addr, burst); !bytes.Equal(got, burst) {
				t.Fatalf("burst echo mismatch")
			}
			t3Bytes += int64(len(burst))
			waitForTxRx(t, env.engine, "t3", t3Bytes, t3Bytes)
		}

		clk.Advance(30 * time.Second)
		sendBurst()
		burstAt := clk.Now()
		if st := env.engine.GetStatus(); st.LastActivityUnix != burstAt.Unix() {
			t.Fatalf("last_activity_unix = %d after burst, want %d", st.LastActivityUnix, burstAt.Unix())
		}
		// 40s after the burst (70s since connect > original 60s timeout): stays CONNECTED.
		clk.Advance(40 * time.Second)
		time.Sleep(30 * time.Millisecond)
		if st := env.engine.GetStatus(); st.State != StateConnected {
			t.Fatalf("state 40s after burst = %q, want CONNECTED", st.State)
		}
		sendBurst()
		burstAt = clk.Now()
		if st := env.engine.GetStatus(); st.LastActivityUnix != burstAt.Unix() {
			t.Fatalf("last_activity_unix = %d after second burst, want %d", st.LastActivityUnix, burstAt.Unix())
		}
		clk.Advance(40 * time.Second)
		time.Sleep(30 * time.Millisecond)
		if st := env.engine.GetStatus(); st.State != StateConnected {
			t.Fatalf("state 40s after second burst = %q, want CONNECTED", st.State)
		}
		if st := env.engine.GetStatus(); st.LastSleepUnix != 0 {
			t.Fatalf("last_sleep_unix = %d while continuously active, want 0", st.LastSleepUnix)
		}
		clk.Advance(21 * time.Second) // 61s since last burst
		st := waitForState(t, env.engine, StateStandby, 2*time.Second)
		if st.LastSleepUnix != clk.Now().Unix() {
			t.Fatalf("last_sleep_unix = %d, want %d", st.LastSleepUnix, clk.Now().Unix())
		}
	})

	t.Run("c_tiny_socks5_traffic_keeps_connected", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.cfg.IdleTimeoutSeconds = 60
			env.cfg.ReverseSocksPort = 49381
			env.opts.SocksOptions.LookupIP = func(_ context.Context, _, host string) ([]net.IP, error) {
				if host == "example.com" {
					return []net.IP{net.ParseIP("93.184.216.34")}, nil
				}
				return nil, fmt.Errorf("unexpected lookup %q", host)
			}
			env.opts.SocksOptions.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, env.echo.addr)
			}
		}, clk)
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		vmForwardAddr := waitForwardAddrForPort(t, env.sshSrv, env.cfg.ReverseSocksPort)
		env.engine.NotifyScreenState(false)

		// Tiny reverse SOCKS5 payload (4 bytes each way), far below the 2048 B
		// forward threshold, must keep the tunnel awake.
		clk.Advance(30 * time.Second)
		conn, err := net.DialTimeout("tcp", vmForwardAddr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial VM forward listener: %v", err)
		}
		if rep := socks5Connect(t, conn, 0x03, "example.com", 80); rep != 0x00 {
			_ = conn.Close()
			t.Fatalf("socks CONNECT rep = 0x%02x, want 0x00", rep)
		}
		tiny := []byte("ping")
		if _, err := conn.Write(tiny); err != nil {
			_ = conn.Close()
			t.Fatalf("socks write: %v", err)
		}
		got := make([]byte, len(tiny))
		if _, err := io.ReadFull(conn, got); err != nil {
			_ = conn.Close()
			t.Fatalf("socks read echo: %v", err)
		}
		if !bytes.Equal(got, tiny) {
			_ = conn.Close()
			t.Fatalf("socks echo = %q, want %q", got, tiny)
		}
		_ = conn.Close()
		waitForCondition(t, 3*time.Second, "socks5 tiny byte accounting", func() bool {
			ch := env.engine.GetStatus().Channels["socks5"]
			return ch.Active == 0 && ch.TxBytes >= int64(len(tiny)) && ch.RxBytes >= int64(len(tiny))
		})
		socksAt := clk.Now()
		if st := env.engine.GetStatus(); st.LastActivityUnix != socksAt.Unix() {
			t.Fatalf("last_activity_unix = %d after tiny socks5 frame, want %d", st.LastActivityUnix, socksAt.Unix())
		}

		// Even a 1-byte socks5 frame must advance lastActivity immediately.
		clk.Advance(20 * time.Second)
		env.engine.addBytes("socks5", 1, 0)
		socksAt = clk.Now()
		if st := env.engine.GetStatus(); st.LastActivityUnix != socksAt.Unix() {
			t.Fatalf("last_activity_unix = %d after tiny socks5 addBytes, want %d", st.LastActivityUnix, socksAt.Unix())
		}
		// 40s later: 60s since the real connection but only 40s since the last
		// socks5 byte -> still CONNECTED.
		clk.Advance(40 * time.Second)
		time.Sleep(30 * time.Millisecond)
		if st := env.engine.GetStatus(); st.State != StateConnected {
			t.Fatalf("state after tiny socks5 traffic = %q, want CONNECTED", st.State)
		}
		clk.Advance(21 * time.Second) // 61s since last socks5 byte
		st := waitForState(t, env.engine, StateStandby, 2*time.Second)
		if st.LastSleepUnix != clk.Now().Unix() {
			t.Fatalf("last_sleep_unix = %d, want %d", st.LastSleepUnix, clk.Now().Unix())
		}
	})

	t.Run("d_screen_off_resets_full_grace_period", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.cfg.IdleTimeoutSeconds = 60
		}, clk)
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)

		// Hold an active connection while screen on: the timer stays paused, so
		// 3x idleTimeout with zero traffic never sleeps.
		activeConn := holdActiveT3Conn(t, env, t3Addr, 1)
		defer activeConn.Close()
		clk.Advance(180 * time.Second)
		time.Sleep(30 * time.Millisecond)
		st := env.engine.GetStatus()
		if st.State != StateConnected {
			t.Fatalf("state with screen on after 3x timeout = %q, want CONNECTED", st.State)
		}
		if st.LastSleepUnix != 0 {
			t.Fatalf("last_sleep_unix = %d with screen on, want 0", st.LastSleepUnix)
		}

		// Screen off while the connection is active starts a fresh full
		// idleTimeout countdown; with the screen off the idle timer runs even
		// while a connection remains active.
		env.engine.NotifyScreenState(false)
		screenOffAt := clk.Now()
		if st := env.engine.GetStatus(); st.LastActivityUnix != screenOffAt.Unix() {
			t.Fatalf("last_activity_unix = %d after screen off, want %d", st.LastActivityUnix, screenOffAt.Unix())
		}
		time.Sleep(30 * time.Millisecond)
		if st := env.engine.GetStatus(); st.State != StateConnected {
			t.Fatalf("state right after screen off = %q, want CONNECTED", st.State)
		}
		clk.Advance(59 * time.Second)
		time.Sleep(30 * time.Millisecond)
		if st := env.engine.GetStatus(); st.State != StateConnected {
			t.Fatalf("state 59s after screen off = %q, want CONNECTED", st.State)
		}
		clk.Advance(2 * time.Second) // 61s after screen off
		st = waitForState(t, env.engine, StateStandby, 2*time.Second)
		if st.LastSleepUnix <= 0 || st.LastSleepUnix != clk.Now().Unix() {
			t.Fatalf("last_sleep_unix = %d, want %d", st.LastSleepUnix, clk.Now().Unix())
		}
		if st.LastSleepUnix <= screenOffAt.Unix() {
			t.Fatalf("last_sleep_unix = %d, want after screen-off %d", st.LastSleepUnix, screenOffAt.Unix())
		}
		_ = activeConn.Close()
		waitForCondition(t, 3*time.Second, "active connection released after sleep", func() bool {
			s := env.engine.GetStatus()
			return s.ActiveConnections == 0 && s.Channels["t3"].Active == 0
		})
	})

	t.Run("e_reconnect_preserves_last_sleep_and_sleepnow_records_it", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.cfg.IdleTimeoutSeconds = 60
		}, clk)
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		env.engine.NotifyScreenState(false)
		clk.Advance(61 * time.Second)
		st := waitForState(t, env.engine, StateStandby, 2*time.Second)
		idleSleepAt := clk.Now()
		if idleSleepAt.Unix() <= 0 || st.LastSleepUnix != idleSleepAt.Unix() {
			t.Fatalf("last_sleep_unix = %d after idle sleep, want %d", st.LastSleepUnix, idleSleepAt.Unix())
		}

		// Reconnect after idle sleep preserves last_sleep_unix while updating
		// connected_since_unix.
		clk.Advance(120 * time.Second)
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow after idle sleep: %v", err)
		}
		reconnectAt := clk.Now()
		st = waitForState(t, env.engine, StateConnected, 2*time.Second)
		if st.ConnectedSinceUnix != reconnectAt.Unix() {
			t.Fatalf("connected_since_unix = %d, want %d", st.ConnectedSinceUnix, reconnectAt.Unix())
		}
		if st.LastSleepUnix != idleSleepAt.Unix() {
			t.Fatalf("last_sleep_unix = %d after reconnect, want preserved %d", st.LastSleepUnix, idleSleepAt.Unix())
		}

		// Manual SleepNow from CONNECTED records the new last sleep time.
		if err := env.engine.SleepNow(); err != nil {
			t.Fatalf("SleepNow from CONNECTED: %v", err)
		}
		st = waitForState(t, env.engine, StateStandby, 2*time.Second)
		manualSleepAt := clk.Now()
		if manualSleepAt.Unix() <= idleSleepAt.Unix() {
			t.Fatalf("manual sleep timestamp %d not after idle sleep %d", manualSleepAt.Unix(), idleSleepAt.Unix())
		}
		if st.LastSleepUnix != manualSleepAt.Unix() {
			t.Fatalf("last_sleep_unix = %d after SleepNow, want %d", st.LastSleepUnix, manualSleepAt.Unix())
		}

		// SleepNow while already STANDBY must not overwrite last_sleep_unix.
		clk.Advance(45 * time.Second)
		if err := env.engine.SleepNow(); err != nil {
			t.Fatalf("SleepNow in STANDBY: %v", err)
		}
		if st := env.engine.GetStatus(); st.State != StateStandby || st.LastSleepUnix != manualSleepAt.Unix() {
			t.Fatalf("SleepNow in STANDBY changed status: %+v", st)
		}

		// SleepNow while STOPPED must not overwrite last_sleep_unix either.
		clk.Advance(45 * time.Second)
		if err := env.engine.Stop(); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if err := env.engine.SleepNow(); err != nil {
			t.Fatalf("SleepNow after Stop: %v", err)
		}
		st = env.engine.GetStatus()
		if st.State != StateStopped {
			t.Fatalf("state after Stop = %q, want STOPPED", st.State)
		}
		if st.LastSleepUnix != manualSleepAt.Unix() {
			t.Fatalf("last_sleep_unix = %d after stopped SleepNow, want %d", st.LastSleepUnix, manualSleepAt.Unix())
		}
	})
}

func TestIdleSleepScreenOnZeroActiveConnections(t *testing.T) {
	t.Run("a_screen_on_zero_active_sleeps_after_timeout", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.cfg.IdleTimeoutSeconds = 60
		}, clk)
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow: %v", err)
		}
		st := waitForState(t, env.engine, StateConnected, 2*time.Second)
		if !st.ScreenOn || st.ActiveConnections != 0 {
			t.Fatalf("initial status = %+v, want screen on with 0 active connections", st)
		}

		clk.Advance(59 * time.Second)
		time.Sleep(30 * time.Millisecond)
		st = env.engine.GetStatus()
		if st.State != StateConnected {
			t.Fatalf("state at 59s with screen on and 0 active = %q, want CONNECTED", st.State)
		}
		if st.LastSleepUnix != 0 {
			t.Fatalf("last_sleep_unix = %d at 59s, want 0", st.LastSleepUnix)
		}

		clk.Advance(2 * time.Second) // 61s total
		st = waitForState(t, env.engine, StateStandby, 2*time.Second)
		if !st.ScreenOn {
			t.Fatal("screen_on = false after idle sleep, want true")
		}
		if st.ConnectedSinceUnix != 0 {
			t.Fatalf("connected_since_unix = %d after idle sleep, want 0", st.ConnectedSinceUnix)
		}
		if st.LastSleepUnix <= 0 || st.LastSleepUnix != clk.Now().Unix() {
			t.Fatalf("last_sleep_unix = %d, want %d", st.LastSleepUnix, clk.Now().Unix())
		}
		if dial, _, _, _ := env.counts(); dial != 1 {
			t.Fatalf("idle sleep dialed SSH again: %d", dial)
		}
	})

	t.Run("a2_screen_on_zero_active_event_driven_timer_fires_at_1s", func(t *testing.T) {
		env := newTestEnv(t, func(env *testEnv) {
			env.cfg.IdleTimeoutSeconds = 1
			env.opts.IdleCheckInterval = 0
		})
		if env.engine.opts.IdleCheckInterval != 0 {
			t.Fatalf("IdleCheckInterval = %v, want 0 in production mode", env.engine.opts.IdleCheckInterval)
		}
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow: %v", err)
		}
		st := waitForState(t, env.engine, StateConnected, 2*time.Second)
		if !st.ScreenOn || st.ActiveConnections != 0 {
			t.Fatalf("initial status = %+v, want screen on with 0 active connections", st)
		}
		start := time.Now()
		st = waitForState(t, env.engine, StateStandby, 4*time.Second)
		elapsed := time.Since(start)
		if elapsed < 800*time.Millisecond || elapsed > 3*time.Second {
			t.Fatalf("idle standby after %v with screen on and 0 active, want ~1s", elapsed)
		}
		if !st.ScreenOn {
			t.Fatal("screen_on = false after idle sleep, want true")
		}
		if st.ConnectedSinceUnix != 0 {
			t.Fatalf("connected_since_unix = %d after idle sleep, want 0", st.ConnectedSinceUnix)
		}
		if st.LastSleepUnix <= 0 {
			t.Fatalf("last_sleep_unix = %d after idle sleep, want > 0", st.LastSleepUnix)
		}
		if dial, _, _, _ := env.counts(); dial != 1 {
			t.Fatalf("dial calls after idle sleep = %d, want 1", dial)
		}
	})

	t.Run("b_screen_on_active_pauses_then_grace_window_on_last_close", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.cfg.IdleTimeoutSeconds = 60
		}, clk)
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow: %v", err)
		}
		st := waitForState(t, env.engine, StateConnected, 2*time.Second)
		if !st.ScreenOn || st.ActiveConnections != 0 {
			t.Fatalf("initial status = %+v, want screen on with 0 active connections", st)
		}

		// Advance mid-countdown with 0 active connections, then open conn 1:
		// opening an active connection pauses the timer immediately.
		clk.Advance(40 * time.Second)
		conn1 := holdActiveT3Conn(t, env, t3Addr, 1)
		defer conn1.Close()
		clk.Advance(180 * time.Second)
		time.Sleep(30 * time.Millisecond)
		st = env.engine.GetStatus()
		if st.State != StateConnected {
			t.Fatalf("state after 180s with 1 active conn = %q, want CONNECTED", st.State)
		}
		if st.LastSleepUnix != 0 {
			t.Fatalf("last_sleep_unix = %d with 1 active conn, want 0", st.LastSleepUnix)
		}

		// A second connection and closing the first (2 -> 1) must keep the
		// timer paused for another 180s.
		conn2 := holdActiveT3Conn(t, env, t3Addr, 2)
		defer conn2.Close()
		_ = conn1.Close()
		waitForCondition(t, 3*time.Second, "active connections drop from 2 to 1", func() bool {
			s := env.engine.GetStatus()
			return s.ActiveConnections == 1 && s.Channels["t3"].Active == 1
		})
		clk.Advance(180 * time.Second)
		time.Sleep(30 * time.Millisecond)
		st = env.engine.GetStatus()
		if st.State != StateConnected {
			t.Fatalf("state after 180s with 1 active conn remaining = %q, want CONNECTED", st.State)
		}
		if st.LastSleepUnix != 0 {
			t.Fatalf("last_sleep_unix = %d with 1 active conn remaining, want 0", st.LastSleepUnix)
		}

		// Closing the last connection (1 -> 0) resets lastActivity to now and
		// starts a fresh idleTimeout grace period: it must never sleep
		// immediately.
		closeAt := clk.Now()
		_ = conn2.Close()
		waitForCondition(t, 3*time.Second, "active connections drop to 0", func() bool {
			s := env.engine.GetStatus()
			return s.ActiveConnections == 0 && s.Channels["t3"].Active == 0
		})
		st = env.engine.GetStatus()
		if st.LastActivityUnix != closeAt.Unix() {
			t.Fatalf("last_activity_unix = %d after last close, want %d", st.LastActivityUnix, closeAt.Unix())
		}
		if st.State != StateConnected || st.LastSleepUnix != 0 {
			t.Fatalf("state right after last close = %+v, want CONNECTED with last_sleep_unix=0", st)
		}
		time.Sleep(30 * time.Millisecond)
		st = env.engine.GetStatus()
		if st.State != StateConnected || st.LastSleepUnix != 0 {
			t.Fatalf("state 120ms after last close = %+v, want CONNECTED with last_sleep_unix=0", st)
		}
		clk.Advance(59 * time.Second)
		time.Sleep(30 * time.Millisecond)
		st = env.engine.GetStatus()
		if st.State != StateConnected {
			t.Fatalf("state 59s after last close = %q, want CONNECTED", st.State)
		}
		if st.LastSleepUnix != 0 {
			t.Fatalf("last_sleep_unix = %d 59s after last close, want 0", st.LastSleepUnix)
		}
		clk.Advance(2 * time.Second) // 61s after last close
		st = waitForState(t, env.engine, StateStandby, 2*time.Second)
		if st.LastSleepUnix <= 0 || st.LastSleepUnix != clk.Now().Unix() {
			t.Fatalf("last_sleep_unix = %d, want %d", st.LastSleepUnix, clk.Now().Unix())
		}
	})

	t.Run("c_screen_on_zero_active_screen_off_preserves_countdown", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.cfg.IdleTimeoutSeconds = 60
		}, clk)
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow: %v", err)
		}
		st := waitForState(t, env.engine, StateConnected, 2*time.Second)
		if !st.ScreenOn || st.ActiveConnections != 0 {
			t.Fatalf("initial status = %+v, want screen on with 0 active connections", st)
		}
		wakeAt := clk.Now()
		if st.LastActivityUnix != wakeAt.Unix() {
			t.Fatalf("last_activity_unix = %d after wake, want %d", st.LastActivityUnix, wakeAt.Unix())
		}

		// With 0 active connections, turning the screen off preserves the
		// elapsed idle countdown rather than resetting it.
		clk.Advance(40 * time.Second)
		env.engine.NotifyScreenState(false)
		st = env.engine.GetStatus()
		if st.LastActivityUnix != wakeAt.Unix() {
			t.Fatalf("last_activity_unix = %d after screen off with 0 active, want preserved %d", st.LastActivityUnix, wakeAt.Unix())
		}
		if st.ScreenOn {
			t.Fatal("screen_on = true after NotifyScreenState(false)")
		}
		if st.State != StateConnected || st.LastSleepUnix != 0 {
			t.Fatalf("state right after screen off = %+v, want CONNECTED with last_sleep_unix=0", st)
		}
		clk.Advance(19 * time.Second) // 59s total since wake, 19s after screen off
		time.Sleep(30 * time.Millisecond)
		st = env.engine.GetStatus()
		if st.State != StateConnected {
			t.Fatalf("state 19s after screen off (59s total) = %q, want CONNECTED", st.State)
		}
		if st.LastSleepUnix != 0 {
			t.Fatalf("last_sleep_unix = %d at 59s total, want 0", st.LastSleepUnix)
		}
		clk.Advance(2 * time.Second) // 61s total since wake, 21s after screen off
		st = waitForState(t, env.engine, StateStandby, 2*time.Second)
		if st.LastSleepUnix <= 0 || st.LastSleepUnix != clk.Now().Unix() {
			t.Fatalf("last_sleep_unix = %d, want %d", st.LastSleepUnix, clk.Now().Unix())
		}
		if st.ConnectedSinceUnix != 0 {
			t.Fatalf("connected_since_unix = %d after idle sleep, want 0", st.ConnectedSinceUnix)
		}
	})
}

func TestTOFUHostKeyPinning(t *testing.T) {
	t.Run("rejects_unknown_key_then_resets_on_fingerprint_change", func(t *testing.T) {
		env := newTestEnv(t, func(env *testEnv) {
			env.cfg.ReverseSocksPort = 0
		})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		oldKey := env.sshSrv.HostPublicKey()
		knownHostsPath := filepath.Join(env.stateDir, "known_hosts.work")
		data, err := os.ReadFile(knownHostsPath)
		if err != nil {
			t.Fatalf("read known_hosts: %v", err)
		}
		if strings.TrimSpace(string(data)) != oldKey {
			t.Fatalf("known_hosts = %q, want %q", strings.TrimSpace(string(data)), oldKey)
		}

		if err := env.engine.SleepNow(); err != nil {
			t.Fatalf("SleepNow: %v", err)
		}
		waitForState(t, env.engine, StateStandby, time.Second)

		// VM presents a new host key while sessions.json fingerprint is unchanged.
		env.sshSrv.RotateHostKey(t)
		newKey := env.sshSrv.HostPublicKey()
		if newKey == oldKey {
			t.Fatal("host key rotation produced identical key")
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow accepted unexpected host key change")
		}
		st := env.engine.GetStatus()
		if st.State != StateError {
			t.Fatalf("state = %q, want ERROR", st.State)
		}
		if !strings.Contains(strings.ToLower(st.LastError), "host key") &&
			!strings.Contains(strings.ToLower(st.LastError), "mismatch") {
			t.Fatalf("last_error = %q, want host key mismatch", st.LastError)
		}
		if dial, _, _, _ := env.counts(); dial != 2 {
			t.Fatalf("dial calls = %d, want 2 (initial + rejected)", dial)
		}
		data, err = os.ReadFile(knownHostsPath)
		if err != nil {
			t.Fatalf("read known_hosts after rejection: %v", err)
		}
		if strings.TrimSpace(string(data)) != oldKey {
			t.Fatalf("TOFU host key was overwritten despite unchanged fingerprint: %q", strings.TrimSpace(string(data)))
		}

		// Simulate VM recycle: sessions.json stable content changes -> fingerprint changes.
		env.cp.updateRaw("machine_shape", "cpu-recycled-v2")
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow after fingerprint change: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		if dial, _, _, _ := env.counts(); dial != 3 {
			t.Fatalf("dial calls = %d, want 3 (initial + rejected + accepted)", dial)
		}
		data, err = os.ReadFile(knownHostsPath)
		if err != nil {
			t.Fatalf("read known_hosts after rotation: %v", err)
		}
		if strings.TrimSpace(string(data)) != newKey {
			t.Fatalf("known_hosts = %q, want rotated key %q", strings.TrimSpace(string(data)), newKey)
		}
		// Tunnel must actually work with the new host key.
		payload := []byte("after-host-key-rotation")
		if got := echoThrough(t, localAddr(st.Channels["t3"].Port), payload); !bytes.Equal(got, payload) {
			t.Fatalf("echo after rotation failed: %q", got)
		}
	})

	t.Run("retries_once_when_fingerprint_changes_after_mismatch", func(t *testing.T) {
		env := newTestEnv(t, nil)
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		if err := env.engine.SleepNow(); err != nil {
			t.Fatalf("SleepNow: %v", err)
		}
		waitForState(t, env.engine, StateStandby, time.Second)

		env.sshSrv.RotateHostKey(t)
		newKey := env.sshSrv.HostPublicKey()
		baseSess, baseRaw := defaultTestSession("http://127.0.0.1:9", "session-token")
		rotatedRaw := cloneAnyMap(baseRaw)
		rotatedRaw["machine_shape"] = "cpu-recycled-v2"
		// GetSession is called once during the connect attempt (unchanged
		// fingerprint), then again after the TOFU mismatch (changed
		// fingerprint), triggering reset + single retry.
		seq := &seqControlPlane{
			mockControlPlane: env.cp,
			responses: []sessionResponse{
				{sess: baseSess, raw: baseRaw},
				{sess: baseSess, raw: rotatedRaw},
			},
		}
		env.engine.opts.ControlPlane = seq
		env.engine.mu.Lock()
		env.engine.controlPlane = seq
		env.engine.mu.Unlock()

		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow with mid-handshake rotation: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		if dial, _, _, _ := env.counts(); dial != 3 {
			t.Fatalf("dial calls = %d, want 3 (initial + mismatch + retry)", dial)
		}
		data, err := os.ReadFile(filepath.Join(env.stateDir, "known_hosts.work"))
		if err != nil {
			t.Fatalf("read known_hosts: %v", err)
		}
		if strings.TrimSpace(string(data)) != newKey {
			t.Fatalf("known_hosts = %q, want %q", strings.TrimSpace(string(data)), newKey)
		}
	})
}

type sessionResponse struct {
	sess *r2crypt.SessionEntry
	raw  map[string]any
}

type seqControlPlane struct {
	*mockControlPlane
	mu        sync.Mutex
	responses []sessionResponse
	idx       int
}

func (s *seqControlPlane) GetSession(_ context.Context, _ string) (*r2crypt.SessionEntry, map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var resp sessionResponse
	if s.idx < len(s.responses) {
		resp = s.responses[s.idx]
		s.idx++
	} else {
		resp = s.responses[len(s.responses)-1]
	}
	cp := *resp.sess
	return &cp, cloneAnyMap(resp.raw), nil
}

func TestConflict429CleanupAndRetry(t *testing.T) {
	t.Run("cleanup_then_retry_succeeds", func(t *testing.T) {
		env := newTestEnv(t, func(env *testEnv) {
			env.dialFail = func(attempt int) error {
				if attempt == 1 {
					return &colab.ColabError{
						Kind:       colab.ErrKindConflict429,
						StatusCode: http.StatusTooManyRequests,
						Message:    "SSH session limit reached (HTTP 429)",
						Limit:      1,
					}
				}
				return nil
			}
		})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow after 429 retry: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)

		calls, cleanupURL, cleanupToken, cleanupKernel := env.cleanupDetails()
		if calls != 1 {
			t.Fatalf("cleanup calls = %d, want 1", calls)
		}
		if cleanupURL != "http://127.0.0.1:9" || cleanupToken != "session-token" || cleanupKernel != "kernel-1" {
			t.Fatalf("cleanup args = (%q, %q, %q)", cleanupURL, cleanupToken, cleanupKernel)
		}
		if dial, _, _, _ := env.counts(); dial != 2 {
			t.Fatalf("dial calls = %d, want 2 (429 + retry)", dial)
		}
		payload := []byte("works-after-429-cleanup")
		if got := echoThrough(t, localAddr(env.engine.GetStatus().Channels["t3"].Port), payload); !bytes.Equal(got, payload) {
			t.Fatalf("echo after 429 retry mismatch")
		}
	})

	t.Run("persistent_conflict_retries_only_once", func(t *testing.T) {
		env := newTestEnv(t, func(env *testEnv) {
			env.dialFail = func(_ int) error {
				return &colab.ColabError{
					Kind:       colab.ErrKindConflict429,
					StatusCode: http.StatusTooManyRequests,
					Message:    "already-active SSH session (HTTP 429)",
				}
			}
		})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded despite persistent 429")
		}
		if st := env.engine.GetStatus(); st.State != StateError {
			t.Fatalf("state = %q, want ERROR", st.State)
		}
		calls, _, _, _ := env.cleanupDetails()
		if calls != 1 {
			t.Fatalf("cleanup calls = %d, want 1", calls)
		}
		if dial, _, _, _ := env.counts(); dial != 2 {
			t.Fatalf("dial calls = %d, want 2", dial)
		}
	})
}

func TestNotifyNetworkChanged(t *testing.T) {
	env := newTestEnv(t, nil)
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}

	// STANDBY: strict no-op with zero wakeups.
	env.engine.NotifyNetworkChanged()
	time.Sleep(30 * time.Millisecond)
	dial, refresh, list, cleanup := env.counts()
	if dial != 0 || refresh != 0 || list != 0 || cleanup != 0 {
		t.Fatalf("NotifyNetworkChanged in STANDBY caused activity: dial=%d refresh=%d list=%d cleanup=%d", dial, refresh, list, cleanup)
	}
	if st := env.engine.GetStatus(); st.State != StateStandby {
		t.Fatalf("state = %q, want STANDBY", st.State)
	}

	// CONNECTED: closes old SSH and reconnects in the background.
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)
	if got := echoThrough(t, t3Addr, []byte("before-network-change")); string(got) != "before-network-change" {
		t.Fatalf("echo before network change failed")
	}
	env.engine.NotifyNetworkChanged()
	waitForCondition(t, 5*time.Second, "background reconnect after network change", func() bool {
		d, _, _, _ := env.counts()
		return d == 2 && env.engine.GetStatus().State == StateConnected
	})
	if got := echoThrough(t, t3Addr, []byte("after-network-change")); string(got) != "after-network-change" {
		t.Fatalf("echo after network change failed")
	}
	// Verify a CONNECTING transition was emitted before the second CONNECTED.
	statuses := env.statusSnapshot()
	sawReconnectConnecting := false
	for i := 0; i+1 < len(statuses); i++ {
		if statuses[i].State == StateConnecting && statuses[i+1].State == StateConnected {
			sawReconnectConnecting = true
		}
	}
	if !sawReconnectConnecting {
		t.Fatalf("missing CONNECTING -> CONNECTED transition on network change: %+v", statuses)
	}
}

func TestNotifyNetworkChangedWhileConnecting(t *testing.T) {
	env := newTestEnv(t, func(env *testEnv) {
		env.dialDelay = 150 * time.Millisecond
	})
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	wakeDone := make(chan error, 1)
	go func() { wakeDone <- env.engine.WakeNow() }()
	waitForCondition(t, 2*time.Second, "first dial attempt in flight", func() bool {
		d, _, _, _ := env.counts()
		return d == 1 && env.engine.GetStatus().State == StateConnecting
	})
	env.engine.NotifyNetworkChanged()
	select {
	case <-wakeDone:
		// Either nil (joined the superseding attempt) or superseded/canceled is
		// acceptable; the engine state below is what matters.
	case <-time.After(5 * time.Second):
		t.Fatal("WakeNow did not return after network change")
	}
	waitForCondition(t, 5*time.Second, "reconnect after network change while connecting", func() bool {
		d, _, _, _ := env.counts()
		return d == 2 && env.engine.GetStatus().State == StateConnected
	})
	payload := []byte("connected-after-supersede")
	if got := echoThrough(t, localAddr(env.engine.GetStatus().Channels["t3"].Port), payload); !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch after superseding reconnect")
	}
}

func TestDefaultWebSocketTransportOAuthAssignmentsEndToEnd(t *testing.T) {
	var (
		oauthCalls  atomic.Int32
		colabCalls  atomic.Int32
		wsUpgrades  atomic.Int32
		badRequests atomic.Int32
	)

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oauthCalls.Add(1)
		if r.Method != http.MethodPost {
			badRequests.Add(1)
			t.Errorf("oauth method = %s, want POST", r.Method)
		}
		if err := r.ParseForm(); err != nil {
			badRequests.Add(1)
			t.Errorf("oauth parse form: %v", err)
		}
		if r.Form.Get("grant_type") != "refresh_token" ||
			r.Form.Get("client_id") != "client-id" ||
			r.Form.Get("client_secret") != "client-secret" ||
			r.Form.Get("refresh_token") != "refresh-token" {
			badRequests.Add(1)
			t.Errorf("unexpected oauth form: %v", r.Form)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"access-123","expires_in":3600,"token_type":"Bearer"}`)
	}))
	defer oauthSrv.Close()

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	var colabSrv *httptest.Server
	var env *testEnv

	colabSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tun/m/assignments":
			colabCalls.Add(1)
			if r.Method != http.MethodGet {
				badRequests.Add(1)
				t.Errorf("assignments method = %s, want GET", r.Method)
			}
			if r.URL.Query().Get("authuser") != "0" {
				badRequests.Add(1)
				t.Errorf("assignments authuser = %q, want 0", r.URL.Query().Get("authuser"))
			}
			if r.Header.Get("Authorization") != "Bearer access-123" {
				badRequests.Add(1)
				t.Errorf("assignments Authorization = %q", r.Header.Get("Authorization"))
			}
			if r.Header.Get("X-Colab-Client-Agent") != "colab-cli" {
				badRequests.Add(1)
				t.Errorf("assignments client agent = %q", r.Header.Get("X-Colab-Client-Agent"))
			}
			assignments := map[string]any{
				"assignments": []map[string]any{{
					"endpoint":    "cpu-endpoint-1",
					"accelerator": "NONE",
					"variant":     0,
					"runtimeProxyInfo": map[string]any{
						"token":                 "ws-proxy-token",
						"tokenExpiresInSeconds": 3600,
						"url":                   colabSrv.URL,
					},
				}},
			}
			data, _ := json.Marshal(assignments)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(colab.XSSIPrefix + string(data)))
		case "/colab/ssh":
			if r.URL.Query().Get("colab-runtime-proxy-token") != "ws-proxy-token" {
				badRequests.Add(1)
				t.Errorf("ws proxy token = %q", r.URL.Query().Get("colab-runtime-proxy-token"))
			}
			if r.Header.Get("X-Colab-Ssh-Pubkey") != env.cfg.SSHPublicKey {
				badRequests.Add(1)
				t.Errorf("ws pubkey header mismatch")
			}
			if r.Header.Get("X-Colab-Client-Agent") != "colab-cli" {
				badRequests.Add(1)
				t.Errorf("ws client agent = %q", r.Header.Get("X-Colab-Client-Agent"))
			}
			wsUpgrades.Add(1)
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer ws.Close()
			backend, err := net.DialTimeout("tcp", env.sshSrv.addr, 3*time.Second)
			if err != nil {
				return
			}
			defer backend.Close()
			done := make(chan struct{}, 2)
			go func() {
				defer func() { done <- struct{}{} }()
				for {
					mt, data, err := ws.ReadMessage()
					if err != nil {
						return
					}
					if mt != websocket.BinaryMessage && mt != websocket.TextMessage {
						continue
					}
					if _, err := backend.Write(data); err != nil {
						return
					}
				}
			}()
			go func() {
				defer func() { done <- struct{}{} }()
				buf := make([]byte, 32*1024)
				for {
					n, err := backend.Read(buf)
					if n > 0 {
						if werr := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
			<-done
			_ = ws.Close()
			_ = backend.Close()
			<-done
		default:
			badRequests.Add(1)
			http.NotFound(w, r)
		}
	}))
	defer colabSrv.Close()

	env = newTestEnv(t, func(env *testEnv) {
		env.cfg.OAuth.TokenURI = oauthSrv.URL
		env.cfg.OAuth.ClientID = "client-id"
		env.cfg.OAuth.ClientSecret = "client-secret"
		env.cfg.OAuth.RefreshToken = "refresh-token"
		// Use production defaults for OAuth refresh, ListAssignments and the
		// WebSocket SSH transport against local httptest servers.
		env.opts.HTTPClient = oauthSrv.Client()
		env.opts.WSDialer = websocket.DefaultDialer
		env.opts.ColabDomain = colabSrv.URL
		env.opts.RefreshOAuth = nil
		env.opts.DialSSHTransport = nil
		env.opts.ListAssignments = nil
	})

	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 3*time.Second)
	if oauthCalls.Load() != 1 || colabCalls.Load() != 1 || wsUpgrades.Load() != 1 {
		t.Fatalf("call counts oauth=%d colab=%d ws=%d, want 1/1/1",
			oauthCalls.Load(), colabCalls.Load(), wsUpgrades.Load())
	}

	// Session credentials from sessions.json were stale; the fresh
	// RuntimeProxyInfo URL/token must have been used.
	t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)
	payload := []byte("through colab websocket tunnel")
	if got := echoThrough(t, t3Addr, payload); !bytes.Equal(got, payload) {
		t.Fatalf("echo through websocket transport mismatch")
	}

	// Sleep + wake: OAuth token is cached, assignments re-fetched, new WS upgrade.
	if err := env.engine.SleepNow(); err != nil {
		t.Fatalf("SleepNow: %v", err)
	}
	waitForState(t, env.engine, StateStandby, time.Second)
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow after sleep: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 3*time.Second)
	if oauthCalls.Load() != 1 {
		t.Fatalf("oauth calls = %d after cached reconnect, want 1", oauthCalls.Load())
	}
	if colabCalls.Load() != 2 {
		t.Fatalf("assignments calls = %d, want 2", colabCalls.Load())
	}
	if wsUpgrades.Load() != 2 {
		t.Fatalf("ws upgrades = %d, want 2", wsUpgrades.Load())
	}
	if badRequests.Load() != 0 {
		t.Fatalf("bad requests observed = %d", badRequests.Load())
	}
	if got := echoThrough(t, t3Addr, []byte("after-ws-reconnect")); string(got) != "after-ws-reconnect" {
		t.Fatalf("echo after WS reconnect mismatch")
	}
}

func TestUnexpectedSSHDropRewakesTransparently(t *testing.T) {
	env := newTestEnv(t, func(env *testEnv) {
		disabled := 0
		env.cfg.ReconnectGraceSeconds = &disabled
	})
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)
	if got := echoThrough(t, t3Addr, []byte("before-drop")); string(got) != "before-drop" {
		t.Fatalf("echo before drop failed")
	}

	env.sshSrv.DropConnections()
	st := waitForState(t, env.engine, StateError, 3*time.Second)
	if st.Detail == "" || st.LastError == "" {
		t.Fatalf("unexpected drop should populate detail/last_error: %+v", st)
	}
	if st.ConnectedSinceUnix != 0 {
		t.Fatalf("connected_since_unix = %d after drop", st.ConnectedSinceUnix)
	}

	// Local listeners remain active; next TCP request reconnects transparently.
	if got := echoThrough(t, t3Addr, []byte("after-drop-rewake")); string(got) != "after-drop-rewake" {
		t.Fatalf("echo after drop rewake mismatch")
	}
	waitForState(t, env.engine, StateConnected, 3*time.Second)
	if dial, _, _, _ := env.counts(); dial != 2 {
		t.Fatalf("dial calls = %d, want 2 (initial + rewake)", dial)
	}
}

func TestStopCleansUpAndIsIdempotent(t *testing.T) {
	env := newTestEnv(t, nil)
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	t3Port := env.engine.GetStatus().Channels["t3"].Port
	t3Addr := localAddr(t3Port)

	// Hold an open forwarded connection while stopping; Stop must not hang.
	openConn, err := net.DialTimeout("tcp", t3Addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial t3: %v", err)
	}
	defer openConn.Close()
	_ = openConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := openConn.Write([]byte("hold")); err != nil {
		t.Fatalf("write hold: %v", err)
	}
	hold := make([]byte, 4)
	if _, err := io.ReadFull(openConn, hold); err != nil {
		t.Fatalf("read hold echo: %v", err)
	}

	stopDone := make(chan error, 1)
	go func() { stopDone <- env.engine.Stop() }()
	select {
	case err := <-stopDone:
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop hung with an open forwarded connection")
	}

	st := env.engine.GetStatus()
	if st.State != StateStopped {
		t.Fatalf("state after Stop = %q, want STOPPED", st.State)
	}
	if st.ConnectedSinceUnix != 0 || st.ActiveConnections != 0 {
		t.Fatalf("status after Stop has stale session data: %+v", st)
	}
	if _, err := net.DialTimeout("tcp", t3Addr, 300*time.Millisecond); err == nil {
		t.Fatal("local listener still accepting after Stop")
	}
	if err := env.engine.Stop(); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
	if err := env.engine.StartStandby(); err == nil {
		t.Fatal("StartStandby succeeded on stopped engine")
	}
	if err := env.engine.WakeNow(); err == nil {
		t.Fatal("WakeNow succeeded on stopped engine")
	}
	// SleepNow on a stopped engine is a harmless no-op.
	if err := env.engine.SleepNow(); err != nil {
		t.Fatalf("SleepNow on stopped engine: %v", err)
	}
}

func TestStatusJSONSchemaAndLifecycleUpdates(t *testing.T) {
	env := newTestEnv(t, func(env *testEnv) {
		echoHost, echoPortStr, _ := net.SplitHostPort(env.echo.addr)
		echoPort, _ := strconv.Atoi(echoPortStr)
		env.cfg.Forwards = append(env.cfg.Forwards,
			bundle.ForwardRule{Name: "extra", Enabled: true, LocalPort: 0, RemoteHost: echoHost, RemotePort: echoPort},
			bundle.ForwardRule{Name: "off", Enabled: false, LocalPort: 49391, RemoteHost: "127.0.0.1", RemotePort: 22},
		)
	})
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	raw := env.engine.GetStatusJSON()
	var decoded map[string]any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("GetStatusJSON invalid JSON: %v\n%s", err, raw)
	}
	expectedKeys := map[string]bool{
		"state": true, "detail": true, "session_name": true, "screen_on": true,
		"device_control_armed": true,
		"idle_timeout_seconds": true, "idle_remaining_seconds": true,
		"reconnect_grace_seconds": true, "reconnect_remaining_seconds": true,
		"active_connections": true, "connected_since_unix": true,
		"last_activity_unix": true, "last_sleep_unix": true,
		"channels": true, "last_error": true,
	}
	if len(decoded) != len(expectedKeys) {
		t.Fatalf("status JSON keys = %v, want exactly %v", decoded, expectedKeys)
	}
	for k := range expectedKeys {
		if _, ok := decoded[k]; !ok {
			t.Fatalf("status JSON missing key %q: %s", k, raw)
		}
	}
	if decoded["state"] != StateStandby || decoded["session_name"] != "work" {
		t.Fatalf("unexpected status JSON values: %s", raw)
	}
	channels, ok := decoded["channels"].(map[string]any)
	if !ok {
		t.Fatalf("channels is not an object: %s", raw)
	}
	for _, name := range []string{"t3", "opencode", "socks5", "device_control", "extra", "off"} {
		if _, ok := channels[name]; !ok {
			t.Fatalf("channels missing %q: %s", name, raw)
		}
	}
	chObj := channels["t3"].(map[string]any)
	for _, key := range []string{"port", "enabled", "active", "tx_bytes", "rx_bytes"} {
		if _, ok := chObj[key]; !ok {
			t.Fatalf("channel t3 missing key %q: %s", key, raw)
		}
	}
	var typed Status
	if err := json.Unmarshal([]byte(raw), &typed); err != nil {
		t.Fatalf("unmarshal into Status: %v", err)
	}
	if typed.State != StateStandby || !typed.Channels["extra"].Enabled || typed.Channels["off"].Enabled {
		t.Fatalf("typed status unexpected: %+v", typed)
	}
	if typed.Channels["extra"].Port <= 0 {
		t.Fatalf("extra channel port not recorded: %+v", typed.Channels["extra"])
	}

	// NotifyScreenState and UpdateIdleTimeoutSeconds update status + callback.
	env.engine.NotifyScreenState(false)
	env.engine.UpdateIdleTimeoutSeconds(42)
	st := env.engine.GetStatus()
	if st.ScreenOn || st.IdleTimeoutSeconds != 42 || st.IdleRemainingSeconds != 42 {
		t.Fatalf("status after updates: %+v", st)
	}
	// Negative timeout clamps to 0.
	env.engine.UpdateIdleTimeoutSeconds(-7)
	if st := env.engine.GetStatus(); st.IdleTimeoutSeconds != 0 || st.IdleRemainingSeconds != 0 {
		t.Fatalf("status after negative timeout: %+v", st)
	}

	// The listener callback must have observed the latest state JSON.
	var lastJSON string
	waitForCondition(t, 2*time.Second, "OnStatus callback with latest status", func() bool {
		for {
			select {
			case cb := <-env.statusCh:
				lastJSON = cb.State
				if cb.IdleTimeoutSeconds == 0 && !cb.ScreenOn {
					return true
				}
			default:
				return false
			}
		}
	})
	_ = lastJSON
}

func TestSleepNowAndWakeBeforeStandby(t *testing.T) {
	env := newTestEnv(t, nil)
	if err := env.engine.WakeNow(); err == nil {
		t.Fatal("WakeNow succeeded before StartStandby")
	}
	if err := env.engine.SleepNow(); err != nil {
		t.Fatalf("SleepNow before StartStandby: %v", err)
	}
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.SleepNow(); err != nil {
		t.Fatalf("SleepNow in STANDBY: %v", err)
	}
	if st := env.engine.GetStatus(); st.State != StateStandby {
		t.Fatalf("state after SleepNow in STANDBY = %q", st.State)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	if err := env.engine.SleepNow(); err != nil {
		t.Fatalf("SleepNow while connected: %v", err)
	}
	st := waitForState(t, env.engine, StateStandby, 2*time.Second)
	if st.ConnectedSinceUnix != 0 {
		t.Fatalf("connected_since_unix = %d after SleepNow", st.ConnectedSinceUnix)
	}
	// Local listeners stay open: next echo wakes SSH again.
	t3Addr := localAddr(st.Channels["t3"].Port)
	if got := echoThrough(t, t3Addr, []byte("wake-after-sleep")); string(got) != "wake-after-sleep" {
		t.Fatalf("echo after SleepNow wake failed")
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	if dial, _, _, _ := env.counts(); dial != 2 {
		t.Fatalf("dial calls = %d, want 2", dial)
	}
}

func TestDisabledAllForwardsStillStandbyAndWake(t *testing.T) {
	env := newTestEnv(t, func(env *testEnv) {
		for i := range env.cfg.Forwards {
			env.cfg.Forwards[i].Enabled = false
		}
	})
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	st := env.engine.GetStatus()
	if st.State != StateStandby {
		t.Fatalf("state = %q", st.State)
	}
	if st.Channels["t3"].Enabled || st.Channels["opencode"].Enabled {
		t.Fatalf("disabled channels reported enabled: %+v", st.Channels)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
}

func TestEngineQuotasCacheAndFetch(t *testing.T) {
	env := newTestEnv(t, nil)
	cachePath := filepath.Join(env.stateDir, "quotas_cache.json")

	// Constructing the engine and entering STANDBY must not fetch quotas.
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	if q := env.cp.quotasCount(); q != 0 {
		t.Fatalf("quotas fetched without explicit request: calls=%d", q)
	}
	if got := env.engine.GetCachedQuotasJSON(); got != "" {
		t.Fatalf("GetCachedQuotasJSON with missing cache = %q, want empty", got)
	}
	if _, err := os.Stat(cachePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cache file exists before any fetch: stat err=%v", err)
	}

	// ErrNotFound (quotas.json not yet generated) returns "", nil and writes no cache.
	got, err := env.engine.FetchQuotasJSON(context.Background())
	if err != nil || got != "" {
		t.Fatalf("FetchQuotasJSON(ErrNotFound) = %q, %v; want empty, nil", got, err)
	}
	if q := env.cp.quotasCount(); q != 1 {
		t.Fatalf("quotas calls = %d, want 1", q)
	}
	if got := env.engine.GetCachedQuotasJSON(); got != "" {
		t.Fatalf("GetCachedQuotasJSON after 404 = %q, want empty", got)
	}
	if _, err := os.Stat(cachePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cache file created on ErrNotFound: stat err=%v", err)
	}

	// Successful fetch writes the cache atomically with 0600 permissions.
	first := []byte(`{"work":{"used_seconds":120,"limit_seconds":10800},"other":{"jobs":4}}`)
	env.cp.setQuotas(first)
	got, err = env.engine.FetchQuotasJSON(context.Background())
	if err != nil {
		t.Fatalf("FetchQuotasJSON: %v", err)
	}
	if got != string(first) {
		t.Fatalf("FetchQuotasJSON = %q, want %q", got, first)
	}
	data, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("read cache: %v", err)
	}
	if !bytes.Equal(data, first) {
		t.Fatalf("cache content = %q, want %q", data, first)
	}
	info, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("stat cache: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("cache permissions = %#o, want 0600", perm)
	}

	// Reads come from cache and never touch the control plane.
	before := env.cp.quotasCount()
	if got := env.engine.GetCachedQuotasJSON(); got != string(first) {
		t.Fatalf("GetCachedQuotasJSON = %q, want %q", got, first)
	}
	if after := env.cp.quotasCount(); after != before {
		t.Fatalf("GetCachedQuotasJSON hit control plane: calls %d -> %d", before, after)
	}

	// A server error returns the error and preserves the previous cache.
	env.cp.setQuotasErr(errors.New("r2 unavailable"))
	if got, err := env.engine.FetchQuotasJSON(context.Background()); err == nil || got != "" {
		t.Fatalf("FetchQuotasJSON(server error) = %q, %v; want empty, error", got, err)
	}
	if got := env.engine.GetCachedQuotasJSON(); got != string(first) {
		t.Fatalf("cache after server error = %q, want %q", got, first)
	}
	data, err = os.ReadFile(cachePath)
	if err != nil || !bytes.Equal(data, first) {
		t.Fatalf("cache file after server error = %q, %v; want %q", data, err, first)
	}

	// Refreshing updates the cache with the new raw payload.
	second := []byte(`{"work":{"used_seconds":300,"limit_seconds":10800},"jobs":[{"id":"j1"}]}`)
	env.cp.setQuotas(second)
	got, err = env.engine.FetchQuotasJSON(context.Background())
	if err != nil || got != string(second) {
		t.Fatalf("FetchQuotasJSON(refresh) = %q, %v; want %q, nil", got, err, second)
	}
	if got := env.engine.GetCachedQuotasJSON(); got != string(second) {
		t.Fatalf("GetCachedQuotasJSON after refresh = %q, want %q", got, second)
	}

	// Invalid cache contents return "" without network I/O.
	for _, bad := range []string{"", "{not json", "null", "[1,2]", `"text"`, `{"a":1} extra`} {
		if err := os.WriteFile(cachePath, []byte(bad), 0o600); err != nil {
			t.Fatalf("write invalid cache: %v", err)
		}
		before := env.cp.quotasCount()
		if got := env.engine.GetCachedQuotasJSON(); got != "" {
			t.Fatalf("GetCachedQuotasJSON(invalid cache %q) = %q, want empty", bad, got)
		}
		if after := env.cp.quotasCount(); after != before {
			t.Fatalf("invalid cache read hit control plane: calls %d -> %d", before, after)
		}
	}
	if err := os.Remove(cachePath); err != nil {
		t.Fatalf("remove cache: %v", err)
	}
	if got := env.engine.GetCachedQuotasJSON(); got != "" {
		t.Fatalf("GetCachedQuotasJSON after remove = %q, want empty", got)
	}

	// Concurrent cache reads and fetches are race-free.
	env.cp.setQuotas(first)
	if _, err := env.engine.FetchQuotasJSON(context.Background()); err != nil {
		t.Fatalf("FetchQuotasJSON before concurrency: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = env.engine.GetCachedQuotasJSON()
		}()
		go func() {
			defer wg.Done()
			_, _ = env.engine.FetchQuotasJSON(context.Background())
		}()
	}
	wg.Wait()
	if got := env.engine.GetCachedQuotasJSON(); got != string(first) {
		t.Fatalf("GetCachedQuotasJSON after concurrency = %q, want %q", got, first)
	}

	// Nil receiver safety.
	var nilEngine *Engine
	if got := nilEngine.GetCachedQuotasJSON(); got != "" {
		t.Fatalf("nil GetCachedQuotasJSON = %q, want empty", got)
	}
	if _, err := nilEngine.FetchQuotasJSON(context.Background()); err == nil {
		t.Fatal("nil FetchQuotasJSON succeeded, want error")
	}
}

// closeIdleCounterTransport records CloseIdleConnections invocations made by
// http.Client.CloseIdleConnections while delegating real requests to the
// default transport.
type closeIdleCounterTransport struct {
	closeCalls atomic.Int32
}

func (t *closeIdleCounterTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return http.DefaultTransport.RoundTrip(req)
}

func (t *closeIdleCounterTransport) CloseIdleConnections() {
	t.closeCalls.Add(1)
}

func TestNewEngineConflictRetryDelays(t *testing.T) {
	t.Run("default_progression", func(t *testing.T) {
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ConflictRetryDelays = nil
			env.opts.ConflictFastRetryDelay = 0
		})
		got := env.engine.opts.ConflictRetryDelays
		want := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 12 * time.Second}
		if len(got) != len(want) {
			t.Fatalf("ConflictRetryDelays = %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("ConflictRetryDelays[%d] = %v, want %v (full: %v)", i, got[i], want[i], got)
			}
		}
	})

	t.Run("fast_retry_delay_backward_compatibility", func(t *testing.T) {
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ConflictRetryDelays = nil
			env.opts.ConflictFastRetryDelay = 7 * time.Millisecond
		})
		got := env.engine.opts.ConflictRetryDelays
		if len(got) != 1 || got[0] != 7*time.Millisecond {
			t.Fatalf("ConflictRetryDelays = %v, want [7ms]", got)
		}
	})

	t.Run("explicit_delays_take_precedence_and_are_copied", func(t *testing.T) {
		input := []time.Duration{3 * time.Millisecond, 4 * time.Millisecond}
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ConflictRetryDelays = input
			env.opts.ConflictFastRetryDelay = 9 * time.Millisecond
		})
		input[0] = time.Hour
		got := env.engine.opts.ConflictRetryDelays
		if len(got) != 2 || got[0] != 3*time.Millisecond || got[1] != 4*time.Millisecond {
			t.Fatalf("ConflictRetryDelays = %v, want [3ms 4ms]", got)
		}
	})
}

func TestConflict429ProgressiveRecovery(t *testing.T) {
	t.Run("succeeds_on_fourth_dial_attempt", func(t *testing.T) {
		rt := &closeIdleCounterTransport{}
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.HTTPClient = &http.Client{Transport: rt}
			env.opts.ConflictRetryDelays = []time.Duration{
				5 * time.Millisecond,
				5 * time.Millisecond,
				5 * time.Millisecond,
				5 * time.Millisecond,
			}
			env.dialFail = func(attempt int) error {
				if attempt <= 3 {
					return &colab.ColabError{
						Kind:       colab.ErrKindConflict429,
						StatusCode: http.StatusTooManyRequests,
						Message:    "SSH session limit reached (HTTP 429)",
						Limit:      1,
					}
				}
				return nil
			}
		})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow after progressive 429 recovery: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)

		dial, _, _, cleanup := env.counts()
		if dial != 4 {
			t.Fatalf("dial calls = %d, want 4", dial)
		}
		if cleanup != 2 {
			t.Fatalf("cleanup calls = %d, want 2 (attempts 1 and 3)", cleanup)
		}
		payload := []byte("works-after-progressive-429")
		if got := echoThrough(t, localAddr(env.engine.GetStatus().Channels["t3"].Port), payload); !bytes.Equal(got, payload) {
			t.Fatalf("echo after progressive 429 recovery mismatch")
		}

		statuses := env.statusSnapshot()
		for _, want := range []string{
			"Limpando sessão antiga (1/4)...",
			"Limpando sessão antiga (2/4)...",
			"Limpando sessão antiga (3/4)...",
		} {
			found := false
			for _, st := range statuses {
				if st.State == StateConnecting && st.Detail == want {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("missing CONNECTING status with detail %q; statuses=%+v", want, statuses)
			}
		}
		for _, st := range statuses {
			if st.State == StateError {
				t.Fatalf("unexpected ERROR status during progressive 429 recovery: %+v", st)
			}
		}
		if rt.closeCalls.Load() == 0 {
			t.Fatal("CloseIdleConnections was not called during progressive 429 recovery")
		}
	})

	t.Run("all_retries_exhausted_with_cleanup_error", func(t *testing.T) {
		rt := &closeIdleCounterTransport{}
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.HTTPClient = &http.Client{Transport: rt}
			env.opts.ConflictRetryDelays = []time.Duration{
				5 * time.Millisecond,
				5 * time.Millisecond,
				5 * time.Millisecond,
				5 * time.Millisecond,
			}
			env.cleanupErr = errors.New("kernel websocket timeout")
			env.dialFail = func(_ int) error {
				return &colab.ColabError{
					Kind:       colab.ErrKindConflict429,
					StatusCode: http.StatusTooManyRequests,
					Message:    "SSH session limit reached (HTTP 429)",
					Limit:      1,
				}
			}
		})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		err := env.engine.WakeNow()
		if err == nil {
			t.Fatal("WakeNow succeeded despite persistent 429 and cleanup failure")
		}
		if !strings.Contains(err.Error(), "kernel websocket timeout") {
			t.Fatalf("WakeNow error = %q, want cleanup failure text", err.Error())
		}
		if !strings.Contains(err.Error(), "429") {
			t.Fatalf("WakeNow error = %q, want 429 text", err.Error())
		}
		if st := env.engine.GetStatus(); st.State != StateError {
			t.Fatalf("state = %q, want ERROR", st.State)
		}
		dial, _, _, cleanup := env.counts()
		if dial != 5 {
			t.Fatalf("dial calls = %d, want 5 (initial + 4 retries)", dial)
		}
		if cleanup != 2 {
			t.Fatalf("cleanup calls = %d, want 2 (attempts 1 and 3)", cleanup)
		}
		if rt.closeCalls.Load() == 0 {
			t.Fatal("CloseIdleConnections was not called during exhausted 429 recovery")
		}
	})
}

func TestNotifyNetworkChangedFromError(t *testing.T) {
	rt := &closeIdleCounterTransport{}
	env := newTestEnv(t, func(env *testEnv) {
		env.opts.HTTPClient = &http.Client{Transport: rt}
		env.dialFail = func(attempt int) error {
			if attempt == 1 {
				return errors.New("temporary dial failure")
			}
			return nil
		}
	})
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err == nil {
		t.Fatal("WakeNow succeeded with dial failure")
	}
	if st := env.engine.GetStatus(); st.State != StateError {
		t.Fatalf("state after failed WakeNow = %q, want ERROR", st.State)
	}
	env.engine.NotifyNetworkChanged()
	waitForCondition(t, 5*time.Second, "auto-reconnect from ERROR on network change", func() bool {
		d, _, _, _ := env.counts()
		return d == 2 && env.engine.GetStatus().State == StateConnected
	})
	if rt.closeCalls.Load() == 0 {
		t.Fatal("CloseIdleConnections was not called on network change from ERROR")
	}
	payload := []byte("connected-after-error-network-change")
	if got := echoThrough(t, localAddr(env.engine.GetStatus().Channels["t3"].Port), payload); !bytes.Equal(got, payload) {
		t.Fatalf("echo after reconnect from ERROR mismatch")
	}
}

func TestNotifyNetworkChangedStrictNoOpInVMStates(t *testing.T) {
	t.Run("vm_stopped", func(t *testing.T) {
		rt := &closeIdleCounterTransport{}
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.HTTPClient = &http.Client{Transport: rt}
		})
		env.cp.setControl(&r2crypt.ControlState{Status: "stopped", TS: 1700000000})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded with control.json stopped")
		}
		if st := env.engine.GetStatus(); st.State != StateVMStopped {
			t.Fatalf("state = %q, want VM_STOPPED", st.State)
		}
		env.engine.NotifyNetworkChanged()
		time.Sleep(30 * time.Millisecond)
		dial, refresh, list, cleanup := env.counts()
		if dial != 0 || refresh != 0 || list != 0 || cleanup != 0 {
			t.Fatalf("NotifyNetworkChanged in VM_STOPPED caused activity: dial=%d refresh=%d list=%d cleanup=%d", dial, refresh, list, cleanup)
		}
		if st := env.engine.GetStatus(); st.State != StateVMStopped {
			t.Fatalf("state after NotifyNetworkChanged in VM_STOPPED = %q, want VM_STOPPED", st.State)
		}
		if rt.closeCalls.Load() != 0 {
			t.Fatalf("CloseIdleConnections calls = %d in VM_STOPPED, want 0", rt.closeCalls.Load())
		}
	})

	t.Run("vm_recycling", func(t *testing.T) {
		clk := newFakeClock()
		rt := &closeIdleCounterTransport{}
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.HTTPClient = &http.Client{Transport: rt}
		}, clk)
		env.cp.setLease(&r2crypt.LeaseState{
			Owner:     "github-actions",
			RunID:     "run-42",
			Op:        "recycle",
			ExpiresTS: float64(clk.Now().Unix() + 600),
		})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded with active lease")
		}
		if st := env.engine.GetStatus(); st.State != StateVMRecycling {
			t.Fatalf("state = %q, want VM_RECYCLING", st.State)
		}
		env.engine.NotifyNetworkChanged()
		time.Sleep(30 * time.Millisecond)
		dial, refresh, list, cleanup := env.counts()
		if dial != 0 || refresh != 0 || list != 0 || cleanup != 0 {
			t.Fatalf("NotifyNetworkChanged in VM_RECYCLING caused activity: dial=%d refresh=%d list=%d cleanup=%d", dial, refresh, list, cleanup)
		}
		if st := env.engine.GetStatus(); st.State != StateVMRecycling {
			t.Fatalf("state after NotifyNetworkChanged in VM_RECYCLING = %q, want VM_RECYCLING", st.State)
		}
		if rt.closeCalls.Load() != 0 {
			t.Fatalf("CloseIdleConnections calls = %d in VM_RECYCLING, want 0", rt.closeCalls.Load())
		}
	})
}

func TestSleepNowClosesIdleHTTPConnections(t *testing.T) {
	rt := &closeIdleCounterTransport{}
	env := newTestEnv(t, func(env *testEnv) {
		env.opts.HTTPClient = &http.Client{Transport: rt}
	})
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	before := rt.closeCalls.Load()
	if err := env.engine.SleepNow(); err != nil {
		t.Fatalf("SleepNow: %v", err)
	}
	if st := env.engine.GetStatus(); st.State != StateStandby {
		t.Fatalf("state after SleepNow = %q, want STANDBY", st.State)
	}
	if after := rt.closeCalls.Load(); after <= before {
		t.Fatalf("CloseIdleConnections calls after SleepNow = %d, want > %d", after, before)
	}
}

func TestEventDrivenIdleTimerProductionDefaults(t *testing.T) {
	env := newTestEnv(t, func(env *testEnv) {
		env.cfg.IdleTimeoutSeconds = 1
		env.opts.IdleCheckInterval = 0
	})
	if env.engine.opts.IdleCheckInterval != 0 {
		t.Fatalf("IdleCheckInterval = %v, want 0 in production mode", env.engine.opts.IdleCheckInterval)
	}
	if statusThrottleInterval != 500*time.Millisecond {
		t.Fatalf("statusThrottleInterval = %v, want 500ms", statusThrottleInterval)
	}
	if defaultKeepAliveInterval != 35*time.Second || defaultKeepAliveMaxCount != 2 {
		t.Fatalf("keepalive defaults = %v/%d, want 35s/2", defaultKeepAliveInterval, defaultKeepAliveMaxCount)
	}

	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)

	// Hold an active connection: screen on with active connections pauses the
	// event-driven idle timer, so the tunnel must stay CONNECTED well past the
	// 1s idle timeout.
	activeConn := holdActiveT3Conn(t, env, t3Addr, 1)
	defer activeConn.Close()
	time.Sleep(1050 * time.Millisecond)
	if st := env.engine.GetStatus(); st.State != StateConnected {
		t.Fatalf("state with screen on after 1.05s (timeout 1s) = %q, want CONNECTED", st.State)
	}
	if st := env.engine.GetStatus(); st.LastSleepUnix != 0 {
		t.Fatalf("last_sleep_unix = %d with screen on, want 0", st.LastSleepUnix)
	}

	// Screen off with the active connection still open resets the grace period:
	// the event-driven timer must sleep accurately at ~1s after screen off, not
	// immediately and not via a 5s polling fallback.
	env.engine.NotifyScreenState(false)
	offAt := time.Now()
	time.Sleep(150 * time.Millisecond)
	if st := env.engine.GetStatus(); st.State != StateConnected {
		t.Fatalf("state 150ms after screen off = %q, want CONNECTED", st.State)
	}
	st := waitForState(t, env.engine, StateStandby, 5*time.Second)
	elapsed := time.Since(offAt)
	if elapsed < 800*time.Millisecond || elapsed > 4*time.Second {
		t.Fatalf("idle standby after %v, want ~1s", elapsed)
	}
	if st.ConnectedSinceUnix != 0 {
		t.Fatalf("connected_since_unix = %d after idle sleep, want 0", st.ConnectedSinceUnix)
	}
	if st.LastSleepUnix == 0 {
		t.Fatalf("last_sleep_unix = 0 after idle sleep, want > 0")
	}
	if dial, _, _, _ := env.counts(); dial != 1 {
		t.Fatalf("dial calls after idle sleep = %d, want 1", dial)
	}
	_ = activeConn.Close()
	waitForCondition(t, 3*time.Second, "active connection released after sleep", func() bool {
		s := env.engine.GetStatus()
		return s.ActiveConnections == 0 && s.Channels["t3"].Active == 0
	})
}

func TestUIObserverDetachedSuppressesActivityStatus(t *testing.T) {
	env := newTestEnv(t, nil)
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	env.engine.mu.Lock()
	attached := env.engine.uiAttached.Load()
	env.engine.mu.Unlock()
	if attached {
		t.Fatal("uiAttached default = true, want false")
	}
	env.engine.SetUIObserverAttached(false)

	waitForCondition(t, 2*time.Second, "initial STANDBY status", func() bool {
		sts := env.statusSnapshot()
		return len(sts) > 0 && sts[len(sts)-1].State == StateStandby
	})

	st := env.engine.GetStatus()
	t3Addr := localAddr(st.Channels["t3"].Port)
	opencodeAddr := localAddr(st.Channels["opencode"].Port)

	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	waitForCondition(t, 2*time.Second, "CONNECTED status emitted", func() bool {
		sts := env.statusSnapshot()
		return len(sts) > 0 && sts[len(sts)-1].State == StateConnected
	})
	beforeTransfers := len(env.statusSnapshot())

	// Multiple transfers while the UI observer is detached must not emit any
	// byte/activity OnStatus callbacks.
	var t3Total, opencodeTotal int64
	for i := 0; i < 5; i++ {
		payload := []byte(fmt.Sprintf("detached-t3-%d:%s", i, strings.Repeat("a", 1500+i*137)))
		if got := echoThrough(t, t3Addr, payload); !bytes.Equal(got, payload) {
			t.Fatalf("t3 transfer %d echo mismatch", i)
		}
		t3Total += int64(len(payload))
	}
	for i := 0; i < 3; i++ {
		payload := []byte(fmt.Sprintf("detached-opencode-%d:%s", i, strings.Repeat("b", 1700+i*89)))
		if got := echoThrough(t, opencodeAddr, payload); !bytes.Equal(got, payload) {
			t.Fatalf("opencode transfer %d echo mismatch", i)
		}
		opencodeTotal += int64(len(payload))
	}

	waitForCondition(t, 5*time.Second, "detached transfer byte accounting", func() bool {
		cur := env.engine.GetStatus()
		t3 := cur.Channels["t3"]
		op := cur.Channels["opencode"]
		return cur.ActiveConnections == 0 &&
			t3.Active == 0 && t3.TxBytes == t3Total && t3.RxBytes == t3Total &&
			op.Active == 0 && op.TxBytes == opencodeTotal && op.RxBytes == opencodeTotal
	})
	if after := len(env.statusSnapshot()); after != beforeTransfers {
		t.Fatalf("detached UI received %d activity status updates during transfers, want 0", after-beforeTransfers)
	}
	cur := env.engine.GetStatus()
	if cur.Channels["t3"].TxBytes != t3Total || cur.Channels["t3"].RxBytes != t3Total ||
		cur.Channels["opencode"].TxBytes != opencodeTotal || cur.Channels["opencode"].RxBytes != opencodeTotal {
		t.Fatalf("byte counters after detached transfers = %+v", cur.Channels)
	}

	// Lifecycle transitions still emit with the UI detached.
	if err := env.engine.SleepNow(); err != nil {
		t.Fatalf("SleepNow: %v", err)
	}
	waitForCondition(t, 2*time.Second, "STANDBY status after SleepNow", func() bool {
		sts := env.statusSnapshot()
		return len(sts) > 0 && sts[len(sts)-1].State == StateStandby
	})

	want := []string{StateStandby, StateConnecting, StateConnected, StateStandby}
	wi := 0
	for _, s := range env.statusSnapshot() {
		if wi < len(want) && s.State == want[wi] {
			wi++
		}
	}
	if wi != len(want) {
		t.Fatalf("lifecycle status sequence %v; statuses=%+v", want, env.statusSnapshot())
	}
}

func TestSetUIObserverAttachedTrueEmitsFreshSnapshotAndThrottles(t *testing.T) {
	env := newTestEnv(t, nil)
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	env.engine.SetUIObserverAttached(false)
	waitForCondition(t, 2*time.Second, "initial STANDBY status", func() bool {
		sts := env.statusSnapshot()
		return len(sts) > 0 && sts[len(sts)-1].State == StateStandby
	})
	baseCount := len(env.statusSnapshot())

	// Detached activity mutates counters but emits nothing.
	env.engine.addBytes("t3", 10, 20)
	env.engine.channelActive("t3", 1)
	env.engine.channelActive("t3", -1)
	if got := len(env.statusSnapshot()); got != baseCount {
		t.Fatalf("detached observer received %d statuses, want 0", got-baseCount)
	}

	// Attaching emits one fresh snapshot immediately, including counters.
	env.engine.SetUIObserverAttached(true)
	attachCount := len(env.statusSnapshot())
	if attachCount != baseCount+1 {
		t.Fatalf("statuses after SetUIObserverAttached(true) = %d, want %d", attachCount, baseCount+1)
	}
	attachedSnap := env.statusSnapshot()[attachCount-1]
	if attachedSnap.State != StateStandby {
		t.Fatalf("attached snapshot state = %q, want STANDBY", attachedSnap.State)
	}
	if ch := attachedSnap.Channels["t3"]; ch.TxBytes != 10 || ch.RxBytes != 20 || ch.Active != 0 {
		t.Fatalf("attached snapshot t3 = %+v, want tx=10 rx=20 active=0", ch)
	}

	// Rapid byte updates are throttled to one emission per 500ms window.
	for i := 0; i < 25; i++ {
		env.engine.addBytes("t3", 1, 0)
	}
	if got := len(env.statusSnapshot()); got != attachCount+1 {
		t.Fatalf("rapid byte updates emitted %d statuses, want 1", got-attachCount)
	}
	firstByteSnap := env.statusSnapshot()[attachCount]
	if ch := firstByteSnap.Channels["t3"]; ch.TxBytes != 11 || ch.RxBytes != 20 {
		t.Fatalf("first throttled snapshot t3 = %+v, want tx=11 rx=20", ch)
	}

	// After the throttle window a new byte update emits with exact totals.
	time.Sleep(520 * time.Millisecond)
	env.engine.addBytes("t3", 5, 0)
	waitForCondition(t, 2*time.Second, "throttled byte status after 500ms", func() bool {
		sts := env.statusSnapshot()
		if len(sts) < attachCount+2 {
			return false
		}
		ch := sts[len(sts)-1].Channels["t3"]
		return ch.TxBytes == 40 && ch.RxBytes == 20
	})
	afterWindowCount := len(env.statusSnapshot())

	// Re-attaching resets the throttle and immediately emits a fresh snapshot.
	env.engine.SetUIObserverAttached(true)
	if got := len(env.statusSnapshot()); got != afterWindowCount+1 {
		t.Fatalf("re-attach emitted %d statuses, want 1", got-afterWindowCount)
	}
	reattachSnap := env.statusSnapshot()[len(env.statusSnapshot())-1]
	if ch := reattachSnap.Channels["t3"]; ch.TxBytes != 40 || ch.RxBytes != 20 {
		t.Fatalf("re-attach snapshot t3 = %+v, want tx=40 rx=20", ch)
	}

	// Detaching again silences byte updates.
	env.engine.SetUIObserverAttached(false)
	detachedCount := len(env.statusSnapshot())
	for i := 0; i < 10; i++ {
		env.engine.addBytes("t3", 3, 4)
	}
	if got := len(env.statusSnapshot()); got != detachedCount {
		t.Fatalf("re-detached observer received %d statuses, want 0", got-detachedCount)
	}
	if ch := env.engine.GetStatus().Channels["t3"]; ch.TxBytes != 70 || ch.RxBytes != 60 {
		t.Fatalf("t3 counters after detached bytes = %+v, want tx=70 rx=60", ch)
	}
}

func TestConcurrentRelayStreamAndReverseSOCKSBufferIntegrity(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve reverse socks port: %v", err)
	}
	socksPort := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	env := newTestEnv(t, func(env *testEnv) {
		env.cfg.ReverseSocksPort = socksPort
		env.opts.SocksOptions.LookupIP = func(_ context.Context, _, host string) ([]net.IP, error) {
			if host == "example.com" {
				return []net.IP{net.ParseIP("93.184.216.34")}, nil
			}
			return nil, fmt.Errorf("unexpected lookup %q", host)
		}
		env.opts.SocksOptions.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, env.echo.addr)
		}
	})
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	vmForwardAddr := waitForwardAddrForPort(t, env.sshSrv, socksPort)
	st := env.engine.GetStatus()
	t3Addr := localAddr(st.Channels["t3"].Port)
	opencodeAddr := localAddr(st.Channels["opencode"].Port)

	makePayload := func(seed, size int) []byte {
		b := make([]byte, size)
		x := uint32(2463534242) + uint32(seed)*7919
		for i := range b {
			x ^= x << 13
			x ^= x >> 17
			x ^= x << 5
			b[i] = byte(x)
		}
		return b
	}

	const forwardClients = 8
	const socksClients = 4
	forwardPayloads := make([][]byte, forwardClients)
	for i := range forwardPayloads {
		forwardPayloads[i] = makePayload(100+i, relayBufSize*3+101+i*13)
	}
	socksPayloads := make([][]byte, socksClients)
	for i := range socksPayloads {
		socksPayloads[i] = makePayload(200+i, relayBufSize*3+257+i*19)
	}
	var wantT3, wantOpen, wantSocks int64
	for i, p := range forwardPayloads {
		if i%2 == 0 {
			wantT3 += int64(len(p))
		} else {
			wantOpen += int64(len(p))
		}
	}
	for _, p := range socksPayloads {
		wantSocks += int64(len(p))
	}

	exchange := func(conn net.Conn, payload []byte) error {
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		writeErr := make(chan error, 1)
		go func() {
			_, err := conn.Write(payload)
			writeErr <- err
		}()
		got := make([]byte, len(payload))
		_, readErr := io.ReadFull(conn, got)
		wErr := <-writeErr
		if wErr != nil {
			return fmt.Errorf("write: %w", wErr)
		}
		if readErr != nil {
			return fmt.Errorf("read: %w", readErr)
		}
		if !bytes.Equal(got, payload) {
			t.Errorf("payload mismatch: got %d bytes, want %d", len(got), len(payload))
			return errors.New("payload mismatch")
		}
		return nil
	}

	dialSocks := func() (net.Conn, error) {
		conn, err := net.DialTimeout("tcp", vmForwardAddr, 5*time.Second)
		if err != nil {
			return nil, fmt.Errorf("dial: %w", err)
		}
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("greeting write: %w", err)
		}
		method := make([]byte, 2)
		if _, err := io.ReadFull(conn, method); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("greeting read: %w", err)
		}
		if method[0] != 0x05 || method[1] != 0x00 {
			_ = conn.Close()
			return nil, fmt.Errorf("unexpected method selection: %v", method)
		}
		domain := []byte("example.com")
		req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}, domain...)
		req = append(req, 0x00, 0x50)
		if _, err := conn.Write(req); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("connect write: %w", err)
		}
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("reply header read: %w", err)
		}
		if hdr[0] != 0x05 {
			_ = conn.Close()
			return nil, fmt.Errorf("unexpected reply version %d", hdr[0])
		}
		switch hdr[3] {
		case 0x01:
			buf := make([]byte, 4+2)
			if _, err := io.ReadFull(conn, buf); err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("reply ipv4 read: %w", err)
			}
		case 0x04:
			buf := make([]byte, 16+2)
			if _, err := io.ReadFull(conn, buf); err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("reply ipv6 read: %w", err)
			}
		case 0x03:
			lb := make([]byte, 1)
			if _, err := io.ReadFull(conn, lb); err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("reply domain len: %w", err)
			}
			buf := make([]byte, int(lb[0])+2)
			if _, err := io.ReadFull(conn, buf); err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("reply domain read: %w", err)
			}
		default:
			_ = conn.Close()
			return nil, fmt.Errorf("unexpected reply atyp %d", hdr[3])
		}
		if hdr[1] != 0x00 {
			_ = conn.Close()
			return nil, fmt.Errorf("CONNECT rep = 0x%02x", hdr[1])
		}
		return conn, nil
	}

	errCh := make(chan error, forwardClients+socksClients)
	var wg sync.WaitGroup
	for i := 0; i < forwardClients; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			addr := t3Addr
			if i%2 == 1 {
				addr = opencodeAddr
			}
			conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				errCh <- fmt.Errorf("forward %d dial: %w", i, err)
				return
			}
			defer conn.Close()
			if err := exchange(conn, forwardPayloads[i]); err != nil {
				errCh <- fmt.Errorf("forward %d: %w", i, err)
			}
		}(i)
	}
	for i := 0; i < socksClients; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			conn, err := dialSocks()
			if err != nil {
				errCh <- fmt.Errorf("socks %d dial: %w", i, err)
				return
			}
			defer conn.Close()
			if err := exchange(conn, socksPayloads[i]); err != nil {
				errCh <- fmt.Errorf("socks %d: %w", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent transfer failed: %v", err)
	}

	waitForCondition(t, 10*time.Second, "concurrent relay exact byte accounting", func() bool {
		cur := env.engine.GetStatus()
		t3 := cur.Channels["t3"]
		op := cur.Channels["opencode"]
		sk := cur.Channels["socks5"]
		return cur.State == StateConnected && cur.ActiveConnections == 0 &&
			t3.Active == 0 && t3.TxBytes == wantT3 && t3.RxBytes == wantT3 &&
			op.Active == 0 && op.TxBytes == wantOpen && op.RxBytes == wantOpen &&
			sk.Active == 0 && sk.TxBytes == wantSocks && sk.RxBytes == wantSocks
	})
}

// ---------------------------------------------------------------------------
// Device-control HTTP compression / Content-Length / incremental SOCKS5 tests
// ---------------------------------------------------------------------------

func TestAcceptsGzip(t *testing.T) {
	tests := []struct {
		header string
		want   bool
	}{
		{"", false},
		{"gzip", true},
		{"GZIP", true},
		{"br", false},
		{"identity", false},
		{"deflate, gzip", true},
		{"gzip, deflate", true},
		{"gzip;q=0", false},
		{"gzip; q=0", false},
		{"gzip;q=0.0", false},
		{"gzip;q=0.000", false},
		{"GZIP; Q=0.000", false},
		{"gzip;q=0.001", true},
		{"gzip;q=0.5", true},
		{"br, gzip;q=0.8", true},
		{"br;q=0, gzip", true},
		{"*", false},
	}
	for _, tc := range tests {
		if got := acceptsGzip(tc.header); got != tc.want {
			t.Errorf("acceptsGzip(%q) = %v, want %v", tc.header, got, tc.want)
		}
	}
}

func TestIsCompressibleContentType(t *testing.T) {
	tests := []struct {
		ct   string
		want bool
	}{
		{"application/json", true},
		{"application/json; charset=utf-8", true},
		{"Application/JSON", true},
		{"text/plain", true},
		{"text/event-stream; charset=utf-8", true},
		{"  text/html ; charset=utf-8", true},
		{"application/problem+json", true},
		{"application/vnd.api+json; charset=utf-8", true},
		{"image/jpeg", false},
		{"image/png; charset=binary", false},
		{"application/octet-stream", false},
		{"application/pdf", false},
		{"", false},
	}
	for _, tc := range tests {
		if got := isCompressibleContentType(tc.ct); got != tc.want {
			t.Errorf("isCompressibleContentType(%q) = %v, want %v", tc.ct, got, tc.want)
		}
	}
}

func TestDeviceControlHTTPGzipCompression(t *testing.T) {
	env := newTestEnv(t, nil)
	firstJSON := []byte(`{"result":"` + strings.Repeat("compressible-payload-", 80) + `"}`)
	secondJSON := []byte(`{"result":"` + strings.Repeat("second-compressible-payload-", 80) + `"}`)

	var nextResp DeviceControlResponse
	env.engine.SetDeviceControlHandler(func(_ context.Context, _, _ string, _ []byte) (DeviceControlResponse, error) {
		return nextResp, nil
	})
	env.engine.SetDeviceControlArmed(true)

	request := func(body string, acceptEncoding string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/mcp/tools", strings.NewReader(body))
		if acceptEncoding != "" {
			req.Header.Set("Accept-Encoding", acceptEncoding)
		}
		rec := httptest.NewRecorder()
		env.engine.handleDeviceControlHTTP(rec, req)
		return rec
	}
	decodeGzip := func(rec *httptest.ResponseRecorder) []byte {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("gzip response status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
			t.Fatalf("Content-Encoding = %q, want gzip", got)
		}
		if got := rec.Header().Get("Vary"); got != "Accept-Encoding" {
			t.Fatalf("Vary = %q, want Accept-Encoding", got)
		}
		wire := rec.Body.Bytes()
		if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(wire)) {
			t.Fatalf("Content-Length = %q, want %d", got, len(wire))
		}
		gz, err := gzip.NewReader(bytes.NewReader(wire))
		if err != nil {
			t.Fatalf("gzip.NewReader: %v", err)
		}
		decoded, err := io.ReadAll(gz)
		if err != nil {
			t.Fatalf("read gzip body: %v", err)
		}
		if err := gz.Close(); err != nil {
			t.Fatalf("close gzip reader: %v", err)
		}
		return decoded
	}

	const firstReqBody = `{"tool":"tap"}`
	nextResp = DeviceControlResponse{
		StatusCode:  http.StatusOK,
		ContentType: "application/json; charset=utf-8",
		Body:        firstJSON,
	}
	rec := request(firstReqBody, "gzip")
	wire1 := rec.Body.Bytes()
	if len(wire1) >= len(firstJSON) {
		t.Fatalf("gzipped body = %d bytes, want < %d", len(wire1), len(firstJSON))
	}
	if decoded := decodeGzip(rec); !bytes.Equal(decoded, firstJSON) {
		t.Fatalf("decompressed body mismatch: got %d bytes, want %d", len(decoded), len(firstJSON))
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	ch := env.engine.GetStatus().Channels["device_control"]
	if ch.TxBytes != int64(len(wire1)) || ch.RxBytes != int64(len(firstReqBody)) || ch.Active != 0 {
		t.Fatalf("first gzip stats = %+v, want tx=%d rx=%d active=0", ch, len(wire1), len(firstReqBody))
	}

	// A second compressed response exercises the pooled gzip.Writer reset path
	// and application/*+json content-type matching.
	const secondReqBody = `{"tool":"long_press"}`
	nextResp = DeviceControlResponse{
		ContentType: "application/problem+json",
		Body:        secondJSON,
	}
	rec2 := request(secondReqBody, "br, GZIP")
	wire2 := rec2.Body.Bytes()
	if len(wire2) >= len(secondJSON) {
		t.Fatalf("second gzipped body = %d bytes, want < %d", len(wire2), len(secondJSON))
	}
	if decoded := decodeGzip(rec2); !bytes.Equal(decoded, secondJSON) {
		t.Fatalf("second decompressed body mismatch: got %d bytes, want %d", len(decoded), len(secondJSON))
	}
	wantTx := int64(len(wire1) + len(wire2))
	wantRx := int64(len(firstReqBody) + len(secondReqBody))
	if ch := env.engine.GetStatus().Channels["device_control"]; ch.TxBytes != wantTx || ch.RxBytes != wantRx || ch.Active != 0 {
		t.Fatalf("second gzip stats = %+v, want tx=%d rx=%d active=0", ch, wantTx, wantRx)
	}
}

func TestDeviceControlHTTPNoGzipCases(t *testing.T) {
	env := newTestEnv(t, nil)
	largeJSON := []byte(`{"result":"` + strings.Repeat("no-gzip-payload-", 80) + `"}`)
	smallJSON := []byte(`{"ok":true}`)
	imageBody := append([]byte{0xff, 0xd8, 0xff, 0xe0}, bytes.Repeat([]byte{0x00, 0x11, 0x22, 0x33}, 300)...)

	env.engine.SetDeviceControlHandler(func(_ context.Context, _, path string, _ []byte) (DeviceControlResponse, error) {
		switch path {
		case "/large-json":
			return DeviceControlResponse{ContentType: "application/json", Body: largeJSON}, nil
		case "/image":
			return DeviceControlResponse{ContentType: "image/jpeg", Body: imageBody}, nil
		case "/small-json":
			return DeviceControlResponse{ContentType: "application/json", Body: smallJSON}, nil
		default:
			return DeviceControlResponse{}, fmt.Errorf("unexpected path %q", path)
		}
	})
	env.engine.SetDeviceControlArmed(true)

	var wantTx, wantRx int64
	checkNoGzip := func(desc, path, body, acceptEncoding string, wantBody []byte) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		if acceptEncoding != "" {
			req.Header.Set("Accept-Encoding", acceptEncoding)
		}
		rec := httptest.NewRecorder()
		env.engine.handleDeviceControlHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200 (body=%s)", desc, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Content-Encoding"); got != "" {
			t.Fatalf("%s: Content-Encoding = %q, want empty", desc, got)
		}
		if got := rec.Header().Get("Vary"); got != "" {
			t.Fatalf("%s: Vary = %q, want empty", desc, got)
		}
		if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(wantBody)) {
			t.Fatalf("%s: Content-Length = %q, want %d", desc, got, len(wantBody))
		}
		if got := rec.Body.Bytes(); !bytes.Equal(got, wantBody) {
			t.Fatalf("%s: body mismatch: got %d bytes, want %d", desc, len(got), len(wantBody))
		}
		wantTx += int64(len(wantBody))
		wantRx += int64(len(body))
		if ch := env.engine.GetStatus().Channels["device_control"]; ch.TxBytes != wantTx || ch.RxBytes != wantRx || ch.Active != 0 {
			t.Fatalf("%s: stats = %+v, want tx=%d rx=%d active=0", desc, ch, wantTx, wantRx)
		}
	}

	checkNoGzip("gzip;q=0", "/large-json", `{"q":0}`, "gzip;q=0", largeJSON)
	checkNoGzip("gzip; q=0.000", "/large-json", `{"q":1}`, "gzip; q=0.000", largeJSON)
	checkNoGzip("image/jpeg", "/image", `{"img":true}`, "gzip", imageBody)
	checkNoGzip("small json", "/small-json", `{"small":true}`, "gzip", smallJSON)
}

func TestDeviceControlHTTPContentLengthOnEveryResponse(t *testing.T) {
	env := newTestEnv(t, nil)
	handlerCalls := 0
	env.engine.SetDeviceControlHandler(func(_ context.Context, _, path string, _ []byte) (DeviceControlResponse, error) {
		handlerCalls++
		if path == "/error" {
			return DeviceControlResponse{}, errors.New("boom")
		}
		return DeviceControlResponse{ContentType: "application/json", Body: []byte(`{"ok":true}`)}, nil
	})

	do := func(path string, body []byte, acceptEncoding string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		if acceptEncoding != "" {
			req.Header.Set("Accept-Encoding", acceptEncoding)
		}
		rec := httptest.NewRecorder()
		env.engine.handleDeviceControlHTTP(rec, req)
		return rec
	}

	// Disarmed 403 must include Content-Length and leave stats untouched.
	rec := do("/mcp/tools", []byte(`{}`), "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disarmed status = %d, want 403", rec.Code)
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(deviceControlDisarmedBody)) {
		t.Fatalf("disarmed Content-Length = %q, want %d", got, len(deviceControlDisarmedBody))
	}
	if rec.Body.String() != deviceControlDisarmedBody {
		t.Fatalf("disarmed body = %q, want %q", rec.Body.String(), deviceControlDisarmedBody)
	}
	if handlerCalls != 0 {
		t.Fatalf("disarmed request invoked handler %d times, want 0", handlerCalls)
	}
	if ch := env.engine.GetStatus().Channels["device_control"]; ch.TxBytes != 0 || ch.RxBytes != 0 || ch.Active != 0 {
		t.Fatalf("disarmed request mutated device_control stats: %+v", ch)
	}

	env.engine.SetDeviceControlArmed(true)

	// 413 oversized body gets explicit Content-Length and preserves the
	// original no-byte-accounting semantics for rejected bodies.
	rec = do("/mcp/tools", bytes.Repeat([]byte("a"), deviceControlMaxBodyBytes+1), "gzip")
	const tooLargeBody = `{"code":"BODY_TOO_LARGE","error":"Request body exceeds 256 KiB limit"}`
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d, want 413", rec.Code)
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(tooLargeBody)) {
		t.Fatalf("oversized Content-Length = %q, want %d", got, len(tooLargeBody))
	}
	if rec.Body.String() != tooLargeBody {
		t.Fatalf("oversized body = %q, want %q", rec.Body.String(), tooLargeBody)
	}
	if ch := env.engine.GetStatus().Channels["device_control"]; ch.TxBytes != 0 || ch.RxBytes != 0 || ch.Active != 0 {
		t.Fatalf("oversized request mutated device_control stats: %+v", ch)
	}

	// 500 handler error gets explicit Content-Length and counts its wire/request bytes.
	errorReqBody := []byte(`{"x":1}`)
	rec = do("/error", errorReqBody, "gzip")
	const internalErrorBody = `{"code":"INTERNAL_ERROR","error":"boom"}`
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("handler error status = %d, want 500", rec.Code)
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(internalErrorBody)) {
		t.Fatalf("handler error Content-Length = %q, want %d", got, len(internalErrorBody))
	}
	if rec.Body.String() != internalErrorBody {
		t.Fatalf("handler error body = %q, want %q", rec.Body.String(), internalErrorBody)
	}
	if ch := env.engine.GetStatus().Channels["device_control"]; ch.TxBytes != int64(len(internalErrorBody)) || ch.RxBytes != int64(len(errorReqBody)) || ch.Active != 0 {
		t.Fatalf("handler error stats = %+v, want tx=%d rx=%d active=0", ch, len(internalErrorBody), len(errorReqBody))
	}

	// Uncompressed 200 gets explicit Content-Length and counts bytes.
	okReqBody := []byte(`{"ok":1}`)
	rec = do("/mcp/tools", okReqBody, "gzip")
	if rec.Code != http.StatusOK {
		t.Fatalf("small JSON status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(`{"ok":true}`)) {
		t.Fatalf("small JSON Content-Length = %q, want %d", got, len(`{"ok":true}`))
	}
	if rec.Body.String() != `{"ok":true}` {
		t.Fatalf("small JSON body = %q", rec.Body.String())
	}
	wantTx := int64(len(internalErrorBody) + len(`{"ok":true}`))
	wantRx := int64(len(errorReqBody) + len(okReqBody))
	if ch := env.engine.GetStatus().Channels["device_control"]; ch.TxBytes != wantTx || ch.RxBytes != wantRx || ch.Active != 0 {
		t.Fatalf("final device_control stats = %+v, want tx=%d rx=%d active=0", ch, wantTx, wantRx)
	}
}

func TestReverseSOCKS5IncrementalProgress(t *testing.T) {
	clk := newFakeClock()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve reverse socks port: %v", err)
	}
	socksPort := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	var (
		progressCalls atomic.Int32
		progressTx    atomic.Int64
		progressRx    atomic.Int64
		onBytesCalls  atomic.Int32
		onBytesTx     atomic.Int64
		onBytesRx     atomic.Int64
	)
	env := newTestEnv(t, func(env *testEnv) {
		env.cfg.ReverseSocksPort = socksPort
		env.opts.SocksOptions.LookupIP = func(_ context.Context, _, host string) ([]net.IP, error) {
			if host == "example.com" {
				return []net.IP{net.ParseIP("93.184.216.34")}, nil
			}
			return nil, fmt.Errorf("unexpected lookup %q", host)
		}
		env.opts.SocksOptions.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, env.echo.addr)
		}
		env.opts.SocksOptions.OnProgress = func(tx, rx int64) {
			progressCalls.Add(1)
			progressTx.Add(tx)
			progressRx.Add(rx)
		}
		env.opts.SocksOptions.OnBytes = func(tx, rx int64) {
			onBytesCalls.Add(1)
			onBytesTx.Add(tx)
			onBytesRx.Add(rx)
		}
	}, clk)
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow: %v", err)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	vmForwardAddr := waitForwardAddrForPort(t, env.sshSrv, socksPort)

	conn, err := net.DialTimeout("tcp", vmForwardAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial VM forward listener: %v", err)
	}
	if rep := socks5Connect(t, conn, 0x03, "example.com", 80); rep != 0x00 {
		_ = conn.Close()
		t.Fatalf("socks CONNECT rep = 0x%02x, want 0x00", rep)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		t.Fatalf("clear connection deadline: %v", err)
	}
	waitForCondition(t, 3*time.Second, "active reverse socks5 connection", func() bool {
		return env.engine.GetStatus().Channels["socks5"].Active == 1
	})
	env.engine.NotifyScreenState(false)
	clk.Advance(30 * time.Second)

	payload := []byte("incremental socks5 progress payload")
	if _, err := conn.Write(payload); err != nil {
		_ = conn.Close()
		t.Fatalf("socks write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		_ = conn.Close()
		t.Fatalf("socks read echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		_ = conn.Close()
		t.Fatalf("socks echo = %q, want %q", got, payload)
	}

	// The client connection is still open: incremental progress must already
	// account the relayed bytes and advance lastActivity without waiting for
	// OnBytes (which only fires once the relay finishes).
	want := int64(len(payload))
	waitForCondition(t, 3*time.Second, "incremental socks5 accounting while connection is open", func() bool {
		s := env.engine.GetStatus()
		ch := s.Channels["socks5"]
		return ch.Active == 1 && ch.TxBytes >= want && ch.RxBytes >= want &&
			progressTx.Load() == want && progressRx.Load() == want && onBytesCalls.Load() == 0
	})
	if st := env.engine.GetStatus(); st.LastActivityUnix != clk.Now().Unix() {
		_ = conn.Close()
		t.Fatalf("last_activity_unix = %d while transfer active, want %d", st.LastActivityUnix, clk.Now().Unix())
	}
	if progressCalls.Load() == 0 {
		_ = conn.Close()
		t.Fatal("OnProgress was never called")
	}

	_ = conn.Close()
	waitForCondition(t, 3*time.Second, "socks5 completion accounting without double counting", func() bool {
		s := env.engine.GetStatus()
		ch := s.Channels["socks5"]
		return ch.Active == 0 && ch.TxBytes == want && ch.RxBytes == want && onBytesCalls.Load() == 1
	})
	if onBytesTx.Load() != want || onBytesRx.Load() != want {
		t.Fatalf("OnBytes totals = (%d, %d), want (%d, %d)", onBytesTx.Load(), onBytesRx.Load(), want, want)
	}
}

// ---------------------------------------------------------------------------
// Sustained tunnel (reconnect grace), fast-path resume, parallel R2 and hold
// ---------------------------------------------------------------------------

func TestNewEngineReconnectOptionDefaults(t *testing.T) {
	t.Run("zero_values_use_production_defaults", func(t *testing.T) {
		env := newTestEnv(t, nil)
		wantBackoff := []time.Duration{
			1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second,
		}
		gotBackoff := env.engine.opts.ReconnectBackoff
		if len(gotBackoff) != len(wantBackoff) {
			t.Fatalf("ReconnectBackoff = %v, want %v", gotBackoff, wantBackoff)
		}
		for i := range wantBackoff {
			if gotBackoff[i] != wantBackoff[i] {
				t.Fatalf("ReconnectBackoff[%d] = %v, want %v (full: %v)", i, gotBackoff[i], wantBackoff[i], gotBackoff)
			}
		}
		if env.engine.opts.OfflineProbeInterval != 15*time.Second {
			t.Fatalf("OfflineProbeInterval = %v, want 15s", env.engine.opts.OfflineProbeInterval)
		}
		if env.engine.opts.WarmCacheTTL != 15*time.Minute {
			t.Fatalf("WarmCacheTTL = %v, want 15m", env.engine.opts.WarmCacheTTL)
		}
		if env.engine.opts.LocalHoldTimeout != 25*time.Second {
			t.Fatalf("LocalHoldTimeout = %v, want 25s", env.engine.opts.LocalHoldTimeout)
		}
	})

	t.Run("explicit_values_preserved_and_slice_copied", func(t *testing.T) {
		var input []time.Duration
		env := newTestEnv(t, func(env *testEnv) {
			input = []time.Duration{7 * time.Millisecond, 9 * time.Millisecond}
			env.opts.ReconnectBackoff = input
			env.opts.OfflineProbeInterval = 123 * time.Millisecond
			env.opts.WarmCacheTTL = 7 * time.Minute
			env.opts.LocalHoldTimeout = 1500 * time.Millisecond
		})
		input[0] = time.Hour
		got := env.engine.opts.ReconnectBackoff
		if len(got) != 2 || got[0] != 7*time.Millisecond || got[1] != 9*time.Millisecond {
			t.Fatalf("ReconnectBackoff = %v, want [7ms 9ms]", got)
		}
		if env.engine.opts.OfflineProbeInterval != 123*time.Millisecond ||
			env.engine.opts.WarmCacheTTL != 7*time.Minute ||
			env.engine.opts.LocalHoldTimeout != 1500*time.Millisecond {
			t.Fatalf("custom reconnect options not preserved: %+v", env.engine.opts)
		}
	})
}

func TestReconnectGraceDefaultsAndRuntimeUpdates(t *testing.T) {
	t.Run("default_120_and_explicit_zero", func(t *testing.T) {
		env := newTestEnv(t, nil)
		st := env.engine.GetStatus()
		if st.ReconnectGraceSeconds != 120 || st.ReconnectRemainingSeconds != 0 {
			t.Fatalf("default status reconnect fields = grace:%d remaining:%d, want 120/0",
				st.ReconnectGraceSeconds, st.ReconnectRemainingSeconds)
		}
		if env.engine.reconnectGraceSeconds != 120 {
			t.Fatalf("engine.reconnectGraceSeconds = %d, want 120", env.engine.reconnectGraceSeconds)
		}

		envZero := newTestEnv(t, func(env *testEnv) {
			zero := 0
			env.cfg.ReconnectGraceSeconds = &zero
		})
		stz := envZero.engine.GetStatus()
		if stz.ReconnectGraceSeconds != 0 || stz.ReconnectRemainingSeconds != 0 {
			t.Fatalf("explicit zero status reconnect fields = grace:%d remaining:%d, want 0/0",
				stz.ReconnectGraceSeconds, stz.ReconnectRemainingSeconds)
		}
	})

	t.Run("standby_updates_clamp_and_emit", func(t *testing.T) {
		env := newTestEnv(t, nil)
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		before := len(env.statusSnapshot())
		env.engine.UpdateReconnectGraceSeconds(300)
		st := env.engine.GetStatus()
		if st.ReconnectGraceSeconds != 300 || st.ReconnectRemainingSeconds != 0 {
			t.Fatalf("after Update(300) = grace:%d remaining:%d", st.ReconnectGraceSeconds, st.ReconnectRemainingSeconds)
		}
		if len(env.statusSnapshot()) <= before {
			t.Fatal("UpdateReconnectGraceSeconds(300) did not emit status")
		}
		afterUpdate := len(env.statusSnapshot())
		env.engine.UpdateReconnectGraceSeconds(-5)
		st = env.engine.GetStatus()
		if st.ReconnectGraceSeconds != 0 || st.ReconnectRemainingSeconds != 0 {
			t.Fatalf("after Update(-5) = grace:%d remaining:%d", st.ReconnectGraceSeconds, st.ReconnectRemainingSeconds)
		}
		if len(env.statusSnapshot()) <= afterUpdate {
			t.Fatal("UpdateReconnectGraceSeconds(-5) did not emit status")
		}
	})

	t.Run("clamps_deadline_and_disables_mid_reconnect", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
			env.opts.OfflineProbeInterval = 5 * time.Second
		}, clk)
		startConnected(t, env)
		env.engine.NotifyNetworkLost()
		st := waitForState(t, env.engine, StateReconnecting, time.Second)
		if st.Detail != "Sem rede — aguardando retorno..." {
			t.Fatalf("detail = %q", st.Detail)
		}
		if st.ReconnectRemainingSeconds != 120 {
			t.Fatalf("remaining = %d, want 120", st.ReconnectRemainingSeconds)
		}

		clk.Advance(30 * time.Second)
		st = env.engine.GetStatus()
		if st.ReconnectRemainingSeconds != 90 {
			t.Fatalf("remaining after 30s = %d, want 90", st.ReconnectRemainingSeconds)
		}
		env.engine.UpdateReconnectGraceSeconds(30)
		st = env.engine.GetStatus()
		if st.ReconnectGraceSeconds != 30 || st.ReconnectRemainingSeconds != 30 {
			t.Fatalf("after Update(30) = grace:%d remaining:%d, want 30/30",
				st.ReconnectGraceSeconds, st.ReconnectRemainingSeconds)
		}
		// A larger grace value must not extend an earlier deadline.
		env.engine.UpdateReconnectGraceSeconds(600)
		st = env.engine.GetStatus()
		if st.ReconnectGraceSeconds != 600 || st.ReconnectRemainingSeconds != 30 {
			t.Fatalf("after Update(600) = grace:%d remaining:%d, want 600/30",
				st.ReconnectGraceSeconds, st.ReconnectRemainingSeconds)
		}

		before := len(env.statusSnapshot())
		dialBefore, _, _, _ := env.counts()
		env.engine.UpdateReconnectGraceSeconds(0)
		st = waitForState(t, env.engine, StateStandby, time.Second)
		if st.Detail != "Em espera" || st.ReconnectGraceSeconds != 0 || st.ReconnectRemainingSeconds != 0 {
			t.Fatalf("disabled mid-reconnect status = %+v", st)
		}
		if len(env.statusSnapshot()) <= before {
			t.Fatal("UpdateReconnectGraceSeconds(0) did not emit status")
		}
		time.Sleep(50 * time.Millisecond)
		if dialAfter, _, _, _ := env.counts(); dialAfter != dialBefore {
			t.Fatalf("dial calls after disabling grace = %d, want %d", dialAfter, dialBefore)
		}
		if final := env.engine.GetStatus(); final.State != StateStandby || final.Detail != "Em espera" {
			t.Fatalf("state drifted after disable: %+v", final)
		}
		env.engine.mu.Lock()
		cancel := env.engine.reconnectCancel
		deadline := env.engine.reconnectDeadline
		env.engine.mu.Unlock()
		if cancel != nil || !deadline.IsZero() {
			t.Fatalf("reconnect loop not cleared: cancel=%v deadline=%v", cancel != nil, deadline)
		}
	})
}

func TestSustainedAutoReconnectOnSSHDrop(t *testing.T) {
	clk := newFakeClock()
	env := newTestEnv(t, func(env *testEnv) {
		env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
	}, clk)
	startConnected(t, env)
	entries := len(env.statusSnapshot())
	_, refresh, list, cleanup := env.counts()

	env.sshSrv.DropConnections()
	waitForCondition(t, 3*time.Second, "sustained fast-path reconnect after ssh drop", func() bool {
		d, _, _, _ := env.counts()
		return d == 2 && env.engine.GetStatus().State == StateConnected &&
			statusSnapshotContains(env.statusSnapshot()[entries:], func(st Status) bool {
				return st.State == StateReconnecting &&
					st.ReconnectGraceSeconds == 120 &&
					st.ReconnectRemainingSeconds > 0 &&
					st.Detail != ""
			})
	})

	dial, refresh2, list2, cleanup2 := env.counts()
	if dial != 2 || refresh2 != refresh || list2 != list || cleanup2 != cleanup {
		t.Fatalf("counts after drop = dial:%d refresh:%d list:%d cleanup:%d, want dial:2 refresh:%d list:%d cleanup:%d",
			dial, refresh2, list2, cleanup2, refresh, list, cleanup)
	}
	sc, cc, lc := env.cp.counts()
	if sc != 1 || cc != 1 || lc != 1 {
		t.Fatalf("R2 calls after fast-path drop reconnect = session:%d control:%d lease:%d, want 1/1/1", sc, cc, lc)
	}
	payload := []byte("through-sustained-reconnect")
	if got := echoThrough(t, localAddr(env.engine.GetStatus().Channels["t3"].Port), payload); !bytes.Equal(got, payload) {
		t.Fatalf("echo after sustained reconnect mismatch: %q", got)
	}
}

func TestActiveReconnectOfflineWaitAndImmediateWake(t *testing.T) {
	t.Run("offline_no_polling_then_interactive_wake", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{10 * time.Millisecond}
			env.opts.OfflineProbeInterval = 5 * time.Second
		}, clk)
		startConnected(t, env)
		entries := len(env.statusSnapshot())

		env.engine.NotifyNetworkLost()
		st := waitForState(t, env.engine, StateReconnecting, time.Second)
		if st.Detail != "Sem rede — aguardando retorno..." {
			t.Fatalf("detail after network lost = %q", st.Detail)
		}
		if st.ReconnectRemainingSeconds != 120 {
			t.Fatalf("remaining after network lost = %d, want 120", st.ReconnectRemainingSeconds)
		}

		// Must not busy-poll with the 10ms reconnect backoff while offline.
		time.Sleep(150 * time.Millisecond)
		dial, refresh, list, cleanup := env.counts()
		if dial != 1 || refresh != 1 || list != 1 || cleanup != 0 {
			t.Fatalf("offline wait caused activity: dial=%d refresh=%d list=%d cleanup=%d", dial, refresh, list, cleanup)
		}
		if sc, cc, lc := env.cp.counts(); sc != 1 || cc != 1 || lc != 1 {
			t.Fatalf("offline wait hit R2: session=%d control=%d lease=%d", sc, cc, lc)
		}
		if cur := env.engine.GetStatus(); cur.State != StateReconnecting || cur.Detail != "Sem rede — aguardando retorno..." {
			t.Fatalf("offline status drifted: %+v", cur)
		}

		env.engine.NotifyNetworkChanged()
		waitForCondition(t, 2*time.Second, "immediate wake reconnect", func() bool {
			d, _, _, _ := env.counts()
			return d == 2 && env.engine.GetStatus().State == StateConnected
		})
		if !statusSnapshotContains(env.statusSnapshot()[entries:], func(st Status) bool {
			return st.State == StateReconnecting && st.Detail == "Rede disponível — reconectando..."
		}) {
			t.Fatalf("missing 'Rede disponível — reconectando...' status: %+v", env.statusSnapshot()[entries:])
		}
		dial, refresh, list, cleanup = env.counts()
		if dial != 2 || refresh != 1 || list != 1 || cleanup != 0 {
			t.Fatalf("post-wake counts = dial:%d refresh:%d list:%d cleanup:%d, want 2/1/1/0",
				dial, refresh, list, cleanup)
		}
		if sc, cc, lc := env.cp.counts(); sc != 1 || cc != 1 || lc != 1 {
			t.Fatalf("post-wake R2 calls = %d/%d/%d, want 1/1/1", sc, cc, lc)
		}
		payload := []byte("recovered-after-offline-wait")
		if got := echoThrough(t, localAddr(env.engine.GetStatus().Channels["t3"].Port), payload); !bytes.Equal(got, payload) {
			t.Fatalf("echo after wake mismatch: %q", got)
		}
	})

	t.Run("network_lost_while_reconnecting_cancels_dial_and_keeps_deadline", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
			env.opts.OfflineProbeInterval = 5 * time.Second
		}, clk)
		startConnected(t, env)
		env.setDialDelay(5 * time.Second)
		env.engine.NotifyNetworkChanged()
		waitForCondition(t, 2*time.Second, "reconnect dial in flight", func() bool {
			d, _, _, _ := env.counts()
			return d == 2 && env.engine.GetStatus().State == StateReconnecting
		})
		clk.Advance(30 * time.Second)
		before := env.engine.GetStatus()
		if before.ReconnectRemainingSeconds != 90 {
			t.Fatalf("remaining before network lost = %d, want 90", before.ReconnectRemainingSeconds)
		}
		env.engine.NotifyNetworkLost()
		waitForCondition(t, 2*time.Second, "detail sem rede after network lost during dial", func() bool {
			st := env.engine.GetStatus()
			return st.State == StateReconnecting && st.Detail == "Sem rede — aguardando retorno..."
		})
		after := env.engine.GetStatus()
		if after.ReconnectRemainingSeconds != 90 {
			t.Fatalf("remaining after network lost = %d, want existing deadline (90)", after.ReconnectRemainingSeconds)
		}
		time.Sleep(80 * time.Millisecond)
		if dial, _, _, _ := env.counts(); dial != 2 {
			t.Fatalf("dial calls after offline switch = %d, want 2 (stuck dial canceled, no new dial)", dial)
		}
		if cur := env.engine.GetStatus(); cur.State != StateReconnecting || cur.ReconnectRemainingSeconds != 90 {
			t.Fatalf("status after offline switch = %+v", cur)
		}
	})

	t.Run("network_lost_while_connecting_recovers_on_network_changed", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{10 * time.Millisecond}
			env.opts.OfflineProbeInterval = 5 * time.Second
		}, clk)
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		env.setDialDelay(5 * time.Second)
		wakeDone := make(chan error, 1)
		go func() { wakeDone <- env.engine.WakeNow() }()
		waitForCondition(t, 2*time.Second, "initial connecting dial in flight", func() bool {
			d, _, _, _ := env.counts()
			return d == 1 && env.engine.GetStatus().State == StateConnecting
		})
		env.engine.NotifyNetworkLost()
		st := waitForState(t, env.engine, StateReconnecting, time.Second)
		if st.Detail != "Sem rede — aguardando retorno..." {
			t.Fatalf("detail = %q", st.Detail)
		}
		select {
		case <-wakeDone:
		case <-time.After(2 * time.Second):
			t.Fatal("WakeNow did not return after network lost during CONNECTING")
		}
		time.Sleep(50 * time.Millisecond)
		if dial, _, _, _ := env.counts(); dial != 1 {
			t.Fatalf("dial calls while offline after connecting loss = %d, want 1", dial)
		}
		env.setDialDelay(0)
		env.engine.NotifyNetworkChanged()
		waitForCondition(t, 3*time.Second, "connected after network returns", func() bool {
			d, _, _, _ := env.counts()
			return d == 2 && env.engine.GetStatus().State == StateConnected
		})
		payload := []byte("connected-after-connecting-network-loss")
		if got := echoThrough(t, localAddr(env.engine.GetStatus().Channels["t3"].Port), payload); !bytes.Equal(got, payload) {
			t.Fatalf("echo mismatch: %q", got)
		}
	})

	t.Run("grace_disabled_network_lost_transitions_to_error", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			zero := 0
			env.cfg.ReconnectGraceSeconds = &zero
			env.opts.ReconnectBackoff = []time.Duration{10 * time.Millisecond}
		}, clk)
		startConnected(t, env)
		env.engine.NotifyNetworkLost()
		st := waitForState(t, env.engine, StateError, time.Second)
		if st.Detail == "" || st.LastError == "" {
			t.Fatalf("grace-disabled network loss should populate detail/last_error: %+v", st)
		}
		time.Sleep(50 * time.Millisecond)
		if dial, _, _, _ := env.counts(); dial != 1 {
			t.Fatalf("dial calls after grace-disabled network loss = %d, want 1", dial)
		}
		if cur := env.engine.GetStatus(); cur.State != StateError || cur.ReconnectRemainingSeconds != 0 {
			t.Fatalf("status after grace-disabled loss = %+v", cur)
		}
	})
}

func TestReconnectBackoffTransientRecovery(t *testing.T) {
	t.Run("retries_with_capped_backoff_then_recovers", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{50 * time.Millisecond, 100 * time.Millisecond}
		}, clk)
		startConnected(t, env)
		// Clear the warm cache so every reconnect attempt performs a single
		// Cold-Path dial, making attempt timing deterministic.
		env.engine.clearWarmCache()
		env.setDialFail(func(attempt int) error {
			if attempt == 2 || attempt == 3 {
				return errors.New("transient dial failure")
			}
			return nil
		})
		env.sshSrv.DropConnections()
		waitForCondition(t, 4*time.Second, "eventual recovery after backoff retries", func() bool {
			d, _, _, _ := env.counts()
			return d == 4 && env.engine.GetStatus().State == StateConnected
		})
		times := env.dialTimesSnapshot()
		if len(times) != 4 {
			t.Fatalf("dial attempts recorded = %d, want 4", len(times))
		}
		gap1 := times[2].Sub(times[1])
		gap2 := times[3].Sub(times[2])
		if gap1 < 35*time.Millisecond {
			t.Fatalf("first retry gap = %v, want >= ~50ms", gap1)
		}
		if gap2 < 80*time.Millisecond {
			t.Fatalf("second retry gap = %v, want >= ~100ms", gap2)
		}
		if st := env.engine.GetStatus(); st.State != StateConnected || st.ReconnectRemainingSeconds != 0 {
			t.Fatalf("final status = %+v", st)
		}
		payload := []byte("recovered-from-transient")
		if got := echoThrough(t, localAddr(env.engine.GetStatus().Channels["t3"].Port), payload); !bytes.Equal(got, payload) {
			t.Fatalf("echo after transient recovery mismatch: %q", got)
		}
	})

	t.Run("network_changed_wakes_backoff_and_resets", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{5 * time.Second}
			env.opts.OfflineProbeInterval = 5 * time.Second
		}, clk)
		startConnected(t, env)
		env.engine.clearWarmCache()
		env.setDialFail(func(attempt int) error {
			if attempt == 2 {
				return errors.New("transient dial failure")
			}
			return nil
		})
		env.sshSrv.DropConnections()
		waitForCondition(t, 2*time.Second, "first retry failed and entered backoff", func() bool {
			d, _, _, _ := env.counts()
			return d == 2 && env.engine.GetStatus().State == StateReconnecting
		})
		start := time.Now()
		env.engine.NotifyNetworkChanged()
		waitForCondition(t, 2*time.Second, "wake from backoff immediate reconnect", func() bool {
			d, _, _, _ := env.counts()
			return d == 3 && env.engine.GetStatus().State == StateConnected
		})
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("network change wake took %v, want immediate (< 5s backoff)", elapsed)
		}
	})
}

func TestReconnectTerminalConditions(t *testing.T) {
	t.Run("vm_stopped", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
		}, clk)
		startConnected(t, env)
		env.cp.setControl(&r2crypt.ControlState{Status: "stopped", TS: clk.Now().Unix()})
		env.setDialFail(func(attempt int) error {
			if attempt >= 2 {
				return errors.New("warm path dial failure")
			}
			return nil
		})
		entries := len(env.statusSnapshot())
		env.sshSrv.DropConnections()
		st := waitForState(t, env.engine, StateVMStopped, 2*time.Second)
		if st.Detail != "VM parada intencionalmente (control.json)" || st.LastError != "" {
			t.Fatalf("VM_STOPPED status = %+v", st)
		}
		if st.ConnectedSinceUnix != 0 || st.ReconnectRemainingSeconds != 0 {
			t.Fatalf("VM_STOPPED stale fields: %+v", st)
		}
		if !statusSnapshotContains(env.statusSnapshot()[entries:], func(s Status) bool {
			return s.State == StateReconnecting
		}) {
			t.Fatalf("missing RECONNECTING status before VM_STOPPED: %+v", env.statusSnapshot()[entries:])
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on VM_STOPPED")
		}
		dial, _, _, _ := env.counts()
		if dial != 2 {
			t.Fatalf("dial calls = %d, want 2 (initial + failed fast-path attempt)", dial)
		}
		time.Sleep(80 * time.Millisecond)
		if dial2, _, _, _ := env.counts(); dial2 != dial {
			t.Fatalf("VM_STOPPED retried dial: %d -> %d", dial, dial2)
		}
		if cur := env.engine.GetStatus(); cur.State != StateVMStopped {
			t.Fatalf("state drifted after VM_STOPPED: %+v", cur)
		}
	})

	t.Run("vm_stopped_assignments_empty", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
		}, clk)
		startConnected(t, env)
		env.cp.setControl(&r2crypt.ControlState{Status: "running", TS: clk.Now().Unix()})
		env.setAssignments([]colab.Assignment{}, nil)
		env.setDialFail(func(attempt int) error {
			if attempt >= 2 {
				return errors.New("warm path dial failure")
			}
			return nil
		})
		entries := len(env.statusSnapshot())
		env.sshSrv.DropConnections()
		st := waitForState(t, env.engine, StateVMStopped, 2*time.Second)
		if st.Detail != "Nenhuma VM Colab ativa no momento" || st.LastError != "" {
			t.Fatalf("VM_STOPPED status = %+v", st)
		}
		if st.ConnectedSinceUnix != 0 || st.ReconnectRemainingSeconds != 0 {
			t.Fatalf("VM_STOPPED stale fields: %+v", st)
		}
		statuses := env.statusSnapshot()[entries:]
		if !statusSnapshotContains(statuses, func(s Status) bool {
			return s.State == StateReconnecting
		}) {
			t.Fatalf("missing RECONNECTING status before VM_STOPPED: %+v", statuses)
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on VM_STOPPED (empty assignments)")
		}
		dial, _, _, _ := env.counts()
		if dial != 2 {
			t.Fatalf("dial calls = %d, want 2 (initial + failed fast-path attempt)", dial)
		}
		time.Sleep(80 * time.Millisecond)
		if dial2, _, _, _ := env.counts(); dial2 != dial {
			t.Fatalf("VM_STOPPED retried dial: %d -> %d", dial, dial2)
		}
		if cur := env.engine.GetStatus(); cur.State != StateVMStopped || cur.Detail != st.Detail || cur.LastError != "" {
			t.Fatalf("state drifted after VM_STOPPED (empty assignments): %+v", cur)
		}
	})

	t.Run("vm_stopped_preferred_endpoint_missing", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
		}, clk)
		startConnected(t, env)
		env.cp.setControl(&r2crypt.ControlState{Status: "running", TS: clk.Now().Unix()})
		env.setAssignments([]colab.Assignment{{
			Endpoint:    "cpu-endpoint-other",
			Accelerator: "NONE",
			Variant:     0,
		}}, nil)
		// Fail only the warm-path reconnect dial: if the engine wrongly fell
		// back to the other CPU assignment, the next dial would succeed.
		env.setDialFail(func(attempt int) error {
			if attempt == 2 {
				return errors.New("warm path dial failure")
			}
			return nil
		})
		entries := len(env.statusSnapshot())
		env.sshSrv.DropConnections()
		st := waitForState(t, env.engine, StateVMStopped, 2*time.Second)
		wantDetail := fmt.Sprintf("Sessão %s não encontrada no Colab (VM parada)", env.cfg.SessionName)
		if st.Detail != wantDetail || st.LastError != "" {
			t.Fatalf("VM_STOPPED status = %+v, want detail %q and empty last_error", st, wantDetail)
		}
		if st.ConnectedSinceUnix != 0 || st.ReconnectRemainingSeconds != 0 {
			t.Fatalf("VM_STOPPED stale fields: %+v", st)
		}
		statuses := env.statusSnapshot()[entries:]
		if !statusSnapshotContains(statuses, func(s Status) bool {
			return s.State == StateReconnecting
		}) {
			t.Fatalf("missing RECONNECTING status before VM_STOPPED: %+v", statuses)
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on VM_STOPPED (missing preferred endpoint)")
		}
		dial, _, _, _ := env.counts()
		if dial != 2 {
			t.Fatalf("dial calls = %d, want 2 (initial + failed fast-path attempt; no fallback to other CPU)", dial)
		}
		time.Sleep(80 * time.Millisecond)
		if dial2, _, _, _ := env.counts(); dial2 != dial {
			t.Fatalf("VM_STOPPED retried dial: %d -> %d", dial, dial2)
		}
		if cur := env.engine.GetStatus(); cur.State != StateVMStopped || cur.Detail != wantDetail || cur.LastError != "" {
			t.Fatalf("state drifted after VM_STOPPED (missing preferred endpoint): %+v", cur)
		}
	})

	t.Run("vm_recycling", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
		}, clk)
		startConnected(t, env)
		env.cp.setLease(&r2crypt.LeaseState{
			Owner:     "github-actions",
			RunID:     "run-42",
			Op:        "recycle",
			ExpiresTS: float64(clk.Now().Unix() + 600),
		})
		env.setDialFail(func(attempt int) error {
			if attempt >= 2 {
				return errors.New("warm path dial failure")
			}
			return nil
		})
		env.sshSrv.DropConnections()
		st := waitForState(t, env.engine, StateVMRecycling, 2*time.Second)
		if st.Detail != "VM em reciclagem por github-actions" || st.LastError != "" {
			t.Fatalf("VM_RECYCLING status = %+v", st)
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on VM_RECYCLING")
		}
		dial, _, _, _ := env.counts()
		if dial != 2 {
			t.Fatalf("dial calls = %d, want 2", dial)
		}
		time.Sleep(80 * time.Millisecond)
		if dial2, _, _, _ := env.counts(); dial2 != dial {
			t.Fatalf("VM_RECYCLING retried dial: %d -> %d", dial, dial2)
		}
		if cur := env.engine.GetStatus(); cur.State != StateVMRecycling {
			t.Fatalf("state drifted after VM_RECYCLING: %+v", cur)
		}
	})

	t.Run("cpu_only_policy_error", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
		}, clk)
		startConnected(t, env)
		env.setAssignments([]colab.Assignment{{
			Endpoint:    "cpu-endpoint-1",
			Accelerator: "T4",
			Variant:     1,
		}}, nil)
		env.setDialFail(func(attempt int) error {
			if attempt >= 2 {
				return errors.New("warm path dial failure")
			}
			return nil
		})
		env.sshSrv.DropConnections()
		st := waitForState(t, env.engine, StateError, 2*time.Second)
		if st.Detail != "Falha ao conectar" {
			t.Fatalf("detail = %q, want Falha ao conectar", st.Detail)
		}
		if !strings.Contains(strings.ToLower(st.LastError), "cpu-only") {
			t.Fatalf("last_error = %q, want CPU-only policy error", st.LastError)
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on policy terminal error")
		}
		dial, _, _, _ := env.counts()
		if dial != 2 {
			t.Fatalf("dial calls = %d, want 2", dial)
		}
		time.Sleep(80 * time.Millisecond)
		if dial2, _, _, _ := env.counts(); dial2 != dial {
			t.Fatalf("policy terminal error retried dial: %d -> %d", dial, dial2)
		}
		if cur := env.engine.GetStatus(); cur.State != StateError {
			t.Fatalf("state drifted after policy error: %+v", cur)
		}
	})

	t.Run("host_key_mismatch_without_recycle", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
		}, clk)
		startConnected(t, env)
		env.sshSrv.RotateHostKey(t)
		env.sshSrv.DropConnections()
		st := waitForState(t, env.engine, StateError, 3*time.Second)
		lowerErr := strings.ToLower(st.LastError)
		if !strings.Contains(lowerErr, "host key") && !strings.Contains(lowerErr, "mismatch") {
			t.Fatalf("last_error = %q, want host key mismatch", st.LastError)
		}
		if st.ReconnectRemainingSeconds != 0 || st.ConnectedSinceUnix != 0 {
			t.Fatalf("terminal host key status fields = %+v", st)
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on host key mismatch")
		}
		dial, refresh, list, cleanup := env.counts()
		if dial != 3 {
			t.Fatalf("dial calls = %d, want 3 (initial + fast-path mismatch + cold-path mismatch)", dial)
		}
		if refresh != 2 || list != 2 || cleanup != 0 {
			t.Fatalf("refresh/list/cleanup = %d/%d/%d, want 2/2/0", refresh, list, cleanup)
		}
		time.Sleep(100 * time.Millisecond)
		if dial2, _, _, _ := env.counts(); dial2 != dial {
			t.Fatalf("host key mismatch retried dial: %d -> %d", dial, dial2)
		}
		if cur := env.engine.GetStatus(); cur.State != StateError {
			t.Fatalf("state drifted after host key mismatch: %+v", cur)
		}
	})

	t.Run("oauth_auth_error_invalid_grant", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
		}, clk)
		startConnected(t, env)
		env.setRefreshErr(&colab.ColabError{
			Kind:       colab.ErrKindAuth,
			StatusCode: http.StatusUnauthorized,
			Message:    "invalid_grant: refresh token revoked",
		})
		env.engine.tokenMu.Lock()
		env.engine.cachedToken = "stale-access-token"
		env.engine.cachedExpiry = clk.Now().Add(time.Hour)
		env.engine.tokenMu.Unlock()
		env.setDialFail(func(attempt int) error {
			if attempt >= 2 {
				return errors.New("warm path dial failure")
			}
			return nil
		})
		env.sshSrv.DropConnections()
		st := waitForState(t, env.engine, StateError, 2*time.Second)
		if !strings.Contains(st.LastError, "invalid_grant") || !strings.Contains(st.LastError, "OAuth") {
			t.Fatalf("last_error = %q, want OAuth invalid_grant", st.LastError)
		}
		if st.ReconnectRemainingSeconds != 0 || st.ConnectedSinceUnix != 0 {
			t.Fatalf("auth terminal status fields = %+v", st)
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on auth terminal error")
		}
		env.engine.tokenMu.Lock()
		cached := env.engine.cachedToken
		env.engine.tokenMu.Unlock()
		if cached != "" {
			t.Fatalf("cached OAuth token = %q, want cleared", cached)
		}
		dial, _, _, _ := env.counts()
		if dial != 2 {
			t.Fatalf("dial calls = %d, want 2", dial)
		}
		time.Sleep(100 * time.Millisecond)
		if dial2, _, _, _ := env.counts(); dial2 != dial {
			t.Fatalf("auth terminal error retried dial: %d -> %d", dial, dial2)
		}
		if cur := env.engine.GetStatus(); cur.State != StateError {
			t.Fatalf("state drifted after auth error: %+v", cur)
		}
	})

	t.Run("assignments_auth_error_403", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
		}, clk)
		startConnected(t, env)
		env.setAssignments(nil, &colab.ColabError{
			Kind:       colab.ErrKindAuth,
			StatusCode: http.StatusForbidden,
			Message:    "request forbidden (HTTP 403)",
		})
		env.engine.tokenMu.Lock()
		env.engine.cachedToken = "stale-access-token"
		env.engine.cachedExpiry = clk.Now().Add(time.Hour)
		env.engine.tokenMu.Unlock()
		env.setDialFail(func(attempt int) error {
			if attempt >= 2 {
				return errors.New("warm path dial failure")
			}
			return nil
		})
		env.sshSrv.DropConnections()
		st := waitForState(t, env.engine, StateError, 2*time.Second)
		if !strings.Contains(st.LastError, "listar assignments") || !strings.Contains(st.LastError, "403") {
			t.Fatalf("last_error = %q, want assignments 403 auth failure", st.LastError)
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on assignments auth error")
		}
		env.engine.tokenMu.Lock()
		cached := env.engine.cachedToken
		env.engine.tokenMu.Unlock()
		if cached != "" {
			t.Fatalf("cached OAuth token = %q, want cleared", cached)
		}
		dial, _, _, _ := env.counts()
		if dial != 2 {
			t.Fatalf("dial calls = %d, want 2", dial)
		}
		time.Sleep(100 * time.Millisecond)
		if dial2, _, _, _ := env.counts(); dial2 != dial {
			t.Fatalf("assignments auth error retried dial: %d -> %d", dial, dial2)
		}
		if cur := env.engine.GetStatus(); cur.State != StateError {
			t.Fatalf("state drifted after assignments auth error: %+v", cur)
		}
	})
}

func TestReconnectCancelledBySleepNowAndStop(t *testing.T) {
	t.Run("sleep_now_cancels_reconnect", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
		}, clk)
		startConnected(t, env)
		env.setDialDelay(5 * time.Second)
		env.sshSrv.DropConnections()
		waitForCondition(t, 2*time.Second, "reconnect dial in flight", func() bool {
			d, _, _, _ := env.counts()
			return d == 2 && env.engine.GetStatus().State == StateReconnecting
		})
		time.Sleep(40 * time.Millisecond)
		start := time.Now()
		if err := env.engine.SleepNow(); err != nil {
			t.Fatalf("SleepNow: %v", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("SleepNow during reconnect took %v, want immediate", elapsed)
		}
		st := waitForState(t, env.engine, StateStandby, time.Second)
		if st.Detail != "Em espera" || st.ReconnectRemainingSeconds != 0 || st.ConnectedSinceUnix != 0 {
			t.Fatalf("status after SleepNow = %+v", st)
		}
		time.Sleep(80 * time.Millisecond)
		if dial, _, _, _ := env.counts(); dial != 2 {
			t.Fatalf("dial calls after SleepNow = %d, want 2", dial)
		}
		env.engine.mu.Lock()
		cancel := env.engine.reconnectCancel
		deadline := env.engine.reconnectDeadline
		env.engine.mu.Unlock()
		if cancel != nil || !deadline.IsZero() {
			t.Fatalf("reconnect loop not cleared by SleepNow: cancel=%v deadline=%v", cancel != nil, deadline)
		}
	})

	t.Run("stop_cancels_reconnect", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
		}, clk)
		startConnected(t, env)
		env.setDialDelay(5 * time.Second)
		env.sshSrv.DropConnections()
		waitForCondition(t, 2*time.Second, "reconnect dial in flight before Stop", func() bool {
			d, _, _, _ := env.counts()
			return d == 2 && env.engine.GetStatus().State == StateReconnecting
		})
		time.Sleep(40 * time.Millisecond)
		done := make(chan error, 1)
		start := time.Now()
		go func() { done <- env.engine.Stop() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Stop: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Stop hung during reconnect")
		}
		if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
			t.Fatalf("Stop during reconnect took %v, want immediate", elapsed)
		}
		st := env.engine.GetStatus()
		if st.State != StateStopped || st.ReconnectRemainingSeconds != 0 || st.ConnectedSinceUnix != 0 {
			t.Fatalf("status after Stop = %+v", st)
		}
		if dial, _, _, _ := env.counts(); dial != 2 {
			t.Fatalf("dial calls after Stop = %d, want 2", dial)
		}
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on Stop")
		}
	})
}

func TestGraceExpiryTransitionsToStandbyAndSocketActivation(t *testing.T) {
	clk := newFakeClock()
	env := newTestEnv(t, func(env *testEnv) {
		env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
		env.opts.OfflineProbeInterval = 150 * time.Millisecond
	}, clk)
	startConnected(t, env)
	// Prevent an offline probe that races before the fake-clock advance from
	// re-establishing SSH; it will fail transiently and stay RECONNECTING.
	env.setDialFail(func(attempt int) error {
		if attempt >= 2 {
			return errors.New("offline probe failure")
		}
		return nil
	})
	env.engine.NotifyNetworkLost()
	st := waitForState(t, env.engine, StateReconnecting, time.Second)
	if st.Detail != "Sem rede — aguardando retorno..." {
		t.Fatalf("detail = %q", st.Detail)
	}
	if st.ReconnectRemainingSeconds != 120 || st.LastSleepUnix != 0 {
		t.Fatalf("pre-expiry status = %+v", st)
	}

	clk.Advance(120 * time.Second)
	st = waitForState(t, env.engine, StateStandby, 2*time.Second)
	if st.Detail != "Em espera (sem rede após 2 min)" {
		t.Fatalf("expiry detail = %q, want Em espera (sem rede após 2 min)", st.Detail)
	}
	if st.ReconnectRemainingSeconds != 0 || st.ReconnectGraceSeconds != 120 {
		t.Fatalf("expiry reconnect fields = %+v", st)
	}
	if st.LastSleepUnix != clk.Now().Unix() || st.LastError != "" || st.ConnectedSinceUnix != 0 {
		t.Fatalf("expiry status fields = %+v", st)
	}
	dialAtExpiry, _, _, _ := env.counts()
	time.Sleep(80 * time.Millisecond)
	if dialLater, _, _, _ := env.counts(); dialLater != dialAtExpiry {
		t.Fatalf("dial calls after grace expiry = %d, want %d", dialLater, dialAtExpiry)
	}
	if cur := env.engine.GetStatus(); cur.State != StateStandby {
		t.Fatalf("state drifted after grace expiry: %+v", cur)
	}

	// Socket activation remains ready after expiry and wakes the tunnel again.
	env.setDialFail(nil)
	t3Addr := localAddr(st.Channels["t3"].Port)
	payload := []byte("socket-activation-after-grace-expiry")
	if got := echoThrough(t, t3Addr, payload); !bytes.Equal(got, payload) {
		t.Fatalf("echo after socket activation mismatch: %q", got)
	}
	waitForState(t, env.engine, StateConnected, 2*time.Second)
	if dialNow, _, _, _ := env.counts(); dialNow <= dialAtExpiry {
		t.Fatalf("socket activation did not dial after expiry: %d <= %d", dialNow, dialAtExpiry)
	}
}

func TestNetworkEventsStrictNoOpInInactiveStates(t *testing.T) {
	t.Run("stopped", func(t *testing.T) {
		rt := &closeIdleCounterTransport{}
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.HTTPClient = &http.Client{Transport: rt}
		})
		before := env.engine.GetStatus()
		env.engine.NotifyNetworkLost()
		env.engine.NotifyNetworkChanged()
		time.Sleep(30 * time.Millisecond)
		dial, refresh, list, cleanup := env.counts()
		if dial != 0 || refresh != 0 || list != 0 || cleanup != 0 {
			t.Fatalf("activity in STOPPED: dial=%d refresh=%d list=%d cleanup=%d", dial, refresh, list, cleanup)
		}
		if sc, cc, lc := env.cp.counts(); sc != 0 || cc != 0 || lc != 0 {
			t.Fatalf("R2 activity in STOPPED: %d/%d/%d", sc, cc, lc)
		}
		if got := env.engine.GetStatus(); got.State != before.State || got.Detail != before.Detail {
			t.Fatalf("state changed in STOPPED: %+v -> %+v", before, got)
		}
		if len(env.statusSnapshot()) != 0 {
			t.Fatalf("STOPPED no-op emitted statuses: %+v", env.statusSnapshot())
		}
		if rt.closeCalls.Load() != 0 {
			t.Fatalf("CloseIdleConnections calls in STOPPED = %d", rt.closeCalls.Load())
		}
	})

	t.Run("standby", func(t *testing.T) {
		rt := &closeIdleCounterTransport{}
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.HTTPClient = &http.Client{Transport: rt}
		})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		beforeStatuses := len(env.statusSnapshot())
		before := env.engine.GetStatus()
		env.engine.NotifyNetworkLost()
		env.engine.NotifyNetworkChanged()
		time.Sleep(30 * time.Millisecond)
		dial, refresh, list, cleanup := env.counts()
		if dial != 0 || refresh != 0 || list != 0 || cleanup != 0 {
			t.Fatalf("activity in STANDBY: dial=%d refresh=%d list=%d cleanup=%d", dial, refresh, list, cleanup)
		}
		if sc, cc, lc := env.cp.counts(); sc != 0 || cc != 0 || lc != 0 {
			t.Fatalf("R2 activity in STANDBY: %d/%d/%d", sc, cc, lc)
		}
		got := env.engine.GetStatus()
		if got.State != StateStandby || got.Detail != before.Detail {
			t.Fatalf("state changed in STANDBY: %+v", got)
		}
		if len(env.statusSnapshot()) != beforeStatuses {
			t.Fatalf("STANDBY no-op emitted %d statuses", len(env.statusSnapshot())-beforeStatuses)
		}
		if rt.closeCalls.Load() != 0 {
			t.Fatalf("CloseIdleConnections calls in STANDBY = %d", rt.closeCalls.Load())
		}
		env.engine.mu.Lock()
		online := env.engine.networkOnline
		env.engine.mu.Unlock()
		if !online {
			t.Fatal("strict no-op in STANDBY changed networkOnline")
		}
	})

	t.Run("vm_stopped", func(t *testing.T) {
		clk := newFakeClock()
		rt := &closeIdleCounterTransport{}
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.HTTPClient = &http.Client{Transport: rt}
		}, clk)
		env.cp.setControl(&r2crypt.ControlState{Status: "stopped", TS: clk.Now().Unix()})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded with stopped control")
		}
		beforeStatuses := len(env.statusSnapshot())
		before := env.engine.GetStatus()
		dialBefore, refreshBefore, listBefore, cleanupBefore := env.counts()
		env.engine.NotifyNetworkLost()
		env.engine.NotifyNetworkChanged()
		time.Sleep(30 * time.Millisecond)
		dial, refresh, list, cleanup := env.counts()
		if dial != dialBefore || refresh != refreshBefore || list != listBefore || cleanup != cleanupBefore {
			t.Fatalf("activity in VM_STOPPED: dial=%d refresh=%d list=%d cleanup=%d", dial, refresh, list, cleanup)
		}
		if sc, cc, lc := env.cp.counts(); sc != 1 || cc != 1 || lc != 1 {
			t.Fatalf("VM_STOPPED no-op hit R2: %d/%d/%d", sc, cc, lc)
		}
		got := env.engine.GetStatus()
		if got.State != StateVMStopped || got.Detail != before.Detail {
			t.Fatalf("VM_STOPPED no-op changed state: %+v", got)
		}
		if len(env.statusSnapshot()) != beforeStatuses {
			t.Fatalf("VM_STOPPED no-op emitted statuses")
		}
		if rt.closeCalls.Load() != 0 {
			t.Fatalf("CloseIdleConnections calls in VM_STOPPED = %d", rt.closeCalls.Load())
		}
	})

	t.Run("vm_recycling", func(t *testing.T) {
		clk := newFakeClock()
		rt := &closeIdleCounterTransport{}
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.HTTPClient = &http.Client{Transport: rt}
		}, clk)
		env.cp.setLease(&r2crypt.LeaseState{
			Owner:     "github-actions",
			RunID:     "run-42",
			Op:        "recycle",
			ExpiresTS: float64(clk.Now().Unix() + 600),
		})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded with active lease")
		}
		beforeStatuses := len(env.statusSnapshot())
		before := env.engine.GetStatus()
		dialBefore, refreshBefore, listBefore, cleanupBefore := env.counts()
		env.engine.NotifyNetworkLost()
		env.engine.NotifyNetworkChanged()
		time.Sleep(30 * time.Millisecond)
		dial, refresh, list, cleanup := env.counts()
		if dial != dialBefore || refresh != refreshBefore || list != listBefore || cleanup != cleanupBefore {
			t.Fatalf("activity in VM_RECYCLING: dial=%d refresh=%d list=%d cleanup=%d", dial, refresh, list, cleanup)
		}
		if sc, cc, lc := env.cp.counts(); sc != 1 || cc != 1 || lc != 1 {
			t.Fatalf("VM_RECYCLING no-op hit R2: %d/%d/%d", sc, cc, lc)
		}
		got := env.engine.GetStatus()
		if got.State != StateVMRecycling || got.Detail != before.Detail {
			t.Fatalf("VM_RECYCLING no-op changed state: %+v", got)
		}
		if len(env.statusSnapshot()) != beforeStatuses {
			t.Fatalf("VM_RECYCLING no-op emitted statuses")
		}
		if rt.closeCalls.Load() != 0 {
			t.Fatalf("CloseIdleConnections calls in VM_RECYCLING = %d", rt.closeCalls.Load())
		}
	})

	t.Run("error", func(t *testing.T) {
		clk := newFakeClock()
		rt := &closeIdleCounterTransport{}
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.HTTPClient = &http.Client{Transport: rt}
			env.dialFail = func(_ int) error { return errors.New("eager dial failure") }
		}, clk)
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded despite eager dial failure")
		}
		st := waitForState(t, env.engine, StateError, time.Second)
		beforeStatuses := len(env.statusSnapshot())
		dialBefore, refreshBefore, listBefore, cleanupBefore := env.counts()
		env.engine.NotifyNetworkLost()
		time.Sleep(30 * time.Millisecond)
		dial, refresh, list, cleanup := env.counts()
		if dial != dialBefore || refresh != refreshBefore || list != listBefore || cleanup != cleanupBefore {
			t.Fatalf("activity in ERROR: dial=%d refresh=%d list=%d cleanup=%d", dial, refresh, list, cleanup)
		}
		got := env.engine.GetStatus()
		if got.State != StateError || got.Detail != st.Detail || got.LastError != st.LastError {
			t.Fatalf("ERROR state changed on NotifyNetworkLost: %+v -> %+v", st, got)
		}
		if len(env.statusSnapshot()) != beforeStatuses {
			t.Fatalf("ERROR NotifyNetworkLost emitted statuses")
		}
		if rt.closeCalls.Load() != 0 {
			t.Fatalf("CloseIdleConnections calls in ERROR = %d", rt.closeCalls.Load())
		}
		env.engine.mu.Lock()
		online := env.engine.networkOnline
		env.engine.mu.Unlock()
		if !online {
			t.Fatal("strict no-op in ERROR changed networkOnline")
		}
	})
}

func TestConflict429RetryDuringReconnectPreservesReconnecting(t *testing.T) {
	clk := newFakeClock()
	env := newTestEnv(t, func(env *testEnv) {
		env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
		env.opts.ConflictRetryDelays = []time.Duration{20 * time.Millisecond}
	}, clk)
	startConnected(t, env)
	entries := len(env.statusSnapshot())
	env.setDialFail(func(attempt int) error {
		if attempt == 2 {
			return &colab.ColabError{
				Kind:       colab.ErrKindConflict429,
				StatusCode: http.StatusTooManyRequests,
				Message:    "already-active SSH session (HTTP 429)",
			}
		}
		return nil
	})
	env.sshSrv.DropConnections()
	waitForCondition(t, 3*time.Second, "fast-path 429 recovery during reconnect", func() bool {
		d, _, _, _ := env.counts()
		return d == 3 && env.engine.GetStatus().State == StateConnected
	})
	statuses := env.statusSnapshot()[entries:]
	if !statusSnapshotContains(statuses, func(st Status) bool {
		return st.State == StateReconnecting && st.Detail == "Limpando sessão antiga (1/1)..."
	}) {
		t.Fatalf("missing RECONNECTING cleanup detail status: %+v", statuses)
	}
	for _, st := range statuses {
		if st.State == StateConnecting {
			t.Fatalf("reconnect attempt clobbered RECONNECTING back to CONNECTING: %+v", statuses)
		}
		if st.State == StateError {
			t.Fatalf("unexpected ERROR during 429 recovery in reconnect: %+v", statuses)
		}
	}
	_, refresh, list, cleanup := env.counts()
	if refresh != 1 || list != 1 || cleanup != 1 {
		t.Fatalf("refresh/list/cleanup = %d/%d/%d, want 1/1/1", refresh, list, cleanup)
	}
	if sc, cc, lc := env.cp.counts(); sc != 1 || cc != 1 || lc != 1 {
		t.Fatalf("resolved fast-path 429 fell back to R2: %d/%d/%d", sc, cc, lc)
	}
}

func TestConflict429FiveAttemptProgression(t *testing.T) {
	env := newTestEnv(t, func(env *testEnv) {
		env.opts.ConflictRetryDelays = []time.Duration{
			1 * time.Millisecond,
			1 * time.Millisecond,
			1 * time.Millisecond,
			1 * time.Millisecond,
			1 * time.Millisecond,
		}
		env.dialFail = func(_ int) error {
			return &colab.ColabError{
				Kind:       colab.ErrKindConflict429,
				StatusCode: http.StatusTooManyRequests,
				Message:    "SSH session limit reached (HTTP 429)",
				Limit:      1,
			}
		}
	})
	if err := env.engine.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	err := env.engine.WakeNow()
	if err == nil {
		t.Fatal("WakeNow succeeded despite persistent 429")
	}
	if !strings.Contains(err.Error(), "5 tentativas") {
		t.Fatalf("WakeNow error = %q, want 5 attempts text", err.Error())
	}
	if st := env.engine.GetStatus(); st.State != StateError {
		t.Fatalf("state = %q, want ERROR", st.State)
	}
	dial, _, _, cleanup := env.counts()
	if dial != 6 {
		t.Fatalf("dial calls = %d, want 6 (initial + 5 retries)", dial)
	}
	if cleanup != 2 {
		t.Fatalf("cleanup calls = %d, want 2 (attempts 1 and 3)", cleanup)
	}
	statuses := env.statusSnapshot()
	for _, want := range []string{
		"Limpando sessão antiga (1/5)...",
		"Limpando sessão antiga (2/5)...",
		"Limpando sessão antiga (3/5)...",
		"Limpando sessão antiga (4/5)...",
		"Limpando sessão antiga (5/5)...",
	} {
		if !statusSnapshotContains(statuses, func(st Status) bool {
			return st.State == StateConnecting && st.Detail == want
		}) {
			t.Fatalf("missing CONNECTING status with detail %q", want)
		}
	}
}

func TestFastPathResume(t *testing.T) {
	t.Run("cache_hit_on_ssh_drop_skips_r2_oauth_assignments", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, nil, clk)
		startConnected(t, env)
		warm := env.engine.loadWarmCache()
		if warm == nil {
			t.Fatal("warm cache empty after successful cold connect")
		}
		if warm.runtimeURL != "http://127.0.0.1:9" || warm.proxyToken != "session-token" ||
			warm.kernelID != "kernel-1" || warm.endpoint != "cpu-endpoint-1" ||
			warm.sessionFingerprint == "" || !warm.verifiedAt.Equal(clk.Now()) {
			t.Fatalf("unexpected warm session: %+v", warm)
		}
		entries := len(env.statusSnapshot())
		env.sshSrv.DropConnections()
		waitForCondition(t, 3*time.Second, "fast-path reconnect after drop", func() bool {
			d, _, _, _ := env.counts()
			return d == 2 && env.engine.GetStatus().State == StateConnected &&
				statusSnapshotContains(env.statusSnapshot()[entries:], func(st Status) bool {
					return st.State == StateReconnecting
				})
		})
		dial, refresh, list, cleanup := env.counts()
		if dial != 2 || refresh != 1 || list != 1 || cleanup != 0 {
			t.Fatalf("counts = dial:%d refresh:%d list:%d cleanup:%d, want 2/1/1/0",
				dial, refresh, list, cleanup)
		}
		if sc, cc, lc := env.cp.counts(); sc != 1 || cc != 1 || lc != 1 {
			t.Fatalf("R2 calls = session:%d control:%d lease:%d, want 1/1/1", sc, cc, lc)
		}
		if env.engine.loadWarmCache() == nil {
			t.Fatal("warm cache unexpectedly cleared on fast-path success")
		}
		payload := []byte("fast-path-cache-hit-traffic")
		if got := echoThrough(t, localAddr(env.engine.GetStatus().Channels["t3"].Port), payload); !bytes.Equal(got, payload) {
			t.Fatalf("echo after fast-path reconnect mismatch: %q", got)
		}
		waitForCondition(t, 3*time.Second, "fast-path traffic accounting", func() bool {
			ch := env.engine.GetStatus().Channels["t3"]
			n := int64(len(payload))
			return ch.TxBytes >= n && ch.RxBytes >= n && ch.Active == 0
		})
	})

	t.Run("warm_cache_expiry_uses_cold_path", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.cfg.IdleTimeoutSeconds = 0
		}, clk)
		startConnected(t, env)
		clk.Advance(15*time.Minute + time.Second)
		env.sshSrv.DropConnections()
		waitForCondition(t, 3*time.Second, "cold path reconnect after warm TTL expiry", func() bool {
			d, _, _, _ := env.counts()
			return d == 2 && env.engine.GetStatus().State == StateConnected
		})
		dial, refresh, list, cleanup := env.counts()
		if dial != 2 || refresh != 2 || list != 2 || cleanup != 0 {
			t.Fatalf("counts after TTL expiry = dial:%d refresh:%d list:%d cleanup:%d, want 2/2/2/0",
				dial, refresh, list, cleanup)
		}
		if sc, cc, lc := env.cp.counts(); sc != 2 || cc != 2 || lc != 2 {
			t.Fatalf("R2 calls after TTL expiry = %d/%d/%d, want 2/2/2", sc, cc, lc)
		}
		payload := []byte("after-warm-cache-expiry")
		if got := echoThrough(t, localAddr(env.engine.GetStatus().Channels["t3"].Port), payload); !bytes.Equal(got, payload) {
			t.Fatalf("echo after cold reconnect mismatch: %q", got)
		}
	})

	t.Run("fast_path_failures_fall_back_to_cold_in_same_attempt", func(t *testing.T) {
		cases := []struct {
			name string
			err  error
		}{
			{
				name: "http_401",
				err: &colab.ColabError{
					Kind:       colab.ErrKindAuth,
					StatusCode: http.StatusUnauthorized,
					Message:    "authentication failed (HTTP 401)",
				},
			},
			{
				name: "http_403",
				err: &colab.ColabError{
					Kind:       colab.ErrKindAuth,
					StatusCode: http.StatusForbidden,
					Message:    "request forbidden (HTTP 403)",
				},
			},
			{
				name: "http_404",
				err: &colab.ColabError{
					Kind:       colab.ErrKindNotFound,
					StatusCode: http.StatusNotFound,
					Message:    "endpoint not found (HTTP 404)",
				},
			},
			{
				name: "connect_error",
				err:  errors.New("temporary fast-path connect failure"),
			},
			{
				name: "host_key_mismatch",
				err:  &sshclient.HostKeyMismatchError{Expected: "ssh-ed25519 AAAAold", Actual: "ssh-ed25519 AAAAnew"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				clk := newFakeClock()
				env := newTestEnv(t, nil, clk)
				startConnected(t, env)
				entries := len(env.statusSnapshot())
				env.setDialFail(func(attempt int) error {
					if attempt == 2 {
						return tc.err
					}
					return nil
				})
				env.sshSrv.DropConnections()
				waitForCondition(t, 3*time.Second, "cold fallback in same reconnect attempt", func() bool {
					d, _, _, _ := env.counts()
					return d == 3 && env.engine.GetStatus().State == StateConnected
				})
				dial, refresh, list, cleanup := env.counts()
				if dial != 3 || refresh != 2 || list != 2 || cleanup != 0 {
					t.Fatalf("counts = dial:%d refresh:%d list:%d cleanup:%d, want 3/2/2/0",
						dial, refresh, list, cleanup)
				}
				if sc, cc, lc := env.cp.counts(); sc != 2 || cc != 2 || lc != 2 {
					t.Fatalf("R2 calls = %d/%d/%d, want 2/2/2", sc, cc, lc)
				}
				statuses := env.statusSnapshot()[entries:]
				if !statusSnapshotContains(statuses, func(st Status) bool {
					return st.State == StateReconnecting
				}) {
					t.Fatalf("missing RECONNECTING status: %+v", statuses)
				}
				for _, st := range statuses {
					if st.State == StateError {
						t.Fatalf("unexpected ERROR during fast-path fallback: %+v", statuses)
					}
				}
				if env.engine.loadWarmCache() == nil {
					t.Fatal("warm cache not repopulated after successful cold fallback")
				}
				payload := []byte("fallback-relayed")
				if got := echoThrough(t, localAddr(env.engine.GetStatus().Channels["t3"].Port), payload); !bytes.Equal(got, payload) {
					t.Fatalf("echo after cold fallback mismatch: %q", got)
				}
			})
		}
	})

	t.Run("resolved_429_retries_on_fast_path_without_cold_fallback", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ConflictRetryDelays = []time.Duration{15 * time.Millisecond}
		}, clk)
		startConnected(t, env)
		entries := len(env.statusSnapshot())
		env.setDialFail(func(attempt int) error {
			if attempt == 2 {
				return &colab.ColabError{
					Kind:       colab.ErrKindConflict429,
					StatusCode: http.StatusTooManyRequests,
					Message:    "already-active SSH session (HTTP 429)",
				}
			}
			return nil
		})
		env.sshSrv.DropConnections()
		waitForCondition(t, 3*time.Second, "resolved 429 fast-path retry", func() bool {
			d, _, _, _ := env.counts()
			return d == 3 && env.engine.GetStatus().State == StateConnected
		})
		dial, refresh, list, cleanup := env.counts()
		if dial != 3 || refresh != 1 || list != 1 || cleanup != 1 {
			t.Fatalf("counts = dial:%d refresh:%d list:%d cleanup:%d, want 3/1/1/1",
				dial, refresh, list, cleanup)
		}
		if sc, cc, lc := env.cp.counts(); sc != 1 || cc != 1 || lc != 1 {
			t.Fatalf("resolved fast-path 429 hit R2: %d/%d/%d", sc, cc, lc)
		}
		if !statusSnapshotContains(env.statusSnapshot()[entries:], func(st Status) bool {
			return st.State == StateReconnecting && st.Detail == "Limpando sessão antiga (1/1)..."
		}) {
			t.Fatalf("missing 429 cleanup detail during fast-path reconnect: %+v", env.statusSnapshot()[entries:])
		}
	})

	t.Run("exhausted_429_on_fast_path_falls_back_to_cold", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ConflictRetryDelays = []time.Duration{10 * time.Millisecond}
		}, clk)
		startConnected(t, env)
		env.setDialFail(func(attempt int) error {
			if attempt == 2 || attempt == 3 {
				return &colab.ColabError{
					Kind:       colab.ErrKindConflict429,
					StatusCode: http.StatusTooManyRequests,
					Message:    "already-active SSH session (HTTP 429)",
				}
			}
			return nil
		})
		env.sshSrv.DropConnections()
		waitForCondition(t, 3*time.Second, "cold fallback after exhausted fast-path 429", func() bool {
			d, _, _, _ := env.counts()
			return d == 4 && env.engine.GetStatus().State == StateConnected
		})
		dial, refresh, list, cleanup := env.counts()
		if dial != 4 || refresh != 2 || list != 2 || cleanup != 1 {
			t.Fatalf("counts = dial:%d refresh:%d list:%d cleanup:%d, want 4/2/2/1",
				dial, refresh, list, cleanup)
		}
		if sc, cc, lc := env.cp.counts(); sc != 2 || cc != 2 || lc != 2 {
			t.Fatalf("R2 calls = %d/%d/%d, want 2/2/2", sc, cc, lc)
		}
		if got := echoThrough(t, localAddr(env.engine.GetStatus().Channels["t3"].Port), []byte("after-exhausted-429")); string(got) != "after-exhausted-429" {
			t.Fatalf("echo mismatch: %q", got)
		}
	})
}

func TestWarmCacheClearedOnSleepNowIdleSleepAndStop(t *testing.T) {
	t.Run("sleep_now_clears_warm_cache", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, nil, clk)
		startConnected(t, env)
		if env.engine.loadWarmCache() == nil {
			t.Fatal("warm cache empty after connect")
		}
		if err := env.engine.SleepNow(); err != nil {
			t.Fatalf("SleepNow: %v", err)
		}
		waitForState(t, env.engine, StateStandby, time.Second)
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on SleepNow")
		}
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow after SleepNow: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		if _, refresh, list, _ := env.counts(); refresh != 2 || list != 2 {
			t.Fatalf("refresh/list after SleepNow wake = %d/%d, want 2/2 (cold path)", refresh, list)
		}
		if sc, cc, lc := env.cp.counts(); sc != 2 || cc != 2 || lc != 2 {
			t.Fatalf("R2 calls after SleepNow wake = %d/%d/%d, want 2/2/2", sc, cc, lc)
		}
	})

	t.Run("idle_sleep_clears_warm_cache", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.cfg.IdleTimeoutSeconds = 60
		}, clk)
		startConnected(t, env)
		if env.engine.loadWarmCache() == nil {
			t.Fatal("warm cache empty after connect")
		}
		clk.Advance(61 * time.Second)
		waitForState(t, env.engine, StateStandby, 2*time.Second)
		if env.engine.loadWarmCache() != nil {
			t.Fatal("warm cache not cleared on idle sleep")
		}
		if err := env.engine.WakeNow(); err != nil {
			t.Fatalf("WakeNow after idle sleep: %v", err)
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		if _, refresh, list, _ := env.counts(); refresh != 2 || list != 2 {
			t.Fatalf("refresh/list after idle sleep wake = %d/%d, want 2/2 (cold path)", refresh, list)
		}
		if sc, cc, lc := env.cp.counts(); sc != 2 || cc != 2 || lc != 2 {
			t.Fatalf("R2 calls after idle sleep wake = %d/%d/%d, want 2/2/2", sc, cc, lc)
		}
	})
}

func TestColdPathParallelR2FetchAndPrecedence(t *testing.T) {
	t.Run("all_three_r2_reads_overlap_concurrently", func(t *testing.T) {
		sess, raw := defaultTestSession("http://127.0.0.1:9", "session-token")
		base := &mockControlPlane{session: sess, raw: raw}
		barrier := newParallelBarrierControlPlane(base)
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(barrier.release) }) }
		defer release()

		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ControlPlane = barrier
		})
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		wakeCh := make(chan error, 1)
		go func() { wakeCh <- env.engine.WakeNow() }()

		seen := make(map[string]bool, 3)
		deadline := time.NewTimer(2 * time.Second)
		defer deadline.Stop()
		for len(seen) < 3 {
			select {
			case label := <-barrier.entered:
				seen[label] = true
			case <-deadline.C:
				release()
				t.Fatalf("R2 calls did not overlap concurrently; seen=%v", seen)
			}
		}
		release()
		select {
		case err := <-wakeCh:
			if err != nil {
				t.Fatalf("WakeNow: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("WakeNow did not finish after barrier release")
		}
		waitForState(t, env.engine, StateConnected, 2*time.Second)
		if sc, cc, lc := base.counts(); sc != 1 || cc != 1 || lc != 1 {
			t.Fatalf("R2 calls = session:%d control:%d lease:%d, want 1/1/1", sc, cc, lc)
		}
		if dial, refresh, list, _ := env.counts(); dial != 1 || refresh != 1 || list != 1 {
			t.Fatalf("dial/refresh/list = %d/%d/%d, want 1/1/1", dial, refresh, list)
		}
	})

	t.Run("precedence_control_stopped_beats_lease_and_session_error", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, nil, clk)
		env.cp.setControl(&r2crypt.ControlState{Status: "stopped", TS: clk.Now().Unix()})
		env.cp.setLease(&r2crypt.LeaseState{Owner: "github-actions", ExpiresTS: float64(clk.Now().Unix() + 600)})
		env.cp.mu.Lock()
		env.cp.sessionErr = errors.New("sessions boom")
		env.cp.mu.Unlock()
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded with stopped control")
		}
		st := env.engine.GetStatus()
		if st.State != StateVMStopped || st.Detail != "VM parada intencionalmente (control.json)" {
			t.Fatalf("status = %+v, want VM_STOPPED", st)
		}
		if sc, cc, lc := env.cp.counts(); sc != 1 || cc != 1 || lc != 1 {
			t.Fatalf("R2 calls = %d/%d/%d, want parallel 1/1/1", sc, cc, lc)
		}
		if dial, refresh, list, _ := env.counts(); dial != 0 || refresh != 0 || list != 0 {
			t.Fatalf("network work despite stopped control: %d/%d/%d", dial, refresh, list)
		}
	})

	t.Run("precedence_lease_active_beats_session_error", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, nil, clk)
		env.cp.setControl(&r2crypt.ControlState{Status: "running", TS: clk.Now().Unix()})
		env.cp.setLease(&r2crypt.LeaseState{Owner: "github-actions", ExpiresTS: float64(clk.Now().Unix() + 600)})
		env.cp.mu.Lock()
		env.cp.sessionErr = errors.New("sessions boom")
		env.cp.mu.Unlock()
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		if err := env.engine.WakeNow(); err == nil {
			t.Fatal("WakeNow succeeded with active lease and session error")
		}
		st := env.engine.GetStatus()
		if st.State != StateVMRecycling || st.Detail != "VM em reciclagem por github-actions" {
			t.Fatalf("status = %+v, want VM_RECYCLING", st)
		}
		if sc, cc, lc := env.cp.counts(); sc != 1 || cc != 1 || lc != 1 {
			t.Fatalf("R2 calls = %d/%d/%d, want parallel 1/1/1", sc, cc, lc)
		}
		if dial, refresh, list, _ := env.counts(); dial != 0 || refresh != 0 || list != 0 {
			t.Fatalf("network work despite active lease: %d/%d/%d", dial, refresh, list)
		}
	})

	t.Run("precedence_sessions_error_surfaces_when_control_and_lease_ok", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, nil, clk)
		env.cp.setControl(&r2crypt.ControlState{Status: "running", TS: clk.Now().Unix()})
		env.cp.mu.Lock()
		env.cp.sessionErr = errors.New("sessions boom")
		env.cp.mu.Unlock()
		if err := env.engine.StartStandby(); err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
		err := env.engine.WakeNow()
		if err == nil {
			t.Fatal("WakeNow succeeded despite sessions error")
		}
		if !strings.Contains(err.Error(), "ler sessions.json") || !strings.Contains(err.Error(), "sessions boom") {
			t.Fatalf("WakeNow error = %q, want sessions error", err.Error())
		}
		if st := env.engine.GetStatus(); st.State != StateError {
			t.Fatalf("state = %q, want ERROR", st.State)
		}
		if sc, cc, lc := env.cp.counts(); sc != 1 || cc != 1 || lc != 1 {
			t.Fatalf("R2 calls = %d/%d/%d, want parallel 1/1/1", sc, cc, lc)
		}
		if dial, refresh, list, _ := env.counts(); dial != 0 || refresh != 0 || list != 0 {
			t.Fatalf("network work despite sessions error: %d/%d/%d", dial, refresh, list)
		}
	})
}

func TestLocalConnectionHoldAcrossReconnect(t *testing.T) {
	t.Run("held_during_reconnecting_and_relayed_after_recovery", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.ReconnectBackoff = []time.Duration{10 * time.Millisecond}
			env.opts.OfflineProbeInterval = 5 * time.Second
			env.opts.LocalHoldTimeout = 2 * time.Second
		}, clk)
		startConnected(t, env)
		t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)
		env.engine.NotifyNetworkLost()
		waitForState(t, env.engine, StateReconnecting, time.Second)

		conn, err := net.DialTimeout("tcp", t3Addr, time.Second)
		if err != nil {
			t.Fatalf("dial t3 while reconnecting: %v", err)
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
		buf := make([]byte, 1)
		if n, err := conn.Read(buf); err == nil {
			t.Fatalf("unexpected data before reconnect: n=%d", n)
		} else if !isTimeoutError(err) {
			t.Fatalf("local connection was not held during RECONNECTING: %v", err)
		}
		if dial, _, _, _ := env.counts(); dial != 1 {
			t.Fatalf("dial calls while connection held = %d, want 1", dial)
		}
		if cur := env.engine.GetStatus(); cur.State != StateReconnecting {
			t.Fatalf("state while held = %q, want RECONNECTING", cur.State)
		}

		env.engine.NotifyNetworkChanged()
		waitForCondition(t, 3*time.Second, "connected while local connection held", func() bool {
			d, _, _, _ := env.counts()
			return d == 2 && env.engine.GetStatus().State == StateConnected
		})
		payload := []byte("held-connection-relayed-after-reconnect")
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("write payload on held connection: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("read echo on held connection: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("held connection echo = %q, want %q", got, payload)
		}
		_ = conn.Close()
		waitForCondition(t, 3*time.Second, "held connection relayed accounting", func() bool {
			s := env.engine.GetStatus()
			ch := s.Channels["t3"]
			n := int64(len(payload))
			return s.ActiveConnections == 0 && ch.Active == 0 && ch.TxBytes >= n && ch.RxBytes >= n
		})
		dial, refresh, list, cleanup := env.counts()
		if dial != 2 || refresh != 1 || list != 1 || cleanup != 0 {
			t.Fatalf("counts after held relay = dial:%d refresh:%d list:%d cleanup:%d, want 2/1/1/0",
				dial, refresh, list, cleanup)
		}
	})

	t.Run("released_cleanly_when_hold_timeout_expires", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.OfflineProbeInterval = 5 * time.Second
			env.opts.LocalHoldTimeout = 80 * time.Millisecond
		}, clk)
		startConnected(t, env)
		t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)
		env.engine.NotifyNetworkLost()
		waitForState(t, env.engine, StateReconnecting, time.Second)

		conn, err := net.DialTimeout("tcp", t3Addr, time.Second)
		if err != nil {
			t.Fatalf("dial t3: %v", err)
		}
		defer conn.Close()
		start := time.Now()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1)
		if _, err := conn.Read(buf); err == nil || isTimeoutError(err) {
			t.Fatalf("held connection did not close after LocalHoldTimeout (err=%v)", err)
		}
		if elapsed := time.Since(start); elapsed < 40*time.Millisecond || elapsed > 800*time.Millisecond {
			t.Fatalf("hold timeout close elapsed = %v, want ~80ms", elapsed)
		}
		if dial, _, _, _ := env.counts(); dial != 1 {
			t.Fatalf("dial calls after hold timeout = %d, want 1", dial)
		}
		if cur := env.engine.GetStatus(); cur.State != StateReconnecting {
			t.Fatalf("state after hold timeout = %q, want RECONNECTING", cur.State)
		}
	})

	t.Run("released_cleanly_when_grace_expires", func(t *testing.T) {
		clk := newFakeClock()
		env := newTestEnv(t, func(env *testEnv) {
			env.opts.OfflineProbeInterval = 50 * time.Millisecond
			env.opts.LocalHoldTimeout = 10 * time.Second
		}, clk)
		startConnected(t, env)
		env.setDialFail(func(attempt int) error {
			if attempt >= 2 {
				return errors.New("offline probe failure")
			}
			return nil
		})
		t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)
		env.engine.NotifyNetworkLost()
		waitForState(t, env.engine, StateReconnecting, time.Second)

		conn, err := net.DialTimeout("tcp", t3Addr, time.Second)
		if err != nil {
			t.Fatalf("dial t3: %v", err)
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
		buf := make([]byte, 1)
		if _, err := conn.Read(buf); err == nil || !isTimeoutError(err) {
			t.Fatalf("connection not held before grace expiry: err=%v", err)
		}

		clk.Advance(121 * time.Second)
		st := waitForState(t, env.engine, StateStandby, 2*time.Second)
		if st.Detail != "Em espera (sem rede após 2 min)" || st.ReconnectRemainingSeconds != 0 {
			t.Fatalf("expiry status = %+v", st)
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := conn.Read(buf); err == nil || isTimeoutError(err) {
			t.Fatalf("held connection not released on grace expiry (err=%v)", err)
		}
		if cur := env.engine.GetStatus(); cur.State != StateStandby {
			t.Fatalf("state after expiry release = %+v", cur)
		}
	})
}

func TestWakeNowDuringReconnectingCancelsLoopAndConnectsImmediately(t *testing.T) {
	clk := newFakeClock()
	env := newTestEnv(t, func(env *testEnv) {
		env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
		env.opts.OfflineProbeInterval = 5 * time.Second
	}, clk)
	startConnected(t, env)
	env.engine.NotifyNetworkLost()
	st := waitForState(t, env.engine, StateReconnecting, time.Second)
	if st.Detail != "Sem rede — aguardando retorno..." {
		t.Fatalf("detail = %q", st.Detail)
	}
	start := time.Now()
	if err := env.engine.WakeNow(); err != nil {
		t.Fatalf("WakeNow during RECONNECTING: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("WakeNow during RECONNECTING took %v, want immediate", elapsed)
	}
	st = env.engine.GetStatus()
	if st.State != StateConnected || st.ReconnectRemainingSeconds != 0 {
		t.Fatalf("status after WakeNow = %+v, want CONNECTED", st)
	}
	time.Sleep(80 * time.Millisecond)
	dial, refresh, list, cleanup := env.counts()
	if dial != 2 || refresh != 1 || list != 1 || cleanup != 0 {
		t.Fatalf("counts after WakeNow = dial:%d refresh:%d list:%d cleanup:%d, want 2/1/1/0",
			dial, refresh, list, cleanup)
	}
	if cur := env.engine.GetStatus(); cur.State != StateConnected {
		t.Fatalf("old reconnect loop changed state after WakeNow: %+v", cur)
	}
	payload := []byte("wake-now-during-reconnecting")
	if got := echoThrough(t, localAddr(env.engine.GetStatus().Channels["t3"].Port), payload); !bytes.Equal(got, payload) {
		t.Fatalf("echo after WakeNow mismatch: %q", got)
	}
}

func TestGraceExpiryDuringInFlightDialCancelsAtDeadline(t *testing.T) {
	// Grace of 1s with a dial delay longer than the window: the attempt must be
	// bounded by the grace deadline and the engine must transition to STANDBY.
	grace := 1
	env := newTestEnv(t, func(env *testEnv) {
		env.cfg.ReconnectGraceSeconds = &grace
		env.cfg.IdleTimeoutSeconds = 0
		env.opts.ReconnectBackoff = []time.Duration{5 * time.Millisecond}
	})
	startConnected(t, env)
	env.setDialDelay(5 * time.Second)
	env.sshSrv.DropConnections()
	waitForCondition(t, 2*time.Second, "reconnect dial in flight", func() bool {
		d, _, _, _ := env.counts()
		return d == 2 && env.engine.GetStatus().State == StateReconnecting
	})
	st := waitForState(t, env.engine, StateStandby, 3*time.Second)
	if st.Detail != "Em espera (sem rede após 1 s)" {
		t.Fatalf("detail = %q, want Em espera (sem rede após 1 s)", st.Detail)
	}
	if st.ReconnectRemainingSeconds != 0 || st.LastError != "" {
		t.Fatalf("expiry status = %+v", st)
	}
}

func TestSleepNowClosesHalfClosedRawLocalForwardConnection(t *testing.T) {
	holdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hold server: %v", err)
	}
	var (
		holdMu    sync.Mutex
		heldConns []net.Conn
	)
	holdPort := holdLn.Addr().(*net.TCPAddr).Port
	accepted := make(chan struct{}, 4)
	go func() {
		for {
			c, err := holdLn.Accept()
			if err != nil {
				return
			}
			holdMu.Lock()
			heldConns = append(heldConns, c)
			holdMu.Unlock()
			select {
			case accepted <- struct{}{}:
			default:
			}
			go func(c net.Conn) {
				// Drain client data until EOF but keep our write side open so
				// the raw forward remains half-open after the client CloseWrite.
				buf := make([]byte, 1024)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	env := newTestEnv(t, func(env *testEnv) {
		for i := range env.cfg.Forwards {
			if env.cfg.Forwards[i].Name == "opencode" {
				env.cfg.Forwards[i].RemoteHost = "127.0.0.1"
				env.cfg.Forwards[i].RemotePort = holdPort
			}
		}
	})
	// Register after newTestEnv so this cleanup runs before testSSHServer.Close
	// and unblocks its relay goroutines.
	t.Cleanup(func() {
		_ = holdLn.Close()
		holdMu.Lock()
		for _, c := range heldConns {
			_ = c.Close()
		}
		holdMu.Unlock()
	})
	startConnected(t, env)

	conn, err := net.DialTimeout("tcp", localAddr(env.engine.GetStatus().Channels["opencode"].Port), 3*time.Second)
	if err != nil {
		t.Fatalf("dial raw local forward: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Write([]byte("half-close-probe")); err != nil {
		t.Fatalf("write probe: %v", err)
	}
	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("remote hold server did not accept the forwarded connection")
	}
	waitForCondition(t, 2*time.Second, "raw forward active", func() bool {
		return env.engine.GetStatus().Channels["opencode"].Active == 1
	})

	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		t.Fatalf("local forward conn type = %T, want *net.TCPConn", conn)
	}
	if err := tcpConn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	// The connection must still be open for reading while half-closed: the
	// remote write side has not been closed.
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var one [1]byte
	if _, err := conn.Read(one[:]); err == nil {
		t.Fatal("unexpected byte read on half-closed connection")
	} else {
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("half-closed connection read error = %v, want timeout (still open)", err)
		}
	}
	_ = conn.SetReadDeadline(time.Time{})

	if err := env.engine.SleepNow(); err != nil {
		t.Fatalf("SleepNow: %v", err)
	}
	if st := env.engine.GetStatus(); st.State != StateStandby {
		t.Fatalf("state after SleepNow = %q, want STANDBY", st.State)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(one[:]); err == nil {
		t.Fatal("read succeeded after SleepNow")
	} else {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("half-closed raw local forward connection still open after SleepNow")
		}
	}
	waitForCondition(t, 2*time.Second, "half-closed local forward released on SleepNow", func() bool {
		env.engine.mu.Lock()
		tracked := len(env.engine.localConns)
		env.engine.mu.Unlock()
		st := env.engine.GetStatus()
		return tracked == 0 && st.Channels["opencode"].Active == 0 && st.ActiveConnections == 0
	})
}

func TestOnStatusReentrantDoesNotDeadlockAndDeliversUpdatedStatus(t *testing.T) {
	var (
		eng       *Engine
		seenMu    sync.Mutex
		seen      []Status
		reentered atomic.Bool
	)
	env := newTestEnv(t, func(env *testEnv) {
		env.opts.OnStatus = func(st Status) {
			seenMu.Lock()
			seen = append(seen, st)
			seenMu.Unlock()
			if reentered.CompareAndSwap(false, true) {
				// Re-enter the engine while OnStatus is executing: this must not
				// deadlock and the updated snapshot must be delivered.
				eng.NotifyScreenState(false)
				_ = eng.GetStatus()
			}
		}
	})
	eng = env.engine

	errCh := make(chan error, 1)
	go func() {
		errCh <- env.engine.StartStandby()
	}()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("StartStandby: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("StartStandby deadlocked with reentrant OnStatus callback")
	}

	if st := env.engine.GetStatus(); st.ScreenOn {
		t.Fatalf("screen_on = true after reentrant NotifyScreenState(false): %+v", st)
	}
	seenMu.Lock()
	statuses := append([]Status(nil), seen...)
	seenMu.Unlock()
	foundInitial := false
	foundUpdated := false
	for _, st := range statuses {
		if st.State == StateStandby && st.ScreenOn {
			foundInitial = true
		}
		if st.State == StateStandby && !st.ScreenOn {
			foundUpdated = true
		}
	}
	if !foundInitial || !foundUpdated {
		t.Fatalf("reentrant OnStatus statuses = %+v, want STANDBY with screen on then screen off", statuses)
	}
}

func TestNewEngineDefaultHTTPClientUsesDedicatedTransport(t *testing.T) {
	env := newTestEnv(t, func(env *testEnv) {
		env.opts.HTTPClient = nil
	})
	client := env.engine.opts.HTTPClient
	if client == nil {
		t.Fatal("default HTTPClient is nil")
	}
	if client == http.DefaultClient {
		t.Fatal("default HTTPClient aliases http.DefaultClient")
	}
	def, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Fatalf("http.DefaultTransport type = %T, want *http.Transport", http.DefaultTransport)
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("default client transport type = %T, want *http.Transport", client.Transport)
	}
	if tr == def {
		t.Fatal("default client transport aliases http.DefaultTransport")
	}
	if tr.MaxIdleConnsPerHost != 4 {
		t.Fatalf("MaxIdleConnsPerHost = %d, want 4", tr.MaxIdleConnsPerHost)
	}
}

func TestApplyRetryJitterBounds(t *testing.T) {
	if got := applyRetryJitter(99 * time.Millisecond); got != 99*time.Millisecond {
		t.Fatalf("sub-100ms delay changed: got %v, want 99ms", got)
	}
	base := time.Second
	for i := 0; i < 256; i++ {
		got := applyRetryJitter(base)
		if got < 849*time.Millisecond || got > 1151*time.Millisecond {
			t.Fatalf("applyRetryJitter(%v) = %v, want within ±15%% jitter", base, got)
		}
	}
}
