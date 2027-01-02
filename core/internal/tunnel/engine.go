// Package tunnel implements the on-demand SSH tunnel engine with local socket
// activation and smart idle sleep.
package tunnel

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"github.com/lgwacker/colab-tunnel/core/internal/bundle"
	"github.com/lgwacker/colab-tunnel/core/internal/colab"
	"github.com/lgwacker/colab-tunnel/core/internal/r2crypt"
	"github.com/lgwacker/colab-tunnel/core/internal/socks5"
	"github.com/lgwacker/colab-tunnel/core/internal/sshclient"
)

// Tunnel lifecycle states emitted to Android.
const (
	StateStopped      = "STOPPED"
	StateStandby      = "STANDBY"
	StateConnecting   = "CONNECTING"
	StateReconnecting = "RECONNECTING"
	StateConnected    = "CONNECTED"
	StateVMRecycling  = "VM_RECYCLING"
	StateVMStopped    = "VM_STOPPED"
	StateError        = "ERROR"
)

const (
	defaultListenAddr             = "127.0.0.1"
	defaultKeepAliveInterval      = 35 * time.Second
	defaultKeepAliveMaxCount      = 2
	defaultConflictFastRetryDelay = 8 * time.Second
	defaultConnectTimeout         = 90 * time.Second
	defaultOfflineProbeInterval   = 15 * time.Second
	defaultWarmCacheTTL           = 15 * time.Minute
	defaultLocalHoldTimeout       = 25 * time.Second
	defaultIdleNoiseWindow        = 30 * time.Second
	// defaultIdleActivityThresholdBytes is the per-window byte threshold that
	// distinguishes real traffic from tiny WebSocket keepalive frames while the
	// screen is off.
	defaultIdleActivityThresholdBytes = int64(2048)
	statusThrottleInterval            = 500 * time.Millisecond
	minMemTrimInterval                = 30 * time.Second
	relayBufSize                      = 32 * 1024
	deviceControlMaxBodyBytes         = 256 * 1024
	deviceControlWriteTimeout         = 300 * time.Second
	deviceControlIdleTimeout          = 5 * time.Minute
	deviceControlGzipMinBytes         = 1024
)

// defaultConflictRetryDelays is the production progression for automatic
// HTTP 429 SSH session conflict recovery (~27s total).
var defaultConflictRetryDelays = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	4 * time.Second,
	8 * time.Second,
	12 * time.Second,
}

// defaultReconnectBackoff is the active retry progression while a validated
// network is available during the reconnect grace window.
var defaultReconnectBackoff = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	4 * time.Second,
	8 * time.Second,
	15 * time.Second,
}

// ChannelStats is the per-channel status exposed to Android.
type ChannelStats struct {
	Port    int   `json:"port"`
	Enabled bool  `json:"enabled"`
	Active  int   `json:"active"`
	TxBytes int64 `json:"tx_bytes"`
	RxBytes int64 `json:"rx_bytes"`
}

// DeviceControlResponse is the response produced by a DeviceControlHandler.
type DeviceControlResponse struct {
	StatusCode  int
	ContentType string
	Body        []byte
}

// DeviceControlHandler handles one device control HTTP request while armed.
type DeviceControlHandler func(ctx context.Context, method, path string, body []byte) (DeviceControlResponse, error)

// Status is the full status snapshot exposed to Android. Its JSON encoding is
// consumed by TunnelModels.kt (TunnelStatus.fromJson).
type Status struct {
	State                     string                  `json:"state"`
	Detail                    string                  `json:"detail"`
	SessionName               string                  `json:"session_name"`
	ScreenOn                  bool                    `json:"screen_on"`
	DeviceControlArmed        bool                    `json:"device_control_armed"`
	IdleTimeoutSeconds        int                     `json:"idle_timeout_seconds"`
	IdleRemainingSeconds      int                     `json:"idle_remaining_seconds"`
	ReconnectGraceSeconds     int                     `json:"reconnect_grace_seconds"`
	ReconnectRemainingSeconds int                     `json:"reconnect_remaining_seconds"`
	ActiveConnections         int                     `json:"active_connections"`
	ConnectedSinceUnix        int64                   `json:"connected_since_unix"`
	LastActivityUnix          int64                   `json:"last_activity_unix"`
	LastSleepUnix             int64                   `json:"last_sleep_unix"`
	Channels                  map[string]ChannelStats `json:"channels"`
	LastError                 string                  `json:"last_error"`
}

// ControlPlaneClient is the subset of *r2crypt.Client used by the engine.
type ControlPlaneClient interface {
	GetSession(ctx context.Context, sessionName string) (*r2crypt.SessionEntry, map[string]any, error)
	GetControlState(ctx context.Context, sessionName string) (*r2crypt.ControlState, error)
	GetLease(ctx context.Context, sessionName string) (*r2crypt.LeaseState, error)
	ReadQuotas(ctx context.Context) ([]byte, error)
}

// Options configures an Engine. Zero values select production defaults, and
// injectable hooks allow deterministic testing without Google/R2.
type Options struct {
	HTTPClient                 *http.Client
	WSDialer                   *websocket.Dialer
	ColabDomain                string
	ControlPlane               ControlPlaneClient
	DialSSHTransport           func(ctx context.Context, sess *r2crypt.SessionEntry, proxyToken string) (sshclient.Transport, error)
	CleanupSSHD                func(ctx context.Context, runtimeURL, proxyToken, kernelID string) (string, error)
	RefreshOAuth               func(ctx context.Context) (string, error)
	ListAssignments            func(ctx context.Context, accessToken string) ([]colab.Assignment, error)
	SocksOptions               socks5.Options
	ListenAddr                 string
	KeepAliveInterval          time.Duration
	KeepAliveMaxCount          int
	IdleCheckInterval          time.Duration
	IdleNoiseWindow            time.Duration
	IdleActivityThresholdBytes int64
	ConflictFastRetryDelay     time.Duration
	ConflictRetryDelays        []time.Duration
	ReconnectBackoff           []time.Duration
	OfflineProbeInterval       time.Duration
	WarmCacheTTL               time.Duration
	LocalHoldTimeout           time.Duration
	Now                        func() time.Time
	OnStatus                   func(Status)
	// MaxConcurrentBulkAssets caps concurrent GET /api/assets/* downloads over
	// the t3 forward to prevent Head-of-Line blocking on the single Colab SSH
	// WebSocket. Zero selects the default (1); a negative value disables bulk
	// asset pacing (raw TCP passthrough).
	MaxConcurrentBulkAssets int
}

// warmSession is the last verified CPU-only session target kept in RAM for
// fast-path reconnects within WarmCacheTTL.
type warmSession struct {
	runtimeURL         string
	proxyToken         string
	kernelID           string
	endpoint           string
	sessionFingerprint string
	verifiedAt         time.Time
}

type channelState struct {
	port    int
	enabled bool
	active  int
	tx      int64
	rx      int64
}

type forwardRuntime struct {
	rule bundle.ForwardRule
	ln   net.Listener
	port int
}

// Engine owns local listeners, the on-demand SSH connection, the reverse SOCKS
// listener and the smart idle monitor.
type Engine struct {
	cfg        *bundle.Payload
	stateDir   string
	opts       Options
	now        func() time.Time
	listenHost string

	tofu             *sshclient.TOFUStore
	controlPlane     ControlPlaneClient
	colabClient      *colab.Client
	refreshOAuth     func(context.Context) (string, error)
	listAssignments  func(context.Context, string) ([]colab.Assignment, error)
	dialSSHTransport func(context.Context, *r2crypt.SessionEntry, string) (sshclient.Transport, error)
	cleanupSSHD      func(context.Context, string, string, string) (string, error)
	socksServer      *socks5.Server

	tokenMu      sync.Mutex
	cachedToken  string
	cachedExpiry time.Time

	quotasCacheMu sync.Mutex

	mu                    sync.Mutex
	state                 string
	detail                string
	screenOn              bool
	deviceControlArmed    bool
	deviceControlHandler  DeviceControlHandler
	idleTimeoutSeconds    int
	connectedSince        time.Time
	lastActivity          time.Time
	lastSleep             time.Time
	noiseWindowStart      time.Time
	noiseWindowBytes      int64
	lastError             string
	statusThrottleAt      time.Time
	uiAttached            atomic.Bool
	idleSignal            chan struct{}
	channels              map[string]*channelState
	forwards              []forwardRuntime
	localConns            map[net.Conn]struct{}
	ssh                   *sshclient.Client
	connGen               uint64
	connCancel            context.CancelFunc
	connCtx               context.Context
	bulkGate              *bulkAssetGate
	socksLn               net.Listener
	deviceControlLn       net.Listener
	deviceControlServer   *http.Server
	deviceControlDone     chan struct{}
	connectCancel         context.CancelFunc
	connectGen            uint64
	reconnectGraceSeconds int
	networkOnline         bool
	reconnectDeadline     time.Time
	reconnectGen          uint64
	reconnectCancel       context.CancelFunc
	reconnectCtx          context.Context
	reconnectWake         chan struct{}
	warmCache             *warmSession
	connWaitCh            chan struct{}
	started               bool
	stopped               bool
	baseCtx               context.Context
	baseCancel            context.CancelFunc
	wg                    sync.WaitGroup
	flight                flightGroup

	memTrimMu   sync.Mutex
	lastMemTrim time.Time

	emitMu      sync.Mutex
	emitRunning bool
	emitPending bool
}

// NewEngine validates cfg and prepares an Engine in StateStopped. No network
// or listener activity happens until StartStandby or WakeNow is called.
func NewEngine(cfg *bundle.Payload, stateDir string, opts Options) (*Engine, error) {
	if cfg == nil {
		return nil, errors.New("tunnel: nil config")
	}
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	if strings.TrimSpace(stateDir) == "" {
		return nil, errors.New("tunnel: stateDir must not be empty")
	}
	tofu, err := sshclient.NewTOFUStore(stateDir, cfg.SessionName)
	if err != nil {
		return nil, err
	}
	listenHost, err := resolveListenHost(opts.ListenAddr)
	if err != nil {
		return nil, err
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		var tr *http.Transport
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			tr = dt.Clone()
		} else {
			tr = &http.Transport{}
		}
		tr.MaxIdleConnsPerHost = 4
		httpClient = &http.Client{Transport: tr}
	}
	wsDialer := opts.WSDialer
	if wsDialer == nil {
		wsDialer = websocket.DefaultDialer
	}
	colabDomain := strings.TrimSpace(opts.ColabDomain)
	if colabDomain == "" {
		colabDomain = colab.DefaultColabDomain
	}

	e := &Engine{
		cfg:                   cfg,
		stateDir:              stateDir,
		opts:                  opts,
		now:                   nowFn,
		listenHost:            listenHost,
		tofu:                  tofu,
		screenOn:              true,
		idleTimeoutSeconds:    cfg.IdleTimeoutSeconds,
		reconnectGraceSeconds: cfg.EffectiveReconnectGraceSeconds(),
		networkOnline:         true,
		reconnectWake:         make(chan struct{}, 1),
		connWaitCh:            make(chan struct{}),
		channels:              make(map[string]*channelState),
		localConns:            make(map[net.Conn]struct{}),
		idleSignal:            make(chan struct{}, 1),
		state:                 StateStopped,
	}
	e.opts.HTTPClient = httpClient
	e.opts.WSDialer = wsDialer
	e.opts.ColabDomain = colabDomain
	bulkLimit := opts.MaxConcurrentBulkAssets
	if bulkLimit == 0 {
		bulkLimit = defaultMaxConcurrentBulkAssets
	}
	if bulkLimit > 0 {
		e.bulkGate = newBulkAssetGate(bulkLimit)
	}
	if opts.ListenAddr == "" {
		e.opts.ListenAddr = defaultListenAddr
	}
	if opts.KeepAliveInterval == 0 {
		e.opts.KeepAliveInterval = defaultKeepAliveInterval
	}
	if opts.KeepAliveMaxCount == 0 {
		e.opts.KeepAliveMaxCount = defaultKeepAliveMaxCount
	}
	// IdleCheckInterval <= 0 is intentionally preserved: production relies on
	// the event-driven idle timer (zero polling wakeups while screen is on).
	if opts.IdleNoiseWindow <= 0 {
		e.opts.IdleNoiseWindow = defaultIdleNoiseWindow
	}
	if opts.IdleActivityThresholdBytes <= 0 {
		e.opts.IdleActivityThresholdBytes = defaultIdleActivityThresholdBytes
	}
	if opts.ConflictFastRetryDelay <= 0 {
		e.opts.ConflictFastRetryDelay = defaultConflictFastRetryDelay
	}
	switch {
	case len(opts.ConflictRetryDelays) > 0:
		e.opts.ConflictRetryDelays = append([]time.Duration(nil), opts.ConflictRetryDelays...)
	case opts.ConflictFastRetryDelay > 0:
		e.opts.ConflictRetryDelays = []time.Duration{opts.ConflictFastRetryDelay}
	default:
		e.opts.ConflictRetryDelays = append([]time.Duration(nil), defaultConflictRetryDelays...)
	}
	if len(opts.ReconnectBackoff) > 0 {
		e.opts.ReconnectBackoff = append([]time.Duration(nil), opts.ReconnectBackoff...)
	} else {
		e.opts.ReconnectBackoff = append([]time.Duration(nil), defaultReconnectBackoff...)
	}
	if opts.OfflineProbeInterval <= 0 {
		e.opts.OfflineProbeInterval = defaultOfflineProbeInterval
	}
	if opts.WarmCacheTTL <= 0 {
		e.opts.WarmCacheTTL = defaultWarmCacheTTL
	}
	if opts.LocalHoldTimeout <= 0 {
		e.opts.LocalHoldTimeout = defaultLocalHoldTimeout
	}

	if opts.ControlPlane != nil {
		e.controlPlane = opts.ControlPlane
	} else {
		cp, err := r2crypt.NewClient(r2crypt.Config{
			Endpoint:           cfg.R2Crypt.Endpoint,
			Bucket:             cfg.R2Crypt.Bucket,
			BucketPrefix:       cfg.R2Crypt.BucketPrefix,
			Prefix:             cfg.R2Crypt.Prefix,
			AccessKeyID:        cfg.R2Crypt.AccessKeyID,
			SecretAccessKey:    cfg.R2Crypt.SecretAccessKey,
			CryptPassword:      cfg.R2Crypt.CryptPassword,
			CryptPassword2:     cfg.R2Crypt.CryptPassword2,
			PasswordIsObscured: cfg.R2Crypt.PasswordIsObscured,
			FilenameEncryption: cfg.R2Crypt.FilenameEncryption,
		}, httpClient)
		if err != nil {
			return nil, fmt.Errorf("tunnel: init R2 control plane: %w", err)
		}
		e.controlPlane = cp
	}

	e.colabClient = colab.NewClient(httpClient, colabDomain)
	if opts.RefreshOAuth != nil {
		e.refreshOAuth = opts.RefreshOAuth
	} else {
		e.refreshOAuth = e.defaultRefreshOAuth
	}
	if opts.ListAssignments != nil {
		e.listAssignments = opts.ListAssignments
	} else {
		e.listAssignments = e.colabClient.ListAssignments
	}
	if opts.DialSSHTransport != nil {
		e.dialSSHTransport = opts.DialSSHTransport
	} else {
		e.dialSSHTransport = e.defaultDialSSHTransport
	}
	if opts.CleanupSSHD != nil {
		e.cleanupSSHD = opts.CleanupSSHD
	} else {
		e.cleanupSSHD = func(ctx context.Context, runtimeURL, proxyToken, kernelID string) (string, error) {
			return colab.CleanupStaleSSHD(ctx, e.opts.HTTPClient, e.opts.WSDialer, runtimeURL, proxyToken, kernelID)
		}
	}

	// Always expose the canonical channels, plus any extra configured forwards.
	for _, name := range []string{"t3", "opencode", "socks5"} {
		e.channels[name] = &channelState{}
	}
	for _, rule := range cfg.Forwards {
		ch := e.channels[rule.Name]
		if ch == nil {
			ch = &channelState{}
			e.channels[rule.Name] = ch
		}
		ch.port = rule.LocalPort
		ch.enabled = rule.Enabled
		e.forwards = append(e.forwards, forwardRuntime{rule: rule, port: rule.LocalPort})
	}
	e.channels["socks5"].port = cfg.ReverseSocksPort
	e.channels["socks5"].enabled = cfg.ReverseSocksPort > 0
	e.channels["device_control"] = &channelState{
		port:    effectiveDeviceControlPort(cfg),
		enabled: true,
	}

	// Account SOCKS5 traffic incrementally per relayed chunk so long-lived
	// transfers update lastActivity and byte counters while still active.
	// OnBytes remains the caller's completion callback and is not routed to
	// addBytes, avoiding double counting of the totals already reported via
	// OnProgress.
	socksOpts := opts.SocksOptions
	userOnProgress := socksOpts.OnProgress
	socksOpts.OnProgress = func(tx, rx int64) {
		e.addBytes("socks5", tx, rx)
		if userOnProgress != nil {
			userOnProgress(tx, rx)
		}
	}
	e.socksServer = socks5.NewServer(socksOpts)

	e.baseCtx, e.baseCancel = context.WithCancel(context.Background())
	return e, nil
}

// validateConfig validates cfg like bundle.Validate but tolerates
// LocalPort==0 placeholders, which let tests request OS-assigned ephemeral
// loopback ports. Real bundles never contain 0.
func validateConfig(cfg *bundle.Payload) error {
	clone := *cfg
	clone.Forwards = make([]bundle.ForwardRule, len(cfg.Forwards))
	for i, rule := range cfg.Forwards {
		if rule.LocalPort < 0 || rule.LocalPort > 65535 {
			return fmt.Errorf("bundle: forwards[%d].local_port must be in 0..65535, got %d", i, rule.LocalPort)
		}
		if rule.LocalPort == 0 {
			// Pick a placeholder port for the generic validator; ephemeral
			// ports are assigned by the kernel at listen time.
			placeholder := 65534 - i
			if placeholder < 1 {
				placeholder = 1
			}
			rule.LocalPort = placeholder
		}
		clone.Forwards[i] = rule
	}
	return clone.Validate()
}

// effectiveDeviceControlPort returns the configured reverse device control
// port, defaulting to bundle.DefaultDeviceControlPort for legacy bundles whose
// DeviceControlPort is 0.
func effectiveDeviceControlPort(cfg *bundle.Payload) int {
	if cfg != nil && cfg.DeviceControlPort > 0 {
		return cfg.DeviceControlPort
	}
	return bundle.DefaultDeviceControlPort
}

// resolveListenHost normalizes ListenAddr to a strictly loopback host.
func resolveListenHost(addr string) (string, error) {
	s := strings.TrimSpace(addr)
	if s == "" {
		return defaultListenAddr, nil
	}
	if s == ":0" {
		return defaultListenAddr, nil
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if port != "0" && port != "" {
			return "", fmt.Errorf("tunnel: listen_addr %q must not specify a non-zero port (use ForwardRule.LocalPort)", addr)
		}
		if host == "" || strings.EqualFold(host, "localhost") {
			return defaultListenAddr, nil
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.IsLoopback() {
			return "", fmt.Errorf("tunnel: listen_addr %q must be a loopback address", addr)
		}
		return ip.String(), nil
	}
	if strings.EqualFold(s, "localhost") {
		return defaultListenAddr, nil
	}
	ip, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil || !ip.IsLoopback() {
		return "", fmt.Errorf("tunnel: listen_addr %q must be a loopback address", addr)
	}
	return ip.String(), nil
}

func (e *Engine) defaultRefreshOAuth(ctx context.Context) (string, error) {
	e.tokenMu.Lock()
	defer e.tokenMu.Unlock()
	now := e.now()
	if e.cachedToken != "" && now.Before(e.cachedExpiry) {
		return e.cachedToken, nil
	}
	tokenURI := strings.TrimSpace(e.cfg.OAuth.TokenURI)
	if tokenURI == "" {
		tokenURI = colab.DefaultTokenURI
	}
	resp, err := colab.RefreshAccessToken(
		ctx,
		e.opts.HTTPClient,
		tokenURI,
		e.cfg.OAuth.ClientID,
		e.cfg.OAuth.ClientSecret,
		e.cfg.OAuth.RefreshToken,
	)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(resp.AccessToken) == "" {
		return "", errors.New("oauth: empty access_token in refresh response")
	}
	ttl := time.Duration(resp.ExpiresIn) * time.Second
	expiry := now
	if ttl > 0 {
		refreshMargin := 60 * time.Second
		if ttl <= refreshMargin {
			refreshMargin = ttl / 2
		}
		expiry = now.Add(ttl - refreshMargin)
	}
	e.cachedToken = resp.AccessToken
	e.cachedExpiry = expiry
	return resp.AccessToken, nil
}

func (e *Engine) defaultDialSSHTransport(ctx context.Context, sess *r2crypt.SessionEntry, proxyToken string) (sshclient.Transport, error) {
	if sess == nil {
		return nil, errors.New("tunnel: sessão ausente para transporte SSH")
	}
	runtimeURL := strings.TrimSpace(sess.URL)
	if runtimeURL == "" {
		return nil, errors.New("tunnel: runtime URL ausente")
	}
	token := proxyToken
	if token == "" {
		token = sess.Token
	}
	if _, err := colab.BuildSSHWSURL(runtimeURL, token); err != nil {
		return nil, err
	}
	label := runtimeURL
	if u, err := url.Parse(runtimeURL); err == nil && u.Host != "" {
		label = u.Host
	}
	dialer := e.opts.WSDialer
	pubKey := e.cfg.SSHPublicKey
	return sshclient.TransportFunc{
		Name: label,
		Fn: func(dialCtx context.Context) (net.Conn, error) {
			return colab.DialSSHWebSocket(dialCtx, dialer, runtimeURL, token, pubKey)
		},
	}, nil
}

// StartStandby binds local 127.0.0.1 listeners for every enabled forward rule
// and enters STANDBY. It performs no SSH, OAuth, R2 or Colab API activity and
// starts no timers.
func (e *Engine) StartStandby() error {
	e.mu.Lock()
	if e.stopped {
		e.mu.Unlock()
		return errors.New("tunnel: engine is stopped")
	}
	if e.started {
		e.mu.Unlock()
		return nil
	}
	bound := make([]net.Listener, 0, len(e.forwards))
	for i := range e.forwards {
		fr := &e.forwards[i]
		if !fr.rule.Enabled {
			continue
		}
		addr := net.JoinHostPort(e.listenHost, strconv.Itoa(fr.rule.LocalPort))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, l := range bound {
				_ = l.Close()
			}
			for j := range e.forwards {
				if e.forwards[j].ln != nil {
					_ = e.forwards[j].ln.Close()
					e.forwards[j].ln = nil
				}
			}
			e.mu.Unlock()
			return fmt.Errorf("tunnel: listen %s (%s): %w", addr, fr.rule.Name, err)
		}
		lnAddr, ok := ln.Addr().(*net.TCPAddr)
		if !ok || !lnAddr.IP.IsLoopback() {
			_ = ln.Close()
			for _, l := range bound {
				_ = l.Close()
			}
			for j := range e.forwards {
				if e.forwards[j].ln != nil {
					_ = e.forwards[j].ln.Close()
					e.forwards[j].ln = nil
				}
			}
			e.mu.Unlock()
			return fmt.Errorf("tunnel: listener for %s is not loopback", fr.rule.Name)
		}
		fr.ln = ln
		fr.port = lnAddr.Port
		bound = append(bound, ln)
		if ch, ok := e.channels[fr.rule.Name]; ok {
			ch.port = lnAddr.Port
		}
	}
	e.started = true
	e.state = StateStandby
	e.detail = "Aguardando atividade"
	e.lastError = ""
	e.broadcastConnWaitersLocked()
	starts := make([]*forwardRuntime, 0, len(e.forwards))
	for i := range e.forwards {
		if e.forwards[i].rule.Enabled && e.forwards[i].ln != nil {
			e.wg.Add(1)
			starts = append(starts, &e.forwards[i])
		}
	}
	// Spawn accept loops while holding mu so Stop cannot race the WaitGroup
	// accounting.
	for _, fr := range starts {
		ln := fr.ln
		go e.acceptLoop(fr, ln)
	}
	e.mu.Unlock()

	e.emitStatus()
	return nil
}

func (e *Engine) acceptLoop(fr *forwardRuntime, ln net.Listener) {
	defer e.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		e.mu.Lock()
		if e.stopped {
			e.mu.Unlock()
			_ = conn.Close()
			return
		}
		e.localConns[conn] = struct{}{}
		e.wg.Add(1)
		e.mu.Unlock()
		go func(c net.Conn) {
			defer e.wg.Done()
			defer func() {
				e.mu.Lock()
				delete(e.localConns, c)
				e.mu.Unlock()
			}()
			e.handleLocalConn(fr, c)
		}(conn)
	}
}

func (e *Engine) handleLocalConn(fr *forwardRuntime, conn net.Conn) {
	defer conn.Close()
	if !e.awaitConnectedForLocalConn(true) {
		return
	}
	if e.bulkGate != nil && isT3HTTPForward(fr.rule) {
		e.handleT3Conn(fr, conn)
		return
	}
	e.relayRawForward(fr, conn, nil)
}

// currentSSHContext returns the context scoped to the active SSH connection, or
// the engine base context when no connection is active.
func (e *Engine) currentSSHContext() context.Context {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.connCtx != nil {
		return e.connCtx
	}
	return e.baseCtx
}

// dialForwardRemote opens the remote TCP channel for fr through the active SSH
// client, invalidating stale SSH connections and retrying once via socket
// activation when the connection dropped right after connect.
func (e *Engine) dialForwardRemote(fr *forwardRuntime) (net.Conn, bool) {
	client, gen := e.currentSSH()
	if client == nil {
		return nil, false
	}
	remoteAddr := net.JoinHostPort(fr.rule.RemoteHost, strconv.Itoa(fr.rule.RemotePort))
	remote, err := client.Dial("tcp", remoteAddr)
	if err != nil {
		// The SSH connection may have dropped right after connect; invalidate it
		// and retry once through a fresh socket activation (or hold for the
		// active reconnect loop when grace is enabled).
		e.invalidateConn(client, gen)
		e.mu.Lock()
		allowRetryTrigger := e.reconnectGraceSeconds == 0
		e.mu.Unlock()
		if !e.awaitConnectedForLocalConn(allowRetryTrigger) {
			return nil, false
		}
		client, gen = e.currentSSH()
		if client == nil {
			return nil, false
		}
		remote, err = client.Dial("tcp", remoteAddr)
		if err != nil {
			return nil, false
		}
	}
	return remote, true
}

// relayRawForward relays a local client connection verbatim to the remote
// forward target, optionally writing prefix bytes first.
func (e *Engine) relayRawForward(fr *forwardRuntime, client net.Conn, prefix []byte) {
	remote, ok := e.dialForwardRemote(fr)
	if !ok {
		return
	}
	defer remote.Close()

	e.channelActive(fr.rule.Name, 1)
	defer e.channelActive(fr.rule.Name, -1)
	if len(prefix) > 0 {
		w := &countingWriter{w: remote, onBytes: func(n int64) { e.addBytes(fr.rule.Name, n, 0) }}
		if _, err := io.Copy(w, bytes.NewReader(prefix)); err != nil {
			return
		}
	}
	e.relayStream(fr.rule.Name, client, remote)
}

// awaitConnectedForLocalConn waits for an in-flight connect or reconnect loop
// to reach CONNECTED (bounded by LocalHoldTimeout) before forwarding a local
// socket. When allowTrigger is true it also behaves like socket activation
// and triggers an immediate ensureConnected attempt from idle/error states.
func (e *Engine) awaitConnectedForLocalConn(allowTrigger bool) bool {
	holdDeadline := time.Now().Add(e.opts.LocalHoldTimeout)
	waiting := false
	for {
		e.mu.Lock()
		if e.stopped {
			e.mu.Unlock()
			return false
		}
		state := e.state
		if state == StateConnected {
			e.mu.Unlock()
			return true
		}
		if state == StateConnecting || state == StateReconnecting {
			waiting = true
			waitCh := e.connWaitCh
			baseCtx := e.baseCtx
			e.mu.Unlock()
			remaining := time.Until(holdDeadline)
			if remaining <= 0 || waitCh == nil || baseCtx == nil {
				return false
			}
			timer := time.NewTimer(remaining)
			select {
			case <-waitCh:
				timer.Stop()
				continue
			case <-timer.C:
				return false
			case <-baseCtx.Done():
				timer.Stop()
				return false
			}
		}
		e.mu.Unlock()
		if waiting || !allowTrigger {
			// Released from hold because the engine left CONNECTING/RECONNECTING
			// without reaching CONNECTED (STANDBY, ERROR, VM_*, STOPPED), or
			// triggering is disabled on the stale-retry path.
			return false
		}

		if err := e.ensureConnected(); err != nil {
			e.mu.Lock()
			st := e.state
			e.mu.Unlock()
			if st == StateConnecting || st == StateReconnecting {
				waiting = true
				continue
			}
			return false
		}
		return true
	}
}

func (e *Engine) currentSSH() (*sshclient.Client, uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ssh, e.connGen
}

func (e *Engine) invalidateConn(client *sshclient.Client, gen uint64) {
	e.mu.Lock()
	if e.stopped || e.connGen != gen || e.ssh != client {
		e.mu.Unlock()
		return
	}
	res := e.detachActiveLocked()
	if e.reconnectGraceSeconds > 0 {
		e.lastError = "canal SSH indisponível"
		e.startReconnectLocked(e.now(), "Conexão SSH perdida — reconectando...", res)
		e.mu.Unlock()
		return
	}
	e.state = StateError
	e.detail = "Conexão SSH perdida"
	e.lastError = "canal SSH indisponível"
	e.broadcastConnWaitersLocked()
	e.mu.Unlock()
	res.closeDeviceControlAndCancel()
	if res.ssh != nil {
		_ = res.ssh.Close()
	}
	e.emitStatus()
}

var relayBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, relayBufSize)
		return &buf
	},
}

func (e *Engine) relayStream(channel string, client, remote net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		bufPtr := relayBufPool.Get().(*[]byte)
		defer func() {
			relayBufPool.Put(bufPtr)
			done <- struct{}{}
		}()
		w := &countingWriter{w: remote, onBytes: func(n int64) { e.addBytes(channel, n, 0) }}
		_, _ = io.CopyBuffer(w, client, *bufPtr)
		closeWriteConn(remote)
	}()
	go func() {
		bufPtr := relayBufPool.Get().(*[]byte)
		defer func() {
			relayBufPool.Put(bufPtr)
			done <- struct{}{}
		}()
		w := &countingWriter{w: client, onBytes: func(n int64) { e.addBytes(channel, 0, n) }}
		_, _ = io.CopyBuffer(w, remote, *bufPtr)
		closeWriteConn(client)
	}()
	<-done
	<-done
}

type countingWriter struct {
	w       io.Writer
	onBytes func(int64)
}

func (w *countingWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if n > 0 {
		w.onBytes(int64(n))
	}
	return n, err
}

func closeWriteConn(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err == nil {
			return
		}
	}
	_ = c.Close()
}

// ensureConnected deduplicates concurrent connection attempts via singleflight
// semantics and returns immediately when the SSH connection is already live.
func (e *Engine) ensureConnected() error {
	for {
		e.mu.Lock()
		if e.stopped {
			e.mu.Unlock()
			return errEngineStopped
		}
		if !e.started {
			e.mu.Unlock()
			return errEngineNotStarted
		}
		if e.state == StateConnected && e.ssh != nil {
			done := e.ssh.Done()
			select {
			case <-done:
				e.ssh = nil
				e.connectedSince = time.Time{}
			default:
				e.mu.Unlock()
				return nil
			}
		}
		gen := e.connectGen
		e.mu.Unlock()

		key := "connect-" + strconv.FormatUint(gen, 10)
		_, err := e.flight.Do(key, func() (any, error) {
			return nil, e.connectOnce(gen)
		})
		if err == nil {
			return nil
		}
		if errors.Is(err, errConnectSuperseded) {
			e.mu.Lock()
			stopped := e.stopped
			started := e.started
			newGen := e.connectGen
			state := e.state
			online := e.networkOnline
			e.mu.Unlock()
			if stopped {
				return errEngineStopped
			}
			if !started {
				return errEngineNotStarted
			}
			if newGen != gen && state != StateStandby {
				if state == StateReconnecting && !online {
					// Offline reconnect waits for networkOnline before retrying.
					return err
				}
				continue
			}
			return err
		}
		return err
	}
}

func (e *Engine) connectOnce(gen uint64) error {
	e.mu.Lock()
	if e.stopped {
		e.mu.Unlock()
		return errEngineStopped
	}
	if !e.started {
		e.mu.Unlock()
		return errEngineNotStarted
	}
	if e.connectGen != gen {
		e.mu.Unlock()
		return errConnectSuperseded
	}
	if e.state == StateConnected && e.ssh != nil {
		select {
		case <-e.ssh.Done():
			e.ssh = nil
			e.connectedSince = time.Time{}
		default:
			e.mu.Unlock()
			return nil
		}
	}
	reconnecting := e.state == StateReconnecting
	if !reconnecting {
		e.state = StateConnecting
		e.detail = "Conectando à VM Colab..."
		e.lastError = ""
	}
	baseCtx := e.baseCtx
	attemptTimeout := defaultConnectTimeout
	if reconnecting && e.reconnectCtx != nil {
		baseCtx = e.reconnectCtx
		if !e.reconnectDeadline.IsZero() {
			remaining := e.reconnectDeadline.Sub(e.now())
			if remaining <= 0 {
				e.mu.Unlock()
				return context.DeadlineExceeded
			}
			if remaining < attemptTimeout {
				attemptTimeout = remaining
			}
		}
	}
	oldCancel := e.connectCancel
	e.mu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
	e.emitStatus()

	ctx, cancel := context.WithTimeout(baseCtx, attemptTimeout)
	defer cancel()
	e.mu.Lock()
	if e.stopped || e.connectGen != gen {
		e.mu.Unlock()
		return errConnectSuperseded
	}
	e.connectCancel = cancel
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		if e.connectGen == gen {
			e.connectCancel = nil
		}
		e.mu.Unlock()
	}()

	if err := e.doConnect(ctx, gen); err != nil {
		e.handleConnectFailure(gen, err)
		return err
	}
	return nil
}

type vmBlockedError struct {
	state  string
	detail string
}

func (e *vmBlockedError) Error() string { return e.detail }

func (e *Engine) handleConnectFailure(gen uint64, err error) {
	e.mu.Lock()
	if e.stopped || e.connectGen != gen {
		e.mu.Unlock()
		return
	}
	if e.state == StateReconnecting {
		// The reconnect loop classifies errors and owns terminal transitions.
		e.mu.Unlock()
		return
	}
	blocked, blockedErr := errors.AsType[*vmBlockedError](err)
	switch {
	case blockedErr:
		e.state = blocked.state
		e.detail = blocked.detail
		e.lastError = ""
		e.broadcastConnWaitersLocked()
	case errors.Is(err, errConnectSuperseded):
		// A newer attempt owns the state.
	case errors.Is(err, context.Canceled) && e.state == StateStandby:
		// SleepNow already moved the engine to STANDBY.
	default:
		e.state = StateError
		e.detail = "Falha ao conectar"
		e.lastError = err.Error()
		e.broadcastConnWaitersLocked()
	}
	e.mu.Unlock()
	e.emitStatus()
}

func (e *Engine) closeIdleHTTP() {
	if e == nil || e.opts.HTTPClient == nil {
		return
	}
	e.opts.HTTPClient.CloseIdleConnections()
}

// scheduleMemoryTrim runs a throttled asynchronous GC + OS memory release.
// It uses real wall-clock time so fake clocks in tests do not disable it.
func (e *Engine) scheduleMemoryTrim() {
	if e == nil {
		return
	}
	now := time.Now()
	e.memTrimMu.Lock()
	if !e.lastMemTrim.IsZero() && now.Sub(e.lastMemTrim) < minMemTrimInterval {
		e.memTrimMu.Unlock()
		return
	}
	e.lastMemTrim = now
	e.memTrimMu.Unlock()
	go func() {
		debug.FreeOSMemory()
	}()
}

func (e *Engine) setConnectingDetail(gen uint64, detail string) {
	e.mu.Lock()
	if e.stopped || e.connectGen != gen {
		e.mu.Unlock()
		return
	}
	if e.state != StateReconnecting {
		e.state = StateConnecting
	}
	e.detail = detail
	e.lastError = ""
	e.mu.Unlock()
	e.emitStatus()
}

func (e *Engine) doConnect(ctx context.Context, gen uint64) error {
	session := e.cfg.SessionName

	var (
		client            *sshclient.Client
		warmUsed          bool
		runtimeURL        string
		proxyToken        string
		kernelID          string
		preferredEndpoint string
		fp                string
	)

	// Fast path: try the last verified CPU-only, TOFU-checked session target
	// kept in RAM before touching R2, OAuth or ListAssignments.
	if warm := e.loadWarmCache(); warm != nil {
		if e.now().Sub(warm.verifiedAt) < e.opts.WarmCacheTTL {
			c, err := e.connectWarmSession(ctx, gen, warm)
			if err == nil {
				client = c
				warmUsed = true
				runtimeURL = warm.runtimeURL
				proxyToken = warm.proxyToken
				kernelID = warm.kernelID
				preferredEndpoint = warm.endpoint
				fp = warm.sessionFingerprint
			} else if ctx.Err() != nil {
				return ctx.Err()
			} else {
				// Any non-resolved fast-path failure invalidates the warm cache
				// and transparently falls back to the full cold path below.
				e.clearWarmCache()
			}
		} else {
			e.clearWarmCache()
		}
	}

	if client == nil {
		// Cold path: fetch control.json, lease.json and sessions.json in
		// parallel, then preserve exact check precedence.
		var (
			sess     *r2crypt.SessionEntry
			raw      map[string]any
			ctrl     *r2crypt.ControlState
			ctrlErr  error
			lease    *r2crypt.LeaseState
			leaseErr error
			sessErr  error
		)
		if e.controlPlane != nil {
			var r2wg sync.WaitGroup
			r2wg.Add(3)
			go func() {
				defer r2wg.Done()
				ctrl, ctrlErr = e.controlPlane.GetControlState(ctx, session)
			}()
			go func() {
				defer r2wg.Done()
				lease, leaseErr = e.controlPlane.GetLease(ctx, session)
			}()
			go func() {
				defer r2wg.Done()
				sess, raw, sessErr = e.controlPlane.GetSession(ctx, session)
			}()
			r2wg.Wait()
		}

		// Step A: control.json "stopped" blocks any connection attempt.
		if ctrlErr != nil && !errors.Is(ctrlErr, r2crypt.ErrNotFound) {
			return fmt.Errorf("ler control.json: %w", ctrlErr)
		}
		if ctrlErr == nil && ctrl != nil && strings.EqualFold(strings.TrimSpace(ctrl.Status), "stopped") {
			e.clearWarmCache()
			return &vmBlockedError{state: StateVMStopped, detail: "VM parada intencionalmente (control.json)"}
		}

		// Step B: an active lease means a recycle is in progress.
		if leaseErr != nil && !errors.Is(leaseErr, r2crypt.ErrNotFound) {
			return fmt.Errorf("ler lease.json: %w", leaseErr)
		}
		if leaseErr == nil && lease != nil && lease.ExpiresTS > float64(e.now().Unix()) {
			e.clearWarmCache()
			return &vmBlockedError{state: StateVMRecycling, detail: "VM em reciclagem por " + lease.Owner}
		}

		// Step C: sessions.json is optional, but when present its fingerprint
		// drives TOFU host-key rotation.
		if sessErr != nil {
			if !errors.Is(sessErr, r2crypt.ErrNotFound) {
				return fmt.Errorf("ler sessions.json: %w", sessErr)
			}
			sess = nil
			raw = nil
		}
		fp = sshclient.SessionEntryFingerprint(raw)
		if _, err := e.tofu.SyncFingerprint(fp); err != nil {
			return fmt.Errorf("sincronizar fingerprint TOFU: %w", err)
		}
		if sess != nil {
			preferredEndpoint = sess.Endpoint
		}

		// Step D: refresh OAuth and pick a strictly CPU-only assignment. Never
		// create or allocate a runtime.
		accessToken, err := e.refreshOAuth(ctx)
		if err != nil {
			if isPermanentAuthError(err) {
				e.clearCachedOAuthToken()
				e.clearWarmCache()
			}
			return fmt.Errorf("renovar token OAuth: %w", err)
		}
		if strings.TrimSpace(accessToken) == "" {
			return errors.New("token OAuth vazio")
		}
		assignments, err := e.listAssignments(ctx, accessToken)
		if err != nil {
			if isPermanentAuthError(err) {
				e.clearCachedOAuthToken()
				e.clearWarmCache()
			}
			return fmt.Errorf("listar assignments: %w", err)
		}
		if len(assignments) == 0 {
			e.clearWarmCache()
			return &vmBlockedError{state: StateVMStopped, detail: "Nenhuma VM Colab ativa no momento"}
		}
		chosen, findErr := colab.FindCPUAssignment(assignments, preferredEndpoint)
		if findErr != nil {
			if ce, ok := errors.AsType[*colab.ColabError](findErr); ok && ce.Kind == colab.ErrKindNotFound {
				e.clearWarmCache()
				return &vmBlockedError{
					state:  StateVMStopped,
					detail: fmt.Sprintf("Sessão %s não encontrada no Colab (VM parada)", session),
				}
			}
			return findErr
		}
		if chosen == nil {
			return errors.New("nenhum assignment CPU disponível")
		}
		// Validate again defensively: the assignment we use must be CPU-only.
		if err := colab.ValidateCPUOnly(*chosen); err != nil {
			return err
		}

		runtimeURL = ""
		proxyToken = ""
		kernelID = ""
		if sess != nil {
			runtimeURL = strings.TrimSpace(sess.URL)
			proxyToken = strings.TrimSpace(sess.Token)
			kernelID = sess.KernelID
		}
		if tok := strings.TrimSpace(chosen.RuntimeProxyInfo.Token); tok != "" {
			proxyToken = tok
		}
		if u := strings.TrimSpace(chosen.RuntimeProxyInfo.URL); u != "" {
			runtimeURL = u
		}
		if runtimeURL == "" && (strings.HasPrefix(chosen.Endpoint, "http://") || strings.HasPrefix(chosen.Endpoint, "https://")) {
			runtimeURL = chosen.Endpoint
		}
		if runtimeURL == "" || proxyToken == "" {
			return errors.New("credenciais do runtime ausentes (url/token)")
		}

		// Step E: connect SSH, handling 429 conflict and TOFU mismatch once each.
		resolved := &r2crypt.SessionEntry{
			Name:     session,
			URL:      runtimeURL,
			Token:    proxyToken,
			Endpoint: preferredEndpoint,
			KernelID: kernelID,
		}
		if sess != nil {
			cp := *sess
			cp.URL = runtimeURL
			cp.Token = proxyToken
			if cp.KernelID == "" {
				cp.KernelID = kernelID
			}
			resolved = &cp
		}
		sshCfg := sshclient.Config{
			PrivateKeyPEM:     e.cfg.SSHPrivateKeyPEM,
			HostKeyCallback:   e.tofu.HostKeyCallback(),
			KeepAliveInterval: e.opts.KeepAliveInterval,
			KeepAliveMaxCount: e.opts.KeepAliveMaxCount,
		}
		connectSSH := func() (*sshclient.Client, error) {
			transport, err := e.dialSSHTransport(ctx, resolved, proxyToken)
			if err != nil {
				return nil, err
			}
			return sshclient.Connect(ctx, transport, sshCfg)
		}

		client, err = e.connectSSHWithConflictRetry(ctx, gen, connectSSH, runtimeURL, proxyToken, kernelID)
		if err != nil && sshclient.IsHostKeyMismatch(err) {
			// Re-check sessions.json once. Only a changed fingerprint (recycled VM)
			// authorizes resetting TOFU; otherwise fail closed.
			var newFP string
			var newSess *r2crypt.SessionEntry
			if e.controlPlane != nil {
				ns, nr, gErr := e.controlPlane.GetSession(ctx, session)
				if gErr == nil {
					newFP = sshclient.SessionEntryFingerprint(nr)
					newSess = ns
				}
			}
			if newFP != "" && newFP != fp {
				if _, syncErr := e.tofu.SyncFingerprint(newFP); syncErr != nil {
					return fmt.Errorf("rotacionar TOFU: %w", syncErr)
				}
				if newSess != nil {
					if u := strings.TrimSpace(newSess.URL); u != "" {
						resolved.URL = u
					}
					if tok := strings.TrimSpace(newSess.Token); tok != "" {
						resolved.Token = tok
					}
				}
				client, err = connectSSH()
				if err != nil {
					return fmt.Errorf("SSH após rotação de host key: %w", err)
				}
			} else {
				return fmt.Errorf("host key SSH mudou sem reciclagem da VM: %w", err)
			}
		}
		if err != nil {
			return err
		}
	}

	// Step F: reverse SOCKS5 listener over SSH (-R), when enabled, and the
	// reverse device control HTTP listener on the exact same SSH client. Both
	// listeners live exclusively over SSH channels: zero local TCP port is
	// bound on Android for device control.
	var socksLn net.Listener
	if e.cfg.ReverseSocksPort > 0 {
		ln, listenErr := client.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", e.cfg.ReverseSocksPort))
		if listenErr != nil {
			_ = client.Close()
			return fmt.Errorf("ativar reverse SOCKS5: %w", listenErr)
		}
		socksLn = ln
	}
	deviceControlPort := effectiveDeviceControlPort(e.cfg)
	deviceControlLn, listenErr := client.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", deviceControlPort))
	if listenErr != nil {
		if socksLn != nil {
			_ = socksLn.Close()
		}
		_ = client.Close()
		return fmt.Errorf("ativar device control HTTP: %w", listenErr)
	}
	deviceControlServer := &http.Server{
		Handler:           http.HandlerFunc(e.handleDeviceControlHTTP),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       40 * time.Second,
		WriteTimeout:      deviceControlWriteTimeout,
		IdleTimeout:       deviceControlIdleTimeout,
	}
	deviceControlDone := make(chan struct{})

	// Step G: publish the connected state and start connection-scoped
	// goroutines (idle monitor, drop watcher, reverse SOCKS accept loop and
	// device control HTTP server).
	e.mu.Lock()
	if e.stopped || e.connectGen != gen {
		e.mu.Unlock()
		if socksLn != nil {
			_ = socksLn.Close()
		}
		_ = deviceControlServer.Close()
		_ = deviceControlLn.Close()
		_ = client.Close()
		return errConnectSuperseded
	}
	now := e.now()
	e.ssh = client
	e.socksLn = socksLn
	e.deviceControlLn = deviceControlLn
	e.deviceControlServer = deviceControlServer
	e.deviceControlDone = deviceControlDone
	e.connGen++
	cgen := e.connGen
	connCtx, connCancel := context.WithCancel(e.baseCtx)
	e.connCtx = connCtx
	e.connCancel = connCancel
	e.state = StateConnected
	e.detail = "Conectado"
	e.lastError = ""
	e.connectedSince = now
	e.lastActivity = now
	e.noiseWindowStart = time.Time{}
	e.noiseWindowBytes = 0
	e.statusThrottleAt = time.Time{}
	e.networkOnline = true
	e.reconnectDeadline = time.Time{}
	if !warmUsed {
		e.warmCache = &warmSession{
			runtimeURL:         runtimeURL,
			proxyToken:         proxyToken,
			kernelID:           kernelID,
			endpoint:           preferredEndpoint,
			sessionFingerprint: fp,
			verifiedAt:         now,
		}
	}
	e.broadcastConnWaitersLocked()

	e.wg.Add(2)
	go func() {
		defer e.wg.Done()
		e.idleMonitor(client, connCtx, cgen)
	}()
	go func() {
		defer e.wg.Done()
		e.connWatcher(client, connCtx, cgen)
	}()
	if socksLn != nil {
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			e.socksAcceptLoop(connCtx, socksLn)
		}()
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer close(deviceControlDone)
		_ = deviceControlServer.Serve(deviceControlLn)
	}()
	e.mu.Unlock()

	e.emitStatus()
	return nil
}

func (e *Engine) connectWarmSession(ctx context.Context, gen uint64, warm *warmSession) (*sshclient.Client, error) {
	resolved := &r2crypt.SessionEntry{
		Name:     e.cfg.SessionName,
		URL:      warm.runtimeURL,
		Token:    warm.proxyToken,
		Endpoint: warm.endpoint,
		KernelID: warm.kernelID,
	}
	sshCfg := sshclient.Config{
		PrivateKeyPEM:     e.cfg.SSHPrivateKeyPEM,
		HostKeyCallback:   e.tofu.HostKeyCallback(),
		KeepAliveInterval: e.opts.KeepAliveInterval,
		KeepAliveMaxCount: e.opts.KeepAliveMaxCount,
	}
	connectSSH := func() (*sshclient.Client, error) {
		transport, err := e.dialSSHTransport(ctx, resolved, warm.proxyToken)
		if err != nil {
			return nil, err
		}
		return sshclient.Connect(ctx, transport, sshCfg)
	}
	return e.connectSSHWithConflictRetry(ctx, gen, connectSSH, warm.runtimeURL, warm.proxyToken, warm.kernelID)
}

func (e *Engine) connectSSHWithConflictRetry(ctx context.Context, gen uint64, connect func() (*sshclient.Client, error), runtimeURL, proxyToken, kernelID string) (*sshclient.Client, error) {
	client, err := connect()
	if err == nil || !colab.IsConflict429(err) {
		return client, err
	}
	delays := e.opts.ConflictRetryDelays
	total := len(delays)
	var lastCleanupErr error
	for i, delay := range delays {
		attempt := i + 1
		if ctx.Err() != nil {
			e.closeIdleHTTP()
			return nil, ctx.Err()
		}
		e.setConnectingDetail(gen, fmt.Sprintf("Limpando sessão antiga (%d/%d)...", attempt, total))
		if attempt == 1 || attempt == 3 {
			if _, cleanupErr := e.cleanupSSHD(ctx, runtimeURL, proxyToken, kernelID); cleanupErr != nil {
				lastCleanupErr = cleanupErr
			} else {
				lastCleanupErr = nil
			}
		}
		if waitErr := sleepContext(ctx, applyRetryJitter(delay)); waitErr != nil {
			e.closeIdleHTTP()
			return nil, waitErr
		}
		client, err = connect()
		if err == nil || !colab.IsConflict429(err) {
			e.closeIdleHTTP()
			if err == nil {
				return client, nil
			}
			return nil, err
		}
	}
	e.closeIdleHTTP()
	if lastCleanupErr != nil {
		return nil, fmt.Errorf("SSH após %d tentativas de limpeza de sessão 429 (cleanup falhou: %v): %w", total, lastCleanupErr, err)
	}
	return nil, fmt.Errorf("SSH após %d tentativas de limpeza de sessão 429: %w", total, err)
}

func (e *Engine) loadWarmCache() *warmSession {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.warmCache == nil {
		return nil
	}
	cp := *e.warmCache
	return &cp
}

func (e *Engine) clearWarmCache() {
	e.mu.Lock()
	e.warmCache = nil
	e.mu.Unlock()
}

func (e *Engine) clearCachedOAuthToken() {
	e.tokenMu.Lock()
	e.cachedToken = ""
	e.cachedExpiry = time.Time{}
	e.tokenMu.Unlock()
}

func isPermanentAuthError(err error) bool {
	if err == nil {
		return false
	}
	if ce, ok := errors.AsType[*colab.ColabError](err); ok {
		if ce.Kind == colab.ErrKindAuth {
			return true
		}
		if ce.StatusCode == http.StatusBadRequest || ce.StatusCode == http.StatusUnauthorized || ce.StatusCode == http.StatusForbidden {
			return true
		}
	}
	return strings.Contains(strings.ToLower(err.Error()), "invalid_grant")
}

func isPolicyError(err error) bool {
	ce, ok := errors.AsType[*colab.ColabError](err)
	return ok && ce.Kind == colab.ErrKindPolicy
}

func formatGraceDurationLabel(seconds int) string {
	if seconds <= 0 {
		return "0 s"
	}
	if seconds%60 == 0 {
		return fmt.Sprintf("%d min", seconds/60)
	}
	if seconds > 60 {
		return fmt.Sprintf("%d min %d s", seconds/60, seconds%60)
	}
	return fmt.Sprintf("%d s", seconds)
}

// broadcastConnWaitersLocked releases every local-connection waiter on a
// transition to CONNECTED or out of a waiting state. Caller holds e.mu.
func (e *Engine) broadcastConnWaitersLocked() {
	if e.connWaitCh != nil {
		close(e.connWaitCh)
	}
	e.connWaitCh = make(chan struct{})
}

func (e *Engine) signalReconnectWake() {
	if e.reconnectWake == nil {
		return
	}
	select {
	case e.reconnectWake <- struct{}{}:
	default:
	}
}

func (e *Engine) stopReconnectLoopLocked() {
	e.reconnectGen++
	if e.reconnectCancel != nil {
		e.reconnectCancel()
		e.reconnectCancel = nil
	}
	e.reconnectCtx = nil
	e.reconnectDeadline = time.Time{}
}

// startReconnectLocked transitions to RECONNECTING and launches the bounded
// reconnect loop. It takes ownership of closing res before the first dial so
// the old SSH session is torn down prior to reconnecting. Caller holds e.mu
// and reconnectGraceSeconds > 0.
func (e *Engine) startReconnectLocked(now time.Time, detail string, res activeResources) {
	if e.reconnectCancel != nil {
		e.reconnectCancel()
		e.reconnectCancel = nil
	}
	e.reconnectGen++
	gen := e.reconnectGen
	rCtx, cancel := context.WithCancel(e.baseCtx)
	e.reconnectCtx = rCtx
	e.reconnectCancel = cancel
	e.reconnectDeadline = now.Add(time.Duration(e.reconnectGraceSeconds) * time.Second)
	e.state = StateReconnecting
	e.detail = detail
	if e.reconnectWake != nil {
		select {
		case <-e.reconnectWake:
		default:
		}
	}
	e.wg.Add(1)
	go func() {
		// Emit the RECONNECTING snapshot and tear down the previous SSH session
		// before the first reconnect attempt so observers never miss the state
		// transition and fast-path dials do not race the closing session.
		e.closeIdleHTTP()
		e.emitStatus()
		res.closeDeviceControlAndCancel()
		if res.ssh != nil {
			_ = res.ssh.Close()
		}
		e.reconnectLoop(rCtx, gen)
	}()
}

func (e *Engine) finishReconnectGraceExpired(gen uint64) {
	e.mu.Lock()
	if e.stopped || e.reconnectGen != gen || e.state != StateReconnecting {
		e.mu.Unlock()
		return
	}
	e.connectGen++
	if e.connectCancel != nil {
		e.connectCancel()
		e.connectCancel = nil
	}
	grace := e.reconnectGraceSeconds
	e.stopReconnectLoopLocked()
	now := e.now()
	e.state = StateStandby
	e.detail = fmt.Sprintf("Em espera (sem rede após %s)", formatGraceDurationLabel(grace))
	e.lastSleep = now
	e.lastError = ""
	e.broadcastConnWaitersLocked()
	e.mu.Unlock()
	e.closeIdleHTTP()
	e.scheduleMemoryTrim()
	e.emitStatus()
}

func (e *Engine) finishReconnectTerminal(gen uint64, state, detail, lastErr string) {
	e.mu.Lock()
	if e.stopped || e.reconnectGen != gen || e.state != StateReconnecting {
		e.mu.Unlock()
		return
	}
	e.connectGen++
	if e.connectCancel != nil {
		e.connectCancel()
		e.connectCancel = nil
	}
	e.stopReconnectLoopLocked()
	e.warmCache = nil
	e.state = state
	e.detail = detail
	e.lastError = lastErr
	e.broadcastConnWaitersLocked()
	e.mu.Unlock()
	e.closeIdleHTTP()
	e.scheduleMemoryTrim()
	e.emitStatus()
}

type reconnectWaitResult int

const (
	reconnectWaitTimer reconnectWaitResult = iota
	reconnectWaitWake
	reconnectWaitDone
)

func (e *Engine) waitReconnect(rCtx context.Context, wait time.Duration) reconnectWaitResult {
	if rCtx.Err() != nil {
		return reconnectWaitDone
	}
	if wait < 0 {
		wait = 0
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-rCtx.Done():
		return reconnectWaitDone
	case <-e.reconnectWake:
		return reconnectWaitWake
	case <-timer.C:
		return reconnectWaitTimer
	}
}

func (e *Engine) reconnectAttempt(rCtx context.Context) error {
	if rCtx.Err() != nil {
		return rCtx.Err()
	}
	e.mu.Lock()
	if e.stopped || e.state != StateReconnecting {
		e.mu.Unlock()
		return errConnectSuperseded
	}
	e.mu.Unlock()
	return e.ensureConnected()
}

func (e *Engine) reconnectLoop(rCtx context.Context, gen uint64) {
	defer e.wg.Done()
	defer func() {
		e.mu.Lock()
		if e.reconnectGen == gen {
			if e.reconnectCancel != nil {
				e.reconnectCancel()
				e.reconnectCancel = nil
			}
			e.reconnectCtx = nil
			e.reconnectDeadline = time.Time{}
		}
		e.mu.Unlock()
	}()

	backoff := e.opts.ReconnectBackoff
	if len(backoff) == 0 {
		backoff = defaultReconnectBackoff
	}
	backoffIdx := 0
	attemptNow := true

	for {
		if rCtx.Err() != nil {
			return
		}
		e.mu.Lock()
		if e.stopped || e.reconnectGen != gen || e.state != StateReconnecting {
			e.mu.Unlock()
			return
		}
		online := e.networkOnline
		deadline := e.reconnectDeadline
		e.mu.Unlock()

		now := e.now()
		if !deadline.IsZero() && !now.Before(deadline) {
			e.finishReconnectGraceExpired(gen)
			return
		}

		if !online {
			wait := e.opts.OfflineProbeInterval
			if !deadline.IsZero() {
				rem := deadline.Sub(now)
				if rem <= 0 {
					e.finishReconnectGraceExpired(gen)
					return
				}
				if rem < wait {
					wait = rem
				}
			}
			res := e.waitReconnect(rCtx, wait)
			switch res {
			case reconnectWaitDone:
				return
			case reconnectWaitWake:
				backoffIdx = 0
				attemptNow = true
				continue
			case reconnectWaitTimer:
				if !deadline.IsZero() && !e.now().Before(deadline) {
					e.finishReconnectGraceExpired(gen)
					return
				}
				e.mu.Lock()
				stillOnline := e.networkOnline
				e.mu.Unlock()
				if stillOnline {
					backoffIdx = 0
					attemptNow = true
					continue
				}
				// Light offline probe: fall through to one reconnect attempt.
				attemptNow = true
			}
		} else if !attemptNow {
			delay := time.Duration(0)
			if len(backoff) > 0 {
				idx := backoffIdx
				if idx >= len(backoff) {
					idx = len(backoff) - 1
				}
				delay = applyRetryJitter(backoff[idx])
				if !deadline.IsZero() {
					rem := deadline.Sub(e.now())
					if rem <= 0 {
						e.finishReconnectGraceExpired(gen)
						return
					}
					if rem < delay {
						delay = rem
					}
				}
			}
			res := e.waitReconnect(rCtx, delay)
			switch res {
			case reconnectWaitDone:
				return
			case reconnectWaitWake:
				backoffIdx = 0
				attemptNow = true
				continue
			case reconnectWaitTimer:
				if !deadline.IsZero() && !e.now().Before(deadline) {
					e.finishReconnectGraceExpired(gen)
					return
				}
				if backoffIdx < len(backoff)-1 {
					backoffIdx++
				}
				attemptNow = true
			}
		}

		if rCtx.Err() != nil {
			return
		}
		e.mu.Lock()
		if e.stopped || e.reconnectGen != gen || e.state != StateReconnecting {
			e.mu.Unlock()
			return
		}
		deadline = e.reconnectDeadline
		e.mu.Unlock()
		if !deadline.IsZero() && !e.now().Before(deadline) {
			e.finishReconnectGraceExpired(gen)
			return
		}

		err := e.reconnectAttempt(rCtx)
		if err == nil {
			return
		}
		if rCtx.Err() != nil {
			return
		}
		e.mu.Lock()
		if e.stopped || e.reconnectGen != gen || e.state != StateReconnecting {
			e.mu.Unlock()
			return
		}
		onlineAfter := e.networkOnline
		e.mu.Unlock()

		if blocked, ok := errors.AsType[*vmBlockedError](err); ok {
			e.finishReconnectTerminal(gen, blocked.state, blocked.detail, "")
			return
		}
		if isPolicyError(err) || sshclient.IsHostKeyMismatch(err) {
			e.finishReconnectTerminal(gen, StateError, "Falha ao conectar", err.Error())
			return
		}
		if isPermanentAuthError(err) {
			e.clearCachedOAuthToken()
			e.finishReconnectTerminal(gen, StateError, "Falha ao conectar", err.Error())
			return
		}

		attemptNow = false
		if !onlineAfter {
			backoffIdx = 0
		}
	}
}

// activeConnectionsLocked returns the total number of active proxied
// connections across every channel. The caller must hold e.mu.
func (e *Engine) activeConnectionsLocked() int {
	total := 0
	for _, ch := range e.channels {
		total += ch.active
	}
	return total
}

func (e *Engine) idleMonitor(c *sshclient.Client, connCtx context.Context, gen uint64) {
	var timer *time.Timer
	var timerCh <-chan time.Time
	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer = nil
			timerCh = nil
		}
	}
	armTimer := func(d time.Duration) {
		if timer == nil {
			timer = time.NewTimer(d)
			timerCh = timer.C
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(d)
		timerCh = timer.C
	}
	defer stopTimer()

	for {
		e.mu.Lock()
		if e.stopped || e.connGen != gen || e.ssh != c {
			e.mu.Unlock()
			return
		}
		if (e.screenOn && e.activeConnectionsLocked() > 0) || e.deviceControlArmed || e.idleTimeoutSeconds <= 0 || e.state != StateConnected {
			// Pause the idle timer while the screen is on with active
			// connections (traffic is user-visible), remote device control is
			// explicitly armed, timeout is disabled, or outside CONNECTED.
			// With screen on and zero active connections the idle countdown
			// keeps running so a forgotten wake/idle UI sleeps.
			e.mu.Unlock()
			stopTimer()
		} else {
			now := e.now()
			timeout := time.Duration(e.idleTimeoutSeconds) * time.Second
			remaining := timeout - now.Sub(e.lastActivity)
			if remaining <= 0 {
				res := e.detachActiveLocked()
				res.localConns = e.snapshotLocalConnsLocked()
				e.warmCache = nil
				e.state = StateStandby
				e.detail = "Em espera (ocioso)"
				e.lastSleep = now
				e.lastError = ""
				e.broadcastConnWaitersLocked()
				e.mu.Unlock()
				res.closeDeviceControlAndCancel()
				if res.ssh != nil {
					_ = res.ssh.Close()
				}
				e.closeIdleHTTP()
				e.scheduleMemoryTrim()
				e.emitStatus()
				return
			}
			wait := remaining
			// Only cap the wait when an explicit test/legacy check interval was
			// configured; production leaves IdleCheckInterval at 0.
			if ci := e.opts.IdleCheckInterval; ci > 0 && ci < wait {
				wait = ci
			}
			e.mu.Unlock()
			armTimer(wait)
		}
		select {
		case <-connCtx.Done():
			return
		case <-c.Done():
			return
		case <-e.idleSignal:
		case <-timerCh:
		}
	}
}

func (e *Engine) connWatcher(c *sshclient.Client, connCtx context.Context, gen uint64) {
	select {
	case <-c.Done():
	case <-connCtx.Done():
		return
	}
	waitErr := c.Wait()
	e.mu.Lock()
	if e.stopped || e.connGen != gen || e.ssh != c {
		e.mu.Unlock()
		return
	}
	res := e.detachActiveLocked()
	if waitErr != nil {
		e.lastError = waitErr.Error()
	} else {
		e.lastError = "conexão SSH encerrada inesperadamente"
	}
	if e.reconnectGraceSeconds > 0 {
		e.startReconnectLocked(e.now(), "Conexão SSH perdida — reconectando...", res)
		e.mu.Unlock()
		return
	}
	e.state = StateError
	e.detail = "Conexão SSH perdida"
	e.broadcastConnWaitersLocked()
	e.mu.Unlock()
	res.closeDeviceControlAndCancel()
	if res.ssh != nil {
		_ = res.ssh.Close()
	}
	e.emitStatus()
}

func (e *Engine) socksAcceptLoop(connCtx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		e.mu.Lock()
		if e.stopped || connCtx.Err() != nil {
			e.mu.Unlock()
			_ = conn.Close()
			return
		}
		e.wg.Add(1)
		e.mu.Unlock()
		go func(c net.Conn) {
			defer e.wg.Done()
			e.channelActive("socks5", 1)
			defer e.channelActive("socks5", -1)
			_ = e.socksServer.ServeConn(connCtx, c)
		}(conn)
	}
}

type deviceControlErrorBody struct {
	Code  string `json:"code"`
	Error string `json:"error"`
}

func writeDeviceControlJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeDeviceControlError(w http.ResponseWriter, status int, err error) {
	body, marshalErr := json.Marshal(deviceControlErrorBody{Code: "INTERNAL_ERROR", Error: err.Error()})
	if marshalErr != nil {
		body = []byte(`{"code":"INTERNAL_ERROR","error":"internal error"}`)
	}
	writeDeviceControlJSON(w, status, body)
}

// acceptsGzip reports whether an Accept-Encoding header allows gzip, honoring
// explicit refusal via q=0 (including q=0.0 / q=0.000).
func acceptsGzip(acceptEncoding string) bool {
	for part := range strings.SplitSeq(acceptEncoding, ",") {
		segments := strings.Split(part, ";")
		if !strings.EqualFold(strings.TrimSpace(segments[0]), "gzip") {
			continue
		}
		q := 1.0
		for _, param := range segments[1:] {
			kv := strings.SplitN(strings.TrimSpace(param), "=", 2)
			if len(kv) != 2 || !strings.EqualFold(strings.TrimSpace(kv[0]), "q") {
				continue
			}
			if v, err := strconv.ParseFloat(strings.TrimSpace(kv[1]), 64); err == nil {
				q = v
			}
		}
		return q > 0
	}
	return false
}

// isCompressibleContentType reports whether ct is a JSON or text payload that
// benefits from gzip. Binary payloads such as image/* are never compressed.
func isCompressibleContentType(ct string) bool {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	mediaType := strings.ToLower(strings.TrimSpace(ct))
	if mediaType == "application/json" || strings.HasPrefix(mediaType, "text/") {
		return true
	}
	return strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json")
}

var deviceControlGzipPool = sync.Pool{
	New: func() any {
		gw, err := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		if err != nil {
			return gzip.NewWriter(io.Discard)
		}
		return gw
	},
}

func gzipDeviceControlBody(dst *bytes.Buffer, body []byte) {
	gw := deviceControlGzipPool.Get().(*gzip.Writer)
	gw.Reset(dst)
	_, _ = gw.Write(body)
	_ = gw.Close()
	gw.Reset(io.Discard)
	deviceControlGzipPool.Put(gw)
}

// beginDeviceControlRequest atomically checks the fail-closed arming state,
// marks a device-control request active and records activity in a single lock
// acquisition. While disarmed it returns ok=false without mutating any state.
func (e *Engine) beginDeviceControlRequest() (DeviceControlHandler, bool) {
	now := e.now()
	var (
		handler      DeviceControlHandler
		shouldSignal bool
	)
	e.mu.Lock()
	if !e.deviceControlArmed || e.deviceControlHandler == nil {
		e.mu.Unlock()
		return nil, false
	}
	handler = e.deviceControlHandler
	prevActive := e.activeConnectionsLocked()
	if ch, ok := e.channels["device_control"]; ok {
		ch.active++
	}
	newActive := e.activeConnectionsLocked()
	e.lastActivity = now
	if e.screenOn && prevActive == 0 && newActive > 0 {
		shouldSignal = true
	}
	e.mu.Unlock()
	if shouldSignal {
		e.signalIdle()
	}
	e.maybeEmitStatus(now)
	return handler, true
}

// endDeviceControlRequest atomically accounts the request's wire/response
// bytes (addBytes semantics) and releases the active connection in a single
// lock acquisition.
func (e *Engine) endDeviceControlRequest(tx, rx int64) {
	now := e.now()
	total := tx + rx
	shouldSignal := false
	e.mu.Lock()
	if ch, ok := e.channels["device_control"]; ok {
		ch.tx += tx
		ch.rx += rx
	}
	if total > 0 {
		if e.screenOn {
			e.lastActivity = now
			e.noiseWindowStart = time.Time{}
			e.noiseWindowBytes = 0
		} else {
			if e.noiseWindowStart.IsZero() ||
				now.Sub(e.noiseWindowStart) >= e.opts.IdleNoiseWindow ||
				now.Before(e.noiseWindowStart) {
				e.noiseWindowStart = now
				e.noiseWindowBytes = 0
			}
			e.noiseWindowBytes += total
			if e.noiseWindowBytes >= e.opts.IdleActivityThresholdBytes {
				e.lastActivity = now
				e.noiseWindowStart = now
				e.noiseWindowBytes = 0
				if e.idleTimeoutSeconds > 0 {
					shouldSignal = true
				}
			}
		}
	}
	prevActive := e.activeConnectionsLocked()
	if ch, ok := e.channels["device_control"]; ok {
		ch.active--
		if ch.active < 0 {
			ch.active = 0
		}
	}
	newActive := e.activeConnectionsLocked()
	if e.screenOn && prevActive > 0 && newActive == 0 {
		e.lastActivity = now
		e.noiseWindowStart = time.Time{}
		e.noiseWindowBytes = 0
		shouldSignal = true
	}
	e.mu.Unlock()
	if shouldSignal {
		e.signalIdle()
	}
	e.maybeEmitStatus(now)
}

// handleDeviceControlHTTP serves one request arriving over the SSH reverse
// listener. It is fail-closed: while disarmed it returns 403 without touching
// the handler, activity state or channel byte counters.
func (e *Engine) handleDeviceControlHTTP(w http.ResponseWriter, r *http.Request) {
	handler, ok := e.beginDeviceControlRequest()
	if !ok {
		writeDeviceControlJSON(w, http.StatusForbidden, []byte(`{"code":"DISARMED","error":"Controle remoto desarmado no dispositivo. Arme pelo Quick Settings Tile ou app."}`))
		return
	}
	var tx, rx int64
	defer func() {
		e.endDeviceControlRequest(tx, rx)
	}()

	body, err := io.ReadAll(io.LimitReader(r.Body, deviceControlMaxBodyBytes+1))
	if err != nil {
		writeDeviceControlError(w, http.StatusInternalServerError, err)
		return
	}
	if len(body) > deviceControlMaxBodyBytes {
		writeDeviceControlJSON(w, http.StatusRequestEntityTooLarge, []byte(`{"code":"BODY_TOO_LARGE","error":"Request body exceeds 256 KiB limit"}`))
		return
	}

	resp, err := handler(r.Context(), r.Method, r.URL.RequestURI(), body)
	if err != nil {
		errBody, marshalErr := json.Marshal(deviceControlErrorBody{Code: "INTERNAL_ERROR", Error: err.Error()})
		if marshalErr != nil {
			errBody = []byte(`{"code":"INTERNAL_ERROR","error":"internal error"}`)
		}
		rx = int64(len(body))
		tx = int64(len(errBody))
		writeDeviceControlJSON(w, http.StatusInternalServerError, errBody)
		return
	}
	if resp.StatusCode <= 0 {
		resp.StatusCode = http.StatusOK
	}
	if resp.ContentType == "" {
		resp.ContentType = "application/json"
	}

	payload := resp.Body
	useGzip := false
	if len(resp.Body) > deviceControlGzipMinBytes &&
		acceptsGzip(r.Header.Get("Accept-Encoding")) &&
		isCompressibleContentType(resp.ContentType) {
		var buf bytes.Buffer
		gzipDeviceControlBody(&buf, resp.Body)
		if buf.Len() < len(resp.Body) {
			payload = buf.Bytes()
			useGzip = true
		}
	}

	rx = int64(len(body))
	tx = int64(len(payload))
	header := w.Header()
	header.Set("Content-Type", resp.ContentType)
	if useGzip {
		header.Set("Content-Encoding", "gzip")
		header.Set("Vary", "Accept-Encoding")
	}
	header.Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(payload)
}

// closeDeviceControl tears down the reverse device control HTTP server and
// listener. It must be called outside e.mu so Serve/cancel-tcpip-forward and
// in-flight handlers never hold the engine lock.
func closeDeviceControl(server *http.Server, ln net.Listener, done <-chan struct{}) {
	if server != nil {
		_ = server.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if done != nil {
		<-done
	}
}

type activeResources struct {
	ssh                 *sshclient.Client
	localConns          []net.Conn
	socksLn             net.Listener
	deviceControlLn     net.Listener
	deviceControlServer *http.Server
	deviceControlDone   chan struct{}
	cancel              context.CancelFunc
}

func (r activeResources) closeDeviceControlAndCancel() {
	if r.cancel != nil {
		r.cancel()
	}
	closeDeviceControl(r.deviceControlServer, r.deviceControlLn, r.deviceControlDone)
	if r.socksLn != nil {
		_ = r.socksLn.Close()
	}
	for _, c := range r.localConns {
		if c != nil {
			_ = c.Close()
		}
	}
}

func (e *Engine) snapshotLocalConnsLocked() []net.Conn {
	if len(e.localConns) == 0 {
		return nil
	}
	conns := make([]net.Conn, 0, len(e.localConns))
	for c := range e.localConns {
		conns = append(conns, c)
	}
	return conns
}

// detachActiveLocked clears the active connection under e.mu and returns the
// resources the caller must close outside the lock.
func (e *Engine) detachActiveLocked() activeResources {
	res := activeResources{
		ssh:                 e.ssh,
		socksLn:             e.socksLn,
		deviceControlLn:     e.deviceControlLn,
		deviceControlServer: e.deviceControlServer,
		deviceControlDone:   e.deviceControlDone,
		cancel:              e.connCancel,
	}
	e.ssh = nil
	e.socksLn = nil
	e.deviceControlLn = nil
	e.deviceControlServer = nil
	e.deviceControlDone = nil
	e.connCancel = nil
	e.connCtx = nil
	e.connGen++
	e.connectedSince = time.Time{}
	return res
}

// WakeNow forces an immediate connection attempt (deduplicated via singleflight).
func (e *Engine) WakeNow() error {
	e.mu.Lock()
	if !e.stopped && e.state == StateReconnecting {
		e.stopReconnectLoopLocked()
		e.connectGen++
		if e.connectCancel != nil {
			e.connectCancel()
			e.connectCancel = nil
		}
		e.state = StateConnecting
		e.detail = "Conectando à VM Colab..."
		e.lastError = ""
	}
	e.mu.Unlock()
	return e.ensureConnected()
}

// SleepNow cleanly closes any active SSH connection and reverse SOCKS listener
// while keeping local 127.0.0.1 listeners open for socket activation.
func (e *Engine) SleepNow() error {
	e.mu.Lock()
	if e.stopped {
		e.mu.Unlock()
		return nil
	}
	e.connectGen++
	if e.connectCancel != nil {
		e.connectCancel()
		e.connectCancel = nil
	}
	e.stopReconnectLoopLocked()
	e.warmCache = nil
	wasActive := e.state == StateConnected || e.state == StateConnecting || e.state == StateReconnecting
	res := e.detachActiveLocked()
	res.localConns = e.snapshotLocalConnsLocked()
	if e.started {
		e.state = StateStandby
		e.detail = "Em espera"
		if wasActive {
			e.lastSleep = e.now()
		}
	}
	e.lastError = ""
	e.broadcastConnWaitersLocked()
	e.mu.Unlock()
	e.closeIdleHTTP()
	res.closeDeviceControlAndCancel()
	if res.ssh != nil {
		_ = res.ssh.Close()
	}
	e.scheduleMemoryTrim()
	e.emitStatus()
	return nil
}

// NotifyNetworkChanged recovers from Wi-Fi <-> cellular switches by closing any
// active SSH connection and reconnecting in the background. It triggers an
// automatic reconnect in CONNECTED, CONNECTING, RECONNECTING and ERROR states;
// in STANDBY, VM_STOPPED, VM_RECYCLING and STOPPED it is a strict no-op (zero
// wakeups, zero HTTP/SSH activity, no state change).
func (e *Engine) NotifyNetworkChanged() {
	e.mu.Lock()
	if e.stopped || !e.started {
		e.mu.Unlock()
		return
	}
	switch e.state {
	case StateConnected, StateConnecting, StateReconnecting, StateError:
	default:
		e.mu.Unlock()
		return
	}
	e.networkOnline = true
	var (
		res           activeResources
		baseCtx       context.Context
		legacyBg      bool
		wakeReconnect bool
	)
	switch e.state {
	case StateReconnecting:
		e.connectGen++
		if e.connectCancel != nil {
			e.connectCancel()
			e.connectCancel = nil
		}
		e.detail = "Rede disponível — reconectando..."
		e.lastError = ""
		wakeReconnect = true
	case StateConnected, StateConnecting, StateError:
		e.connectGen++
		if e.connectCancel != nil {
			e.connectCancel()
			e.connectCancel = nil
		}
		res = e.detachActiveLocked()
		if res.ssh != nil {
			res.localConns = e.snapshotLocalConnsLocked()
		}
		e.lastError = ""
		if e.reconnectGraceSeconds > 0 {
			e.startReconnectLocked(e.now(), "Rede alterada — reconectando...", res)
			e.mu.Unlock()
			return
		}
		e.state = StateConnecting
		e.detail = "Rede alterada — reconectando..."
		baseCtx = e.baseCtx
		e.wg.Add(1)
		legacyBg = true
	}
	e.mu.Unlock()

	e.closeIdleHTTP()
	res.closeDeviceControlAndCancel()
	if res.ssh != nil {
		_ = res.ssh.Close()
	}
	e.emitStatus()
	if wakeReconnect {
		e.signalReconnectWake()
	}
	if legacyBg {
		go func() {
			defer e.wg.Done()
			if baseCtx.Err() != nil {
				return
			}
			_ = e.ensureConnected()
		}()
	}
}

// NotifyNetworkLost records that the device currently has no validated network.
// In CONNECTED/CONNECTING it detaches SSH and starts the bounded reconnect
// grace loop when enabled; in RECONNECTING it cancels any stuck dial and sends
// the loop into the offline wait keeping the existing deadline. It is a strict
// no-op in STANDBY, STOPPED, VM_STOPPED, VM_RECYCLING and ERROR.
func (e *Engine) NotifyNetworkLost() {
	e.mu.Lock()
	if e.stopped || !e.started {
		e.mu.Unlock()
		return
	}
	switch e.state {
	case StateStopped, StateStandby, StateVMStopped, StateVMRecycling, StateError:
		e.mu.Unlock()
		return
	}
	e.networkOnline = false
	var (
		res           activeResources
		wakeReconnect bool
	)
	switch e.state {
	case StateConnected, StateConnecting:
		e.connectGen++
		if e.connectCancel != nil {
			e.connectCancel()
			e.connectCancel = nil
		}
		res = e.detachActiveLocked()
		if res.ssh != nil {
			res.localConns = e.snapshotLocalConnsLocked()
		}
		if e.reconnectGraceSeconds > 0 {
			e.startReconnectLocked(e.now(), "Sem rede — aguardando retorno...", res)
			e.mu.Unlock()
			return
		}
		e.state = StateError
		e.detail = "Sem rede"
		e.lastError = "rede indisponível"
		e.broadcastConnWaitersLocked()
	case StateReconnecting:
		e.connectGen++
		if e.connectCancel != nil {
			e.connectCancel()
			e.connectCancel = nil
		}
		e.detail = "Sem rede — aguardando retorno..."
		wakeReconnect = true
	default:
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	e.closeIdleHTTP()
	res.closeDeviceControlAndCancel()
	if res.ssh != nil {
		_ = res.ssh.Close()
	}
	e.emitStatus()
	if wakeReconnect {
		e.signalReconnectWake()
	}
}

// SetDeviceControlHandler installs the handler invoked for armed device
// control HTTP requests. Passing nil keeps requests fail-closed (403).
func (e *Engine) SetDeviceControlHandler(h DeviceControlHandler) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.deviceControlHandler = h
	e.mu.Unlock()
}

// SetDeviceControlArmed arms or disarms the reverse device control HTTP
// server. Disarming resets the idle countdown to start from the disarm moment.
func (e *Engine) SetDeviceControlArmed(armed bool) {
	if e == nil {
		return
	}
	e.mu.Lock()
	changed := e.deviceControlArmed != armed
	e.deviceControlArmed = armed
	if changed && !armed {
		e.lastActivity = e.now()
		e.noiseWindowStart = time.Time{}
		e.noiseWindowBytes = 0
	}
	e.mu.Unlock()
	if changed {
		e.signalIdle()
		e.emitStatus()
	}
}

// SetUIObserverAttached controls whether activity (byte/connection counter)
// updates are emitted to OnStatus. Lifecycle transitions, screen changes and
// timeout changes are always emitted. Attaching resets the throttle and emits
// a fresh status snapshot immediately.
func (e *Engine) SetUIObserverAttached(attached bool) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.uiAttached.Store(attached)
	if attached {
		e.statusThrottleAt = time.Time{}
	}
	e.mu.Unlock()
	if attached {
		e.emitStatus()
	}
}

// NotifyScreenState records the Android screen state used by smart idle sleep.
func (e *Engine) NotifyScreenState(screenOn bool) {
	e.mu.Lock()
	changed := e.screenOn != screenOn
	prev := e.screenOn
	e.screenOn = screenOn
	if changed {
		if prev && !screenOn {
			if e.activeConnectionsLocked() > 0 {
				// The idle timer was paused while connections were active; start
				// a fresh full grace period from screen-off.
				e.lastActivity = e.now()
				e.noiseWindowStart = time.Time{}
				e.noiseWindowBytes = 0
			}
			// Otherwise the idle countdown was already running while the screen
			// was on with no active connections: preserve elapsed idle time.
		} else {
			// Screen turned on: discard any noise accumulation from screen-off.
			e.noiseWindowStart = time.Time{}
			e.noiseWindowBytes = 0
		}
	}
	e.mu.Unlock()
	if changed {
		e.signalIdle()
		e.emitStatus()
	}
}

// UpdateIdleTimeoutSeconds changes the idle timeout at runtime. Values <= 0
// disable automatic idle sleep.
func (e *Engine) UpdateIdleTimeoutSeconds(seconds int) {
	if seconds < 0 {
		seconds = 0
	}
	e.mu.Lock()
	changed := e.idleTimeoutSeconds != seconds
	e.idleTimeoutSeconds = seconds
	e.mu.Unlock()
	if changed {
		e.signalIdle()
	}
	e.emitStatus()
}

// UpdateReconnectGraceSeconds changes the active reconnect grace period at
// runtime. Negative values are clamped to 0. Disabling mid-reconnect stops the
// loop cleanly and returns to STANDBY.
func (e *Engine) UpdateReconnectGraceSeconds(seconds int) {
	if seconds < 0 {
		seconds = 0
	}
	e.mu.Lock()
	e.reconnectGraceSeconds = seconds
	var (
		res      activeResources
		cleanup  bool
		wakeLoop bool
	)
	if e.state == StateReconnecting {
		if seconds == 0 {
			e.connectGen++
			if e.connectCancel != nil {
				e.connectCancel()
				e.connectCancel = nil
			}
			e.stopReconnectLoopLocked()
			res = e.detachActiveLocked()
			res.localConns = e.snapshotLocalConnsLocked()
			e.state = StateStandby
			e.detail = "Em espera"
			e.lastError = ""
			e.broadcastConnWaitersLocked()
			cleanup = true
		} else {
			now := e.now()
			maxDeadline := now.Add(time.Duration(seconds) * time.Second)
			if e.reconnectDeadline.IsZero() || e.reconnectDeadline.After(maxDeadline) {
				e.reconnectDeadline = maxDeadline
				wakeLoop = true
			}
		}
	}
	e.mu.Unlock()
	if wakeLoop {
		e.signalReconnectWake()
	}
	if cleanup {
		e.closeIdleHTTP()
		res.closeDeviceControlAndCancel()
		if res.ssh != nil {
			_ = res.ssh.Close()
		}
		e.scheduleMemoryTrim()
	}
	e.emitStatus()
}

// Stop tears down the entire engine: local listeners, SSH connection, reverse
// SOCKS listener and all goroutines. It is idempotent.
func (e *Engine) Stop() error {
	e.mu.Lock()
	if e.stopped {
		e.mu.Unlock()
		return nil
	}
	e.stopped = true
	if e.baseCancel != nil {
		e.baseCancel()
	}
	e.connectGen++
	if e.connectCancel != nil {
		e.connectCancel()
		e.connectCancel = nil
	}
	e.stopReconnectLoopLocked()
	e.warmCache = nil
	res := e.detachActiveLocked()
	res.localConns = e.snapshotLocalConnsLocked()
	e.broadcastConnWaitersLocked()
	listeners := make([]net.Listener, 0, len(e.forwards))
	for i := range e.forwards {
		if e.forwards[i].ln != nil {
			listeners = append(listeners, e.forwards[i].ln)
			e.forwards[i].ln = nil
		}
	}
	e.mu.Unlock()

	res.closeDeviceControlAndCancel()
	for _, ln := range listeners {
		_ = ln.Close()
	}
	if res.ssh != nil {
		_ = res.ssh.Close()
	}
	e.wg.Wait()
	e.closeIdleHTTP()
	e.scheduleMemoryTrim()

	e.mu.Lock()
	e.state = StateStopped
	e.detail = ""
	e.connectedSince = time.Time{}
	e.broadcastConnWaitersLocked()
	e.mu.Unlock()
	e.emitStatus()
	return nil
}

// GetStatus returns a consistent snapshot of the engine status.
func (e *Engine) GetStatus() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.snapshotLocked()
}

// GetStatusJSON returns the JSON encoding of GetStatus for Android.
func (e *Engine) GetStatusJSON() string {
	data, err := json.Marshal(e.GetStatus())
	if err != nil {
		fallback := Status{State: StateError, LastError: err.Error(), Channels: map[string]ChannelStats{}}
		encoded, _ := json.Marshal(fallback)
		return string(encoded)
	}
	return string(data)
}

const quotasCacheFile = "quotas_cache.json"

func isJSONObject(data []byte) bool {
	var obj map[string]json.RawMessage
	return json.Unmarshal(data, &obj) == nil && obj != nil
}

// writeFileAtomic writes data to a temporary file in the destination directory
// with 0600 permissions and renames it into place.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".quotas_cache-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	removeTmp = false
	return nil
}

// GetCachedQuotasJSON returns the last cached quotas.json payload stored in
// stateDir/quotas_cache.json. It never performs network I/O and returns ""
// when the cache is missing, unreadable, or not a valid JSON object.
func (e *Engine) GetCachedQuotasJSON() string {
	if e == nil || strings.TrimSpace(e.stateDir) == "" {
		return ""
	}
	e.quotasCacheMu.Lock()
	defer e.quotasCacheMu.Unlock()
	data, err := os.ReadFile(filepath.Join(e.stateDir, quotasCacheFile))
	if err != nil || !isJSONObject(data) {
		return ""
	}
	return string(data)
}

// FetchQuotasJSON fetches quotas.json on demand from the control plane,
// atomically refreshes stateDir/quotas_cache.json, and returns the raw
// decrypted payload. A missing quotas.json (ErrNotFound) returns "", nil;
// any other error leaves the existing cache untouched.
func (e *Engine) FetchQuotasJSON(ctx context.Context) (string, error) {
	if e == nil || e.controlPlane == nil {
		return "", errors.New("tunnel: control plane is not configured")
	}
	defer e.closeIdleHTTP()
	data, err := e.controlPlane.ReadQuotas(ctx)
	if err != nil {
		if errors.Is(err, r2crypt.ErrNotFound) {
			return "", nil
		}
		return "", err
	}
	if strings.TrimSpace(e.stateDir) != "" {
		e.quotasCacheMu.Lock()
		_ = writeFileAtomic(filepath.Join(e.stateDir, quotasCacheFile), data)
		e.quotasCacheMu.Unlock()
	}
	return string(data), nil
}

func (e *Engine) snapshotLocked() Status {
	now := e.now()
	st := Status{
		State:                 e.state,
		Detail:                e.detail,
		SessionName:           e.cfg.SessionName,
		ScreenOn:              e.screenOn,
		DeviceControlArmed:    e.deviceControlArmed,
		IdleTimeoutSeconds:    e.idleTimeoutSeconds,
		ReconnectGraceSeconds: e.reconnectGraceSeconds,
		LastError:             e.lastError,
		Channels:              make(map[string]ChannelStats, len(e.channels)),
	}
	if e.state == StateReconnecting && !e.reconnectDeadline.IsZero() {
		remaining := int(math.Ceil(e.reconnectDeadline.Sub(now).Seconds()))
		if remaining < 0 {
			remaining = 0
		}
		if remaining > e.reconnectGraceSeconds {
			remaining = e.reconnectGraceSeconds
		}
		st.ReconnectRemainingSeconds = remaining
	}
	for name, ch := range e.channels {
		st.Channels[name] = ChannelStats{
			Port:    ch.port,
			Enabled: ch.enabled,
			Active:  ch.active,
			TxBytes: ch.tx,
			RxBytes: ch.rx,
		}
		st.ActiveConnections += ch.active
	}
	if !e.connectedSince.IsZero() {
		st.ConnectedSinceUnix = e.connectedSince.Unix()
	}
	if !e.lastActivity.IsZero() {
		st.LastActivityUnix = e.lastActivity.Unix()
	}
	if !e.lastSleep.IsZero() {
		st.LastSleepUnix = e.lastSleep.Unix()
	}
	if e.idleTimeoutSeconds > 0 {
		remaining := e.idleTimeoutSeconds
		if e.state == StateConnected {
			elapsed := int(now.Sub(e.lastActivity).Seconds())
			remaining -= elapsed
			if remaining < 0 {
				remaining = 0
			}
			if remaining > e.idleTimeoutSeconds {
				remaining = e.idleTimeoutSeconds
			}
		}
		st.IdleRemainingSeconds = remaining
	}
	return st
}

func (e *Engine) emitStatus() {
	cb := e.opts.OnStatus
	if cb == nil {
		return
	}
	e.emitMu.Lock()
	if e.emitRunning {
		e.emitPending = true
		e.emitMu.Unlock()
		return
	}
	e.emitRunning = true
	e.emitMu.Unlock()

	defer func() {
		if r := recover(); r != nil {
			e.emitMu.Lock()
			e.emitRunning = false
			e.emitPending = false
			e.emitMu.Unlock()
			panic(r)
		}
	}()

	for {
		st := e.GetStatus()
		cb(st)
		e.emitMu.Lock()
		if !e.emitPending {
			e.emitRunning = false
			e.emitMu.Unlock()
			return
		}
		e.emitPending = false
		e.emitMu.Unlock()
	}
}

func (e *Engine) addBytes(channel string, tx, rx int64) {
	total := tx + rx
	now := e.now()
	activityUpdated := false
	shouldSignal := false
	e.mu.Lock()
	if ch, ok := e.channels[channel]; ok {
		ch.tx += tx
		ch.rx += rx
	}
	if total > 0 {
		switch {
		case channel == "socks5":
			// Never interrupt reverse SOCKS5 egress with idle sleep.
			e.lastActivity = now
			activityUpdated = true
		case e.screenOn:
			e.lastActivity = now
			e.noiseWindowStart = time.Time{}
			e.noiseWindowBytes = 0
			activityUpdated = true
		default:
			if e.noiseWindowStart.IsZero() ||
				now.Sub(e.noiseWindowStart) >= e.opts.IdleNoiseWindow ||
				now.Before(e.noiseWindowStart) {
				e.noiseWindowStart = now
				e.noiseWindowBytes = 0
			}
			e.noiseWindowBytes += total
			if e.noiseWindowBytes >= e.opts.IdleActivityThresholdBytes {
				e.lastActivity = now
				e.noiseWindowStart = now
				e.noiseWindowBytes = 0
				activityUpdated = true
			}
		}
		if activityUpdated && !(e.screenOn && e.activeConnectionsLocked() > 0) && e.idleTimeoutSeconds > 0 {
			shouldSignal = true
		}
	}
	e.mu.Unlock()
	if total > 0 {
		if shouldSignal {
			e.signalIdle()
		}
		e.maybeEmitStatus(now)
	}
}

func (e *Engine) signalIdle() {
	if e == nil || e.idleSignal == nil {
		return
	}
	select {
	case e.idleSignal <- struct{}{}:
	default:
	}
}

func (e *Engine) maybeEmitStatus(now time.Time) {
	if !e.uiAttached.Load() {
		return
	}
	e.mu.Lock()
	if !e.uiAttached.Load() {
		e.mu.Unlock()
		return
	}
	if !e.statusThrottleAt.IsZero() && now.Sub(e.statusThrottleAt) < statusThrottleInterval {
		e.mu.Unlock()
		return
	}
	e.statusThrottleAt = now
	e.mu.Unlock()
	e.emitStatus()
}

func (e *Engine) channelActive(channel string, delta int) {
	now := e.now()
	shouldSignal := false
	e.mu.Lock()
	prevActive := e.activeConnectionsLocked()
	if ch, ok := e.channels[channel]; ok {
		ch.active += delta
		if ch.active < 0 {
			ch.active = 0
		}
	}
	newActive := e.activeConnectionsLocked()
	if delta > 0 && (e.screenOn || channel == "socks5") {
		e.lastActivity = now
		if !e.screenOn && e.idleTimeoutSeconds > 0 {
			shouldSignal = true
		}
	}
	if e.screenOn && prevActive > 0 && newActive == 0 {
		// Last active connection just closed: start a fresh full idle grace
		// period and discard screen-off noise accumulation.
		e.lastActivity = now
		e.noiseWindowStart = time.Time{}
		e.noiseWindowBytes = 0
		shouldSignal = true
	} else if e.screenOn && prevActive == 0 && newActive > 0 {
		// A connection became active while screen is on: stop the idle timer.
		shouldSignal = true
	}
	e.mu.Unlock()
	if shouldSignal {
		e.signalIdle()
	}
	e.maybeEmitStatus(now)
}

// Sentinel errors used internally.
var (
	errEngineStopped     = errors.New("tunnel: engine is stopped")
	errEngineNotStarted  = errors.New("tunnel: engine is not running; call StartStandby first")
	errConnectSuperseded = errors.New("tunnel: connection attempt superseded")
)

// applyRetryJitter adds bounded ±15% jitter to retry delays of at least 100ms
// to avoid synchronized reconnect storms while keeping sub-100ms test delays
// exact and fast.
func applyRetryJitter(d time.Duration) time.Duration {
	if d < 100*time.Millisecond {
		return d
	}
	jittered := time.Duration(float64(d) * (0.85 + rand.Float64()*0.30))
	if jittered < time.Millisecond {
		return time.Millisecond
	}
	return jittered
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// flightGroup is a minimal singleflight duplicate-suppression group matching
// the semantics of golang.org/x/sync/singleflight.Group.Do.
type flightGroup struct {
	mu sync.Mutex
	m  map[string]*flightCall
}

type flightCall struct {
	wg  sync.WaitGroup
	val any
	err error
}

func (g *flightGroup) Do(key string, fn func() (any, error)) (any, error) {
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*flightCall)
	}
	if c, ok := g.m[key]; ok {
		g.mu.Unlock()
		c.wg.Wait()
		return c.val, c.err
	}
	c := &flightCall{}
	c.wg.Add(1)
	g.m[key] = c
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		if g.m[key] == c {
			delete(g.m, key)
		}
		g.mu.Unlock()
		c.wg.Done()
	}()
	c.val, c.err = fn()
	return c.val, c.err
}
