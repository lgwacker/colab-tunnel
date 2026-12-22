package sshclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestSessionEntryFingerprint(t *testing.T) {
	base := map[string]any{
		"endpoint":         "https://colab.research.google.com/tun/m/abc123",
		"url":              "https://abc123.prod.colab.dev",
		"token":            "volatile-token-1",
		"token_expires_at": "2026-12-22T10:00:00Z",
		"expires_at":       "2026-12-22T11:00:00Z",
		"kernel_id":        "kernel-1",
		"session_id":       "session-1",
		"last_execution":   "2026-12-22T09:59:00Z",
		"running":          true,
		"port":             float64(8080),
		"metadata": map[string]any{
			"z": "last",
			"a": "first",
			"nested": map[string]any{
				"b": 2,
				"a": 1,
			},
		},
	}

	fp := SessionEntryFingerprint(base)
	if len(fp) != 64 {
		t.Fatalf("fingerprint length = %d, want 64 (%q)", len(fp), fp)
	}
	if fp != strings.ToLower(fp) {
		t.Fatalf("fingerprint is not lowercase hex: %q", fp)
	}
	if _, err := hex.DecodeString(fp); err != nil {
		t.Fatalf("fingerprint is not valid hex: %v", err)
	}

	wantPayload := `{"endpoint":"https://colab.research.google.com/tun/m/abc123","metadata":{"a":"first","nested":{"a":1,"b":2},"z":"last"},"port":8080,"url":"https://abc123.prod.colab.dev"}`
	if want := sha256Hex(wantPayload); fp != want {
		t.Fatalf("fingerprint = %q, want sha256(%s) = %q", fp, wantPayload, want)
	}

	// The input map must not be mutated.
	if base["token"] != "volatile-token-1" || base["kernel_id"] != "kernel-1" {
		t.Fatalf("SessionEntryFingerprint mutated input map: %#v", base)
	}

	t.Run("volatile fields do not change fingerprint", func(t *testing.T) {
		changed := make(map[string]any, len(base))
		for k, v := range base {
			changed[k] = v
		}
		changed["token"] = "volatile-token-2"
		changed["token_expires_at"] = "2027-01-01T00:00:00Z"
		changed["expires_at"] = "2027-01-01T01:00:00Z"
		changed["kernel_id"] = "kernel-2"
		changed["session_id"] = "session-2"
		changed["last_execution"] = "2026-12-22T12:34:56Z"
		changed["running"] = false

		if got := SessionEntryFingerprint(changed); got != fp {
			t.Fatalf("fingerprint changed after volatile field update: got %q, want %q", got, fp)
		}

		// Dropping volatile fields entirely must also keep the fingerprint.
		for _, field := range []string{"token", "token_expires_at", "expires_at", "kernel_id", "session_id", "last_execution", "running"} {
			delete(changed, field)
		}
		if got := SessionEntryFingerprint(changed); got != fp {
			t.Fatalf("fingerprint changed after removing volatile fields: got %q, want %q", got, fp)
		}
	})

	t.Run("stable fields change fingerprint", func(t *testing.T) {
		endpointChanged := make(map[string]any, len(base))
		for k, v := range base {
			endpointChanged[k] = v
		}
		endpointChanged["endpoint"] = "https://colab.research.google.com/tun/m/zzz999"
		if got := SessionEntryFingerprint(endpointChanged); got == fp {
			t.Fatalf("fingerprint did not change when endpoint changed")
		}

		urlChanged := make(map[string]any, len(base))
		for k, v := range base {
			urlChanged[k] = v
		}
		urlChanged["url"] = "https://zzz999.prod.colab.dev"
		if got := SessionEntryFingerprint(urlChanged); got == fp {
			t.Fatalf("fingerprint did not change when url changed")
		}

		nestedChanged := make(map[string]any, len(base))
		for k, v := range base {
			nestedChanged[k] = v
		}
		nestedChanged["metadata"] = map[string]any{
			"z": "last",
			"a": "first",
			"nested": map[string]any{
				"b": 3,
				"a": 1,
			},
		}
		if got := SessionEntryFingerprint(nestedChanged); got == fp {
			t.Fatalf("fingerprint did not change when nested stable field changed")
		}
	})

	t.Run("key order is deterministic", func(t *testing.T) {
		reordered := map[string]any{
			"url":  base["url"],
			"port": base["port"],
			"metadata": map[string]any{
				"nested": map[string]any{"a": 1, "b": 2},
				"z":      "last",
				"a":      "first",
			},
			"endpoint": base["endpoint"],
		}
		if got := SessionEntryFingerprint(reordered); got != fp {
			t.Fatalf("fingerprint depends on map insertion order: got %q, want %q", got, fp)
		}
	})

	t.Run("nil and empty entries", func(t *testing.T) {
		if got := SessionEntryFingerprint(nil); got != "" {
			t.Fatalf("SessionEntryFingerprint(nil) = %q, want empty", got)
		}
		if got := SessionEntryFingerprint(map[string]any{}); got != sha256Hex("{}") {
			t.Fatalf("SessionEntryFingerprint(empty) = %q, want sha256(\"{}\")", got)
		}
	})

	t.Run("all-volatile entry falls back to raw", func(t *testing.T) {
		raw := map[string]any{"token": "a", "kernel_id": "k"}
		want := sha256Hex(`{"kernel_id":"k","token":"a"}`)
		if got := SessionEntryFingerprint(raw); got != want {
			t.Fatalf("all-volatile fingerprint = %q, want %q", got, want)
		}
		raw["token"] = "b"
		if got := SessionEntryFingerprint(raw); got == want {
			t.Fatalf("all-volatile fallback should hash raw entry, but fingerprint stayed %q", got)
		}
	})

	t.Run("unmarshalable entry returns empty", func(t *testing.T) {
		if got := SessionEntryFingerprint(map[string]any{"bad": make(chan int)}); got != "" {
			t.Fatalf("SessionEntryFingerprint(unmarshalable) = %q, want empty", got)
		}
	})
}

func newTestPublicKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return key
}

func authorizedKeyLine(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func assertFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("mode of %s = %o, want %o", path, got, want)
	}
}

func TestTOFUStore(t *testing.T) {
	t.Run("session name validation and paths", func(t *testing.T) {
		invalid := []string{
			"",
			"Colab",
			"-leading",
			"_leading",
			"has/slash",
			"has space",
			"has.dot",
			"ábc",
			strings.Repeat("a", 65),
		}
		for _, name := range invalid {
			if _, err := NewTOFUStore(t.TempDir(), name); err == nil {
				t.Errorf("NewTOFUStore accepted invalid session name %q", name)
			}
		}

		valid := []string{"a", "0", "colab", "colab-session_1", strings.Repeat("a", 64)}
		for _, name := range valid {
			dir := t.TempDir()
			store, err := NewTOFUStore(dir, name)
			if err != nil {
				t.Fatalf("NewTOFUStore(%q): %v", name, err)
			}
			wantKey := filepath.Join(dir, "known_hosts."+name)
			if store.keyPath != wantKey {
				t.Errorf("keyPath = %q, want %q", store.keyPath, wantKey)
			}
			if store.fpPath != wantKey+".fp" {
				t.Errorf("fpPath = %q, want %q", store.fpPath, wantKey+".fp")
			}
			if _, err := os.Stat(store.keyPath); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("known_hosts file should not exist before first pin (stat err=%v)", err)
			}
		}

		if _, err := NewTOFUStore("", "colab"); err == nil {
			t.Error("NewTOFUStore accepted empty stateDir")
		}

		nested := filepath.Join(t.TempDir(), "nested", "state")
		if _, err := NewTOFUStore(nested, "colab"); err != nil {
			t.Fatalf("NewTOFUStore nested dir: %v", err)
		}
		if info, err := os.Stat(nested); err != nil || !info.IsDir() {
			t.Fatalf("stateDir was not created: err=%v", err)
		}
	})

	t.Run("pins first key, accepts same key, rejects different key", func(t *testing.T) {
		dir := t.TempDir()
		store, err := NewTOFUStore(dir, "colab")
		if err != nil {
			t.Fatalf("NewTOFUStore: %v", err)
		}
		cb := store.HostKeyCallback()
		key1 := newTestPublicKey(t)
		key2 := newTestPublicKey(t)
		addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}

		if err := cb("127.0.0.1:22", addr, key1); err != nil {
			t.Fatalf("first HostKeyCallback (TOFU pin) failed: %v", err)
		}
		assertFileMode(t, store.keyPath, 0o600)
		pinned, err := os.ReadFile(store.keyPath)
		if err != nil {
			t.Fatalf("read pinned known_hosts: %v", err)
		}
		if got, want := strings.TrimSpace(string(pinned)), authorizedKeyLine(key1); got != want {
			t.Fatalf("pinned host key = %q, want %q", got, want)
		}

		if err := cb("127.0.0.1:22", addr, key1); err != nil {
			t.Fatalf("HostKeyCallback rejected the pinned key: %v", err)
		}

		err = cb("127.0.0.1:22", addr, key2)
		if err == nil {
			t.Fatal("HostKeyCallback accepted a different host key")
		}
		if !IsHostKeyMismatch(err) {
			t.Fatalf("IsHostKeyMismatch(%v) = false, want true", err)
		}
		var mismatch *HostKeyMismatchError
		if !errors.As(err, &mismatch) {
			t.Fatalf("error is not *HostKeyMismatchError: %T %v", err, err)
		}
		if mismatch.Expected != authorizedKeyLine(key1) {
			t.Errorf("mismatch.Expected = %q, want %q", mismatch.Expected, authorizedKeyLine(key1))
		}
		if mismatch.Actual != authorizedKeyLine(key2) {
			t.Errorf("mismatch.Actual = %q, want %q", mismatch.Actual, authorizedKeyLine(key2))
		}
		if !strings.Contains(err.Error(), authorizedKeyLine(key1)) || !strings.Contains(err.Error(), authorizedKeyLine(key2)) {
			t.Errorf("mismatch error should mention expected and actual keys: %v", err)
		}

		wrapped := fmt.Errorf("outer context: %w", err)
		if !IsHostKeyMismatch(wrapped) {
			t.Error("IsHostKeyMismatch did not detect a wrapped *HostKeyMismatchError")
		}
		if IsHostKeyMismatch(errors.New("unrelated")) {
			t.Error("IsHostKeyMismatch returned true for unrelated error")
		}
		if IsHostKeyMismatch(nil) {
			t.Error("IsHostKeyMismatch(nil) returned true")
		}

		// A mismatched attempt must not overwrite the pinned key.
		after, err := os.ReadFile(store.keyPath)
		if err != nil {
			t.Fatalf("read known_hosts after mismatch: %v", err)
		}
		if strings.TrimSpace(string(after)) != authorizedKeyLine(key1) {
			t.Fatalf("pinned key changed after mismatch: %q", string(after))
		}

		// Reset drops the pinned key and is idempotent; the next key is pinned.
		if err := store.Reset(); err != nil {
			t.Fatalf("Reset: %v", err)
		}
		if _, err := os.Stat(store.keyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("known_hosts still exists after Reset (stat err=%v)", err)
		}
		if err := store.Reset(); err != nil {
			t.Fatalf("second Reset: %v", err)
		}
		if err := cb("127.0.0.1:22", addr, key2); err != nil {
			t.Fatalf("callback after Reset failed to pin new key: %v", err)
		}
		if got, want := strings.TrimSpace(string(mustReadFile(t, store.keyPath))), authorizedKeyLine(key2); got != want {
			t.Fatalf("key after Reset = %q, want %q", got, want)
		}
		if err := cb("127.0.0.1:22", addr, key1); !IsHostKeyMismatch(err) {
			t.Fatalf("old key after reset should mismatch, got %v", err)
		}
	})

	t.Run("sync fingerprint resets only when session entry changed", func(t *testing.T) {
		dir := t.TempDir()
		store, err := NewTOFUStore(dir, "colab")
		if err != nil {
			t.Fatalf("NewTOFUStore: %v", err)
		}
		cb := store.HostKeyCallback()
		keyA := newTestPublicKey(t)
		keyB := newTestPublicKey(t)
		addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}

		// Empty fingerprint is a no-op.
		reset, err := store.SyncFingerprint("")
		if err != nil || reset {
			t.Fatalf("SyncFingerprint(\"\") = (%v, %v), want (false, nil)", reset, err)
		}
		if _, err := os.Stat(store.fpPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("empty fingerprint should not create .fp file (stat err=%v)", err)
		}

		// First fingerprint, no key yet: records fp without resetting.
		reset, err = store.SyncFingerprint("fp-vm-1")
		if err != nil || reset {
			t.Fatalf("first SyncFingerprint = (%v, %v), want (false, nil)", reset, err)
		}
		assertFileMode(t, store.fpPath, 0o600)
		if got := string(mustReadFile(t, store.fpPath)); got != "fp-vm-1\n" {
			t.Fatalf("fp file = %q, want %q", got, "fp-vm-1\n")
		}

		// First connect pins key A.
		if err := cb("host", addr, keyA); err != nil {
			t.Fatalf("TOFU pin key A: %v", err)
		}

		// Same fingerprint keeps the cached key.
		reset, err = store.SyncFingerprint("fp-vm-1")
		if err != nil || reset {
			t.Fatalf("same SyncFingerprint = (%v, %v), want (false, nil)", reset, err)
		}
		if _, err := os.Stat(store.keyPath); err != nil {
			t.Fatalf("known_hosts should still exist with same fingerprint: %v", err)
		}
		if err := cb("host", addr, keyA); err != nil {
			t.Fatalf("key A should still be accepted: %v", err)
		}

		// Changed fingerprint resets the cached key so the new VM key is accepted.
		reset, err = store.SyncFingerprint("fp-vm-2")
		if err != nil || !reset {
			t.Fatalf("changed SyncFingerprint = (%v, %v), want (true, nil)", reset, err)
		}
		if _, err := os.Stat(store.keyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("known_hosts still exists after fingerprint change (stat err=%v)", err)
		}
		if got := string(mustReadFile(t, store.fpPath)); got != "fp-vm-2\n" {
			t.Fatalf("fp file after change = %q, want %q", got, "fp-vm-2\n")
		}
		if err := cb("host", addr, keyB); err != nil {
			t.Fatalf("new VM key B should be accepted after reset: %v", err)
		}
		if err := cb("host", addr, keyA); !IsHostKeyMismatch(err) {
			t.Fatalf("old key A should be rejected after key B pinned, got %v", err)
		}

		// Changing fp while no key is cached still reports reset=true and updates fp.
		if err := store.Reset(); err != nil {
			t.Fatalf("Reset: %v", err)
		}
		reset, err = store.SyncFingerprint("fp-vm-3")
		if err != nil || !reset {
			t.Fatalf("SyncFingerprint with key absent = (%v, %v), want (true, nil)", reset, err)
		}
		if got := string(mustReadFile(t, store.fpPath)); got != "fp-vm-3\n" {
			t.Fatalf("fp file = %q, want %q", got, "fp-vm-3\n")
		}

		// Same fp with no cached key: no reset.
		reset, err = store.SyncFingerprint("fp-vm-3")
		if err != nil || reset {
			t.Fatalf("same fp with key absent = (%v, %v), want (false, nil)", reset, err)
		}
	})

	t.Run("legacy known_hosts without fingerprint resets exactly once", func(t *testing.T) {
		dir := t.TempDir()
		store, err := NewTOFUStore(dir, "legacy")
		if err != nil {
			t.Fatalf("NewTOFUStore: %v", err)
		}
		cb := store.HostKeyCallback()
		keyA := newTestPublicKey(t)
		keyB := newTestPublicKey(t)
		addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}

		// Simulate a pre-sidecar install: key pinned, no .fp file.
		if err := cb("host", addr, keyA); err != nil {
			t.Fatalf("TOFU pin key A: %v", err)
		}
		if _, err := os.Stat(store.fpPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf(".fp should not exist yet (stat err=%v)", err)
		}

		reset, err := store.SyncFingerprint("fp-first")
		if err != nil || !reset {
			t.Fatalf("legacy SyncFingerprint = (%v, %v), want (true, nil)", reset, err)
		}
		if _, err := os.Stat(store.keyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("legacy known_hosts should be removed on first sync (stat err=%v)", err)
		}
		if got := string(mustReadFile(t, store.fpPath)); got != "fp-first\n" {
			t.Fatalf("fp file = %q, want %q", got, "fp-first\n")
		}

		if err := cb("host", addr, keyB); err != nil {
			t.Fatalf("new key B should pin after legacy reset: %v", err)
		}

		// Second sync with same fp keeps the new key.
		reset, err = store.SyncFingerprint("fp-first")
		if err != nil || reset {
			t.Fatalf("second SyncFingerprint = (%v, %v), want (false, nil)", reset, err)
		}
		if err := cb("host", addr, keyB); err != nil {
			t.Fatalf("key B should remain accepted: %v", err)
		}
		if err := cb("host", addr, keyA); !IsHostKeyMismatch(err) {
			t.Fatalf("key A should mismatch, got %v", err)
		}
	})

	t.Run("concurrent callback and sync are race free", func(t *testing.T) {
		store, err := NewTOFUStore(t.TempDir(), "race")
		if err != nil {
			t.Fatalf("NewTOFUStore: %v", err)
		}
		cb := store.HostKeyCallback()
		key := newTestPublicKey(t)
		addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}

		const goroutines = 16
		var wg sync.WaitGroup
		errCh := make(chan error, goroutines)
		for i := 0; i < goroutines; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errCh <- cb("host", addr, key)
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Errorf("concurrent TOFU callback failed: %v", err)
			}
		}

		var wgSync sync.WaitGroup
		fpErrCh := make(chan error, goroutines)
		for i := 0; i < goroutines; i++ {
			wgSync.Add(1)
			go func(i int) {
				defer wgSync.Done()
				_, err := store.SyncFingerprint(fmt.Sprintf("fp-%d", i))
				fpErrCh <- err
			}(i)
		}
		wgSync.Wait()
		close(fpErrCh)
		for err := range fpErrCh {
			if err != nil {
				t.Errorf("concurrent SyncFingerprint failed: %v", err)
			}
		}
		finalFP := strings.TrimSpace(string(mustReadFile(t, store.fpPath)))
		if !strings.HasPrefix(finalFP, "fp-") {
			t.Fatalf("unexpected final fp file content %q", finalFP)
		}
	})
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

// ---------------------------------------------------------------------------
// In-process SSH test server
// ---------------------------------------------------------------------------

func newTestClientIdentity(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "colab-tunnel-test")
	if err != nil {
		t.Fatalf("ssh.MarshalPrivateKey: %v", err)
	}
	return signer, string(pem.EncodeToMemory(block))
}

func newTestHostSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}
	return signer
}

func newTestServerConfig(hostSigner ssh.Signer, clientPub ssh.PublicKey) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != "root" {
				return nil, fmt.Errorf("unexpected user %q", meta.User())
			}
			if !bytes.Equal(key.Marshal(), clientPub.Marshal()) {
				return nil, errors.New("unauthorized client key")
			}
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(hostSigner)
	return cfg
}

// proxyConns copies data bidirectionally between a TCP connection and an SSH
// channel and closes both once both directions finish.
func proxyConns(conn net.Conn, ch ssh.Channel) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(ch, conn)
		_ = ch.CloseWrite()
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, ch)
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
	_ = conn.Close()
	_ = ch.Close()
}

type testSSHServer struct {
	t    *testing.T
	ln   net.Listener
	addr string
	cfg  *ssh.ServerConfig

	respondKeepalives atomic.Bool
	keepaliveRequests atomic.Int64
	keepaliveReplies  atomic.Int64

	mu        sync.Mutex
	closed    bool
	rawConns  []net.Conn
	forwards  []net.Listener
	acceptWG  sync.WaitGroup
	connWG    sync.WaitGroup
	closeOnce sync.Once
}

func startTestSSHServer(t *testing.T, hostSigner ssh.Signer, clientPub ssh.PublicKey) *testSSHServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen test ssh server: %v", err)
	}
	s := &testSSHServer{
		t:    t,
		ln:   ln,
		addr: ln.Addr().String(),
		cfg:  newTestServerConfig(hostSigner, clientPub),
	}
	s.respondKeepalives.Store(true)
	s.acceptWG.Add(1)
	go s.acceptLoop()
	t.Cleanup(s.Close)
	return s
}

func (s *testSSHServer) acceptLoop() {
	defer s.acceptWG.Done()
	for {
		raw, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.rawConns = append(s.rawConns, raw)
		s.mu.Unlock()
		s.connWG.Add(1)
		go s.serveConn(raw)
	}
}

func (s *testSSHServer) serveConn(raw net.Conn) {
	defer s.connWG.Done()
	sconn, chans, reqs, err := ssh.NewServerConn(raw, s.cfg)
	if err != nil {
		_ = raw.Close()
		return
	}
	var handlers sync.WaitGroup
	handlers.Add(2)
	go func() {
		defer handlers.Done()
		s.handleRequests(sconn, reqs)
	}()
	go func() {
		defer handlers.Done()
		s.handleChannels(sconn, chans)
	}()
	_ = sconn.Wait()
	_ = sconn.Close()
	handlers.Wait()
}

func (s *testSSHServer) Close() {
	s.closeOnce.Do(func() {
		_ = s.ln.Close()
		s.acceptWG.Wait()

		s.mu.Lock()
		s.closed = true
		rawConns := append([]net.Conn(nil), s.rawConns...)
		forwards := append([]net.Listener(nil), s.forwards...)
		s.mu.Unlock()

		for _, ln := range forwards {
			_ = ln.Close()
		}
		for _, c := range rawConns {
			_ = c.Close()
		}
		s.connWG.Wait()
	})
}

func (s *testSSHServer) trackForward(ln net.Listener) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.forwards = append(s.forwards, ln)
	return true
}

func (s *testSSHServer) handleRequests(sconn *ssh.ServerConn, reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case "keepalive@openssh.com":
			s.keepaliveRequests.Add(1)
			if s.respondKeepalives.Load() {
				// When unresponsive, deliberately drop the request without
				// replying so the client must hit its keepalive timeout.
				if err := req.Reply(true, nil); err == nil {
					s.keepaliveReplies.Add(1)
				}
			}
		case "tcpip-forward":
			s.handleTCPIPForward(sconn, req)
		case "cancel-tcpip-forward":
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

func (s *testSSHServer) handleTCPIPForward(sconn *ssh.ServerConn, req *ssh.Request) {
	var payload struct {
		Addr string
		Port uint32
	}
	if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}
	listenHost := payload.Addr
	if listenHost == "" {
		listenHost = "127.0.0.1"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(listenHost, strconv.Itoa(int(payload.Port))))
	if err != nil {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}
	if !s.trackForward(ln) {
		_ = ln.Close()
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}
	port := uint32(tcpAddr.Port)
	if req.WantReply {
		if payload.Port == 0 {
			resp := ssh.Marshal(struct{ Port uint32 }{Port: port})
			if err := req.Reply(true, resp); err != nil {
				_ = ln.Close()
				return
			}
		} else if err := req.Reply(true, nil); err != nil {
			_ = ln.Close()
			return
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.forwardAcceptedConn(sconn, payload.Addr, port, c)
		}
	}()
}

func (s *testSSHServer) forwardAcceptedConn(sconn *ssh.ServerConn, addr string, port uint32, c net.Conn) {
	defer c.Close()
	origin, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	payload := struct {
		Addr       string
		Port       uint32
		OriginAddr string
		OriginPort uint32
	}{
		Addr:       addr,
		Port:       port,
		OriginAddr: origin.IP.String(),
		OriginPort: uint32(origin.Port),
	}
	ch, reqs, err := sconn.OpenChannel("forwarded-tcpip", ssh.Marshal(&payload))
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	proxyConns(c, ch)
}

func (s *testSSHServer) handleChannels(sconn *ssh.ServerConn, chans <-chan ssh.NewChannel) {
	for nc := range chans {
		if nc.ChannelType() != "direct-tcpip" {
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		var payload struct {
			Addr       string
			Port       uint32
			OriginAddr string
			OriginPort uint32
		}
		if err := ssh.Unmarshal(nc.ExtraData(), &payload); err != nil {
			_ = nc.Reject(ssh.ConnectionFailed, "bad direct-tcpip payload")
			continue
		}
		target, err := net.DialTimeout("tcp", net.JoinHostPort(payload.Addr, strconv.Itoa(int(payload.Port))), 2*time.Second)
		if err != nil {
			_ = nc.Reject(ssh.ConnectionFailed, err.Error())
			continue
		}
		ch, reqs, err := nc.Accept()
		if err != nil {
			_ = target.Close()
			continue
		}
		go ssh.DiscardRequests(reqs)
		go proxyConns(target, ch)
	}
}

func startEchoBackend(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo backend: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func waitClosed(t *testing.T, ch <-chan struct{}, timeout time.Duration, what string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
}

func closeWithin(t *testing.T, c *Client, timeout time.Duration) error {
	t.Helper()
	errCh := make(chan error, 1)
	go func() {
		errCh <- c.Close()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-errCh:
		return err
	case <-timer.C:
		t.Fatalf("Close did not return within %v", timeout)
		return nil
	}
}

func readFullWithin(t *testing.T, r io.Reader, buf []byte, timeout time.Duration, what string) {
	t.Helper()
	errCh := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(r, buf)
		errCh <- err
	}()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func writeAllWithin(t *testing.T, w io.Writer, data []byte, timeout time.Duration, what string) {
	t.Helper()
	errCh := make(chan error, 1)
	go func() {
		_, err := w.Write(data)
		errCh <- err
	}()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func dialAndEcho(t *testing.T, client *Client, echoAddr string) {
	t.Helper()
	conn, err := client.Dial("tcp", echoAddr)
	if err != nil {
		t.Fatalf("Client.Dial: %v", err)
	}
	defer conn.Close()
	payload := []byte("hello over ssh tunnel")
	writeAllWithin(t, conn, payload, 3*time.Second, "dialed conn write")
	buf := make([]byte, len(payload))
	readFullWithin(t, conn, buf, 3*time.Second, "dialed conn echo read")
	if !bytes.Equal(buf, payload) {
		t.Fatalf("echo mismatch: got %q, want %q", buf, payload)
	}
}

func listenAndRoundTrip(t *testing.T, client *Client) {
	t.Helper()
	ln, err := client.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Client.Listen: %v", err)
	}
	defer ln.Close()

	remoteAddr := ln.Addr().String()
	_, portStr, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", remoteAddr, err)
	}
	if portStr == "" || portStr == "0" {
		t.Fatalf("listener did not receive an allocated remote port: %q", remoteAddr)
	}

	ext, err := net.DialTimeout("tcp", remoteAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial remote forwarded addr %s: %v", remoteAddr, err)
	}
	defer ext.Close()

	acceptCh := make(chan net.Conn, 1)
	acceptErrCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			acceptErrCh <- err
			return
		}
		acceptCh <- conn
	}()

	var tunneled net.Conn
	select {
	case tunneled = <-acceptCh:
	case err := <-acceptErrCh:
		t.Fatalf("Listen.Accept: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Listen.Accept")
	}
	defer tunneled.Close()

	writeAllWithin(t, ext, []byte("ping"), 3*time.Second, "external write")
	buf := make([]byte, 4)
	readFullWithin(t, tunneled, buf, 3*time.Second, "accepted conn read")
	if string(buf) != "ping" {
		t.Fatalf("external->tunneled payload = %q, want %q", buf, "ping")
	}
	writeAllWithin(t, tunneled, []byte("pong"), 3*time.Second, "accepted conn write")
	readFullWithin(t, ext, buf, 3*time.Second, "external read")
	if string(buf) != "pong" {
		t.Fatalf("tunneled->external payload = %q, want %q", buf, "pong")
	}
	_ = tunneled.Close()
	_ = ext.Close()
	_ = ln.Close()
}

func TestSSHClientConnectAndKeepalive(t *testing.T) {
	clientSigner, clientKeyPEM := newTestClientIdentity(t)
	hostSigner := newTestHostSigner(t)
	srv := startTestSSHServer(t, hostSigner, clientSigner.PublicKey())
	echoAddr := startEchoBackend(t)

	store, err := NewTOFUStore(t.TempDir(), "colab-test")
	if err != nil {
		t.Fatalf("NewTOFUStore: %v", err)
	}

	transport := DirectSSHTransport{Addr: srv.addr, Timeout: 2 * time.Second}
	if transport.Label() != srv.addr {
		t.Fatalf("DirectSSHTransport.Label() = %q, want %q", transport.Label(), srv.addr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg := Config{
		PrivateKeyPEM:     clientKeyPEM,
		HostKeyCallback:   store.HostKeyCallback(),
		KeepAliveInterval: 40 * time.Millisecond,
		KeepAliveMaxCount: 2,
		HandshakeTimeout:  2 * time.Second,
	}
	client, err := Connect(ctx, transport, cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// TOFU store pinned the server's host key.
	pinned := strings.TrimSpace(string(mustReadFile(t, store.keyPath)))
	if want := authorizedKeyLine(hostSigner.PublicKey()); pinned != want {
		t.Fatalf("pinned key = %q, want %q", pinned, want)
	}
	assertFileMode(t, store.keyPath, 0o600)

	// Healthy keepalives are exchanged and keep the connection open.
	waitFor(t, 3*time.Second, func() bool {
		return srv.keepaliveReplies.Load() >= 2
	}, "at least two keepalive replies")
	select {
	case <-client.Done():
		t.Fatalf("client closed while keepalives were healthy: %v", client.Wait())
	default:
	}

	// Forwarded Dial channel.
	dialAndEcho(t, client, echoAddr)

	// Remote Listen channel.
	listenAndRoundTrip(t, client)

	// Still alive after channel traffic.
	select {
	case <-client.Done():
		t.Fatalf("client closed after channel traffic: %v", client.Wait())
	default:
	}

	// Server stops answering keepalives: client must close itself after
	// KeepAliveMaxCount failures/timeouts.
	beforeRequests := srv.keepaliveRequests.Load()
	srv.respondKeepalives.Store(false)
	waitClosed(t, client.Done(), 5*time.Second, "client Done after keepalive timeout/failures")
	if after := srv.keepaliveRequests.Load(); after <= beforeRequests {
		t.Fatalf("server saw no keepalive requests after disabling replies (before=%d, after=%d)", beforeRequests, after)
	}
	if waitErr := client.Wait(); waitErr == nil {
		t.Fatal("expected non-nil Wait error after client closed on keepalive failure")
	}

	// Close is idempotent and returns promptly after self-close.
	err1 := closeWithin(t, client, 3*time.Second)
	err2 := closeWithin(t, client, 3*time.Second)
	if err1 != err2 {
		t.Fatalf("idempotent Close returned different errors: first=%v, second=%v", err1, err2)
	}
	select {
	case <-client.Done():
	default:
		t.Fatal("Done() not closed after Close()")
	}

	// Reconnect against the same server/store with healthy keepalives and
	// close while the keepalive loop is active.
	srv.respondKeepalives.Store(true)
	client2, err := Connect(ctx, transport, cfg)
	if err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	if err := closeWithin(t, client2, 3*time.Second); err != nil {
		t.Fatalf("Close on healthy client: %v", err)
	}
	if err := closeWithin(t, client2, 3*time.Second); err != nil {
		t.Fatalf("second Close on healthy client: %v", err)
	}
	select {
	case <-client2.Done():
	default:
		t.Fatal("Done() not closed after Close()")
	}
	waitErrCh := make(chan error, 1)
	go func() { waitErrCh <- client2.Wait() }()
	select {
	case waitErr := <-waitErrCh:
		if waitErr == nil {
			t.Fatal("expected non-nil Wait error after Close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Wait() did not return after Close()")
	}
}

func TestSSHClientHostKeyMismatchRecovery(t *testing.T) {
	clientSigner, clientKeyPEM := newTestClientIdentity(t)
	hostSigner1 := newTestHostSigner(t)
	hostSigner2 := newTestHostSigner(t)
	srv1 := startTestSSHServer(t, hostSigner1, clientSigner.PublicKey())
	srv2 := startTestSSHServer(t, hostSigner2, clientSigner.PublicKey())

	store, err := NewTOFUStore(t.TempDir(), "colab")
	if err != nil {
		t.Fatalf("NewTOFUStore: %v", err)
	}
	reset, err := store.SyncFingerprint("fp-one")
	if err != nil || reset {
		t.Fatalf("initial SyncFingerprint = (%v, %v), want (false, nil)", reset, err)
	}

	newCfg := func(addr string) Config {
		return Config{
			PrivateKeyPEM:     clientKeyPEM,
			HostKeyCallback:   store.HostKeyCallback(),
			KeepAliveInterval: -1,
			HandshakeTimeout:  2 * time.Second,
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client1, err := Connect(ctx, DirectSSHTransport{Addr: srv1.addr, Timeout: 2 * time.Second}, newCfg(srv1.addr))
	if err != nil {
		t.Fatalf("Connect to first VM: %v", err)
	}
	if err := closeWithin(t, client1, 3*time.Second); err != nil {
		t.Fatalf("Close first client: %v", err)
	}

	// Same session fingerprint, different host key: handshake must fail with
	// HostKeyMismatchError.
	if reset, err := store.SyncFingerprint("fp-one"); err != nil || reset {
		t.Fatalf("same SyncFingerprint = (%v, %v), want (false, nil)", reset, err)
	}
	clientBad, err := Connect(ctx, DirectSSHTransport{Addr: srv2.addr, Timeout: 2 * time.Second}, newCfg(srv2.addr))
	if err == nil {
		_ = clientBad.Close()
		t.Fatal("Connect accepted a different host key for the same session fingerprint")
	}
	if !IsHostKeyMismatch(err) {
		t.Fatalf("Connect error is not a host key mismatch: %v", err)
	}
	var mismatch *HostKeyMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("Connect error does not unwrap to *HostKeyMismatchError: %T %v", err, err)
	}
	if mismatch.Expected != authorizedKeyLine(hostSigner1.PublicKey()) {
		t.Errorf("mismatch.Expected = %q, want host1 key", mismatch.Expected)
	}
	if mismatch.Actual != authorizedKeyLine(hostSigner2.PublicKey()) {
		t.Errorf("mismatch.Actual = %q, want host2 key", mismatch.Actual)
	}

	// Session entry changed: SyncFingerprint resets the pinned key and the new
	// VM key is accepted.
	reset, err = store.SyncFingerprint("fp-two")
	if err != nil || !reset {
		t.Fatalf("changed SyncFingerprint = (%v, %v), want (true, nil)", reset, err)
	}
	client2, err := Connect(ctx, DirectSSHTransport{Addr: srv2.addr, Timeout: 2 * time.Second}, newCfg(srv2.addr))
	if err != nil {
		t.Fatalf("Connect to replacement VM after sync reset: %v", err)
	}
	if got, want := strings.TrimSpace(string(mustReadFile(t, store.keyPath))), authorizedKeyLine(hostSigner2.PublicKey()); got != want {
		t.Fatalf("pinned key after recovery = %q, want %q", got, want)
	}
	if err := closeWithin(t, client2, 3*time.Second); err != nil {
		t.Fatalf("Close second client: %v", err)
	}
}

// asyncWriteConn gives a net.Pipe endpoint buffered, asynchronous writes. Both
// Go SSH endpoints write their version/KEXINIT before reading, which deadlocks
// on a synchronous net.Pipe without this wrapper. Reads and deadlines are
// delegated to the underlying pipe.
type asyncWriteConn struct {
	net.Conn

	mu       sync.Mutex
	cond     *sync.Cond
	queue    [][]byte
	closed   bool
	writeErr error
	done     chan struct{}
}

func newAsyncWriteConn(conn net.Conn) *asyncWriteConn {
	c := &asyncWriteConn{Conn: conn, done: make(chan struct{})}
	c.cond = sync.NewCond(&c.mu)
	go c.writeLoop()
	return c
}

func (c *asyncWriteConn) writeLoop() {
	defer close(c.done)
	for {
		c.mu.Lock()
		for len(c.queue) == 0 && !c.closed {
			c.cond.Wait()
		}
		if len(c.queue) == 0 && c.closed {
			c.mu.Unlock()
			return
		}
		batch := c.queue[0]
		c.queue = c.queue[1:]
		c.mu.Unlock()

		if _, err := c.Conn.Write(batch); err != nil {
			c.mu.Lock()
			if c.writeErr == nil {
				c.writeErr = err
			}
			c.closed = true
			c.queue = nil
			c.mu.Unlock()
			c.cond.Broadcast()
			return
		}
	}
}

func (c *asyncWriteConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		if c.writeErr != nil {
			return 0, c.writeErr
		}
		return 0, net.ErrClosed
	}
	c.queue = append(c.queue, append([]byte(nil), p...))
	c.cond.Signal()
	return len(p), nil
}

func (c *asyncWriteConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.cond.Broadcast()
	}
	c.mu.Unlock()
	err := c.Conn.Close()
	<-c.done
	return err
}

func TestSSHClientOverPipeWithTransportFunc(t *testing.T) {
	clientSigner, clientKeyPEM := newTestClientIdentity(t)
	hostSigner := newTestHostSigner(t)
	serverCfg := newTestServerConfig(hostSigner, clientSigner.PublicKey())

	clientPipe, serverPipe := net.Pipe()
	clientRaw := newAsyncWriteConn(clientPipe)
	serverRaw := newAsyncWriteConn(serverPipe)
	serverErrCh := make(chan error, 1)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		sconn, chans, reqs, err := ssh.NewServerConn(serverRaw, serverCfg)
		if err != nil {
			serverErrCh <- err
			_ = serverRaw.Close()
			return
		}
		serverErrCh <- nil
		go ssh.DiscardRequests(reqs)
		go func() {
			for nc := range chans {
				_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
			}
		}()
		_ = sconn.Wait()
		_ = sconn.Close()
	}()
	t.Cleanup(func() {
		_ = clientRaw.Close()
		_ = serverRaw.Close()
	})

	store, err := NewTOFUStore(t.TempDir(), "pipe")
	if err != nil {
		t.Fatalf("NewTOFUStore: %v", err)
	}

	dialCalls := atomic.Int64{}
	transport := TransportFunc{
		Name: "pipe-transport",
		Fn: func(ctx context.Context) (net.Conn, error) {
			if ctx == nil {
				return nil, errors.New("nil ctx")
			}
			dialCalls.Add(1)
			return clientRaw, nil
		},
	}
	if transport.Label() != "pipe-transport" {
		t.Fatalf("TransportFunc.Label() = %q, want %q", transport.Label(), "pipe-transport")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := Connect(ctx, transport, Config{
		PrivateKeyPEM:     clientKeyPEM,
		HostKeyCallback:   store.HostKeyCallback(),
		KeepAliveInterval: -1, // disabled for this pipe test
		HandshakeTimeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Connect over net.Pipe: %v", err)
	}
	if dialCalls.Load() != 1 {
		t.Fatalf("transport dial calls = %d, want 1", dialCalls.Load())
	}
	select {
	case err := <-serverErrCh:
		if err != nil {
			t.Fatalf("pipe server handshake: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for pipe server handshake")
	}
	if got, want := strings.TrimSpace(string(mustReadFile(t, store.keyPath))), authorizedKeyLine(hostSigner.PublicKey()); got != want {
		t.Fatalf("pinned pipe key = %q, want %q", got, want)
	}

	if err := closeWithin(t, client, 3*time.Second); err != nil {
		t.Fatalf("Close pipe client: %v", err)
	}
	waitClosed(t, client.Done(), time.Second, "pipe client Done after Close")
	waitClosed(t, serverDone, 3*time.Second, "pipe server goroutine exit")
}

func TestSSHClientValidation(t *testing.T) {
	_, clientKeyPEM := newTestClientIdentity(t)
	acceptAny := func(string, net.Addr, ssh.PublicKey) error { return nil }

	t.Run("nil transport", func(t *testing.T) {
		client, err := Connect(context.Background(), nil, Config{
			PrivateKeyPEM:   clientKeyPEM,
			HostKeyCallback: acceptAny,
		})
		if err == nil || client != nil {
			t.Fatalf("Connect with nil transport = (%v, %v), want error", client, err)
		}
	})

	t.Run("nil HostKeyCallback is refused before dialing", func(t *testing.T) {
		var dialed atomic.Bool
		transport := TransportFunc{
			Name: "must-not-dial",
			Fn: func(context.Context) (net.Conn, error) {
				dialed.Store(true)
				return nil, errors.New("unexpected dial")
			},
		}
		client, err := Connect(context.Background(), transport, Config{
			PrivateKeyPEM: clientKeyPEM,
		})
		if err == nil || client != nil {
			t.Fatalf("Connect with nil HostKeyCallback = (%v, %v), want error", client, err)
		}
		if !strings.Contains(err.Error(), "HostKeyCallback") {
			t.Errorf("error should mention HostKeyCallback: %v", err)
		}
		if dialed.Load() {
			t.Error("transport.Dial was called despite missing HostKeyCallback")
		}
	})

	t.Run("invalid private key PEM", func(t *testing.T) {
		var dialed atomic.Bool
		transport := TransportFunc{
			Name: "must-not-dial",
			Fn: func(context.Context) (net.Conn, error) {
				dialed.Store(true)
				return nil, errors.New("unexpected dial")
			},
		}
		client, err := Connect(context.Background(), transport, Config{
			PrivateKeyPEM:   "not a valid PEM key",
			HostKeyCallback: acceptAny,
		})
		if err == nil || client != nil {
			t.Fatalf("Connect with bad PEM = (%v, %v), want error", client, err)
		}
		if !strings.Contains(err.Error(), "parse private key") {
			t.Errorf("error should mention private key parsing: %v", err)
		}
		if dialed.Load() {
			t.Error("transport.Dial was called despite invalid private key")
		}
	})

	t.Run("empty private key", func(t *testing.T) {
		client, err := Connect(context.Background(), TransportFunc{Name: "x", Fn: func(context.Context) (net.Conn, error) {
			return nil, errors.New("unexpected dial")
		}}, Config{HostKeyCallback: acceptAny})
		if err == nil || client != nil {
			t.Fatalf("Connect with empty PEM = (%v, %v), want error", client, err)
		}
	})

	t.Run("nil transport function", func(t *testing.T) {
		client, err := Connect(context.Background(), TransportFunc{Name: "nil-fn"}, Config{
			PrivateKeyPEM:   clientKeyPEM,
			HostKeyCallback: acceptAny,
		})
		if err == nil || client != nil {
			t.Fatalf("Connect with nil TransportFunc.Fn = (%v, %v), want error", client, err)
		}
	})

	t.Run("transport returns nil connection", func(t *testing.T) {
		transport := TransportFunc{
			Name: "nil-conn",
			Fn:   func(context.Context) (net.Conn, error) { return nil, nil },
		}
		client, err := Connect(context.Background(), transport, Config{
			PrivateKeyPEM:   clientKeyPEM,
			HostKeyCallback: acceptAny,
		})
		if err == nil || client != nil {
			t.Fatalf("Connect with nil connection = (%v, %v), want error", client, err)
		}
	})

	t.Run("transport dial error is propagated", func(t *testing.T) {
		wantErr := errors.New("dial boom")
		transport := TransportFunc{
			Name: "failing-transport",
			Fn:   func(context.Context) (net.Conn, error) { return nil, wantErr },
		}
		client, err := Connect(context.Background(), transport, Config{
			PrivateKeyPEM:   clientKeyPEM,
			HostKeyCallback: acceptAny,
		})
		if err == nil || client != nil {
			t.Fatalf("Connect with failing transport = (%v, %v), want error", client, err)
		}
		if !errors.Is(err, wantErr) {
			t.Errorf("Connect error does not wrap transport error: %v", err)
		}
	})

	t.Run("already canceled context skips dial", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var dialed atomic.Bool
		transport := TransportFunc{
			Name: "canceled-transport",
			Fn: func(context.Context) (net.Conn, error) {
				dialed.Store(true)
				return nil, errors.New("unexpected dial")
			},
		}
		client, err := Connect(ctx, transport, Config{
			PrivateKeyPEM:   clientKeyPEM,
			HostKeyCallback: acceptAny,
		})
		if err == nil || client != nil {
			t.Fatalf("Connect with canceled ctx = (%v, %v), want error", client, err)
		}
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Connect error does not wrap context.Canceled: %v", err)
		}
		if dialed.Load() {
			t.Error("transport.Dial was called for an already canceled context")
		}
	})

	t.Run("DirectSSHTransport dial failure", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()

		client, err := Connect(context.Background(), DirectSSHTransport{Addr: addr, Timeout: time.Second}, Config{
			PrivateKeyPEM:   clientKeyPEM,
			HostKeyCallback: acceptAny,
		})
		if err == nil || client != nil {
			t.Fatalf("Connect to closed port = (%v, %v), want error", client, err)
		}
	})
}

// silentTCPServer accepts TCP connections and never sends any SSH banner.
type silentTCPServer struct {
	ln net.Listener
	mu sync.Mutex
	cs []net.Conn
	wg sync.WaitGroup
}

func startSilentTCPServer(t *testing.T) *silentTCPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen silent server: %v", err)
	}
	s := &silentTCPServer{ln: ln}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.cs = append(s.cs, c)
			s.mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		s.wg.Wait()
		s.mu.Lock()
		conns := append([]net.Conn(nil), s.cs...)
		s.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	return s
}

func TestSSHClientHandshakeTimeoutAndCancel(t *testing.T) {
	_, clientKeyPEM := newTestClientIdentity(t)
	acceptAny := func(string, net.Addr, ssh.PublicKey) error { return nil }
	srv := startSilentTCPServer(t)

	t.Run("handshake timeout", func(t *testing.T) {
		start := time.Now()
		client, err := Connect(context.Background(), DirectSSHTransport{Addr: srv.ln.Addr().String(), Timeout: time.Second}, Config{
			PrivateKeyPEM:    clientKeyPEM,
			HostKeyCallback:  acceptAny,
			HandshakeTimeout: 150 * time.Millisecond,
		})
		elapsed := time.Since(start)
		if err == nil || client != nil {
			if client != nil {
				_ = client.Close()
			}
			t.Fatalf("Connect to silent server = (%v, %v), want handshake timeout error", client, err)
		}
		if elapsed < 100*time.Millisecond {
			t.Fatalf("handshake failed too quickly (%v) to be the configured 150ms timeout", elapsed)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("handshake timeout took too long: %v", elapsed)
		}
		if !strings.Contains(err.Error(), "timeout") {
			t.Errorf("handshake timeout error should mention timeout: %v", err)
		}
	})

	t.Run("context deadline cancels handshake", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		start := time.Now()
		client, err := Connect(ctx, DirectSSHTransport{Addr: srv.ln.Addr().String(), Timeout: time.Second}, Config{
			PrivateKeyPEM:    clientKeyPEM,
			HostKeyCallback:  acceptAny,
			HandshakeTimeout: 5 * time.Second,
		})
		elapsed := time.Since(start)
		if err == nil || client != nil {
			if client != nil {
				_ = client.Close()
			}
			t.Fatalf("Connect with ctx deadline = (%v, %v), want error", client, err)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Connect error does not wrap context.DeadlineExceeded: %v", err)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("context deadline cancellation took too long: %v", elapsed)
		}
	})
}

func TestSSHClientECDSAPrivateKey(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey(ECDSA): %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	ecdsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	hostSigner := newTestHostSigner(t)
	srv := startTestSSHServer(t, hostSigner, signer.PublicKey())
	store, err := NewTOFUStore(t.TempDir(), "ecdsa")
	if err != nil {
		t.Fatalf("NewTOFUStore: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := Connect(ctx, DirectSSHTransport{Addr: srv.addr, Timeout: 2 * time.Second}, Config{
		PrivateKeyPEM:     ecdsaPEM,
		HostKeyCallback:   store.HostKeyCallback(),
		KeepAliveInterval: -1,
		HandshakeTimeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Connect with ECDSA key: %v", err)
	}
	if err := closeWithin(t, client, 3*time.Second); err != nil {
		t.Fatalf("Close ECDSA client: %v", err)
	}
}
