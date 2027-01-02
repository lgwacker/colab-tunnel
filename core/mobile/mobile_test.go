package mobile

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lgwacker/colab-tunnel/core/internal/bundle"
	"github.com/lgwacker/colab-tunnel/core/internal/colab"
	"github.com/lgwacker/colab-tunnel/core/internal/r2crypt"
)

// ---------------------------------------------------------------------------
// Compile-time checks of the exact Shared Contract signatures.
// ---------------------------------------------------------------------------

var (
	_ func(string, string, StatusListener) (*Engine, error) = NewEngine
	_ func([]byte, string) (string, error)                  = DecryptBundle
	_ func(string) string                                   = BuildOAuthURL
	_ func(string, string, string) (string, error)          = ExchangeOAuthCode

	_ func(*Engine) error                 = (*Engine).StartStandby
	_ func(*Engine) error                 = (*Engine).Stop
	_ func(*Engine) error                 = (*Engine).WakeNow
	_ func(*Engine) error                 = (*Engine).SleepNow
	_ func(*Engine)                       = (*Engine).NotifyNetworkChanged
	_ func(*Engine)                       = (*Engine).NotifyNetworkLost
	_ func(*Engine, bool)                 = (*Engine).NotifyScreenState
	_ func(*Engine, bool)                 = (*Engine).SetUIObserverAttached
	_ func(*Engine, int32)                = (*Engine).UpdateIdleTimeoutSeconds
	_ func(*Engine, int32)                = (*Engine).UpdateReconnectGraceSeconds
	_ func(*Engine) string                = (*Engine).GetStatusJSON
	_ func(*Engine) string                = (*Engine).GetCachedQuotasJSON
	_ func(*Engine) (string, error)       = (*Engine).FetchQuotasJSON
	_ func(*Engine, DeviceControlHandler) = (*Engine).SetDeviceControlHandler
	_ func(*Engine, bool)                 = (*Engine).SetDeviceControlArmed
	_ StatusListener                      = (*recordingListener)(nil)
	_ DeviceControlHandler                = (*recordingDeviceControlHandler)(nil)
)

// ---------------------------------------------------------------------------
// Deterministic Python-generated fixture (android_bundle.encrypt_bundle,
// PBKDF2-HMAC-SHA256 100000 iterations + ChaCha20-Poly1305, salt=00..0f,
// nonce=00..0b). Regenerate with colabctl's android_bundle.py.
// ---------------------------------------------------------------------------

const (
	fixturePassphrase = "correct horse battery staple"
	fixtureB64        = "ewogICJhYWQiOiAiY29sYWItdHVubmVsLWJ1bmRsZS12MSIsCiAgImNpcGhlciI6ICJjaGFjaGEyMC1wb2x5MTMwNSIsCiAgImNpcGhlcnRleHRfYjY0IjogIjhtOFNrdml5aUxzemIzY2dIN1VKT1JKNE8rdjE5WUFQZVoxYWVMNjNVRTdpaXNyZVVpZGhIWTZoOUxJYkE0VFpBeFRyZ2N6V2V2SUs5VHJFSWVkN01kRlhPR1BJMFMwbTd0ZEU0NnlWbHlraGs0RHpOSjNyUndZb3RyQW56UlJjUEVVL0FMZUlqaHlnaTVGRzVEUS9RM3ZHZmVyTEVpNWZEOVNUcEc2M0g1QXZwM0pxdVhCSnNXSlVxVGNDcWxRZ1BlMUc0RTI0WTJpQ2grcStJZWN2ZDJnNjdPZHFpam0xMHdHcGg3R3g3Rk80ajdrby9mL1RhbG5MVWJNNVloSjQybXdFd2J4cjBIQ25HOExyUlpzdDR6SncwTXdtT0F5bDdGTFVGY0NyU3JQbThKVkhaTXFxMXAvQVo1dWdOa0RwUTNRZndJVzlhUm1zc0JreWlTTFZBN3FubE5ZNGpVVmZHV3JtZExlZ25LOUk3M3NDQVZsRE84eGFCWE95OHg1a0s0SEgvbFZFVkh5WFRPY3p4dngzdUt2YXlHQ20yMkRtdmJnajk0SldjWmVsRTk0akhEZjNUcE5TRkRocFRMNnJTQmc4VzR3ZnNCR1YrZ0Z0bjhaY3A2bFByQWFFY3dhbFhaa1lieGtEZXROcy9PcERBL2N3N0pqQThoUTFZOTA4THRWSnhZMGpuMlV4RkpIWHJjS0kycEExWnBaUGVnS3luYzI3a0tDSnBCMkZMTW95bTdoQ2R0QlRKU0dxSjJhWnVwQVBBZ2pKL2RDUGhIWmRWVXFZbG45UUpEUjZyYUREbGNTUit0b2dyTXorNmZwUExGSkdzUk14TW9qOTAzUFBNMzZIVUpXeWFMMjQ1bC9aZlZBWThNb2Y1R3BuMERkWFRPYk9qZUFoZFV0a01zM2tzblg4bi9Iek5HZVV5QThSUFVDRi9UNzB3a1B3ZytkWU5YUVVPeUFjM0RKdllYSUI2blB2LzR2aVBGZWcycjl3blpJYXNXQmpad29YMlMxeVE3citwN1FPZzFFYnlZaHMvSVpQWVpuZ0MxS2dZd2xYd0cxV0ZtVnptMlZTN09JdFJUS2d0OXp6d0tYQ3hZaFh3emQyOEg3VmZDOGdtM2xEa29NbjFML1RaQjJqTGJoNW9HMksrOWNjclZqQXI2UWpaRmZPTm8zQWxsVWtTcy9nc1JVL0tFZnBwMWZWOFNLMW1sLzlmVHVnMmhvcGprWk1nZU5rMVFxMVpaYUNHUkY3NnFZTThpWGQxdmNVRGZMZE1HOXF3TGQ0bE42K3ZGM0FKNzkxMXhMbUdNOFVwR1VPOFlOVmRkR0JGVEMwMmNQZVVmZkpGVjlNWkRrVExiYWxnVlF6LzJyem1qeDllQWlSY2RiVWs5OWsrL0RNYmxHT2Nrc2NEc0hEQkFpckd2aFU2eXRIbE1vdWhuWWJvYjBSR1hzYjlDaWx2RHgyeDlmczNaVFBsdnJ2T25pa0N3S1JZT09YZUZlR0xXT055eTA5Y1hTSldQaW1ibXZiUGU0UmNPMm0xQm5WUFI5OHVhbFF0NkY4K3BQZHRodmNRYm1MTkp0NEhkU3pScTBVQzB3MWpjVEpBT04zVGRPRDVza2pZcDJ3L1pVbXd1NTdQOGJzWW8yZmVOcUZ1TEVLNXM1enZIbm5NRGJJdDYxaXdtOHpuZGtJcjBxSEY1ZnU1b2cvYlhKTDRRZTlJWW50anlNdzVLTTZYRWN6Yys2cjdONE1qUUxiTXBjUW9sUGZsTWFzaWpzT3JjY2N1SnJsbEZCSHZPOGRaSEE2dDVVVTR5R1k5TktIQmZ4clI2ZFdEaVpja09Jb2d3MU4zZz09IiwKICAiaXRlcmF0aW9ucyI6IDEwMDAwMCwKICAia2RmIjogInBia2RmMi1obWFjLXNoYTI1NiIsCiAgIm5vbmNlX2I2NCI6ICJBQUVDQXdRRkJnY0lDUW9MIiwKICAic2FsdF9iNjQiOiAiQUFFQ0F3UUZCZ2NJQ1FvTERBME9Edz09IiwKICAidmVyc2lvbiI6IDEKfQo="
)

func fixturePayload() *bundle.Payload {
	return &bundle.Payload{
		Version:     bundle.BundleVersion,
		SessionName: "work",
		SSHPrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
			"b3BlbnNzaC1rZXktdjEAAAAAfixture\n" +
			"-----END OPENSSH PRIVATE KEY-----\n",
		SSHPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestFixtureKeyOnly test@colab-tunnel",
		OAuth: bundle.OAuthConfig{
			ClientID:     "1234-fixture.apps.googleusercontent.com",
			ClientSecret: "fixture-secret",
			RefreshToken: "1//fixture-refresh-token",
			TokenURI:     "https://oauth2.googleapis.com/token",
		},
		R2Crypt: bundle.R2CryptConfig{
			Endpoint:           "https://r2.example.invalid",
			Bucket:             "colab-control",
			BucketPrefix:       "prefix/",
			Prefix:             "secrets/enc",
			AccessKeyID:        "AKIAFIXTURE",
			SecretAccessKey:    "secret-fixture",
			CryptPassword:      "obscured-fixture-pw",
			CryptPassword2:     "",
			PasswordIsObscured: true,
			FilenameEncryption: "standard",
		},
		Forwards: []bundle.ForwardRule{
			{Name: "t3", Enabled: true, LocalPort: 49378, RemoteHost: "127.0.0.1", RemotePort: 49378},
			{Name: "opencode", Enabled: true, LocalPort: 49377, RemoteHost: "127.0.0.1", RemotePort: 49377},
		},
		ReverseSocksPort:   49379,
		IdleTimeoutSeconds: 300,
	}
}

func decodeFixture(t *testing.T) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(fixtureB64)
	if err != nil {
		t.Fatalf("decode fixture base64: %v", err)
	}
	return raw
}

func TestCrossLanguagePythonEncryptGoDecrypt(t *testing.T) {
	t.Run("deterministic_fixture_vector", func(t *testing.T) {
		blob := decodeFixture(t)

		// Python's decrypt_bundle sees the same payload (sanity check of the
		// embedded fixture envelope structure).
		var env map[string]any
		if err := json.Unmarshal(blob, &env); err != nil {
			t.Fatalf("fixture envelope is not JSON: %v", err)
		}
		if env["kdf"] != "pbkdf2-hmac-sha256" || env["cipher"] != "chacha20-poly1305" ||
			env["aad"] != bundle.BundleAAD || env["iterations"].(float64) != 100000 {
			t.Fatalf("unexpected fixture envelope metadata: %v", env)
		}

		gotJSON, err := DecryptBundle(blob, fixturePassphrase)
		if err != nil {
			t.Fatalf("DecryptBundle(fixture): %v", err)
		}
		var got bundle.Payload
		if err := json.Unmarshal([]byte(gotJSON), &got); err != nil {
			t.Fatalf("decrypted payload JSON invalid: %v", err)
		}
		want := fixturePayload()
		if !reflect.DeepEqual(&got, want) {
			t.Fatalf("decrypted fixture payload mismatch:\n got=%+v\nwant=%+v", got, *want)
		}
		if err := got.Validate(); err != nil {
			t.Fatalf("decrypted fixture payload failed Validate: %v", err)
		}

		// Wrong passphrase must fail authentication.
		if _, err := DecryptBundle(blob, "wrong passphrase"); err == nil {
			t.Fatal("DecryptBundle accepted wrong passphrase")
		}
		// Tampered ciphertext must fail authentication.
		ct, err := base64.StdEncoding.DecodeString(env["ciphertext_b64"].(string))
		if err != nil {
			t.Fatalf("decode fixture ciphertext: %v", err)
		}
		ct[len(ct)-1] ^= 0x01
		env["ciphertext_b64"] = base64.StdEncoding.EncodeToString(ct)
		tampered, err := json.Marshal(env)
		if err != nil {
			t.Fatalf("marshal tampered fixture: %v", err)
		}
		if _, err := DecryptBundle(tampered, fixturePassphrase); err == nil {
			t.Fatal("DecryptBundle accepted tampered ciphertext")
		}
	})

	t.Run("live_python_colabctl_android_bundle", func(t *testing.T) {
		colabctlRoot := strings.TrimSpace(os.Getenv("COLABCTL_ROOT"))
		if colabctlRoot == "" {
			t.Skip("COLABCTL_ROOT not set; skipping live colabctl interoperability test")
		}
		scriptPath := filepath.Join(colabctlRoot, "colabctl", "client", "android_bundle.py")
		if _, err := os.Stat(scriptPath); err != nil {
			t.Skipf("colabctl android_bundle.py not available at %s: %v", scriptPath, err)
		}
		pythonExe, err := exec.LookPath("python3")
		if err != nil {
			t.Skipf("python3 not found in PATH: %v", err)
		}

		payload := fixturePayload()
		payload.SessionName = "live_py"
		payload.ReverseSocksPort = 49379
		payloadJSON, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		passphrase := "live python passphrase ção-2026"

		script := `
import base64, json, sys
sys.path.insert(0, sys.argv[1])
from colabctl.client.android_bundle import encrypt_bundle, decrypt_bundle
mode = sys.argv[2]
if mode == "encrypt":
    payload = json.loads(sys.argv[3])
    blob = encrypt_bundle(payload, sys.argv[4], iterations=100000)
    sys.stdout.write(base64.b64encode(blob).decode("ascii"))
elif mode == "decrypt":
    blob = base64.b64decode(sys.argv[3])
    payload = decrypt_bundle(blob, sys.argv[4])
    sys.stdout.write(json.dumps(payload, sort_keys=True))
else:
    raise SystemExit("bad mode")
`
		runPython := func(args ...string) []byte {
			t.Helper()
			cmd := exec.Command(pythonExe, append([]string{"-c", script}, args...)...)
			cmd.Dir = t.TempDir()
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("python3 %v failed: %v\nstderr: %s", args[:1], err, stderr.String())
			}
			return stdout.Bytes()
		}

		// Python encrypts with colabctl's android_bundle.encrypt_bundle -> Go
		// mobile.DecryptBundle must recover every field identically.
		b64Out := runPython(colabctlRoot, "encrypt", string(payloadJSON), passphrase)
		pythonBundle, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b64Out)))
		if err != nil {
			t.Fatalf("decode python encrypt output: %v (out=%q)", err, string(b64Out))
		}
		decryptedJSON, err := DecryptBundle(pythonBundle, passphrase)
		if err != nil {
			t.Fatalf("DecryptBundle(python encrypt): %v", err)
		}
		var got bundle.Payload
		if err := json.Unmarshal([]byte(decryptedJSON), &got); err != nil {
			t.Fatalf("unmarshal decrypted payload: %v", err)
		}
		if !reflect.DeepEqual(&got, payload) {
			t.Fatalf("python->go payload mismatch:\n got=%+v\nwant=%+v", got, *payload)
		}
		if _, err := DecryptBundle(pythonBundle, passphrase+"x"); err == nil {
			t.Fatal("DecryptBundle accepted wrong passphrase on live python bundle")
		}

		// Reverse direction: Go bundle.Encrypt -> colabctl android_bundle.decrypt_bundle.
		goBundle, err := bundle.Encrypt(payload, passphrase)
		if err != nil {
			t.Fatalf("bundle.Encrypt: %v", err)
		}
		pyDecrypted := runPython(colabctlRoot, "decrypt", base64.StdEncoding.EncodeToString(goBundle), passphrase)
		var pyGot bundle.Payload
		if err := json.Unmarshal(pyDecrypted, &pyGot); err != nil {
			t.Fatalf("unmarshal python decrypt output: %v (out=%s)", err, string(pyDecrypted))
		}
		if !reflect.DeepEqual(&pyGot, payload) {
			t.Fatalf("go->python payload mismatch:\n got=%+v\nwant=%+v", pyGot, *payload)
		}
	})
}

// ---------------------------------------------------------------------------
// Engine / OAuth / URL unit tests
// ---------------------------------------------------------------------------

type recordingListener struct {
	mu     sync.Mutex
	events []string
}

func (l *recordingListener) OnStatusChanged(statusJSON string) {
	l.mu.Lock()
	l.events = append(l.events, statusJSON)
	l.mu.Unlock()
}

func (l *recordingListener) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, len(l.events))
	copy(out, l.events)
	return out
}

type recordingDeviceControlHandler struct {
	mu    sync.Mutex
	calls int
	resp  *DeviceControlResponse
	err   error
}

func (h *recordingDeviceControlHandler) HandleDeviceControl(method string, path string, body []byte) (*DeviceControlResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls++
	if h.err != nil {
		return nil, h.err
	}
	if h.resp != nil {
		cp := *h.resp
		cp.Body = append([]byte(nil), h.resp.Body...)
		return &cp, nil
	}
	return &DeviceControlResponse{
		StatusCode:  200,
		ContentType: "application/json",
		Body:        []byte(`{"ok":true}`),
	}, nil
}

type wireChannel struct {
	Port    int   `json:"port"`
	Enabled bool  `json:"enabled"`
	Active  int   `json:"active"`
	TxBytes int64 `json:"tx_bytes"`
	RxBytes int64 `json:"rx_bytes"`
}

type wireStatus struct {
	State                     string                 `json:"state"`
	Detail                    string                 `json:"detail"`
	SessionName               string                 `json:"session_name"`
	ScreenOn                  bool                   `json:"screen_on"`
	DeviceControlArmed        bool                   `json:"device_control_armed"`
	IdleTimeoutSeconds        int                    `json:"idle_timeout_seconds"`
	IdleRemainingSeconds      int                    `json:"idle_remaining_seconds"`
	ReconnectGraceSeconds     int                    `json:"reconnect_grace_seconds"`
	ReconnectRemainingSeconds int                    `json:"reconnect_remaining_seconds"`
	ActiveConnections         int                    `json:"active_connections"`
	ConnectedSinceUnix        int64                  `json:"connected_since_unix"`
	LastActivityUnix          int64                  `json:"last_activity_unix"`
	Channels                  map[string]wireChannel `json:"channels"`
	LastError                 string                 `json:"last_error"`
}

func decodeWireStatus(t *testing.T, raw string) wireStatus {
	t.Helper()
	var w wireStatus
	if err := json.Unmarshal([]byte(raw), &w); err != nil {
		t.Fatalf("invalid status JSON %q: %v", raw, err)
	}
	return w
}

func reserveFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("close reserved listener: %v", err)
	}
	return port
}

func TestMobileEngineLifecycleAndStatusJSON(t *testing.T) {
	payload := fixturePayload()
	payload.Forwards = []bundle.ForwardRule{
		{Name: "t3", Enabled: true, LocalPort: reserveFreePort(t), RemoteHost: "127.0.0.1", RemotePort: 49378},
		{Name: "opencode", Enabled: true, LocalPort: reserveFreePort(t), RemoteHost: "127.0.0.1", RemotePort: 49377},
	}
	payload.ReverseSocksPort = 0
	payload.IdleTimeoutSeconds = 300
	payload.R2Crypt.PasswordIsObscured = false
	configJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	// Invalid inputs must fail cleanly.
	if _, err := NewEngine("", t.TempDir(), nil); err == nil {
		t.Error("NewEngine accepted empty config")
	}
	if _, err := NewEngine("{not-json", t.TempDir(), nil); err == nil {
		t.Error("NewEngine accepted malformed JSON")
	}
	if _, err := NewEngine("{}", t.TempDir(), nil); err == nil {
		t.Error("NewEngine accepted empty payload object")
	}
	if _, err := NewEngine(string(configJSON), "", nil); err == nil {
		t.Error("NewEngine accepted empty stateDir")
	}

	listener := &recordingListener{}
	eng, err := NewEngine(string(configJSON), t.TempDir(), listener)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Initial STOPPED snapshot.
	before := decodeWireStatus(t, eng.GetStatusJSON())
	if before.State != "STOPPED" {
		t.Fatalf("initial state = %q, want STOPPED", before.State)
	}
	if before.SessionName != "work" || !before.ScreenOn || before.IdleTimeoutSeconds != 300 {
		t.Fatalf("initial status fields unexpected: %+v", before)
	}
	initialRaw := eng.GetStatusJSON()
	if !strings.Contains(initialRaw, `"reconnect_grace_seconds":120`) {
		t.Fatalf("initial status JSON missing reconnect_grace_seconds:120: %s", initialRaw)
	}
	if !strings.Contains(initialRaw, `"reconnect_remaining_seconds":0`) {
		t.Fatalf("initial status JSON missing reconnect_remaining_seconds:0: %s", initialRaw)
	}
	if before.ReconnectGraceSeconds != 120 || before.ReconnectRemainingSeconds != 0 {
		t.Fatalf("initial reconnect status fields = grace:%d remaining:%d, want 120/0", before.ReconnectGraceSeconds, before.ReconnectRemainingSeconds)
	}
	for _, name := range []string{"t3", "opencode", "socks5"} {
		if _, ok := before.Channels[name]; !ok {
			t.Fatalf("initial channels missing %q: %+v", name, before.Channels)
		}
	}
	if before.Channels["socks5"].Enabled {
		t.Fatalf("socks5 enabled without reverse_socks_port: %+v", before.Channels["socks5"])
	}

	// StartStandby binds the configured loopback ports with zero network I/O.
	if err := eng.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	if err := eng.StartStandby(); err != nil {
		t.Fatalf("second StartStandby: %v", err)
	}
	standby := decodeWireStatus(t, eng.GetStatusJSON())
	if standby.State != "STANDBY" {
		t.Fatalf("state after StartStandby = %q, want STANDBY", standby.State)
	}
	if !standby.Channels["t3"].Enabled || standby.Channels["t3"].Port != payload.Forwards[0].LocalPort {
		t.Fatalf("t3 channel = %+v, want port %d", standby.Channels["t3"], payload.Forwards[0].LocalPort)
	}
	if !standby.Channels["opencode"].Enabled || standby.Channels["opencode"].Port != payload.Forwards[1].LocalPort {
		t.Fatalf("opencode channel = %+v, want port %d", standby.Channels["opencode"], payload.Forwards[1].LocalPort)
	}
	if standby.ActiveConnections != 0 || standby.ConnectedSinceUnix != 0 || standby.LastError != "" {
		t.Fatalf("unexpected STANDBY runtime fields: %+v", standby)
	}

	// Screen state updates.
	eng.NotifyScreenState(false)
	if got := decodeWireStatus(t, eng.GetStatusJSON()); got.ScreenOn {
		t.Fatal("screen_on remained true after NotifyScreenState(false)")
	}
	eng.NotifyScreenState(true)
	if got := decodeWireStatus(t, eng.GetStatusJSON()); !got.ScreenOn {
		t.Fatal("screen_on remained false after NotifyScreenState(true)")
	}

	// Idle timeout updates (clamped at 0).
	eng.UpdateIdleTimeoutSeconds(123)
	if got := decodeWireStatus(t, eng.GetStatusJSON()); got.IdleTimeoutSeconds != 123 || got.IdleRemainingSeconds != 123 {
		t.Fatalf("idle timeout after UpdateIdleTimeoutSeconds(123): %+v", got)
	}
	eng.UpdateIdleTimeoutSeconds(-9)
	if got := decodeWireStatus(t, eng.GetStatusJSON()); got.IdleTimeoutSeconds != 0 || got.IdleRemainingSeconds != 0 {
		t.Fatalf("idle timeout after negative update: %+v", got)
	}

	// NotifyNetworkChanged and SleepNow in STANDBY are offline no-ops.
	eng.NotifyNetworkChanged()
	if err := eng.SleepNow(); err != nil {
		t.Fatalf("SleepNow in STANDBY: %v", err)
	}
	if got := decodeWireStatus(t, eng.GetStatusJSON()); got.State != "STANDBY" {
		t.Fatalf("state after SleepNow/NotifyNetworkChanged = %q, want STANDBY", got.State)
	}

	// Listener received valid JSON snapshots reflecting the state changes.
	// Delivery is asynchronous via the status dispatcher, so poll briefly.
	deadline := time.Now().Add(2 * time.Second)
	var events []string
	var sawStandby, sawScreenOff bool
	for {
		events = listener.snapshot()
		sawStandby, sawScreenOff = false, false
		for _, ev := range events {
			var w wireStatus
			if err := json.Unmarshal([]byte(ev), &w); err != nil {
				t.Fatalf("listener received invalid JSON: %v", err)
			}
			if w.State == "STANDBY" {
				sawStandby = true
			}
			if !w.ScreenOn {
				sawScreenOff = true
			}
		}
		if (len(events) > 0 && sawStandby && sawScreenOff) || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(events) == 0 {
		t.Fatal("StatusListener received no events")
	}
	if !sawStandby {
		t.Fatalf("listener never saw STANDBY: %v", events)
	}
	if !sawScreenOff {
		t.Fatalf("listener never saw screen_on=false: %v", events)
	}

	// Stop tears down listeners and is idempotent.
	if err := eng.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if got := decodeWireStatus(t, eng.GetStatusJSON()); got.State != "STOPPED" {
		t.Fatalf("state after Stop = %q, want STOPPED", got.State)
	}
	if err := eng.Stop(); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
	if _, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", payload.Forwards[0].LocalPort), 300*time.Millisecond); err == nil {
		t.Fatal("local listener still reachable after Stop")
	}
}

func TestMobileReconnectGraceAndNetworkLost(t *testing.T) {
	// Nil and zero-value receivers must be safe no-ops.
	var nilEng *Engine
	nilEng.NotifyNetworkLost()
	nilEng.UpdateReconnectGraceSeconds(60)
	nilRaw := nilEng.GetStatusJSON()
	nilStatus := decodeWireStatus(t, nilRaw)
	if nilStatus.State != "STOPPED" || nilStatus.ReconnectGraceSeconds != 120 || nilStatus.ReconnectRemainingSeconds != 0 {
		t.Fatalf("nil GetStatusJSON reconnect fields = %+v, want STOPPED 120/0", nilStatus)
	}
	if !strings.Contains(nilRaw, `"reconnect_grace_seconds":120`) {
		t.Fatalf("nil GetStatusJSON = %q, want reconnect_grace_seconds:120", nilRaw)
	}
	zero := &Engine{}
	zero.NotifyNetworkLost()
	zero.UpdateReconnectGraceSeconds(60)
	zeroRaw := zero.GetStatusJSON()
	zeroStatus := decodeWireStatus(t, zeroRaw)
	if zeroStatus.State != "STOPPED" || zeroStatus.ReconnectGraceSeconds != 120 || zeroStatus.ReconnectRemainingSeconds != 0 {
		t.Fatalf("zero Engine GetStatusJSON reconnect fields = %+v, want STOPPED 120/0", zeroStatus)
	}

	// Omitted reconnect_grace_seconds defaults to 120 in status JSON.
	omittedPayload := fixturePayload()
	if omittedPayload.ReconnectGraceSeconds != nil {
		t.Fatalf("fixturePayload ReconnectGraceSeconds = %d, want nil", *omittedPayload.ReconnectGraceSeconds)
	}
	omittedPayload.Forwards = []bundle.ForwardRule{
		{Name: "t3", Enabled: true, LocalPort: reserveFreePort(t), RemoteHost: "127.0.0.1", RemotePort: 49378},
		{Name: "opencode", Enabled: true, LocalPort: reserveFreePort(t), RemoteHost: "127.0.0.1", RemotePort: 49377},
	}
	omittedPayload.ReverseSocksPort = 0
	omittedPayload.R2Crypt.PasswordIsObscured = false
	omittedConfig, err := json.Marshal(omittedPayload)
	if err != nil {
		t.Fatalf("marshal omitted config: %v", err)
	}
	if strings.Contains(string(omittedConfig), "reconnect_grace_seconds") {
		t.Fatalf("omitted config JSON unexpectedly contains reconnect_grace_seconds: %s", omittedConfig)
	}
	eng, err := NewEngine(string(omittedConfig), t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine(omitted): %v", err)
	}
	defer eng.Stop()

	omittedRaw := eng.GetStatusJSON()
	omittedStatus := decodeWireStatus(t, omittedRaw)
	if omittedStatus.ReconnectGraceSeconds != 120 || omittedStatus.ReconnectRemainingSeconds != 0 {
		t.Fatalf("omitted reconnect grace status = grace:%d remaining:%d, want 120/0", omittedStatus.ReconnectGraceSeconds, omittedStatus.ReconnectRemainingSeconds)
	}
	if !strings.Contains(omittedRaw, `"reconnect_grace_seconds":120`) {
		t.Fatalf("status JSON missing reconnect_grace_seconds:120: %s", omittedRaw)
	}

	if err := eng.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}

	// Runtime updates, including negative clamping to 0.
	eng.UpdateReconnectGraceSeconds(300)
	if got := decodeWireStatus(t, eng.GetStatusJSON()); got.ReconnectGraceSeconds != 300 {
		t.Fatalf("reconnect_grace_seconds after UpdateReconnectGraceSeconds(300) = %d, want 300", got.ReconnectGraceSeconds)
	}
	eng.UpdateReconnectGraceSeconds(-5)
	if got := decodeWireStatus(t, eng.GetStatusJSON()); got.ReconnectGraceSeconds != 0 {
		t.Fatalf("reconnect_grace_seconds after UpdateReconnectGraceSeconds(-5) = %d, want 0", got.ReconnectGraceSeconds)
	}

	// NotifyNetworkLost in STANDBY is a safe no-op.
	eng.NotifyNetworkLost()
	if got := decodeWireStatus(t, eng.GetStatusJSON()); got.State != "STANDBY" {
		t.Fatalf("state after NotifyNetworkLost in STANDBY = %q, want STANDBY", got.State)
	}

	// Explicit "reconnect_grace_seconds": 0 in config is preserved.
	zeroGrace := 0
	explicitPayload := fixturePayload()
	explicitPayload.ReconnectGraceSeconds = &zeroGrace
	explicitPayload.R2Crypt.PasswordIsObscured = false
	explicitConfig, err := json.Marshal(explicitPayload)
	if err != nil {
		t.Fatalf("marshal explicit zero config: %v", err)
	}
	if !strings.Contains(string(explicitConfig), `"reconnect_grace_seconds":0`) {
		t.Fatalf("explicit config JSON missing reconnect_grace_seconds:0: %s", explicitConfig)
	}
	explicitEng, err := NewEngine(string(explicitConfig), t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine(explicit zero): %v", err)
	}
	defer explicitEng.Stop()
	explicitRaw := explicitEng.GetStatusJSON()
	explicitStatus := decodeWireStatus(t, explicitRaw)
	if explicitStatus.ReconnectGraceSeconds != 0 {
		t.Fatalf("explicit zero reconnect_grace_seconds status = %d, want 0 (raw=%s)", explicitStatus.ReconnectGraceSeconds, explicitRaw)
	}
	if explicitStatus.ReconnectRemainingSeconds != 0 {
		t.Fatalf("explicit zero reconnect_remaining_seconds status = %d, want 0", explicitStatus.ReconnectRemainingSeconds)
	}
}

func TestMobileSetUIObserverAttached(t *testing.T) {
	payload := fixturePayload()
	payload.Forwards = []bundle.ForwardRule{
		{Name: "t3", Enabled: true, LocalPort: reserveFreePort(t), RemoteHost: "127.0.0.1", RemotePort: 49378},
		{Name: "opencode", Enabled: true, LocalPort: reserveFreePort(t), RemoteHost: "127.0.0.1", RemotePort: 49377},
	}
	payload.ReverseSocksPort = 0
	payload.R2Crypt.PasswordIsObscured = false
	configJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	listener := &recordingListener{}
	eng, err := NewEngine(string(configJSON), t.TempDir(), listener)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Stop()

	if err := eng.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	before := len(listener.snapshot())

	// Attaching a UI observer must emit an immediate fresh status JSON.
	eng.SetUIObserverAttached(true)
	deadline := time.Now().Add(2 * time.Second)
	var events []string
	for {
		events = listener.snapshot()
		if len(events) > before || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(events) <= before {
		t.Fatalf("SetUIObserverAttached(true) emitted no status event (before=%d, now=%d)", before, len(events))
	}
	latest := events[len(events)-1]
	got := decodeWireStatus(t, latest)
	if got.State != "STANDBY" || got.SessionName != "work" {
		t.Fatalf("fresh status after attach = %+v, want STANDBY/work", got)
	}
	want := decodeWireStatus(t, eng.GetStatusJSON())
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("attached status event = %+v, want GetStatusJSON %+v", got, want)
	}

	// Detaching works cleanly and does not panic.
	eng.SetUIObserverAttached(false)

	// Nil and zero-value receivers must be safe no-ops.
	var nilEng *Engine
	nilEng.SetUIObserverAttached(true)
	nilEng.SetUIObserverAttached(false)
	zero := &Engine{}
	zero.SetUIObserverAttached(true)
	zero.SetUIObserverAttached(false)
}

func TestBuildOAuthURL(t *testing.T) {
	const clientID = "1234-abc.apps.googleusercontent.com"
	raw := BuildOAuthURL(clientID)
	if raw != colab.BuildOAuthURL(clientID) {
		t.Fatalf("BuildOAuthURL diverges from colab.BuildOAuthURL:\n%s\n%s", raw, colab.BuildOAuthURL(clientID))
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse OAuth URL: %v", err)
	}
	if u.Scheme != "https" || u.Host != "accounts.google.com" || u.Path != "/o/oauth2/auth" {
		t.Fatalf("unexpected OAuth endpoint: %s", raw)
	}
	q := u.Query()
	want := map[string]string{
		"client_id":     clientID,
		"redirect_uri":  colab.RemoteRedirectURI,
		"response_type": "code",
		"access_type":   "offline",
		"prompt":        "consent",
		"token_usage":   "remote",
	}
	for k, v := range want {
		if got := q.Get(k); got != v {
			t.Errorf("query %s = %q, want %q", k, got, v)
		}
	}
	scope := q.Get("scope")
	for _, needle := range []string{
		"openid",
		"https://www.googleapis.com/auth/userinfo.profile",
		"https://www.googleapis.com/auth/userinfo.email",
		"https://www.googleapis.com/auth/cloud-platform",
		"https://www.googleapis.com/auth/colaboratory",
		"https://www.googleapis.com/auth/drive.file",
	} {
		if !strings.Contains(scope, needle) {
			t.Errorf("scope %q missing %q", scope, needle)
		}
	}
}

func TestExchangeOAuthCode(t *testing.T) {
	origClient := exchangeHTTPClient
	origURI := exchangeTokenURI
	t.Cleanup(func() {
		exchangeHTTPClient = origClient
		exchangeTokenURI = origURI
	})

	var calls int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		if r.Form.Get("grant_type") != "authorization_code" ||
			r.Form.Get("client_id") != "cid" ||
			r.Form.Get("client_secret") != "csecret" ||
			r.Form.Get("code") != "auth-code-123" ||
			r.Form.Get("redirect_uri") != colab.RemoteRedirectURI {
			t.Errorf("unexpected token form: %v", r.Form)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"access-xyz","refresh_token":"refresh-xyz","expires_in":3599,"token_type":"Bearer"}`))
	}))
	defer srv.Close()
	exchangeHTTPClient = srv.Client()
	exchangeTokenURI = srv.URL

	out, err := ExchangeOAuthCode("cid", "csecret", "  auth-code-123  ")
	if err != nil {
		t.Fatalf("ExchangeOAuthCode: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("ExchangeOAuthCode returned invalid JSON: %v (%q)", err, out)
	}
	if decoded["access_token"] != "access-xyz" || decoded["refresh_token"] != "refresh-xyz" {
		t.Fatalf("unexpected token payload: %v", decoded)
	}
	if decoded["expires_in"].(float64) != 3599 {
		t.Fatalf("expires_in = %v, want 3599", decoded["expires_in"])
	}
	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("token endpoint calls = %d, want 1", gotCalls)
	}

	// Validation failures never hit the token endpoint or network.
	if _, err := ExchangeOAuthCode("cid", "csecret", "   "); err == nil {
		t.Error("ExchangeOAuthCode accepted empty code")
	}
	if _, err := ExchangeOAuthCode("  ", "csecret", "code"); err == nil {
		t.Error("ExchangeOAuthCode accepted empty client_id")
	}
	mu.Lock()
	gotCalls = calls
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("validation failures hit token endpoint; calls = %d", gotCalls)
	}

	// Token endpoint errors surface as errors.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
	}))
	defer badSrv.Close()
	exchangeHTTPClient = badSrv.Client()
	exchangeTokenURI = badSrv.URL
	if _, err := ExchangeOAuthCode("cid", "csecret", "bad-code"); err == nil {
		t.Error("ExchangeOAuthCode succeeded on HTTP 400")
	}
}

func TestDecryptBundleErrors(t *testing.T) {
	blob := decodeFixture(t)
	if _, err := DecryptBundle(blob, ""); err == nil {
		t.Error("DecryptBundle accepted empty passphrase")
	}
	if _, err := DecryptBundle([]byte("not-json"), fixturePassphrase); err == nil {
		t.Error("DecryptBundle accepted non-JSON bundle")
	}
	if _, err := DecryptBundle(nil, fixturePassphrase); err == nil {
		t.Error("DecryptBundle accepted nil bundle")
	}
	if _, err := DecryptBundle(blob, "wrong"); err == nil {
		t.Error("DecryptBundle accepted wrong passphrase")
	}
}

func TestDecryptBundleRejectsOversizedPayload(t *testing.T) {
	if maxBundleBytes != 8<<20 {
		t.Fatalf("maxBundleBytes = %d, want %d", maxBundleBytes, 8<<20)
	}
	oversized := make([]byte, maxBundleBytes+1)
	if _, err := DecryptBundle(oversized, fixturePassphrase); err == nil {
		t.Fatal("DecryptBundle accepted payload larger than 8 MiB")
	} else if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized bundle error = %q, want explicit size limit error", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestExchangeOAuthCodeDefaultClientAndContextTimeout(t *testing.T) {
	origClient := exchangeHTTPClient
	origURI := exchangeTokenURI
	t.Cleanup(func() {
		exchangeHTTPClient = origClient
		exchangeTokenURI = origURI
	})

	if exchangeHTTPClient == nil {
		t.Fatal("default exchangeHTTPClient is nil")
	}
	if exchangeHTTPClient == http.DefaultClient {
		t.Fatal("default exchangeHTTPClient shares http.DefaultClient")
	}
	if got := exchangeHTTPClient.Timeout; got != 30*time.Second {
		t.Fatalf("default exchangeHTTPClient.Timeout = %v, want 30s", got)
	}

	var hasDeadline bool
	var remaining time.Duration
	exchangeHTTPClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			var deadline time.Time
			deadline, hasDeadline = req.Context().Deadline()
			if hasDeadline {
				remaining = time.Until(deadline)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"access_token":"tok","expires_in":3600,"token_type":"Bearer"}`)),
				Request:    req,
			}, nil
		}),
	}
	exchangeTokenURI = "https://oauth2.googleapis.com/token"

	out, err := ExchangeOAuthCode("cid", "csecret", "code")
	if err != nil {
		t.Fatalf("ExchangeOAuthCode: %v", err)
	}
	if !strings.Contains(out, `"access_token":"tok"`) {
		t.Fatalf("ExchangeOAuthCode output = %q", out)
	}
	if !hasDeadline {
		t.Fatal("ExchangeOAuthCode did not enforce a request context deadline")
	}
	if remaining <= 0 || remaining > 30*time.Second || remaining < 20*time.Second {
		t.Fatalf("context timeout remaining = %v, want ~30s", remaining)
	}
}

type panicOnceListener struct {
	mu     sync.Mutex
	calls  int
	events []string
}

func (l *panicOnceListener) OnStatusChanged(statusJSON string) {
	l.mu.Lock()
	l.calls++
	if l.calls == 1 {
		l.mu.Unlock()
		panic("status listener panic")
	}
	l.events = append(l.events, statusJSON)
	l.mu.Unlock()
}

func (l *panicOnceListener) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, len(l.events))
	copy(out, l.events)
	return out
}

func TestMobileStatusListenerPanicRecovered(t *testing.T) {
	payload := fixturePayload()
	payload.Forwards = []bundle.ForwardRule{
		{Name: "t3", Enabled: true, LocalPort: reserveFreePort(t), RemoteHost: "127.0.0.1", RemotePort: 49378},
		{Name: "opencode", Enabled: true, LocalPort: reserveFreePort(t), RemoteHost: "127.0.0.1", RemotePort: 49377},
	}
	payload.ReverseSocksPort = 0
	payload.R2Crypt.PasswordIsObscured = false
	configJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	listener := &panicOnceListener{}
	eng, err := NewEngine(string(configJSON), t.TempDir(), listener)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Stop()

	if err := eng.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	eng.NotifyScreenState(false)
	eng.UpdateIdleTimeoutSeconds(42)

	deadline := time.Now().Add(2 * time.Second)
	var events []string
	for {
		events = listener.snapshot()
		if len(events) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(events) == 0 {
		t.Fatal("listener received no events after recovering from a panic")
	}
	var sawScreenOff bool
	for _, ev := range events {
		w := decodeWireStatus(t, ev)
		if !w.ScreenOn {
			sawScreenOff = true
		}
	}
	if !sawScreenOff {
		t.Fatalf("subsequent status events not delivered after panic: %v", events)
	}
	if err := eng.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

type blockingStatusListener struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	events  []string
}

func (l *blockingStatusListener) OnStatusChanged(statusJSON string) {
	l.once.Do(func() { close(l.entered) })
	<-l.release
	l.mu.Lock()
	l.events = append(l.events, statusJSON)
	l.mu.Unlock()
}

func TestMobileBlockingStatusListenerDoesNotDeadlock(t *testing.T) {
	payload := fixturePayload()
	payload.Forwards = []bundle.ForwardRule{
		{Name: "t3", Enabled: true, LocalPort: reserveFreePort(t), RemoteHost: "127.0.0.1", RemotePort: 49378},
		{Name: "opencode", Enabled: true, LocalPort: reserveFreePort(t), RemoteHost: "127.0.0.1", RemotePort: 49377},
	}
	payload.ReverseSocksPort = 0
	payload.R2Crypt.PasswordIsObscured = false
	configJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	listener := &blockingStatusListener{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() { close(listener.release) })
	}
	t.Cleanup(release)

	eng, err := NewEngine(string(configJSON), t.TempDir(), listener)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if err := eng.StartStandby(); err != nil {
		t.Fatalf("StartStandby: %v", err)
	}
	select {
	case <-listener.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("status listener was never invoked")
	}

	statusCh := make(chan string, 1)
	go func() { statusCh <- eng.GetStatusJSON() }()
	select {
	case raw := <-statusCh:
		if decodeWireStatus(t, raw).State != "STANDBY" {
			t.Fatalf("GetStatusJSON returned unexpected state: %s", raw)
		}
	case <-time.After(time.Second):
		t.Fatal("GetStatusJSON deadlocked while status listener was blocked")
	}

	screenDone := make(chan struct{})
	go func() {
		eng.NotifyScreenState(false)
		close(screenDone)
	}()
	select {
	case <-screenDone:
	case <-time.After(time.Second):
		t.Fatal("NotifyScreenState deadlocked while status listener was blocked")
	}

	// Stop must return even while the listener callback is blocked; the
	// dispatcher then drains and exits once the callback unblocks.
	stopDone := make(chan error, 1)
	go func() { stopDone <- eng.Stop() }()
	select {
	case err := <-stopDone:
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Stop deadlocked while status listener was blocked")
	}

	release()
	if eng.dispatcher != nil {
		select {
		case <-eng.dispatcher.finished:
		case <-time.After(2 * time.Second):
			t.Fatal("status dispatcher goroutine did not exit after listener unblocked")
		}
	}
}

func TestMobileQuotasCacheAndFetch(t *testing.T) {
	payload := fixturePayload()
	payload.R2Crypt = bundle.R2CryptConfig{
		Bucket:             "colab-control",
		Prefix:             "colab-control",
		AccessKeyID:        "test-access",
		SecretAccessKey:    "test-secret",
		CryptPassword:      "quotas-crypt-password",
		FilenameEncryption: "standard",
	}
	cipher, err := r2crypt.NewCipher(
		payload.R2Crypt.CryptPassword,
		payload.R2Crypt.CryptPassword2,
		payload.R2Crypt.PasswordIsObscured,
		payload.R2Crypt.FilenameEncryption,
	)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	encRel, err := cipher.EncryptFileName(path.Join(payload.R2Crypt.Prefix, "quotas.json"))
	if err != nil {
		t.Fatalf("EncryptFileName: %v", err)
	}
	wantPath := "/" + payload.R2Crypt.Bucket + "/" + encRel
	encrypt := func(plain []byte) []byte {
		t.Helper()
		body, err := cipher.EncryptData(plain)
		if err != nil {
			t.Fatalf("EncryptData: %v", err)
		}
		return body
	}
	first := []byte(`{"work":{"used_seconds":120,"limit_seconds":10800},"jobs":[{"id":"j1"}]}`)
	second := []byte(`{"work":{"used_seconds":300,"limit_seconds":10800},"note":"ok"}`)

	var mu sync.Mutex
	mode := "ok"
	body := encrypt(first)
	var paths []string
	serverCalls := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		serverCalls++
		curMode := mode
		curBody := body
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()

		if r.Method != http.MethodGet {
			t.Errorf("R2 method = %s, want GET", r.Method)
		}
		if r.URL.Path != wantPath {
			t.Errorf("R2 path = %q, want %q", r.URL.Path, wantPath)
		}
		if r.Header.Get("Authorization") == "" {
			t.Errorf("missing SigV4 Authorization header")
		}
		switch curMode {
		case "notfound":
			http.Error(w, "not found", http.StatusNotFound)
		case "error":
			http.Error(w, "upstream failed", http.StatusInternalServerError)
		case "garbage":
			_, _ = w.Write([]byte("not encrypted data"))
		default:
			_, _ = w.Write(curBody)
		}
	}))
	defer srv.Close()

	payload.R2Crypt.Endpoint = srv.URL
	configJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	stateDir := t.TempDir()
	eng, err := NewEngine(string(configJSON), stateDir, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Stop()

	cachePath := filepath.Join(stateDir, "quotas_cache.json")
	callCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		return serverCalls
	}

	if got := eng.GetCachedQuotasJSON(); got != "" {
		t.Fatalf("initial GetCachedQuotasJSON = %q, want empty", got)
	}
	if calls := callCount(); calls != 0 {
		t.Fatalf("NewEngine/GetCachedQuotasJSON performed %d R2 requests, want 0", calls)
	}

	// Happy path: fetch, cache with 0600, read from cache without network.
	got, err := eng.FetchQuotasJSON()
	if err != nil {
		t.Fatalf("FetchQuotasJSON: %v", err)
	}
	if got != string(first) {
		t.Fatalf("FetchQuotasJSON = %q, want %q", got, first)
	}
	if calls := callCount(); calls != 1 {
		t.Fatalf("R2 calls = %d, want 1", calls)
	}
	data, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("read quotas cache: %v", err)
	}
	if !bytes.Equal(data, first) {
		t.Fatalf("quotas cache = %q, want %q", data, first)
	}
	info, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("stat quotas cache: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("quotas cache permissions = %#o, want 0600", perm)
	}
	if got := eng.GetCachedQuotasJSON(); got != string(first) {
		t.Fatalf("GetCachedQuotasJSON = %q, want %q", got, first)
	}
	if calls := callCount(); calls != 1 {
		t.Fatalf("GetCachedQuotasJSON performed network I/O: calls=%d", calls)
	}
	mu.Lock()
	recorded := append([]string(nil), paths...)
	mu.Unlock()
	if len(recorded) != 1 || recorded[0] != "GET "+wantPath {
		t.Fatalf("R2 requests = %v, want [GET %s]", recorded, wantPath)
	}

	// 404/ErrNotFound returns "", nil and preserves existing cache.
	mu.Lock()
	mode = "notfound"
	mu.Unlock()
	if got, err := eng.FetchQuotasJSON(); err != nil || got != "" {
		t.Fatalf("FetchQuotasJSON(404) = %q, %v; want empty, nil", got, err)
	}
	if got := eng.GetCachedQuotasJSON(); got != string(first) {
		t.Fatalf("cache after 404 = %q, want %q", got, first)
	}
	if data, err := os.ReadFile(cachePath); err != nil || !bytes.Equal(data, first) {
		t.Fatalf("cache file after 404 = %q, %v; want %q", data, err, first)
	}

	// Server error returns error and preserves existing cache.
	mu.Lock()
	mode = "error"
	mu.Unlock()
	if got, err := eng.FetchQuotasJSON(); err == nil || got != "" {
		t.Fatalf("FetchQuotasJSON(500) = %q, %v; want empty, error", got, err)
	}
	if got := eng.GetCachedQuotasJSON(); got != string(first) {
		t.Fatalf("cache after 500 = %q, want %q", got, first)
	}

	// Tampered/unencrypted 200 response fails authentication and preserves cache.
	mu.Lock()
	mode = "garbage"
	mu.Unlock()
	if got, err := eng.FetchQuotasJSON(); err == nil || got != "" {
		t.Fatalf("FetchQuotasJSON(garbage) = %q, %v; want empty, error", got, err)
	}
	if got := eng.GetCachedQuotasJSON(); got != string(first) {
		t.Fatalf("cache after garbage = %q, want %q", got, first)
	}

	// Refresh updates the cache.
	mu.Lock()
	mode = "ok"
	body = encrypt(second)
	mu.Unlock()
	got, err = eng.FetchQuotasJSON()
	if err != nil || got != string(second) {
		t.Fatalf("FetchQuotasJSON(refresh) = %q, %v; want %q, nil", got, err, second)
	}
	if got := eng.GetCachedQuotasJSON(); got != string(second) {
		t.Fatalf("GetCachedQuotasJSON after refresh = %q, want %q", got, second)
	}
	if data, err := os.ReadFile(cachePath); err != nil || !bytes.Equal(data, second) {
		t.Fatalf("cache file after refresh = %q, %v; want %q", data, err, second)
	}

	// Invalid cache returns "" without touching the network.
	if err := os.WriteFile(cachePath, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write invalid cache: %v", err)
	}
	before := callCount()
	if got := eng.GetCachedQuotasJSON(); got != "" {
		t.Fatalf("GetCachedQuotasJSON(invalid cache) = %q, want empty", got)
	}
	if after := callCount(); after != before {
		t.Fatalf("invalid cache read hit R2: calls %d -> %d", before, after)
	}

	// Nil/zero-value receiver safety.
	var nilEng *Engine
	if got := nilEng.GetCachedQuotasJSON(); got != "" {
		t.Fatalf("nil GetCachedQuotasJSON = %q, want empty", got)
	}
	if got, err := nilEng.FetchQuotasJSON(); err == nil || got != "" {
		t.Fatalf("nil FetchQuotasJSON = %q, %v; want empty, error", got, err)
	}
	zero := &Engine{}
	if got := zero.GetCachedQuotasJSON(); got != "" {
		t.Fatalf("zero Engine GetCachedQuotasJSON = %q, want empty", got)
	}
	if got, err := zero.FetchQuotasJSON(); err == nil || got != "" {
		t.Fatalf("zero Engine FetchQuotasJSON = %q, %v; want empty, error", got, err)
	}
}

func TestMobileDeviceControlBridge(t *testing.T) {
	// Nil/zero receivers must be safe no-ops.
	var nilEng *Engine
	nilEng.SetDeviceControlHandler(&recordingDeviceControlHandler{})
	nilEng.SetDeviceControlHandler(nil)
	nilEng.SetDeviceControlArmed(true)
	nilEng.SetDeviceControlArmed(false)
	nilJSON := nilEng.GetStatusJSON()
	if !strings.Contains(nilJSON, `"device_control_armed":false`) {
		t.Fatalf("nil GetStatusJSON = %q, want device_control_armed:false", nilJSON)
	}
	var nilDecoded map[string]any
	if err := json.Unmarshal([]byte(nilJSON), &nilDecoded); err != nil {
		t.Fatalf("nil GetStatusJSON invalid JSON: %v", err)
	}
	if v, ok := nilDecoded["device_control_armed"]; !ok || v != false {
		t.Fatalf("nil GetStatusJSON device_control_armed = %v (present=%v), want false", v, ok)
	}
	zero := &Engine{}
	zero.SetDeviceControlHandler(&recordingDeviceControlHandler{})
	zero.SetDeviceControlHandler(nil)
	zero.SetDeviceControlArmed(true)
	zero.SetDeviceControlArmed(false)

	payload := fixturePayload()
	payload.Forwards = []bundle.ForwardRule{
		{Name: "t3", Enabled: true, LocalPort: reserveFreePort(t), RemoteHost: "127.0.0.1", RemotePort: 49378},
		{Name: "opencode", Enabled: true, LocalPort: reserveFreePort(t), RemoteHost: "127.0.0.1", RemotePort: 49377},
	}
	payload.ReverseSocksPort = 0
	payload.R2Crypt.PasswordIsObscured = false
	configJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	listener := &recordingListener{}
	eng, err := NewEngine(string(configJSON), t.TempDir(), listener)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Stop()

	if before := decodeWireStatus(t, eng.GetStatusJSON()); before.DeviceControlArmed {
		t.Fatalf("initial device_control_armed = true, want false")
	}
	beforeEvents := len(listener.snapshot())

	handler := &recordingDeviceControlHandler{
		resp: &DeviceControlResponse{
			StatusCode:  200,
			ContentType: "application/json",
			Body:        []byte(`{"ok":true}`),
		},
	}
	eng.SetDeviceControlHandler(handler)
	eng.SetDeviceControlArmed(true)

	armedJSON := eng.GetStatusJSON()
	if !strings.Contains(armedJSON, `"device_control_armed":true`) {
		t.Fatalf("armed GetStatusJSON = %q, want device_control_armed:true", armedJSON)
	}
	if got := decodeWireStatus(t, armedJSON); !got.DeviceControlArmed {
		t.Fatalf("decoded armed status = %+v, want device_control_armed=true", got)
	}
	var sawArmed bool
	deadline := time.Now().Add(2 * time.Second)
	for {
		events := listener.snapshot()
		for _, ev := range events[beforeEvents:] {
			w := decodeWireStatus(t, ev)
			if w.DeviceControlArmed {
				sawArmed = true
			}
		}
		if sawArmed || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !sawArmed {
		t.Fatalf("listener never observed device_control_armed=true: %v", listener.snapshot())
	}

	eng.SetDeviceControlHandler(nil)
	eng.SetDeviceControlArmed(false)
	if got := decodeWireStatus(t, eng.GetStatusJSON()); got.DeviceControlArmed {
		t.Fatalf("device_control_armed = true after SetDeviceControlArmed(false)")
	}
	handler.mu.Lock()
	calls := handler.calls
	handler.mu.Unlock()
	if calls != 0 {
		t.Fatalf("handler invoked %d times during bridge configuration, want 0", calls)
	}
}

// ---------------------------------------------------------------------------
// Static gomobile bind compatibility validation
// ---------------------------------------------------------------------------

func TestGoMobileExportedAPIConstraints(t *testing.T) {
	// 1. Exact contract signatures (String() catches int vs int32, etc.).
	expectedFuncs := map[string]string{
		"NewEngine":         "func(string, string, mobile.StatusListener) (*mobile.Engine, error)",
		"DecryptBundle":     "func([]uint8, string) (string, error)",
		"BuildOAuthURL":     "func(string) string",
		"ExchangeOAuthCode": "func(string, string, string) (string, error)",
	}
	actualFuncs := map[string]any{
		"NewEngine":         NewEngine,
		"DecryptBundle":     DecryptBundle,
		"BuildOAuthURL":     BuildOAuthURL,
		"ExchangeOAuthCode": ExchangeOAuthCode,
	}
	for name, want := range expectedFuncs {
		got := reflect.TypeOf(actualFuncs[name]).String()
		if got != want {
			t.Errorf("func %s signature = %q, want %q", name, got, want)
		}
	}
	expectedMethods := map[string]string{
		"StartStandby":                "func(*mobile.Engine) error",
		"Stop":                        "func(*mobile.Engine) error",
		"WakeNow":                     "func(*mobile.Engine) error",
		"SleepNow":                    "func(*mobile.Engine) error",
		"NotifyNetworkChanged":        "func(*mobile.Engine)",
		"NotifyNetworkLost":           "func(*mobile.Engine)",
		"NotifyScreenState":           "func(*mobile.Engine, bool)",
		"SetUIObserverAttached":       "func(*mobile.Engine, bool)",
		"SetDeviceControlHandler":     "func(*mobile.Engine, mobile.DeviceControlHandler)",
		"SetDeviceControlArmed":       "func(*mobile.Engine, bool)",
		"UpdateIdleTimeoutSeconds":    "func(*mobile.Engine, int32)",
		"UpdateReconnectGraceSeconds": "func(*mobile.Engine, int32)",
		"GetStatusJSON":               "func(*mobile.Engine) string",
		"GetCachedQuotasJSON":         "func(*mobile.Engine) string",
		"FetchQuotasJSON":             "func(*mobile.Engine) (string, error)",
	}
	enginePtrType := reflect.TypeOf((*Engine)(nil))
	for name, want := range expectedMethods {
		m, ok := enginePtrType.MethodByName(name)
		if !ok {
			t.Errorf("Engine missing method %s", name)
			continue
		}
		if got := m.Type.String(); got != want {
			t.Errorf("Engine.%s signature = %q, want %q", name, got, want)
		}
	}

	// 2. AST scan: ensure no unexpected exported declarations in non-test files.
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Dir(thisFile)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	fset := token.NewFileSet()
	parsedExportedFuncs := map[string]bool{}
	parsedExportedMethods := map[string]bool{}
	parsedExportedTypes := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				if d.Recv == nil {
					parsedExportedFuncs[d.Name.Name] = true
				} else {
					recv := d.Recv.List[0].Type
					if star, ok := recv.(*ast.StarExpr); ok {
						recv = star.X
					}
					ident, ok := recv.(*ast.Ident)
					if !ok || ident.Name != "Engine" {
						t.Errorf("exported method %s on unexpected receiver: %T", d.Name.Name, recv)
					}
					parsedExportedMethods[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							parsedExportedTypes[s.Name.Name] = true
						}
					case *ast.ValueSpec:
						for _, ident := range s.Names {
							if ident.IsExported() {
								t.Errorf("unexpected exported %s %s", d.Tok, ident.Name)
							}
						}
					}
				}
			}
		}
	}
	checkExactSet := func(kind string, got map[string]bool, want map[string]string) {
		t.Helper()
		if len(got) != len(want) {
			t.Errorf("%s exported set = %v, want exactly %d entries", kind, got, len(want))
		}
		for name := range want {
			if !got[name] {
				t.Errorf("missing exported %s %s", kind, name)
			}
		}
		for name := range got {
			if _, ok := want[name]; !ok {
				t.Errorf("unexpected exported %s %s (not gomobile contract)", kind, name)
			}
		}
	}
	checkExactSet("function", parsedExportedFuncs, expectedFuncs)
	checkExactSet("method", parsedExportedMethods, expectedMethods)
	checkExactSet("type", parsedExportedTypes, map[string]string{
		"Engine":                "",
		"StatusListener":        "",
		"DeviceControlResponse": "",
		"DeviceControlHandler":  "",
	})

	// 3. Reflection validation of gomobile-supported types.
	errorType := reflect.TypeOf((*error)(nil)).Elem()
	mobilePkgPath := reflect.TypeOf(Engine{}).PkgPath()
	statusListenerType := reflect.TypeOf((*StatusListener)(nil)).Elem()
	deviceControlHandlerType := reflect.TypeOf((*DeviceControlHandler)(nil)).Elem()
	deviceControlResponseType := reflect.TypeOf(DeviceControlResponse{})

	var validateType func(rt reflect.Type, allowError bool, context string) error
	validateType = func(rt reflect.Type, allowError bool, context string) error {
		if rt == errorType {
			if allowError {
				return nil
			}
			return fmt.Errorf("%s: error type not allowed here", context)
		}
		if rt.Kind() == reflect.Interface && rt.PkgPath() == mobilePkgPath &&
			(rt.Name() == "StatusListener" || rt.Name() == "DeviceControlHandler") {
			return nil
		}
		if rt.Kind() == reflect.Ptr {
			elem := rt.Elem()
			if elem.Kind() != reflect.Struct || elem.PkgPath() != mobilePkgPath ||
				(elem.Name() != "Engine" && elem.Name() != "DeviceControlResponse") {
				return fmt.Errorf("%s: unsupported pointer type %s", context, rt)
			}
			return nil
		}
		if rt.PkgPath() != "" && rt.PkgPath() != mobilePkgPath {
			return fmt.Errorf("%s: unsupported foreign named type %s", context, rt)
		}
		switch rt.Kind() {
		case reflect.String, reflect.Bool, reflect.Int32, reflect.Int64, reflect.Float64:
			return nil
		case reflect.Slice:
			if rt.Elem().Kind() != reflect.Uint8 {
				return fmt.Errorf("%s: unsupported slice type %s (only []byte allowed)", context, rt)
			}
			return nil
		default:
			return fmt.Errorf("%s: unsupported type %s (kind %s)", context, rt, rt.Kind())
		}
	}
	validateFunc := func(ft reflect.Type, isMethod bool, context string) error {
		if ft.Kind() != reflect.Func {
			return fmt.Errorf("%s: not a func", context)
		}
		if ft.IsVariadic() {
			return fmt.Errorf("%s: variadic funcs are not supported by gomobile", context)
		}
		start := 0
		if isMethod {
			start = 1 // reflect method type includes the receiver.
			if ft.In(0).Kind() != reflect.Ptr || ft.In(0).Elem().Name() != "Engine" {
				return fmt.Errorf("%s: unexpected receiver type %s", context, ft.In(0))
			}
		}
		for i := start; i < ft.NumIn(); i++ {
			if err := validateType(ft.In(i), false, fmt.Sprintf("%s param %d", context, i-start)); err != nil {
				return err
			}
		}
		for i := 0; i < ft.NumOut(); i++ {
			out := ft.Out(i)
			if out == errorType {
				if i != ft.NumOut()-1 {
					return fmt.Errorf("%s: error must be the final return value", context)
				}
				continue
			}
			if err := validateType(out, false, fmt.Sprintf("%s result %d", context, i)); err != nil {
				return err
			}
		}
		return nil
	}

	for name, fn := range actualFuncs {
		if err := validateFunc(reflect.TypeOf(fn), false, "func "+name); err != nil {
			t.Error(err)
		}
	}
	engineType := reflect.TypeOf(Engine{})
	for i := 0; i < engineType.NumField(); i++ {
		field := engineType.Field(i)
		if field.PkgPath != "" {
			continue // unexported fields are invisible to gomobile
		}
		if err := validateType(field.Type, false, "Engine."+field.Name); err != nil {
			t.Error(err)
		}
	}
	for name := range expectedMethods {
		m, ok := enginePtrType.MethodByName(name)
		if !ok {
			continue
		}
		if err := validateFunc(m.Type, true, "Engine."+name); err != nil {
			t.Error(err)
		}
	}
	// Exported interface must itself be gomobile-compatible.
	if statusListenerType.Kind() != reflect.Interface {
		t.Fatalf("StatusListener is %s, want interface", statusListenerType.Kind())
	}
	if statusListenerType.NumMethod() != 1 {
		t.Fatalf("StatusListener has %d methods, want 1", statusListenerType.NumMethod())
	}
	method, ok := statusListenerType.MethodByName("OnStatusChanged")
	if !ok {
		t.Fatal("StatusListener missing OnStatusChanged")
	}
	if got := method.Type.String(); got != "func(string)" {
		t.Fatalf("StatusListener.OnStatusChanged signature = %q, want func(string)", got)
	}
	if err := validateFunc(method.Type, false, "StatusListener.OnStatusChanged"); err != nil {
		t.Error(err)
	}

	// DeviceControlResponse must be a gomobile-compatible struct with the
	// exact contract fields.
	if deviceControlResponseType.Kind() != reflect.Struct {
		t.Fatalf("DeviceControlResponse is %s, want struct", deviceControlResponseType.Kind())
	}
	wantDeviceControlFields := []struct {
		name string
		typ  reflect.Type
	}{
		{"StatusCode", reflect.TypeOf(int32(0))},
		{"ContentType", reflect.TypeOf("")},
		{"Body", reflect.TypeOf([]byte(nil))},
	}
	if deviceControlResponseType.NumField() != len(wantDeviceControlFields) {
		t.Fatalf("DeviceControlResponse has %d fields, want %d", deviceControlResponseType.NumField(), len(wantDeviceControlFields))
	}
	for i, want := range wantDeviceControlFields {
		field := deviceControlResponseType.Field(i)
		if field.PkgPath != "" {
			t.Errorf("DeviceControlResponse.%s is unexported", field.Name)
		}
		if field.Name != want.name || field.Type != want.typ {
			t.Errorf("DeviceControlResponse field %d = %s %s, want %s %s", i, field.Name, field.Type, want.name, want.typ)
		}
		if err := validateType(field.Type, false, "DeviceControlResponse."+field.Name); err != nil {
			t.Error(err)
		}
	}

	// DeviceControlHandler must be a gomobile-compatible single-method
	// interface.
	if deviceControlHandlerType.Kind() != reflect.Interface {
		t.Fatalf("DeviceControlHandler is %s, want interface", deviceControlHandlerType.Kind())
	}
	if deviceControlHandlerType.NumMethod() != 1 {
		t.Fatalf("DeviceControlHandler has %d methods, want 1", deviceControlHandlerType.NumMethod())
	}
	deviceMethod, ok := deviceControlHandlerType.MethodByName("HandleDeviceControl")
	if !ok {
		t.Fatal("DeviceControlHandler missing HandleDeviceControl")
	}
	if got := deviceMethod.Type.String(); got != "func(string, string, []uint8) (*mobile.DeviceControlResponse, error)" {
		t.Fatalf("DeviceControlHandler.HandleDeviceControl signature = %q", got)
	}
	if err := validateFunc(deviceMethod.Type, false, "DeviceControlHandler.HandleDeviceControl"); err != nil {
		t.Error(err)
	}

	// Engine must expose zero exported fields; unexported fields are invisible
	// to gomobile.
	for i := 0; i < engineType.NumField(); i++ {
		field := engineType.Field(i)
		if field.PkgPath == "" {
			t.Errorf("Engine exposes exported field %s (%s); gomobile would bind it", field.Name, field.Type)
		}
	}
	if err := errors.New("sanity"); err == nil {
		t.Fatal("unreachable sanity check")
	}
}
