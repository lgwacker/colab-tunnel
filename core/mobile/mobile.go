// Package mobile exposes the colab-tunnel engine and bundle/OAuth helpers to
// Android via gomobile bind.
//
// Every exported symbol uses only gomobile-supported types: string, bool,
// int32, int64, []byte, error, simple exported structs and simple exported
// interfaces.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/lgwacker/colab-tunnel/core/internal/bundle"
	"github.com/lgwacker/colab-tunnel/core/internal/colab"
	"github.com/lgwacker/colab-tunnel/core/internal/tunnel"
)

// StatusListener receives every status change as the same JSON payload as
// Engine.GetStatusJSON.
type StatusListener interface {
	OnStatusChanged(statusJSON string)
}

// DeviceControlResponse is the gomobile-friendly response returned by
// DeviceControlHandler.
type DeviceControlResponse struct {
	StatusCode  int32
	ContentType string
	Body        []byte
}

// DeviceControlHandler handles remote device control requests while armed.
type DeviceControlHandler interface {
	HandleDeviceControl(method string, path string, body []byte) (*DeviceControlResponse, error)
}

// Engine is the Android-facing wrapper around tunnel.Engine.
type Engine struct {
	inner *tunnel.Engine
}

// Test seams for ExchangeOAuthCode; unexported so gomobile never exposes them.
var (
	exchangeHTTPClient = http.DefaultClient
	exchangeTokenURI   = colab.DefaultTokenURI
)

var runtimeTuningOnce sync.Once

func configureMobileRuntime() {
	runtimeTuningOnce.Do(func() {
		debug.SetGCPercent(35)
		debug.SetMemoryLimit(20 << 20)
	})
}

func init() {
	configureMobileRuntime()
}

// NewEngine parses the decrypted bundle payload JSON, creates the engine and
// forwards status snapshots to listener. The engine starts in STOPPED.
func NewEngine(configJSON string, stateDir string, listener StatusListener) (*Engine, error) {
	configureMobileRuntime()
	if strings.TrimSpace(configJSON) == "" {
		return nil, errors.New("configuração vazia")
	}
	if strings.TrimSpace(stateDir) == "" {
		return nil, errors.New("diretório de estado vazio")
	}
	var payload bundle.Payload
	if err := json.Unmarshal([]byte(configJSON), &payload); err != nil {
		return nil, fmt.Errorf("configuração inválida: %w", err)
	}
	if err := payload.Validate(); err != nil {
		return nil, err
	}
	opts := tunnel.Options{}
	if listener != nil {
		opts.OnStatus = func(status tunnel.Status) {
			data, err := json.Marshal(status)
			if err != nil {
				return
			}
			listener.OnStatusChanged(string(data))
		}
	}
	inner, err := tunnel.NewEngine(&payload, stateDir, opts)
	if err != nil {
		return nil, err
	}
	return &Engine{inner: inner}, nil
}

// StartStandby binds the local 127.0.0.1 listeners and enters STANDBY without
// opening SSH.
func (e *Engine) StartStandby() error {
	if e == nil || e.inner == nil {
		return errors.New("engine não inicializada")
	}
	return e.inner.StartStandby()
}

// Stop tears down listeners, SSH and goroutines.
func (e *Engine) Stop() error {
	if e == nil || e.inner == nil {
		return nil
	}
	return e.inner.Stop()
}

// WakeNow forces an immediate connection attempt.
func (e *Engine) WakeNow() error {
	if e == nil || e.inner == nil {
		return errors.New("engine não inicializada")
	}
	return e.inner.WakeNow()
}

// SleepNow cleanly closes SSH while keeping local listeners open.
func (e *Engine) SleepNow() error {
	if e == nil || e.inner == nil {
		return nil
	}
	return e.inner.SleepNow()
}

// NotifyNetworkChanged triggers a background reconnect when connected,
// connecting, or in ERROR; it is a strict no-op in STANDBY, VM_STOPPED,
// VM_RECYCLING, and STOPPED.
func (e *Engine) NotifyNetworkChanged() {
	if e == nil || e.inner == nil {
		return
	}
	e.inner.NotifyNetworkChanged()
}

// NotifyNetworkLost reports that device network connectivity was lost so the
// engine can pause reconnects and apply the configured reconnect grace period.
// It is a safe no-op when the engine is not initialized.
func (e *Engine) NotifyNetworkLost() {
	if e == nil || e.inner == nil {
		return
	}
	e.inner.NotifyNetworkLost()
}

// SetUIObserverAttached records whether a UI status observer is attached.
func (e *Engine) SetUIObserverAttached(attached bool) {
	if e == nil || e.inner == nil {
		return
	}
	e.inner.SetUIObserverAttached(attached)
}

// SetDeviceControlHandler installs the handler used for armed remote device
// control requests. Passing nil clears the handler (requests fail closed).
func (e *Engine) SetDeviceControlHandler(h DeviceControlHandler) {
	if e == nil || e.inner == nil {
		return
	}
	if h == nil {
		e.inner.SetDeviceControlHandler(nil)
		return
	}
	e.inner.SetDeviceControlHandler(func(ctx context.Context, method, path string, body []byte) (tunnel.DeviceControlResponse, error) {
		resp, err := h.HandleDeviceControl(method, path, body)
		if err != nil {
			return tunnel.DeviceControlResponse{}, err
		}
		if resp == nil {
			return tunnel.DeviceControlResponse{}, nil
		}
		return tunnel.DeviceControlResponse{
			StatusCode:  int(resp.StatusCode),
			ContentType: resp.ContentType,
			Body:        resp.Body,
		}, nil
	})
}

// SetDeviceControlArmed arms or disarms remote device control.
func (e *Engine) SetDeviceControlArmed(armed bool) {
	if e == nil || e.inner == nil {
		return
	}
	e.inner.SetDeviceControlArmed(armed)
}

// NotifyScreenState records whether the Android screen is on.
func (e *Engine) NotifyScreenState(screenOn bool) {
	if e == nil || e.inner == nil {
		return
	}
	e.inner.NotifyScreenState(screenOn)
}

// UpdateIdleTimeoutSeconds changes the idle timeout at runtime.
func (e *Engine) UpdateIdleTimeoutSeconds(seconds int32) {
	if e == nil || e.inner == nil {
		return
	}
	s := int(seconds)
	if s < 0 {
		s = 0
	}
	e.inner.UpdateIdleTimeoutSeconds(s)
}

// UpdateReconnectGraceSeconds changes the active reconnect grace period at
// runtime. Negative values are clamped to 0 (grace period disabled).
func (e *Engine) UpdateReconnectGraceSeconds(seconds int32) {
	if e == nil || e.inner == nil {
		return
	}
	s := int(seconds)
	if s < 0 {
		s = 0
	}
	e.inner.UpdateReconnectGraceSeconds(s)
}

// GetStatusJSON returns the current status snapshot as JSON.
func (e *Engine) GetStatusJSON() string {
	if e == nil || e.inner == nil {
		return `{"state":"STOPPED","detail":"","session_name":"","screen_on":true,"device_control_armed":false,"idle_timeout_seconds":0,"idle_remaining_seconds":0,"reconnect_grace_seconds":120,"reconnect_remaining_seconds":0,"active_connections":0,"connected_since_unix":0,"last_activity_unix":0,"last_sleep_unix":0,"channels":{},"last_error":""}`
	}
	return e.inner.GetStatusJSON()
}

// GetCachedQuotasJSON returns the cached quotas.json payload without network
// I/O, or "" when no valid cache exists.
func (e *Engine) GetCachedQuotasJSON() string {
	if e == nil || e.inner == nil {
		return ""
	}
	return e.inner.GetCachedQuotasJSON()
}

// FetchQuotasJSON fetches quotas.json on demand from the encrypted control
// plane with a 15-second timeout and refreshes the on-disk cache.
func (e *Engine) FetchQuotasJSON() (string, error) {
	if e == nil || e.inner == nil {
		return "", errors.New("engine não inicializada")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return e.inner.FetchQuotasJSON(ctx)
}

// DecryptBundle validates and decrypts a ColabTunnelBundleV1 envelope using
// the bundle passphrase, returning the plaintext payload JSON.
func DecryptBundle(bundleBytes []byte, passphrase string) (string, error) {
	payload, err := bundle.Decrypt(bundleBytes, passphrase)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("bundle: codificar payload: %w", err)
	}
	return string(data), nil
}

// BuildOAuthURL builds the Google OAuth2 authorization URL for the colab-cli
// remote copy-paste flow.
func BuildOAuthURL(clientID string) string {
	return colab.BuildOAuthURL(clientID)
}

// ExchangeOAuthCode exchanges an OAuth authorization code for tokens and
// returns the token response JSON (access_token, refresh_token, expires_in).
func ExchangeOAuthCode(clientID string, clientSecret string, code string) (string, error) {
	trimmedClient := strings.TrimSpace(clientID)
	trimmedCode := strings.TrimSpace(code)
	if trimmedClient == "" {
		return "", errors.New("oauth: client_id é obrigatório")
	}
	if trimmedCode == "" {
		return "", errors.New("oauth: código de autorização é obrigatório")
	}
	resp, err := colab.ExchangeAuthCode(
		context.Background(),
		exchangeHTTPClient,
		exchangeTokenURI,
		trimmedClient,
		strings.TrimSpace(clientSecret),
		trimmedCode,
	)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(resp)
	if err != nil {
		return "", fmt.Errorf("oauth: codificar resposta: %w", err)
	}
	return string(data), nil
}
