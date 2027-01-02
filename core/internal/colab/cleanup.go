package colab

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

// The cleanup timeout bounds CleanupStaleSSHD so a hung kernel WebSocket
// cannot consume the caller's connect timeout.
const defaultCleanupTimeout = 20 * time.Second

// cleanupTimeout is a package-private override point for tests.
var cleanupTimeout = defaultCleanupTimeout

// StaleSSHDCleanupCode terminates orphaned sshd child processes on the VM
// (SIGTERM, 1s grace period, then SIGKILL for any surviving children) while
// strictly preserving the main sshd [listener] daemon.
const StaleSSHDCleanupCode = `
import os
import signal
import subprocess
import time

def _stale_sshd_pids():
    ps = subprocess.run(["ps", "-eo", "pid=,args="], capture_output=True, text=True).stdout
    pids = []
    for line in ps.splitlines():
        pid, _, args = line.strip().partition(" ")
        args = args.lstrip()
        if not args.startswith("sshd: ") or "[listener]" in args:
            continue
        pids.append(pid)
    return pids

killed = []
for pid in _stale_sshd_pids():
    try:
        os.kill(int(pid), signal.SIGTERM)
        killed.append(pid)
    except (ProcessLookupError, PermissionError, ValueError):
        pass
time.sleep(1)
force_killed = []
for pid in _stale_sshd_pids():
    try:
        os.kill(int(pid), signal.SIGKILL)
        force_killed.append(pid)
    except (ProcessLookupError, PermissionError, ValueError):
        pass
print("killed=" + ",".join(killed) + ";sigkill=" + ",".join(force_killed))
`

type kernelInfo struct {
	ID string `json:"id"`
}

type jupyterHeader struct {
	MsgID    string `json:"msg_id"`
	Username string `json:"username,omitempty"`
	Session  string `json:"session,omitempty"`
	Date     string `json:"date,omitempty"`
	MsgType  string `json:"msg_type,omitempty"`
	Version  string `json:"version,omitempty"`
}

type jupyterExecuteContent struct {
	Code            string         `json:"code"`
	Silent          bool           `json:"silent"`
	StoreHistory    bool           `json:"store_history"`
	UserExpressions map[string]any `json:"user_expressions"`
	AllowStdin      bool           `json:"allow_stdin"`
	StopOnError     bool           `json:"stop_on_error"`
}

type jupyterExecuteRequest struct {
	Header       jupyterHeader         `json:"header"`
	ParentHeader map[string]any        `json:"parent_header"`
	Metadata     map[string]any        `json:"metadata"`
	Content      jupyterExecuteContent `json:"content"`
	Channel      string                `json:"channel"`
}

type jupyterMessage struct {
	Header struct {
		MsgID   string `json:"msg_id"`
		MsgType string `json:"msg_type"`
		Session string `json:"session"`
	} `json:"header"`
	ParentHeader struct {
		MsgID string `json:"msg_id"`
	} `json:"parent_header"`
	MsgType string          `json:"msg_type"`
	Content json.RawMessage `json:"content"`
	Channel string          `json:"channel"`
}

// CleanupStaleSSHD runs StaleSSHDCleanupCode on the runtime via the Jupyter
// kernel channels WebSocket and returns the captured stdout ("killed=...").
// It reuses an existing kernel when kernelID is empty, creating one only if
// none exist, and never deletes or shuts down any kernel.
func CleanupStaleSSHD(ctx context.Context, httpClient *http.Client, dialer *websocket.Dialer, runtimeURL, proxyToken, kernelID string) (string, error) {
	if cleanupTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cleanupTimeout)
		defer cancel()
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	if dialer == nil {
		dialer = websocket.DefaultDialer
	}
	baseURL := strings.TrimRight(strings.TrimSpace(runtimeURL), "/")
	if baseURL == "" {
		return "", &ColabError{
			Kind:    ErrKindNetwork,
			Message: "runtime URL is empty",
		}
	}

	resolvedKernelID, err := resolveKernelID(ctx, httpClient, baseURL, proxyToken, kernelID)
	if err != nil {
		return "", err
	}

	sessionID := randomID()
	ws, err := dialKernelChannels(ctx, dialer, baseURL, resolvedKernelID, proxyToken, sessionID)
	if err != nil {
		var ce *ColabError
		if strings.TrimSpace(kernelID) != "" && errors.As(err, &ce) && ce.Kind == ErrKindNotFound {
			fallbackKernelID, resolveErr := resolveKernelID(ctx, httpClient, baseURL, proxyToken, "")
			if resolveErr != nil {
				return "", resolveErr
			}
			ws, err = dialKernelChannels(ctx, dialer, baseURL, fallbackKernelID, proxyToken, sessionID)
		}
		if err != nil {
			return "", err
		}
	}
	defer ws.Close()

	msgID := randomID()
	reqMsg := jupyterExecuteRequest{
		Header: jupyterHeader{
			MsgID:    msgID,
			Username: "colab-tunnel",
			Session:  sessionID,
			Date:     time.Now().UTC().Format(time.RFC3339Nano),
			MsgType:  "execute_request",
			Version:  "5.3",
		},
		ParentHeader: map[string]any{},
		Metadata:     map[string]any{},
		Content: jupyterExecuteContent{
			Code:            StaleSSHDCleanupCode,
			Silent:          false,
			StoreHistory:    false,
			UserExpressions: map[string]any{},
			AllowStdin:      false,
			StopOnError:     true,
		},
		Channel: "shell",
	}
	payload, err := json.Marshal(reqMsg)
	if err != nil {
		return "", fmt.Errorf("marshal execute_request: %w", err)
	}

	// Closing the socket on context cancellation unblocks ReadMessage.
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = ws.Close()
		case <-stopWatch:
		}
	}()

	if err := ws.WriteMessage(websocket.TextMessage, payload); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("send execute_request: %w", err)
	}

	var stdout strings.Builder
	var execErr error
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		msgType, data, err := ws.ReadMessage()
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", fmt.Errorf("read jupyter message: %w", err)
		}
		if msgType != websocket.TextMessage && msgType != websocket.BinaryMessage {
			continue
		}

		var msg jupyterMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		mt := msg.Header.MsgType
		if mt == "" {
			mt = msg.MsgType
		}
		// Kernel death/restart broadcasts are sent to every client without a
		// parent_header, so inspect status before filtering by parent msg_id.
		if mt == "status" {
			var content struct {
				ExecutionState string `json:"execution_state"`
			}
			if err := json.Unmarshal(msg.Content, &content); err == nil {
				if content.ExecutionState == "dead" || content.ExecutionState == "restarting" {
					return stdout.String(), fmt.Errorf("kernel %s before cleanup finished", content.ExecutionState)
				}
			}
		}
		if msg.ParentHeader.MsgID != msgID {
			continue
		}
		switch mt {
		case "stream":
			var content struct {
				Name string `json:"name"`
				Text string `json:"text"`
			}
			if err := json.Unmarshal(msg.Content, &content); err != nil {
				continue
			}
			if content.Name == "stdout" || content.Name == "" {
				stdout.WriteString(content.Text)
			}
		case "error":
			var content struct {
				Ename  string `json:"ename"`
				Evalue string `json:"evalue"`
			}
			if err := json.Unmarshal(msg.Content, &content); err == nil {
				execErr = fmt.Errorf("cleanup execute_request failed: %s: %s", content.Ename, content.Evalue)
			} else {
				execErr = fmt.Errorf("cleanup execute_request failed: %w", err)
			}
		case "status":
			var content struct {
				ExecutionState string `json:"execution_state"`
			}
			if err := json.Unmarshal(msg.Content, &content); err != nil {
				continue
			}
			if content.ExecutionState == "idle" {
				return stdout.String(), execErr
			}
		case "execute_reply":
			var content struct {
				Status string `json:"status"`
				Ename  string `json:"ename"`
				Evalue string `json:"evalue"`
			}
			if err := json.Unmarshal(msg.Content, &content); err == nil && content.Status == "error" {
				return stdout.String(), fmt.Errorf("cleanup execute_request failed: %s: %s", content.Ename, content.Evalue)
			}
			return stdout.String(), nil
		}
	}
}

func dialKernelChannels(ctx context.Context, dialer *websocket.Dialer, baseURL, kernelID, proxyToken, sessionID string) (*websocket.Conn, error) {
	wsURL, err := buildKernelChannelsWSURL(baseURL, kernelID, proxyToken, sessionID)
	if err != nil {
		return nil, err
	}
	headers := http.Header{}
	headers.Set(clientAgentHeader, ClientAgentValue)
	headers.Set(runtimeProxyTokenHeader, proxyToken)

	ws, resp, err := dialer.DialContext(ctx, wsURL, headers)
	if err != nil {
		return nil, handshakeError(resp, err)
	}
	ws.SetReadLimit(1 << 20)
	return ws, nil
}

func resolveKernelID(ctx context.Context, httpClient *http.Client, baseURL, proxyToken, kernelID string) (string, error) {
	if strings.TrimSpace(kernelID) != "" {
		return kernelID, nil
	}

	body, err := kernelAPIRequest(ctx, httpClient, http.MethodGet, baseURL+"/api/kernels", proxyToken, nil)
	if err != nil {
		return "", err
	}
	var kernels []kernelInfo
	if err := json.Unmarshal(body, &kernels); err != nil {
		return "", &ColabError{
			Kind:    ErrKindBadGateway,
			Message: fmt.Sprintf("decode kernels response: %v", err),
			Err:     err,
		}
	}
	for _, kernel := range kernels {
		if id := strings.TrimSpace(kernel.ID); id != "" {
			return id, nil
		}
	}

	body, err = kernelAPIRequest(ctx, httpClient, http.MethodPost, baseURL+"/api/kernels", proxyToken, []byte("{}"))
	if err != nil {
		return "", err
	}
	var created kernelInfo
	if err := json.Unmarshal(body, &created); err != nil {
		return "", &ColabError{
			Kind:    ErrKindBadGateway,
			Message: fmt.Sprintf("decode created kernel response: %v", err),
			Err:     err,
		}
	}
	if strings.TrimSpace(created.ID) == "" {
		return "", &ColabError{
			Kind:    ErrKindBadGateway,
			Message: "kernel creation response missing id",
		}
	}
	return created.ID, nil
}

func kernelAPIRequest(ctx context.Context, httpClient *http.Client, method, endpoint, proxyToken string, body []byte) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, &ColabError{
			Kind:    ErrKindNetwork,
			Message: fmt.Sprintf("build kernel request: %v", err),
			Err:     err,
		}
	}
	req.Header.Set(clientAgentHeader, ClientAgentValue)
	req.Header.Set(runtimeProxyTokenHeader, proxyToken)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, &ColabError{
			Kind:    ErrKindNetwork,
			Message: fmt.Sprintf("kernel request %s %s failed: %v", method, endpoint, err),
			Err:     err,
		}
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, &ColabError{
			Kind:       ErrKindNetwork,
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("read kernel response: %v", err),
			Err:        err,
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, classifyHTTPStatus(resp.StatusCode, respBody)
	}
	return respBody, nil
}

func buildKernelChannelsWSURL(runtimeURL, kernelID, proxyToken, sessionID string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(runtimeURL))
	if err != nil {
		return "", fmt.Errorf("parse runtime URL %q: %w", runtimeURL, err)
	}
	if u.Host == "" {
		return "", fmt.Errorf("runtime URL %q has no host", runtimeURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	case "wss", "ws":
		u.Scheme = strings.ToLower(u.Scheme)
	default:
		return "", fmt.Errorf("unsupported runtime URL scheme %q", u.Scheme)
	}
	u.Path = "/api/kernels/" + kernelID + "/channels"
	u.RawPath = ""
	u.User = nil
	u.Fragment = ""

	q := url.Values{}
	q.Set("colab-runtime-proxy-token", proxyToken)
	q.Set("session_id", sessionID)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func randomID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}
