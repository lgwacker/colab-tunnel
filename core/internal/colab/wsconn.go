package colab

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	sshPubkeyHeader         = "X-Colab-Ssh-Pubkey"
	clientAgentHeader       = "X-Colab-Client-Agent"
	runtimeProxyTokenHeader = "X-Colab-Runtime-Proxy-Token"
)

// BuildSSHWSURL converts a runtime HTTPS URL into the Colab SSH WebSocket URL.
// http:// runtime URLs map to ws:// (used by local test servers).
func BuildSSHWSURL(runtimeURL, proxyToken string) (string, error) {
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
	u.Path = "/colab/ssh"
	u.RawPath = ""
	u.User = nil
	u.Fragment = ""

	q := url.Values{}
	q.Set("colab-runtime-proxy-token", proxyToken)
	q.Add("colab-client-agent", ClientAgentValue)
	q.Add("colab-client-agent", "ssh-mode-proxy")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// DialSSHWebSocket opens the Colab SSH WebSocket and returns it as a
// thread-safe net.Conn. Handshake failures are classified as *ColabError.
func DialSSHWebSocket(ctx context.Context, dialer *websocket.Dialer, runtimeURL, proxyToken, pubKey string) (net.Conn, error) {
	wsURL, err := BuildSSHWSURL(runtimeURL, proxyToken)
	if err != nil {
		return nil, err
	}
	if dialer == nil {
		dialer = websocket.DefaultDialer
	}
	headers := http.Header{}
	headers.Set(sshPubkeyHeader, pubKey)
	headers.Set(clientAgentHeader, ClientAgentValue)

	ws, resp, err := dialer.DialContext(ctx, wsURL, headers)
	if err != nil {
		return nil, handshakeError(resp, err)
	}
	return newWSConn(ws), nil
}

// handshakeError classifies a failed WebSocket dial. When an HTTP response is
// available its body is consumed and mapped through classifyHTTPStatus.
func handshakeError(resp *http.Response, dialErr error) error {
	if resp == nil {
		return &ColabError{
			Kind:    ErrKindNetwork,
			Message: fmt.Sprintf("websocket connection failed: %v", dialErr),
			Err:     dialErr,
		}
	}
	var body []byte
	if resp.Body != nil {
		body, _ = io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
	}
	ce := classifyHTTPStatus(resp.StatusCode, body)
	ce.Err = dialErr
	return ce
}

type wsConn struct {
	conn      *websocket.Conn
	readMu    sync.Mutex
	writeMu   sync.Mutex
	reader    io.Reader
	closeOnce sync.Once
	closeErr  error
}

var _ net.Conn = (*wsConn)(nil)

func newWSConn(conn *websocket.Conn) *wsConn {
	conn.SetReadLimit(8 << 20)
	return &wsConn{conn: conn}
}

// Read streams payload bytes across WebSocket text/binary frames, buffering
// the remainder of partially consumed frames. A clean close yields io.EOF.
func (c *wsConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
		if c.reader != nil {
			n, err := c.reader.Read(p)
			if n > 0 {
				if err == io.EOF {
					c.reader = nil
				} else if err != nil {
					c.reader = nil
					return n, err
				}
				return n, nil
			}
			if err == io.EOF {
				c.reader = nil
				continue
			}
			if err != nil {
				c.reader = nil
				return 0, err
			}
			continue
		}

		_, r, err := c.conn.NextReader()
		if err != nil {
			if isCleanWSClose(err) {
				return 0, io.EOF
			}
			return 0, err
		}
		c.reader = r
	}
}

// Write sends p as a single binary WebSocket frame. Writes are serialized.
func (c *wsConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.conn.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close sends a best-effort normal close frame and closes the underlying
// connection. It is safe to call more than once.
func (c *wsConn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
			time.Now().Add(time.Second),
		)
		c.closeErr = c.conn.Close()
	})
	return c.closeErr
}

func (c *wsConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *wsConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

func (c *wsConn) SetDeadline(t time.Time) error {
	readErr := c.conn.SetReadDeadline(t)
	writeErr := c.SetWriteDeadline(t)
	if readErr != nil {
		return readErr
	}
	return writeErr
}

func (c *wsConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *wsConn) SetWriteDeadline(t time.Time) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.conn.SetWriteDeadline(t)
}

func isCleanWSClose(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	return websocket.IsCloseError(err,
		websocket.CloseNormalClosure,
		websocket.CloseGoingAway,
		websocket.CloseNoStatusReceived,
	)
}
