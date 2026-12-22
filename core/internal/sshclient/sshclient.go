package sshclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	defaultUser              = "root"
	defaultKeepAliveInterval = 20 * time.Second
	defaultKeepAliveMaxCount = 2
	defaultHandshakeTimeout  = 20 * time.Second
	keepAliveRequestName     = "keepalive@openssh.com"
)

// Transport provides the underlying byte stream for an SSH connection.
type Transport interface {
	Dial(ctx context.Context) (net.Conn, error)
	Label() string
}

// DirectSSHTransport dials a plain TCP SSH endpoint (for future home-server
// support).
type DirectSSHTransport struct {
	Addr    string
	Timeout time.Duration
}

// Dial implements Transport.
func (t DirectSSHTransport) Dial(ctx context.Context) (net.Conn, error) {
	dialer := net.Dialer{Timeout: t.Timeout}
	return dialer.DialContext(ctx, "tcp", t.Addr)
}

// Label implements Transport and is used as the SSH handshake address.
func (t DirectSSHTransport) Label() string {
	return t.Addr
}

// TransportFunc adapts a function to the Transport interface.
type TransportFunc struct {
	Name string
	Fn   func(ctx context.Context) (net.Conn, error)
}

// Dial implements Transport.
func (f TransportFunc) Dial(ctx context.Context) (net.Conn, error) {
	if f.Fn == nil {
		return nil, fmt.Errorf("sshclient: transport %q has no dial function", f.Name)
	}
	conn, err := f.Fn(ctx)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, fmt.Errorf("sshclient: transport %q returned nil connection", f.Name)
	}
	return conn, nil
}

// Label implements Transport.
func (f TransportFunc) Label() string {
	return f.Name
}

// Config configures an SSH client connection.
type Config struct {
	// User is the SSH login user. Defaults to "root".
	User string
	// PrivateKeyPEM is an Ed25519 or ECDSA private key in PEM form.
	PrivateKeyPEM string
	// HostKeyCallback verifies the server host key. It is required.
	HostKeyCallback ssh.HostKeyCallback
	// KeepAliveInterval is how often keepalive requests are sent. Zero uses
	// the default of 20s; a negative value disables keepalives.
	KeepAliveInterval time.Duration
	// KeepAliveMaxCount is the number of consecutive failures tolerated before
	// the client is closed. Zero (or negative) uses the default of 2.
	KeepAliveMaxCount int
	// HandshakeTimeout bounds the SSH handshake. Zero (or negative) uses the
	// default of 20s.
	HandshakeTimeout time.Duration
}

// Client is an active SSH connection with keepalive supervision.
type Client struct {
	sshClient *ssh.Client

	done    chan struct{}
	waitErr error

	stopKeepalive chan struct{}
	keepaliveDone chan struct{}

	closeOnce    sync.Once
	closeErr     error
	sshCloseOnce sync.Once
	sshCloseErr  error
}

// Connect dials transport, performs the SSH handshake and starts keepalive
// supervision.
func Connect(ctx context.Context, transport Transport, cfg Config) (*Client, error) {
	if ctx == nil {
		return nil, errors.New("sshclient: nil context")
	}
	if transport == nil {
		return nil, errors.New("sshclient: nil transport")
	}
	if cfg.HostKeyCallback == nil {
		return nil, errors.New("sshclient: HostKeyCallback is required")
	}
	if cfg.PrivateKeyPEM == "" {
		return nil, errors.New("sshclient: PrivateKeyPEM is required")
	}
	signer, err := ssh.ParsePrivateKey([]byte(cfg.PrivateKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("sshclient: parse private key: %w", err)
	}

	user := cfg.User
	if user == "" {
		user = defaultUser
	}
	keepAliveInterval := cfg.KeepAliveInterval
	if keepAliveInterval == 0 {
		keepAliveInterval = defaultKeepAliveInterval
	}
	keepAliveMaxCount := cfg.KeepAliveMaxCount
	if keepAliveMaxCount <= 0 {
		keepAliveMaxCount = defaultKeepAliveMaxCount
	}
	handshakeTimeout := cfg.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = defaultHandshakeTimeout
	}

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("sshclient: dial via %s: %w", transport.Label(), err)
	}
	rawConn, err := transport.Dial(ctx)
	if err != nil {
		return nil, fmt.Errorf("sshclient: dial via %s: %w", transport.Label(), err)
	}
	if rawConn == nil {
		return nil, fmt.Errorf("sshclient: dial via %s returned nil connection", transport.Label())
	}
	if err := ctx.Err(); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("sshclient: dial via %s: %w", transport.Label(), err)
	}

	deadline := time.Now().Add(handshakeTimeout)
	ctxDeadline, hasCtxDeadline := ctx.Deadline()
	if hasCtxDeadline && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := rawConn.SetDeadline(deadline); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("sshclient: set handshake deadline: %w", err)
	}

	// Close the raw connection if ctx is canceled while the handshake is in
	// flight. AfterFunc's stop function prevents the callback from running on
	// the success path.
	stopCancel := context.AfterFunc(ctx, func() {
		_ = rawConn.Close()
	})

	sshCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: cfg.HostKeyCallback,
	}
	sshConn, chans, reqs, handshakeErr := ssh.NewClientConn(rawConn, transport.Label(), sshCfg)
	cancelStopped := stopCancel()
	if handshakeErr != nil {
		_ = rawConn.Close()
		ctxErr := ctx.Err()
		if ctxErr == nil && hasCtxDeadline && !time.Now().Before(ctxDeadline) {
			// The connection deadline derived from the context deadline can win
			// the race against the context timer by a few microseconds.
			ctxErr = context.DeadlineExceeded
		}
		if ctxErr != nil {
			return nil, fmt.Errorf("sshclient: handshake: %w (context: %w)", handshakeErr, ctxErr)
		}
		return nil, fmt.Errorf("sshclient: handshake via %s: %w", transport.Label(), handshakeErr)
	}
	if !cancelStopped {
		// The cancellation callback ran (or was already running) and closed
		// rawConn, so the connection cannot be used.
		_ = rawConn.Close()
		ctxErr := ctx.Err()
		if ctxErr == nil {
			ctxErr = context.Canceled
		}
		return nil, fmt.Errorf("sshclient: handshake: %w", ctxErr)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("sshclient: handshake: %w", ctxErr)
	}
	if err := rawConn.SetDeadline(time.Time{}); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("sshclient: clear handshake deadline: %w", err)
	}

	client := &Client{
		sshClient:     ssh.NewClient(sshConn, chans, reqs),
		done:          make(chan struct{}),
		stopKeepalive: make(chan struct{}),
		keepaliveDone: make(chan struct{}),
	}
	go func() {
		client.waitErr = client.sshClient.Wait()
		close(client.done)
	}()
	if keepAliveInterval > 0 {
		go client.keepaliveLoop(keepAliveInterval, keepAliveMaxCount)
	} else {
		close(client.keepaliveDone)
	}
	return client, nil
}

// Dial opens a TCP (or unix) forwarding channel through the SSH connection.
func (c *Client) Dial(network, addr string) (net.Conn, error) {
	return c.sshClient.Dial(network, addr)
}

// Listen requests a remote listener through the SSH connection.
func (c *Client) Listen(network, addr string) (net.Listener, error) {
	return c.sshClient.Listen(network, addr)
}

// Wait blocks until the SSH connection has ended and returns its error.
func (c *Client) Wait() error {
	<-c.done
	return c.waitErr
}

// Done returns a channel that is closed when the SSH connection ends.
func (c *Client) Done() <-chan struct{} {
	return c.done
}

// Close stops keepalive supervision, closes the SSH connection and waits for
// its goroutines to exit. It is idempotent.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		close(c.stopKeepalive)
		c.closeErr = c.closeSSHClient()
		<-c.keepaliveDone
		<-c.done
	})
	return c.closeErr
}

// closeSSHClient closes the underlying ssh.Client exactly once.
func (c *Client) closeSSHClient() error {
	c.sshCloseOnce.Do(func() {
		c.sshCloseErr = c.sshClient.Close()
	})
	return c.sshCloseErr
}

func (c *Client) keepaliveLoop(interval time.Duration, maxCount int) {
	defer close(c.keepaliveDone)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	consecutiveFailures := 0
	for {
		select {
		case <-c.stopKeepalive:
			return
		case <-c.done:
			return
		case <-ticker.C:
		}

		ok, stopped := c.sendKeepalive(interval)
		if stopped {
			return
		}
		if ok {
			consecutiveFailures = 0
			continue
		}
		consecutiveFailures++
		if consecutiveFailures >= maxCount {
			// Close the ssh.Client directly: Close() waits for keepaliveDone,
			// so calling Close() from this goroutine would deadlock.
			_ = c.closeSSHClient()
			return
		}
	}
}

// sendKeepalive sends one keepalive request and waits up to timeout for a
// reply. It reports stopped=true when the client is closing or already closed.
func (c *Client) sendKeepalive(timeout time.Duration) (ok bool, stopped bool) {
	type result struct {
		ok bool
	}
	resCh := make(chan result, 1)
	go func() {
		// Any reply (success or failure) proves the peer is alive; only a
		// transport error or a missing reply (handled by the timeout below)
		// counts as a failure.
		_, _, err := c.sshClient.SendRequest(keepAliveRequestName, true, nil)
		resCh <- result{ok: err == nil}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-resCh:
		return res.ok, false
	case <-timer.C:
		return false, false
	case <-c.stopKeepalive:
		return false, true
	case <-c.done:
		return false, true
	}
}
