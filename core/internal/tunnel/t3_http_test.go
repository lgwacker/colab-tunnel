package tunnel

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/lgwacker/colab-tunnel/core/internal/r2crypt"
	"github.com/lgwacker/colab-tunnel/core/internal/sshclient"
)

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

type t3Release struct {
	once sync.Once
	ch   chan struct{}
}

func newT3Release() *t3Release {
	return &t3Release{ch: make(chan struct{})}
}

func (r *t3Release) Chan() <-chan struct{} {
	return r.ch
}

func (r *t3Release) Close() {
	r.once.Do(func() { close(r.ch) })
}

func t3PointForward(t *testing.T, env *testEnv, name string, srv *httptest.Server) {
	t.Helper()
	addr, ok := srv.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("backend listener addr is %T, want *net.TCPAddr", srv.Listener.Addr())
	}
	for i := range env.cfg.Forwards {
		if env.cfg.Forwards[i].Name == name {
			env.cfg.Forwards[i].RemoteHost = addr.IP.String()
			env.cfg.Forwards[i].RemotePort = addr.Port
			return
		}
	}
	t.Fatalf("forward %q not found in test config", name)
}

func t3NewHTTPClient(t *testing.T, disableCompression bool) *http.Client {
	t.Helper()
	tr := &http.Transport{
		Proxy:                 nil,
		DisableCompression:    disableCompression,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   32,
		MaxConnsPerHost:       0,
		IdleConnTimeout:       30 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

func t3NewSingleConnHTTPClient(t *testing.T, disableCompression bool) *http.Client {
	t.Helper()
	tr := &http.Transport{
		Proxy:                 nil,
		DisableCompression:    disableCompression,
		MaxIdleConns:          1,
		MaxIdleConnsPerHost:   1,
		MaxConnsPerHost:       1,
		IdleConnTimeout:       30 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

type t3HTTPResult struct {
	status int
	header http.Header
	body   []byte
	reused bool
	err    error
}

func t3DoGet(ctx context.Context, client *http.Client, url string, headers map[string]string) t3HTTPResult {
	var reused atomic.Bool
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			reused.Store(info.Reused)
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, url, nil)
	if err != nil {
		return t3HTTPResult{err: err}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return t3HTTPResult{err: err}
	}
	body, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	res := t3HTTPResult{
		status: resp.StatusCode,
		header: resp.Header.Clone(),
		body:   body,
		reused: reused.Load(),
	}
	if readErr != nil {
		res.err = readErr
	} else if closeErr != nil {
		res.err = closeErr
	}
	return res
}

func t3HTTPGetWithTimeout(client *http.Client, url string, timeout time.Duration) t3HTTPResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return t3DoGet(ctx, client, url, nil)
}

func t3WaitHTTPResult(t *testing.T, ch <-chan t3HTTPResult, timeout time.Duration, desc string) t3HTTPResult {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("%s: %v", desc, res.err)
		}
		return res
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", desc)
		return t3HTTPResult{}
	}
}

func t3DialTCP(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func t3WriteRawGet(t *testing.T, conn net.Conn, host, path string) {
	t.Helper()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, host)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		t.Fatalf("write raw GET %s: %v", path, err)
	}
}

func t3ReadRawResponse(t *testing.T, conn net.Conn, method string) (int, http.Header, []byte) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	if err != nil {
		t.Fatalf("read raw response: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		t.Fatalf("read raw response body: %v", err)
	}
	return resp.StatusCode, resp.Header.Clone(), body
}

func t3AssertConnClosedPromptly(t *testing.T, conn net.Conn, desc string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer conn.Close()
	var buf [1]byte
	n, err := conn.Read(buf[:])
	if err == nil {
		t.Fatalf("%s: connection still open (read %d byte(s))", desc, n)
	}
	if isTimeoutError(err) {
		t.Fatalf("%s: connection did not close promptly: %v", desc, err)
	}
}

func t3CallWithTimeout(t *testing.T, timeout time.Duration, desc string, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v", desc, err)
		}
	case <-timer.C:
		t.Fatalf("%s did not return within %s", desc, timeout)
	}
}

func t3NetPipe(t *testing.T) (client, server net.Conn) {
	t.Helper()
	c, s := net.Pipe()
	t.Cleanup(func() {
		_ = c.Close()
		_ = s.Close()
	})
	return c, s
}

type t3GateAcquireResult struct {
	acquired  bool
	earlyByte []byte
}

func t3StartAcquire(gate *bulkAssetGate, ctx context.Context, conn net.Conn, hasBuffered bool) <-chan t3GateAcquireResult {
	ch := make(chan t3GateAcquireResult, 1)
	go func() {
		acquired, early := gate.Acquire(ctx, conn, hasBuffered)
		ch <- t3GateAcquireResult{acquired: acquired, earlyByte: early}
	}()
	return ch
}

func t3WaitAcquire(t *testing.T, ch <-chan t3GateAcquireResult, timeout time.Duration, desc string) t3GateAcquireResult {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		return res
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", desc)
		return t3GateAcquireResult{}
	}
}

type t3LockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *t3LockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *t3LockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func t3PipeWrite(t *testing.T, w io.Writer, data string, timeout time.Duration) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := io.WriteString(w, data)
		done <- err
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("write %q to pipe: %v", data, err)
		}
	case <-timer.C:
		t.Fatalf("timed out writing %q to pipe", data)
	}
}

func t3RawHeaderValues(head []byte, name string) []string {
	lines := strings.Split(string(head), "\r\n")
	var values []string
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(line[:idx]), name) {
			values = append(values, strings.TrimSpace(line[idx+1:]))
		}
	}
	return values
}

func t3AssertHeaderValue(t *testing.T, head []byte, name, want string) {
	t.Helper()
	values := t3RawHeaderValues(head, name)
	if len(values) != 1 || values[0] != want {
		t.Fatalf("header %s = %q, want exactly [%q]", name, values, want)
	}
}

func t3MustReadRawRequest(t *testing.T, method, target string, headers ...[2]string) *http.Request {
	t.Helper()
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s HTTP/1.1\r\nHost: t3.local\r\n", method, target)
	for _, kv := range headers {
		fmt.Fprintf(&sb, "%s: %s\r\n", kv[0], kv[1])
	}
	sb.WriteString("\r\n")
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(sb.String())))
	if err != nil {
		t.Fatalf("parse raw request %s %s: %v", method, target, err)
	}
	return req
}

func t3ReadSSEEvent(t *testing.T, r *bufio.Reader, timeout time.Duration, desc string) string {
	t.Helper()
	type readResult struct {
		event string
		err   error
	}
	ch := make(chan readResult, 1)
	go func() {
		var sb strings.Builder
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				ch <- readResult{event: sb.String(), err: err}
				return
			}
			if line == "\r\n" || line == "\n" {
				ch <- readResult{event: sb.String(), err: nil}
				return
			}
			sb.WriteString(line)
		}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("%s: read failed: %v (partial=%q)", desc, res.err, res.event)
		}
		return res.event
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", desc)
		return ""
	}
}

// ---------------------------------------------------------------------------
// 1. Unit tests for classifiers and helpers
// ---------------------------------------------------------------------------

func TestT3HTTPClassifiersAndHelpers(t *testing.T) {
	t.Run("couldBeHTTPRequestPrefix", func(t *testing.T) {
		valid := []string{"GET /a", "POST /b", "G", "GE", "GET", "PO", "PUT /x", "HEAD /x", "DELETE /x", "OPTIONS /x"}
		for _, s := range valid {
			if !couldBeHTTPRequestPrefix([]byte(s)) {
				t.Errorf("couldBeHTTPRequestPrefix(%q) = false, want true", s)
			}
		}
		invalid := []string{"x", "hello", "\x16\x03\x01", "", "GETX", "get /a"}
		for _, s := range invalid {
			if couldBeHTTPRequestPrefix([]byte(s)) {
				t.Errorf("couldBeHTTPRequestPrefix(%q) = true, want false", s)
			}
		}
	})

	t.Run("isBulkAssetRequest", func(t *testing.T) {
		trueCases := []struct {
			name string
			req  *http.Request
		}{
			{"root asset", t3MustReadRawRequest(t, "GET", "/api/assets/abc.jpg")},
			{"nested asset with query", t3MustReadRawRequest(t, "GET", "/api/assets/sub/1.png?v=2")},
			{"double slash path", t3MustReadRawRequest(t, "GET", "//api/assets/x")},
			{"encoded path", t3MustReadRawRequest(t, "GET", "/api/assets/a%20b.jpg?x=%2F")},
		}
		for _, tc := range trueCases {
			if !isBulkAssetRequest(tc.req) {
				t.Errorf("isBulkAssetRequest(%s) = false, want true", tc.name)
			}
		}

		falseCases := []struct {
			name string
			req  *http.Request
		}{
			{"HEAD asset", t3MustReadRawRequest(t, "HEAD", "/api/assets/abc.jpg")},
			{"POST asset", t3MustReadRawRequest(t, "POST", "/api/assets/abc.jpg")},
			{"DELETE asset", t3MustReadRawRequest(t, "DELETE", "/api/assets/abc.jpg")},
			{"ws path", t3MustReadRawRequest(t, "GET", "/ws")},
			{"well-known path", t3MustReadRawRequest(t, "GET", "/.well-known/t3/environment")},
			{"auth session", t3MustReadRawRequest(t, "GET", "/api/auth/session")},
			{"attachment upload", t3MustReadRawRequest(t, "POST", "/api/attachments/upload/1")},
			{"websocket upgrade asset", t3MustReadRawRequest(t, "GET", "/api/assets/stream", [2]string{"Upgrade", "websocket"}, [2]string{"Connection", "Upgrade"})},
			{"SSE asset", t3MustReadRawRequest(t, "GET", "/api/assets/stream", [2]string{"Accept", "text/event-stream"})},
		}
		for _, tc := range falseCases {
			if isBulkAssetRequest(tc.req) {
				t.Errorf("isBulkAssetRequest(%s) = true, want false", tc.name)
			}
		}
		if isBulkAssetRequest(nil) {
			t.Error("isBulkAssetRequest(nil) = true, want false")
		}
	})

	t.Run("isUpgradeOrTunnelRequest", func(t *testing.T) {
		wsReq := t3MustReadRawRequest(t, "GET", "/ws", [2]string{"Upgrade", "websocket"}, [2]string{"Connection", "keep-alive, Upgrade"})
		if !isUpgradeOrTunnelRequest(wsReq) {
			t.Error("websocket upgrade request not detected")
		}
		connectReq := t3MustReadRawRequest(t, "CONNECT", "example.com:443")
		if !isUpgradeOrTunnelRequest(connectReq) {
			t.Error("CONNECT tunnel request not detected")
		}
		plainReq := t3MustReadRawRequest(t, "GET", "/api/assets/a.jpg")
		if isUpgradeOrTunnelRequest(plainReq) {
			t.Error("plain GET misclassified as upgrade/tunnel")
		}
		connUpgradeOnly := t3MustReadRawRequest(t, "GET", "/ws", [2]string{"Connection", "Upgrade"})
		if !isUpgradeOrTunnelRequest(connUpgradeOnly) {
			t.Error("Connection: Upgrade without Upgrade header not detected")
		}
		if isUpgradeOrTunnelRequest(nil) {
			t.Error("isUpgradeOrTunnelRequest(nil) = true")
		}
	})

	t.Run("rewriteRequestConnectionClose", func(t *testing.T) {
		raw := "GET /api/assets/a%20b.jpg?path=%2Ffoo%2Fbar&q=a+b HTTP/1.1\r\n" +
			"Host: 127.0.0.1:49378\r\n" +
			"Connection: keep-alive\r\n" +
			"ETag: \"req-etag\"\r\n" +
			"Range: bytes=10-29\r\n" +
			"Cookie: sid=abc; pref=dark\r\n" +
			"Accept-Encoding: gzip, br\r\n" +
			"X-Custom: Mixed-Case Value\r\n" +
			"\r\n"
		out := rewriteRequestConnectionClose([]byte(raw))
		requestLine := "GET /api/assets/a%20b.jpg?path=%2Ffoo%2Fbar&q=a+b HTTP/1.1\r\n"
		if !bytes.HasPrefix(out, []byte(requestLine)) {
			t.Fatalf("rewritten request line changed: %q", string(out))
		}
		if !bytes.HasSuffix(out, []byte("\r\n\r\n")) {
			t.Fatalf("rewritten request head missing terminator: %q", string(out))
		}
		for _, want := range []struct{ name, value string }{
			{"Host", "127.0.0.1:49378"},
			{"ETag", `"req-etag"`},
			{"Range", "bytes=10-29"},
			{"Cookie", "sid=abc; pref=dark"},
			{"Accept-Encoding", "gzip, br"},
			{"X-Custom", "Mixed-Case Value"},
		} {
			t3AssertHeaderValue(t, out, want.name, want.value)
		}
		t3AssertHeaderValue(t, out, "Connection", "close")
		if strings.Contains(string(out), "keep-alive") {
			t.Fatalf("old Connection value survived rewrite: %q", string(out))
		}

		minimal := "GET /x HTTP/1.1\r\nHost: t3.local\r\n\r\n"
		minimalOut := rewriteRequestConnectionClose([]byte(minimal))
		t3AssertHeaderValue(t, minimalOut, "Connection", "close")
		if !bytes.HasPrefix(minimalOut, []byte("GET /x HTTP/1.1\r\n")) {
			t.Fatalf("minimal request line changed: %q", string(minimalOut))
		}
	})

	t.Run("rewriteResponseConnection", func(t *testing.T) {
		raw11 := "HTTP/1.1 206 Partial Content\r\n" +
			"Content-Type: video/mp4\r\n" +
			"Content-Range: bytes 10-29/100\r\n" +
			"Content-Length: 20\r\n" +
			"ETag: W/\"resp-etag\"\r\n" +
			"Content-Encoding: gzip\r\n" +
			"Connection: keep-alive\r\n" +
			"X-Exact: keep  spaces\r\n" +
			"\r\n"
		raw10 := "HTTP/1.0 200 OK\r\n" +
			"Content-Type: text/plain\r\n" +
			"Content-Length: 2\r\n" +
			"ETag: \"ten-etag\"\r\n" +
			"Connection: keep-alive\r\n" +
			"\r\n"
		checkPreserved := func(out []byte, statusLine string) {
			t.Helper()
			if !bytes.HasPrefix(out, []byte(statusLine+"\r\n")) {
				t.Fatalf("response status line changed: %q", string(out))
			}
			if !bytes.HasSuffix(out, []byte("\r\n\r\n")) {
				t.Fatalf("response head missing terminator: %q", string(out))
			}
		}

		close11 := rewriteResponseConnection([]byte(raw11), false, false)
		checkPreserved(close11, "HTTP/1.1 206 Partial Content")
		for _, want := range []struct{ name, value string }{
			{"Content-Type", "video/mp4"},
			{"Content-Range", "bytes 10-29/100"},
			{"Content-Length", "20"},
			{"ETag", `W/"resp-etag"`},
			{"Content-Encoding", "gzip"},
			{"X-Exact", "keep  spaces"},
		} {
			t3AssertHeaderValue(t, close11, want.name, want.value)
		}
		t3AssertHeaderValue(t, close11, "Connection", "close")

		keep11 := rewriteResponseConnection([]byte(raw11), true, false)
		checkPreserved(keep11, "HTTP/1.1 206 Partial Content")
		t3AssertHeaderValue(t, keep11, "Content-Range", "bytes 10-29/100")
		for _, v := range t3RawHeaderValues(keep11, "Connection") {
			if strings.Contains(strings.ToLower(v), "close") {
				t.Fatalf("HTTP/1.1 keep-alive response has Connection: close: %q", v)
			}
			if !strings.EqualFold(strings.TrimSpace(v), "keep-alive") {
				t.Fatalf("unexpected HTTP/1.1 keep-alive Connection value %q", v)
			}
		}

		keep10 := rewriteResponseConnection([]byte(raw10), true, true)
		checkPreserved(keep10, "HTTP/1.0 200 OK")
		t3AssertHeaderValue(t, keep10, "ETag", `"ten-etag"`)
		t3AssertHeaderValue(t, keep10, "Connection", "keep-alive")

		close10 := rewriteResponseConnection([]byte(raw10), false, true)
		checkPreserved(close10, "HTTP/1.0 200 OK")
		t3AssertHeaderValue(t, close10, "ETag", `"ten-etag"`)
		t3AssertHeaderValue(t, close10, "Connection", "close")
	})

	t.Run("copyChunkedBody_streams_frames_extensions_trailers", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pw.Close()
		src := bufio.NewReader(pr)
		dst := &t3LockedBuffer{}
		errCh := make(chan error, 1)
		go func() {
			errCh <- copyChunkedBody(dst, src, make([]byte, 64))
		}()

		first := "4;ext=1;foo=\"bar\"\r\nWiki\r\n"
		t3PipeWrite(t, pw, first, 2*time.Second)
		waitForCondition(t, 2*time.Second, "first chunk written immediately", func() bool {
			return dst.String() == first
		})

		second := "5\r\npedia\r\n"
		t3PipeWrite(t, pw, second, 2*time.Second)
		waitForCondition(t, 2*time.Second, "second chunk written immediately", func() bool {
			return dst.String() == first+second
		})

		trailers := "0\r\nX-Trailer: value\r\nAnother: 2\r\n\r\n"
		t3PipeWrite(t, pw, trailers, 2*time.Second)
		if err := pw.Close(); err != nil {
			t.Fatalf("close pipe writer: %v", err)
		}

		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("copyChunkedBody returned error: %v", err)
			}
		case <-timer.C:
			t.Fatal("copyChunkedBody did not finish after terminating chunk and trailers")
		}
		want := first + second + trailers
		if got := dst.String(); got != want {
			t.Fatalf("copyChunkedBody output = %q, want %q", got, want)
		}
		if buffered := src.Buffered(); buffered != 0 {
			t.Fatalf("copyChunkedBody left %d buffered byte(s) unconsumed (trailers?)", buffered)
		}
	})

	t.Run("bulkAssetGate_fifo_limit1", func(t *testing.T) {
		gate := newBulkAssetGate(1)
		if gate.InFlight() != 0 || gate.Queued() != 0 {
			t.Fatalf("initial gate state inFlight=%d queued=%d, want 0/0", gate.InFlight(), gate.Queued())
		}
		_, holderConn := t3NetPipe(t)
		if acquired, early := gate.Acquire(context.Background(), holderConn, false); !acquired || len(early) != 0 {
			t.Fatalf("initial Acquire = (%v, %q), want (true, empty)", acquired, early)
		}
		if gate.InFlight() != 1 {
			t.Fatalf("InFlight after initial Acquire = %d, want 1", gate.InFlight())
		}

		_, connA := t3NetPipe(t)
		resA := t3StartAcquire(gate, context.Background(), connA, false)
		waitForCondition(t, 2*time.Second, "waiter A queued", func() bool { return gate.Queued() == 1 })
		_, connB := t3NetPipe(t)
		resB := t3StartAcquire(gate, context.Background(), connB, false)
		waitForCondition(t, 2*time.Second, "waiter B queued", func() bool { return gate.Queued() == 2 })

		gate.Release()
		gotA := t3WaitAcquire(t, resA, 2*time.Second, "waiter A grant")
		if !gotA.acquired || len(gotA.earlyByte) != 0 {
			t.Fatalf("waiter A = (%v, %q), want (true, empty)", gotA.acquired, gotA.earlyByte)
		}
		if gate.InFlight() != 1 {
			t.Fatalf("InFlight after handoff to A = %d, want 1", gate.InFlight())
		}
		select {
		case gotB := <-resB:
			t.Fatalf("waiter B acquired out of FIFO order before A released: %+v", gotB)
		default:
		}
		waitForCondition(t, 2*time.Second, "only waiter B remains queued", func() bool { return gate.Queued() == 1 })

		gate.Release()
		gotB := t3WaitAcquire(t, resB, 2*time.Second, "waiter B grant")
		if !gotB.acquired || len(gotB.earlyByte) != 0 {
			t.Fatalf("waiter B = (%v, %q), want (true, empty)", gotB.acquired, gotB.earlyByte)
		}
		if gate.InFlight() != 1 {
			t.Fatalf("InFlight after handoff to B = %d, want 1", gate.InFlight())
		}

		gate.Release()
		if gate.InFlight() != 0 || gate.Queued() != 0 {
			t.Fatalf("final gate state inFlight=%d queued=%d, want 0/0", gate.InFlight(), gate.Queued())
		}
	})

	t.Run("bulkAssetGate_fifo_limit2", func(t *testing.T) {
		gate := newBulkAssetGate(2)
		_, conn1 := t3NetPipe(t)
		if acquired, _ := gate.Acquire(context.Background(), conn1, false); !acquired {
			t.Fatal("first slot Acquire failed")
		}
		_, conn2 := t3NetPipe(t)
		if acquired, _ := gate.Acquire(context.Background(), conn2, false); !acquired {
			t.Fatal("second slot Acquire failed")
		}
		if gate.InFlight() != 2 {
			t.Fatalf("InFlight after two Acquires = %d, want 2", gate.InFlight())
		}

		_, connA := t3NetPipe(t)
		resA := t3StartAcquire(gate, context.Background(), connA, false)
		waitForCondition(t, 2*time.Second, "waiter A queued", func() bool { return gate.Queued() == 1 })
		_, connB := t3NetPipe(t)
		resB := t3StartAcquire(gate, context.Background(), connB, false)
		waitForCondition(t, 2*time.Second, "waiter B queued", func() bool { return gate.Queued() == 2 })
		_, connC := t3NetPipe(t)
		resC := t3StartAcquire(gate, context.Background(), connC, false)
		waitForCondition(t, 2*time.Second, "waiter C queued", func() bool { return gate.Queued() == 3 })

		gate.Release()
		gotA := t3WaitAcquire(t, resA, 2*time.Second, "waiter A grant")
		if !gotA.acquired {
			t.Fatalf("waiter A not acquired: %+v", gotA)
		}
		select {
		case gotB := <-resB:
			t.Fatalf("waiter B acquired before FIFO turn: %+v", gotB)
		default:
		}
		select {
		case gotC := <-resC:
			t.Fatalf("waiter C acquired before FIFO turn: %+v", gotC)
		default:
		}
		if gate.InFlight() != 2 {
			t.Fatalf("InFlight after handoff to A = %d, want 2", gate.InFlight())
		}

		gate.Release()
		gotB := t3WaitAcquire(t, resB, 2*time.Second, "waiter B grant")
		if !gotB.acquired {
			t.Fatalf("waiter B not acquired: %+v", gotB)
		}
		select {
		case gotC := <-resC:
			t.Fatalf("waiter C acquired before FIFO turn: %+v", gotC)
		default:
		}

		gate.Release()
		gotC := t3WaitAcquire(t, resC, 2*time.Second, "waiter C grant")
		if !gotC.acquired {
			t.Fatalf("waiter C not acquired: %+v", gotC)
		}
		if gate.InFlight() != 2 {
			t.Fatalf("InFlight after handoff to C = %d, want 2", gate.InFlight())
		}

		gate.Release()
		gate.Release()
		if gate.InFlight() != 0 || gate.Queued() != 0 {
			t.Fatalf("final gate state inFlight=%d queued=%d, want 0/0", gate.InFlight(), gate.Queued())
		}
	})

	t.Run("bulkAssetGate_client_abort_while_queued", func(t *testing.T) {
		gate := newBulkAssetGate(1)
		_, holderConn := t3NetPipe(t)
		if acquired, _ := gate.Acquire(context.Background(), holderConn, false); !acquired {
			t.Fatal("holder Acquire failed")
		}

		clientEnd, serverEnd := t3NetPipe(t)
		resCh := t3StartAcquire(gate, context.Background(), serverEnd, false)
		waitForCondition(t, 2*time.Second, "aborting waiter queued", func() bool { return gate.Queued() == 1 })
		if err := clientEnd.Close(); err != nil {
			t.Fatalf("close client end: %v", err)
		}

		res := t3WaitAcquire(t, resCh, 2*time.Second, "aborted waiter result")
		if res.acquired {
			t.Fatalf("aborted queued waiter acquired slot: %+v", res)
		}
		if gate.Queued() != 0 {
			t.Fatalf("Queued after abort = %d, want 0", gate.Queued())
		}
		gate.Release()
		if gate.InFlight() != 0 {
			t.Fatalf("InFlight after releasing holder following abort = %d, want 0 (slot leak)", gate.InFlight())
		}

		_, nextConn := t3NetPipe(t)
		if acquired, _ := gate.Acquire(context.Background(), nextConn, false); !acquired {
			t.Fatal("new Acquire failed after aborted waiter; slot leaked")
		}
		gate.Release()
		if gate.InFlight() != 0 {
			t.Fatalf("final InFlight = %d, want 0", gate.InFlight())
		}
	})

	t.Run("bulkAssetGate_context_cancel_while_queued", func(t *testing.T) {
		gate := newBulkAssetGate(1)
		_, holderConn := t3NetPipe(t)
		if acquired, _ := gate.Acquire(context.Background(), holderConn, false); !acquired {
			t.Fatal("holder Acquire failed")
		}

		_, waiterConn := t3NetPipe(t)
		ctx, cancel := context.WithCancel(context.Background())
		resCh := t3StartAcquire(gate, ctx, waiterConn, false)
		waitForCondition(t, 2*time.Second, "cancellable waiter queued", func() bool { return gate.Queued() == 1 })
		cancel()

		res := t3WaitAcquire(t, resCh, 2*time.Second, "canceled waiter result")
		if res.acquired {
			t.Fatalf("canceled queued waiter acquired slot: %+v", res)
		}
		if gate.Queued() != 0 {
			t.Fatalf("Queued after ctx cancel = %d, want 0", gate.Queued())
		}
		gate.Release()
		if gate.InFlight() != 0 {
			t.Fatalf("InFlight after releasing holder following ctx cancel = %d, want 0 (slot leak)", gate.InFlight())
		}

		_, nextConn := t3NetPipe(t)
		if acquired, _ := gate.Acquire(context.Background(), nextConn, false); !acquired {
			t.Fatal("new Acquire failed after canceled waiter; slot leaked")
		}
		gate.Release()
		if gate.InFlight() != 0 {
			t.Fatalf("final InFlight = %d, want 0", gate.InFlight())
		}
	})

	t.Run("bulkAssetGate_preserves_early_byte", func(t *testing.T) {
		gate := newBulkAssetGate(1)
		_, holderConn := t3NetPipe(t)
		if acquired, _ := gate.Acquire(context.Background(), holderConn, false); !acquired {
			t.Fatal("holder Acquire failed")
		}

		clientEnd, serverEnd := t3NetPipe(t)
		resCh := t3StartAcquire(gate, context.Background(), serverEnd, false)
		waitForCondition(t, 2*time.Second, "waiter queued before early byte", func() bool { return gate.Queued() == 1 })

		writeDone := make(chan error, 1)
		go func() {
			_, err := clientEnd.Write([]byte("P"))
			writeDone <- err
		}()
		timer := time.NewTimer(2 * time.Second)
		select {
		case err := <-writeDone:
			timer.Stop()
			if err != nil {
				t.Fatalf("write early byte: %v", err)
			}
		case <-timer.C:
			t.Fatal("gate did not observe early byte while queued")
		}

		select {
		case res := <-resCh:
			t.Fatalf("waiter returned before slot release with early byte: %+v", res)
		default:
		}

		gate.Release()
		res := t3WaitAcquire(t, resCh, 2*time.Second, "early-byte waiter grant")
		if !res.acquired {
			t.Fatalf("early-byte waiter not acquired: %+v", res)
		}
		if string(res.earlyByte) != "P" {
			t.Fatalf("earlyByte = %q, want %q", res.earlyByte, "P")
		}
		if gate.InFlight() != 1 {
			t.Fatalf("InFlight after early-byte grant = %d, want 1", gate.InFlight())
		}
		gate.Release()
		if gate.InFlight() != 0 {
			t.Fatalf("final InFlight = %d, want 0", gate.InFlight())
		}
	})
}

// ---------------------------------------------------------------------------
// 2. End-to-end bulk asset concurrency cap
// ---------------------------------------------------------------------------

func TestT3BulkAssetBurstConcurrencyCap(t *testing.T) {
	const clients = 8
	payloads := make(map[string][]byte, clients)
	etags := make(map[string]string, clients)
	for i := 0; i < clients; i++ {
		path := fmt.Sprintf("/api/assets/img-%d.jpg", i)
		payloads[path] = bytes.Repeat([]byte{byte('a' + i)}, 64*1024)
		etags[path] = fmt.Sprintf("\"etag-img-%d\"", i)
	}

	run := func(t *testing.T, maxBulk int) {
		t.Helper()
		var inFlight, maxInFlight atomic.Int32
		waitForPair := maxBulk == 2
		twoInFlight := make(chan struct{})
		var twoOnce sync.Once

		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, ok := payloads[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			cur := inFlight.Add(1)
			decremented := false
			defer func() {
				if !decremented {
					inFlight.Add(-1)
				}
			}()
			for {
				old := maxInFlight.Load()
				if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
					break
				}
			}
			if waitForPair {
				if cur >= 2 {
					twoOnce.Do(func() { close(twoInFlight) })
				}
				select {
				case <-twoInFlight:
				case <-time.After(500 * time.Millisecond):
				}
			}
			time.Sleep(30 * time.Millisecond)
			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("ETag", etags[r.URL.Path])
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			// Keep inFlight elevated until all but the final byte are flushed;
			// once the final byte enters the socket, the proxy may legitimately
			// finish the response, release the bulk gate, and dispatch the next
			// request before w.Write returns on a loaded runner.
			_, _ = w.Write(body[:len(body)-1])
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			decremented = true
			inFlight.Add(-1)
			_, _ = w.Write(body[len(body)-1:])
		}))
		t.Cleanup(backend.Close)

		env := newTestEnv(t, func(env *testEnv) {
			t3PointForward(t, env, "t3", backend)
			env.opts.MaxConcurrentBulkAssets = maxBulk
		})
		startConnected(t, env)
		t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)
		client := t3NewHTTPClient(t, true)

		start := make(chan struct{})
		results := make([]t3HTTPResult, clients)
		var wg sync.WaitGroup
		for i := 0; i < clients; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				url := "http://" + t3Addr + fmt.Sprintf("/api/assets/img-%d.jpg", i)
				results[i] = t3DoGet(ctx, client, url, nil)
			}(i)
		}
		close(start)
		wg.Wait()

		for i := 0; i < clients; i++ {
			res := results[i]
			path := fmt.Sprintf("/api/assets/img-%d.jpg", i)
			if res.err != nil {
				t.Fatalf("img-%d request failed: %v", i, res.err)
			}
			if res.status != http.StatusOK {
				t.Fatalf("img-%d status = %d, want 200", i, res.status)
			}
			if got := res.header.Get("ETag"); got != etags[path] {
				t.Fatalf("img-%d ETag = %q, want %q", i, got, etags[path])
			}
			if got := res.header.Get("Content-Type"); got != "image/jpeg" {
				t.Fatalf("img-%d Content-Type = %q, want image/jpeg", i, got)
			}
			if !bytes.Equal(res.body, payloads[path]) {
				t.Fatalf("img-%d body mismatch: got %d bytes, want %d bytes", i, len(res.body), len(payloads[path]))
			}
		}

		gotMax := maxInFlight.Load()
		switch maxBulk {
		case 0:
			if gotMax != 1 {
				t.Fatalf("default bulk concurrency maxInFlight = %d, want 1", gotMax)
			}
		case 2:
			if gotMax > 2 || gotMax < 2 {
				t.Fatalf("cap=2 bulk concurrency maxInFlight = %d, want <=2 and reaching 2", gotMax)
			}
		}
	}

	t.Run("default_cap_1", func(t *testing.T) { run(t, 0) })
	t.Run("cap_2", func(t *testing.T) { run(t, 2) })
}

// ---------------------------------------------------------------------------
// 3. Interactive priority / HoL immunity
// ---------------------------------------------------------------------------

func TestT3InteractiveBypassesBulkGate(t *testing.T) {
	releaseBulk := newT3Release()
	sseRelease := newT3Release()
	slowStarted := make(chan struct{})
	var slowStartedOnce sync.Once
	wsDone := make(chan struct{})
	var wsDoneOnce sync.Once
	wsBackendErr := make(chan error, 1)
	var sseEvent2Sent atomic.Bool

	slowFirst := bytes.Repeat([]byte("S"), 512)
	slowRest := bytes.Repeat([]byte("R"), 1024)
	slowBody := append(append([]byte(nil), slowFirst...), slowRest...)
	uploadBody := make([]byte, 16*1024)
	for i := range uploadBody {
		uploadBody[i] = byte((i*31 + 7) % 251)
	}
	uploadSum := sha256.Sum256(uploadBody)
	uploadWant := fmt.Sprintf("%d:%x", len(uploadBody), uploadSum)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/assets/slow.jpg":
			w.Header().Set("Content-Type", "image/jpeg")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(slowFirst)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			slowStartedOnce.Do(func() { close(slowStarted) })
			<-releaseBulk.Chan()
			_, _ = w.Write(slowRest)
			return
		case strings.HasPrefix(r.URL.Path, "/api/assets/queued-"):
			body := []byte("queued-body:" + r.URL.Path)
			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = w.Write(body)
			return
		case r.URL.Path == "/ws":
			upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				select {
				case wsBackendErr <- err:
				default:
				}
				return
			}
			defer func() {
				_ = ws.Close()
				wsDoneOnce.Do(func() { close(wsDone) })
			}()
			for {
				msgType, msg, err := ws.ReadMessage()
				if err != nil {
					return
				}
				if err := ws.WriteMessage(msgType, msg); err != nil {
					return
				}
			}
		case r.URL.Path == "/.well-known/t3/environment":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"environment":"test"}`))
			return
		case r.URL.Path == "/api/auth/session":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"session":"ok"}`))
			return
		case r.URL.Path == "/api/attachments/upload/1":
			if r.Method != http.MethodPost {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			sum := sha256.Sum256(body)
			_, _ = fmt.Fprintf(w, "%d:%x", len(body), sum)
			return
		case r.URL.Path == "/api/events":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "streaming unsupported", http.StatusInternalServerError)
				return
			}
			_, _ = io.WriteString(w, "data: event-1\n\n")
			flusher.Flush()
			<-sseRelease.Chan()
			sseEvent2Sent.Store(true)
			_, _ = io.WriteString(w, "data: event-2\n\n")
			flusher.Flush()
			return
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(backend.Close)
	t.Cleanup(sseRelease.Close)
	t.Cleanup(releaseBulk.Close)

	env := newTestEnv(t, func(env *testEnv) {
		t3PointForward(t, env, "t3", backend)
	})
	startConnected(t, env)
	t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)

	slowClient := t3NewHTTPClient(t, true)
	slowCh := make(chan t3HTTPResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		slowCh <- t3DoGet(ctx, slowClient, "http://"+t3Addr+"/api/assets/slow.jpg", nil)
	}()
	select {
	case <-slowStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("slow.jpg never reached backend")
	}
	waitForCondition(t, 3*time.Second, "slow bulk request holding gate slot", func() bool {
		return env.engine.bulkGate.InFlight() == 1
	})

	bulkClient := t3NewHTTPClient(t, true)
	queuedCh := make([]chan t3HTTPResult, 4)
	for i := 0; i < 4; i++ {
		queuedCh[i] = make(chan t3HTTPResult, 1)
		go func(i int) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			path := fmt.Sprintf("/api/assets/queued-%d.jpg", i)
			queuedCh[i] <- t3DoGet(ctx, bulkClient, "http://"+t3Addr+path, nil)
		}(i)
	}
	waitForCondition(t, 3*time.Second, "four bulk requests queued", func() bool {
		return env.engine.bulkGate.Queued() == 4
	})

	// 1) Real WebSocket upgrade must bypass the gate.
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 4*time.Second)
	dialer := websocket.Dialer{Proxy: nil, HandshakeTimeout: 3 * time.Second}
	ws, resp, err := dialer.DialContext(dialCtx, "ws://"+t3Addr+"/ws", nil)
	dialCancel()
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
			_ = resp.Body.Close()
		}
		t.Fatalf("websocket dial through busy t3 forward: %v (status=%d)", err, status)
	}
	_ = ws.SetReadDeadline(time.Now().Add(3 * time.Second))
	_ = ws.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if err := ws.WriteMessage(websocket.TextMessage, []byte("hello-ws")); err != nil {
		t.Fatalf("websocket write text: %v", err)
	}
	mt, msg, err := ws.ReadMessage()
	if err != nil || mt != websocket.TextMessage || string(msg) != "hello-ws" {
		t.Fatalf("websocket text echo = (%d, %q, %v), want (text, hello-ws, nil)", mt, msg, err)
	}
	binary := []byte{0x00, 0x01, 0x02, 0xff}
	if err := ws.WriteMessage(websocket.BinaryMessage, binary); err != nil {
		t.Fatalf("websocket write binary: %v", err)
	}
	mt, msg, err = ws.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || !bytes.Equal(msg, binary) {
		t.Fatalf("websocket binary echo = (%d, %x, %v), want (binary, %x, nil)", mt, msg, err, binary)
	}
	if err := ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye"), time.Now().Add(2*time.Second)); err != nil {
		t.Fatalf("websocket write close: %v", err)
	}
	_, _, closeErr := ws.ReadMessage()
	if closeErr != nil && !websocket.IsCloseError(closeErr, websocket.CloseNormalClosure) {
		t.Fatalf("websocket close handshake error: %v", closeErr)
	}
	_ = ws.Close()
	select {
	case <-wsDone:
	case <-time.After(2 * time.Second):
		t.Fatal("websocket backend handler did not exit cleanly")
	}
	select {
	case bErr := <-wsBackendErr:
		t.Fatalf("websocket backend upgrade error: %v", bErr)
	default:
	}

	// 2) /.well-known/t3/environment must bypass the gate.
	interactive := t3NewHTTPClient(t, true)
	envRes := t3HTTPGetWithTimeout(interactive, "http://"+t3Addr+"/.well-known/t3/environment", 3*time.Second)
	if envRes.err != nil || envRes.status != http.StatusOK || string(envRes.body) != `{"environment":"test"}` {
		t.Fatalf("/.well-known/t3/environment = status %d body %q err %v", envRes.status, envRes.body, envRes.err)
	}

	// 3) /api/auth/session must bypass the gate.
	authRes := t3HTTPGetWithTimeout(interactive, "http://"+t3Addr+"/api/auth/session", 3*time.Second)
	if authRes.err != nil || authRes.status != http.StatusOK || string(authRes.body) != `{"session":"ok"}` {
		t.Fatalf("/api/auth/session = status %d body %q err %v", authRes.status, authRes.body, authRes.err)
	}

	// 4) POST upload must bypass the gate and preserve the full body.
	uploadCtx, uploadCancel := context.WithTimeout(context.Background(), 3*time.Second)
	uploadReq, err := http.NewRequestWithContext(uploadCtx, http.MethodPost, "http://"+t3Addr+"/api/attachments/upload/1", bytes.NewReader(uploadBody))
	if err != nil {
		uploadCancel()
		t.Fatalf("new upload request: %v", err)
	}
	uploadReq.Header.Set("Content-Type", "application/octet-stream")
	uploadReq.ContentLength = int64(len(uploadBody))
	uploadResp, err := interactive.Do(uploadReq)
	if err != nil {
		uploadCancel()
		t.Fatalf("upload request: %v", err)
	}
	uploadRespBody, readErr := io.ReadAll(uploadResp.Body)
	closeErrUpload := uploadResp.Body.Close()
	uploadCancel()
	if readErr != nil || closeErrUpload != nil {
		t.Fatalf("read upload response: read=%v close=%v", readErr, closeErrUpload)
	}
	if uploadResp.StatusCode != http.StatusOK || string(uploadRespBody) != uploadWant {
		t.Fatalf("upload response = status %d body %q, want 200 %q", uploadResp.StatusCode, uploadRespBody, uploadWant)
	}

	// 5) SSE must stream event #1 before event #2 is produced (no buffering).
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer sseCancel()
	sseReq, err := http.NewRequestWithContext(sseCtx, http.MethodGet, "http://"+t3Addr+"/api/events", nil)
	if err != nil {
		t.Fatalf("new SSE request: %v", err)
	}
	sseResp, err := interactive.Do(sseReq)
	if err != nil {
		sseCancel()
		t.Fatalf("SSE request: %v", err)
	}
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		_ = sseResp.Body.Close()
		sseCancel()
		t.Fatalf("SSE response status=%d Content-Type=%q", sseResp.StatusCode, sseResp.Header.Get("Content-Type"))
	}
	sseReader := bufio.NewReader(sseResp.Body)
	event1 := t3ReadSSEEvent(t, sseReader, 3*time.Second, "SSE event #1")
	if !strings.Contains(event1, "data: event-1") {
		_ = sseResp.Body.Close()
		sseCancel()
		t.Fatalf("SSE event #1 = %q, want data: event-1", event1)
	}
	if sseEvent2Sent.Load() {
		t.Fatal("server sent SSE event #2 before client received event #1")
	}
	sseRelease.Close()
	event2 := t3ReadSSEEvent(t, sseReader, 3*time.Second, "SSE event #2")
	if !strings.Contains(event2, "data: event-2") {
		_ = sseResp.Body.Close()
		sseCancel()
		t.Fatalf("SSE event #2 = %q, want data: event-2", event2)
	}
	_ = sseResp.Body.Close()
	sseCancel()

	// Everything interactive must have completed while slow.jpg is still held.
	if got := env.engine.bulkGate.InFlight(); got != 1 {
		t.Fatalf("bulk InFlight while slow.jpg still held = %d, want 1", got)
	}
	if got := env.engine.bulkGate.Queued(); got != 4 {
		t.Fatalf("bulk Queued while slow.jpg still held = %d, want 4", got)
	}

	releaseBulk.Close()
	slowRes := t3WaitHTTPResult(t, slowCh, 10*time.Second, "slow.jpg completion")
	if slowRes.status != http.StatusOK || !bytes.Equal(slowRes.body, slowBody) {
		t.Fatalf("slow.jpg = status %d body len %d, want 200 body len %d", slowRes.status, len(slowRes.body), len(slowBody))
	}
	if got := slowRes.header.Get("Content-Type"); got != "image/jpeg" {
		t.Fatalf("slow.jpg Content-Type = %q, want image/jpeg", got)
	}
	for i := 0; i < 4; i++ {
		res := t3WaitHTTPResult(t, queuedCh[i], 10*time.Second, fmt.Sprintf("queued-%d.jpg completion", i))
		wantBody := fmt.Sprintf("queued-body:/api/assets/queued-%d.jpg", i)
		if res.status != http.StatusOK || string(res.body) != wantBody {
			t.Fatalf("queued-%d.jpg = status %d body %q, want 200 %q", i, res.status, res.body, wantBody)
		}
	}
	waitForCondition(t, 3*time.Second, "bulk gate drained after slow.jpg release", func() bool {
		return env.engine.bulkGate.InFlight() == 0 && env.engine.bulkGate.Queued() == 0
	})
}

// ---------------------------------------------------------------------------
// 4. HTTP/1.1 keep-alive reuse and no lockout
// ---------------------------------------------------------------------------

func TestT3HTTPKeepAliveReuseAndNoLockout(t *testing.T) {
	t.Run("no_lockout_while_idle_keepalive_open", func(t *testing.T) {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/assets/first.jpg":
				w.Header().Set("Content-Type", "image/jpeg")
				_, _ = w.Write([]byte("first-body"))
			case "/api/assets/second.jpg":
				w.Header().Set("Content-Type", "image/jpeg")
				_, _ = w.Write([]byte("second-body"))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(backend.Close)

		env := newTestEnv(t, func(env *testEnv) {
			t3PointForward(t, env, "t3", backend)
		})
		startConnected(t, env)
		t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)

		client1 := t3NewHTTPClient(t, true)
		res1 := t3HTTPGetWithTimeout(client1, "http://"+t3Addr+"/api/assets/first.jpg", 4*time.Second)
		if res1.err != nil || res1.status != http.StatusOK || string(res1.body) != "first-body" {
			t.Fatalf("client1 first.jpg = status %d body %q err %v", res1.status, res1.body, res1.err)
		}

		// Client 1 keeps its TCP connection idle in its keep-alive pool. Client 2
		// must not be locked out waiting for that idle socket to close.
		client2 := t3NewHTTPClient(t, true)
		res2 := t3HTTPGetWithTimeout(client2, "http://"+t3Addr+"/api/assets/second.jpg", 4*time.Second)
		if res2.err != nil || res2.status != http.StatusOK || string(res2.body) != "second-body" {
			t.Fatalf("client2 second.jpg = status %d body %q err %v", res2.status, res2.body, res2.err)
		}

		// Client 1 must also still be able to reuse its own idle connection.
		res3 := t3HTTPGetWithTimeout(client1, "http://"+t3Addr+"/api/assets/second.jpg", 4*time.Second)
		if res3.err != nil || res3.status != http.StatusOK || string(res3.body) != "second-body" {
			t.Fatalf("client1 reused second.jpg = status %d body %q err %v", res3.status, res3.body, res3.err)
		}
		if !res3.reused {
			t.Fatal("client1 did not reuse its idle keep-alive connection for second.jpg")
		}
	})

	t.Run("interactive_to_bulk_promotion_on_same_keepalive_socket", func(t *testing.T) {
		holdRelease := newT3Release()
		holdStarted := make(chan struct{})
		var holdOnce sync.Once

		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/assets/hold.jpg":
				holdOnce.Do(func() { close(holdStarted) })
				<-holdRelease.Chan()
				w.Header().Set("Content-Type", "image/jpeg")
				_, _ = w.Write([]byte("hold-body"))
			case "/api/assets/promoted.jpg":
				w.Header().Set("Content-Type", "image/jpeg")
				_, _ = w.Write([]byte("promoted-body"))
			case "/.well-known/t3/environment":
				_, _ = w.Write([]byte("env-body"))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(backend.Close)
		t.Cleanup(holdRelease.Close)

		env := newTestEnv(t, func(env *testEnv) {
			t3PointForward(t, env, "t3", backend)
		})
		startConnected(t, env)
		t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)

		holdClient := t3NewHTTPClient(t, true)
		holdCh := make(chan t3HTTPResult, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			holdCh <- t3DoGet(ctx, holdClient, "http://"+t3Addr+"/api/assets/hold.jpg", nil)
		}()
		select {
		case <-holdStarted:
		case <-time.After(3 * time.Second):
			t.Fatal("hold.jpg never reached backend")
		}
		waitForCondition(t, 3*time.Second, "hold.jpg holding bulk slot", func() bool {
			return env.engine.bulkGate.InFlight() == 1
		})

		client := t3NewSingleConnHTTPClient(t, true)
		envRes := t3HTTPGetWithTimeout(client, "http://"+t3Addr+"/.well-known/t3/environment", 3*time.Second)
		if envRes.err != nil || envRes.status != http.StatusOK || string(envRes.body) != "env-body" {
			t.Fatalf("interactive environment = status %d body %q err %v", envRes.status, envRes.body, envRes.err)
		}
		if envRes.reused {
			t.Fatal("first request unexpectedly reported a reused connection")
		}

		promotedCh := make(chan t3HTTPResult, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			promotedCh <- t3DoGet(ctx, client, "http://"+t3Addr+"/api/assets/promoted.jpg", nil)
		}()

		waitDeadline := time.Now().Add(3 * time.Second)
		for env.engine.bulkGate.Queued() != 1 {
			select {
			case res := <-promotedCh:
				t.Fatalf("promoted.jpg on reused keep-alive socket bypassed bulk gate: status=%d body=%q err=%v", res.status, res.body, res.err)
			default:
			}
			if time.Now().After(waitDeadline) {
				t.Fatal("promoted.jpg did not queue behind active bulk asset")
			}
			time.Sleep(5 * time.Millisecond)
		}
		select {
		case res := <-promotedCh:
			t.Fatalf("promoted.jpg completed while bulk gate still held: status=%d body=%q err=%v", res.status, res.body, res.err)
		default:
		}

		holdRelease.Close()
		holdRes := t3WaitHTTPResult(t, holdCh, 5*time.Second, "hold.jpg completion")
		if holdRes.status != http.StatusOK || string(holdRes.body) != "hold-body" {
			t.Fatalf("hold.jpg = status %d body %q", holdRes.status, holdRes.body)
		}
		promotedRes := t3WaitHTTPResult(t, promotedCh, 5*time.Second, "promoted.jpg completion")
		if promotedRes.status != http.StatusOK || string(promotedRes.body) != "promoted-body" {
			t.Fatalf("promoted.jpg = status %d body %q", promotedRes.status, promotedRes.body)
		}
		if !promotedRes.reused {
			t.Fatal("promoted.jpg did not reuse the interactive keep-alive socket")
		}
	})

	t.Run("sequential_keepalive_mix", func(t *testing.T) {
		bodies := map[string]string{
			"/.well-known/t3/environment": "env-seq",
			"/api/assets/a.jpg":           "asset-a",
			"/api/assets/b.jpg":           "asset-b",
			"/api/auth/session":           "session-seq",
		}
		order := []string{
			"/.well-known/t3/environment",
			"/api/assets/a.jpg",
			"/api/assets/b.jpg",
			"/api/auth/session",
		}
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, ok := bodies[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(backend.Close)

		env := newTestEnv(t, func(env *testEnv) {
			t3PointForward(t, env, "t3", backend)
		})
		startConnected(t, env)
		t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)

		client := t3NewSingleConnHTTPClient(t, true)
		for i, path := range order {
			res := t3HTTPGetWithTimeout(client, "http://"+t3Addr+path, 3*time.Second)
			if res.err != nil || res.status != http.StatusOK || string(res.body) != bodies[path] {
				t.Fatalf("request %d (%s) = status %d body %q err %v", i, path, res.status, res.body, res.err)
			}
			if i > 0 && !res.reused {
				t.Fatalf("request %d (%s) did not reuse keep-alive connection", i, path)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// 5. Client abort while queued must not dial backend
// ---------------------------------------------------------------------------

func TestT3QueuedBulkClientAbortDoesNotDial(t *testing.T) {
	releaseActive := newT3Release()
	activeStarted := make(chan struct{})
	var activeOnce sync.Once
	var pathsMu sync.Mutex
	seenPaths := make(map[string]int)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathsMu.Lock()
		seenPaths[r.URL.Path]++
		pathsMu.Unlock()
		if r.URL.Path == "/api/assets/active.jpg" {
			activeOnce.Do(func() { close(activeStarted) })
			<-releaseActive.Chan()
			body := []byte("active-done")
			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = w.Write(body)
			return
		}
		body := []byte("queued-done:" + r.URL.Path)
		w.Header().Set("Content-Type", "image/jpeg")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	t.Cleanup(backend.Close)
	t.Cleanup(releaseActive.Close)

	env := newTestEnv(t, func(env *testEnv) {
		t3PointForward(t, env, "t3", backend)
	})
	startConnected(t, env)
	t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)

	activeConn := t3DialTCP(t, t3Addr)
	t3WriteRawGet(t, activeConn, t3Addr, "/api/assets/active.jpg")
	select {
	case <-activeStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("active.jpg never reached backend")
	}
	waitForCondition(t, 3*time.Second, "active bulk request holding gate slot", func() bool {
		return env.engine.bulkGate.InFlight() == 1
	})

	queued := make([]net.Conn, 3)
	for i := range queued {
		queued[i] = t3DialTCP(t, t3Addr)
		t3WriteRawGet(t, queued[i], t3Addr, fmt.Sprintf("/api/assets/queued-%d.jpg", i+1))
	}
	waitForCondition(t, 3*time.Second, "three queued bulk requests", func() bool {
		return env.engine.bulkGate.Queued() == 3
	})

	if err := queued[0].Close(); err != nil {
		t.Fatalf("close queued-1 client: %v", err)
	}
	if err := queued[1].Close(); err != nil {
		t.Fatalf("close queued-2 client: %v", err)
	}
	waitForCondition(t, 3*time.Second, "aborted queued clients removed from queue", func() bool {
		return env.engine.bulkGate.Queued() == 1
	})

	releaseActive.Close()
	status, _, body := t3ReadRawResponse(t, activeConn, http.MethodGet)
	if status != http.StatusOK || string(body) != "active-done" {
		t.Fatalf("active.jpg = status %d body %q, want 200 active-done", status, body)
	}
	status, _, body = t3ReadRawResponse(t, queued[2], http.MethodGet)
	if status != http.StatusOK || string(body) != "queued-done:/api/assets/queued-3.jpg" {
		t.Fatalf("queued-3.jpg = status %d body %q", status, body)
	}
	waitForCondition(t, 3*time.Second, "bulk gate drained", func() bool {
		return env.engine.bulkGate.InFlight() == 0 && env.engine.bulkGate.Queued() == 0
	})

	pathsMu.Lock()
	defer pathsMu.Unlock()
	for _, path := range []string{"/api/assets/queued-1.jpg", "/api/assets/queued-2.jpg"} {
		if got := seenPaths[path]; got != 0 {
			t.Fatalf("aborted queued request %s reached backend %d time(s)", path, got)
		}
	}
	if got := seenPaths["/api/assets/active.jpg"]; got != 1 {
		t.Fatalf("backend saw active.jpg %d time(s), want 1", got)
	}
	if got := seenPaths["/api/assets/queued-3.jpg"]; got != 1 {
		t.Fatalf("backend saw queued-3.jpg %d time(s), want 1", got)
	}
}

// ---------------------------------------------------------------------------
// 6. HTTP media and cache semantics passthrough
// ---------------------------------------------------------------------------

func TestT3HTTPMediaAndCacheSemantics(t *testing.T) {
	mediaData := make([]byte, 100)
	for i := range mediaData {
		mediaData[i] = byte('0' + i%10)
	}
	headBody := bytes.Repeat([]byte("H"), 20)

	svg := []byte("<svg xmlns=\"http://www.w3.org/2000/svg\">" + strings.Repeat("compress-me", 100) + "</svg>")
	var gzipBuf bytes.Buffer
	zw := gzip.NewWriter(&gzipBuf)
	if _, err := zw.Write(svg); err != nil {
		t.Fatalf("gzip svg: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}
	gzipBytes := append([]byte(nil), gzipBuf.Bytes()...)

	heldRelease := newT3Release()
	heldStarted := make(chan struct{})
	var heldOnce sync.Once

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/assets/video.mp4":
			if r.Header.Get("Range") != "bytes=10-29" {
				http.Error(w, "missing/wrong Range header", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "video/mp4")
			w.Header().Set("Content-Range", "bytes 10-29/100")
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("ETag", `"video-v1"`)
			w.Header().Set("Content-Length", "20")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(mediaData[10:30])
		case "/api/assets/cached.png":
			w.Header().Set("ETag", `"cached-etag"`)
			if r.Header.Get("If-None-Match") == `"cached-etag"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", "image/png")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("cached-body"))
		case "/api/assets/img.jpg":
			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("Content-Length", strconv.Itoa(len(headBody)))
			w.Header().Set("ETag", `"head-etag"`)
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(headBody)
			}
		case "/api/assets/text.svg":
			w.Header().Set("Content-Type", "image/svg+xml")
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("ETag", `"svg-v1"`)
			w.Header().Set("Content-Length", strconv.Itoa(len(gzipBytes)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzipBytes)
		case "/api/assets/held.jpg":
			heldOnce.Do(func() { close(heldStarted) })
			<-heldRelease.Chan()
			body := []byte("held-body")
			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(backend.Close)
	t.Cleanup(heldRelease.Close)

	env := newTestEnv(t, func(env *testEnv) {
		t3PointForward(t, env, "t3", backend)
	})
	startConnected(t, env)
	t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)
	client := t3NewHTTPClient(t, true)

	// Range / 206 Partial Content.
	rangeCtx, rangeCancel := context.WithTimeout(context.Background(), 3*time.Second)
	rangeRes := t3DoGet(rangeCtx, client, "http://"+t3Addr+"/api/assets/video.mp4", map[string]string{"Range": "bytes=10-29"})
	rangeCancel()
	if rangeRes.err != nil {
		t.Fatalf("range request: %v", rangeRes.err)
	}
	if rangeRes.status != http.StatusPartialContent {
		t.Fatalf("range status = %d, want 206", rangeRes.status)
	}
	if got := rangeRes.header.Get("Content-Range"); got != "bytes 10-29/100" {
		t.Fatalf("Content-Range = %q, want bytes 10-29/100", got)
	}
	if len(rangeRes.body) != 20 || !bytes.Equal(rangeRes.body, mediaData[10:30]) {
		t.Fatalf("range body = %d bytes (%x), want 20 bytes", len(rangeRes.body), rangeRes.body)
	}

	// Conditional 304 Not Modified must not hang waiting for a body.
	notModCtx, notModCancel := context.WithTimeout(context.Background(), 3*time.Second)
	notModRes := t3DoGet(notModCtx, client, "http://"+t3Addr+"/api/assets/cached.png", map[string]string{"If-None-Match": `"cached-etag"`})
	notModCancel()
	if notModRes.err != nil {
		t.Fatalf("304 request: %v", notModRes.err)
	}
	if notModRes.status != http.StatusNotModified {
		t.Fatalf("conditional status = %d, want 304", notModRes.status)
	}
	if len(notModRes.body) != 0 {
		t.Fatalf("304 body = %q, want empty", notModRes.body)
	}
	if got := notModRes.header.Get("ETag"); got != `"cached-etag"` {
		t.Fatalf("304 ETag = %q, want \"cached-etag\"", got)
	}

	// Content-Encoding: gzip must pass through byte-for-byte untouched.
	gzipCtx, gzipCancel := context.WithTimeout(context.Background(), 3*time.Second)
	gzipRes := t3DoGet(gzipCtx, client, "http://"+t3Addr+"/api/assets/text.svg", map[string]string{"Accept-Encoding": "gzip"})
	gzipCancel()
	if gzipRes.err != nil {
		t.Fatalf("gzip SVG request: %v", gzipRes.err)
	}
	if gzipRes.status != http.StatusOK {
		t.Fatalf("gzip SVG status = %d, want 200", gzipRes.status)
	}
	if got := gzipRes.header.Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("gzip SVG Content-Encoding = %q, want gzip", got)
	}
	if !bytes.Equal(gzipRes.body, gzipBytes) {
		t.Fatalf("gzip SVG body was altered (got %d bytes, want %d raw gzip bytes)", len(gzipRes.body), len(gzipBytes))
	}
	zr, err := gzip.NewReader(bytes.NewReader(gzipRes.body))
	if err != nil {
		t.Fatalf("gzip body is not valid gzip: %v", err)
	}
	decoded, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		t.Fatalf("decode gzip body: %v", err)
	}
	if !bytes.Equal(decoded, svg) {
		t.Fatalf("decoded SVG mismatch: got %q", decoded)
	}

	// HEAD must bypass the bulk gate and return Content-Length with an empty body.
	heldClient := t3NewHTTPClient(t, true)
	heldCh := make(chan t3HTTPResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		heldCh <- t3DoGet(ctx, heldClient, "http://"+t3Addr+"/api/assets/held.jpg", nil)
	}()
	select {
	case <-heldStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("held.jpg never reached backend")
	}
	waitForCondition(t, 3*time.Second, "held.jpg occupying bulk gate", func() bool {
		return env.engine.bulkGate.InFlight() == 1
	})

	headCtx, headCancel := context.WithTimeout(context.Background(), 3*time.Second)
	headReq, err := http.NewRequestWithContext(headCtx, http.MethodHead, "http://"+t3Addr+"/api/assets/img.jpg", nil)
	if err != nil {
		headCancel()
		t.Fatalf("new HEAD request: %v", err)
	}
	headResp, err := client.Do(headReq)
	if err != nil {
		headCancel()
		t.Fatalf("HEAD request while bulk gate occupied: %v", err)
	}
	headRespBody, headReadErr := io.ReadAll(headResp.Body)
	headCloseErr := headResp.Body.Close()
	headCancel()
	if headReadErr != nil || headCloseErr != nil {
		t.Fatalf("read HEAD response: read=%v close=%v", headReadErr, headCloseErr)
	}
	if headResp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD status = %d, want 200", headResp.StatusCode)
	}
	if headResp.ContentLength != int64(len(headBody)) {
		t.Fatalf("HEAD Content-Length = %d, want %d", headResp.ContentLength, len(headBody))
	}
	if got := headResp.Header.Get("ETag"); got != `"head-etag"` {
		t.Fatalf("HEAD ETag = %q, want \"head-etag\"", got)
	}
	if len(headRespBody) != 0 {
		t.Fatalf("HEAD body = %q, want empty", headRespBody)
	}
	if env.engine.bulkGate.InFlight() != 1 || env.engine.bulkGate.Queued() != 0 {
		t.Fatalf("HEAD changed bulk gate state: inFlight=%d queued=%d", env.engine.bulkGate.InFlight(), env.engine.bulkGate.Queued())
	}

	heldRelease.Close()
	heldRes := t3WaitHTTPResult(t, heldCh, 5*time.Second, "held.jpg completion")
	if heldRes.status != http.StatusOK || string(heldRes.body) != "held-body" {
		t.Fatalf("held.jpg = status %d body %q", heldRes.status, heldRes.body)
	}
}

// ---------------------------------------------------------------------------
// 7. Non-HTTP binary TCP on t3 and non-t3 forward passthrough
// ---------------------------------------------------------------------------

func TestT3NonHTTPAndOpenCodePassthrough(t *testing.T) {
	t.Run("non_http_binary_tcp_on_t3", func(t *testing.T) {
		env := newTestEnv(t, nil)
		startConnected(t, env)
		t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)

		cases := []struct {
			name    string
			payload []byte
		}{
			{"single_byte", []byte("x")},
			{"binary_bytes", []byte{0x00, 0x01, 0xff, 0xfe}},
			{"partial_http_method", []byte("GET")},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := echoThrough(t, t3Addr, tc.payload)
				if !bytes.Equal(got, tc.payload) {
					t.Fatalf("echo = %x, want %x", got, tc.payload)
				}
			})
		}
	})

	t.Run("opencode_raw_passthrough_concurrent_assets", func(t *testing.T) {
		release := newT3Release()
		var inFlight, maxInFlight atomic.Int32
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cur := inFlight.Add(1)
			defer inFlight.Add(-1)
			for {
				old := maxInFlight.Load()
				if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
					break
				}
			}
			<-release.Chan()
			body := []byte("oc-body:" + r.URL.Path)
			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = w.Write(body)
		}))
		t.Cleanup(backend.Close)
		t.Cleanup(release.Close)

		env := newTestEnv(t, func(env *testEnv) {
			t3PointForward(t, env, "opencode", backend)
		})
		startConnected(t, env)
		if env.engine.bulkGate == nil {
			t.Fatal("expected t3 bulk gate enabled by default")
		}
		ocAddr := localAddr(env.engine.GetStatus().Channels["opencode"].Port)

		client := t3NewHTTPClient(t, true)
		const clients = 4
		results := make([]t3HTTPResult, clients)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < clients; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				path := fmt.Sprintf("/api/assets/oc-%d.jpg", i)
				results[i] = t3DoGet(ctx, client, "http://"+ocAddr+path, nil)
			}(i)
		}
		close(start)
		waitForCondition(t, 3*time.Second, "opencode concurrent asset handlers > 1", func() bool {
			return maxInFlight.Load() > 1
		})
		release.Close()
		wg.Wait()

		for i := 0; i < clients; i++ {
			res := results[i]
			path := fmt.Sprintf("/api/assets/oc-%d.jpg", i)
			if res.err != nil {
				t.Fatalf("opencode oc-%d request failed: %v", i, res.err)
			}
			if res.status != http.StatusOK {
				t.Fatalf("opencode oc-%d status = %d, want 200", i, res.status)
			}
			if string(res.body) != "oc-body:"+path {
				t.Fatalf("opencode oc-%d body = %q, want %q", i, res.body, "oc-body:"+path)
			}
		}
		if got := maxInFlight.Load(); got <= 1 {
			t.Fatalf("opencode max concurrent asset handlers = %d, want > 1", got)
		}
	})
}

// ---------------------------------------------------------------------------
// 8. Clean teardown on SleepNow() and Stop() with queued bulk requests
// ---------------------------------------------------------------------------

type t3TeardownFixture struct {
	env      *testEnv
	t3Addr   string
	active   net.Conn
	queued   []net.Conn
	release  *t3Release
	baseline int
}

func t3NewQueuedBulkFixture(t *testing.T) *t3TeardownFixture {
	t.Helper()
	release := newT3Release()
	activeStarted := make(chan struct{})
	var activeOnce sync.Once

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/assets/active.jpg" {
			activeOnce.Do(func() { close(activeStarted) })
			<-release.Chan()
			body := []byte("active-done")
			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = w.Write(body)
			return
		}
		body := []byte("ok:" + r.URL.Path)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	t.Cleanup(backend.Close)
	t.Cleanup(release.Close)

	env := newTestEnv(t, func(env *testEnv) {
		t3PointForward(t, env, "t3", backend)
	})
	baseline := runtime.NumGoroutine()
	startConnected(t, env)
	t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)

	active := t3DialTCP(t, t3Addr)
	t3WriteRawGet(t, active, t3Addr, "/api/assets/active.jpg")
	select {
	case <-activeStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("active.jpg never reached backend")
	}
	waitForCondition(t, 3*time.Second, "active bulk request holding gate slot", func() bool {
		return env.engine.bulkGate.InFlight() == 1
	})

	queued := make([]net.Conn, 3)
	for i := range queued {
		queued[i] = t3DialTCP(t, t3Addr)
		t3WriteRawGet(t, queued[i], t3Addr, fmt.Sprintf("/api/assets/queued-%d.jpg", i+1))
	}
	waitForCondition(t, 3*time.Second, "three queued bulk requests", func() bool {
		return env.engine.bulkGate.Queued() == 3
	})

	return &t3TeardownFixture{
		env:      env,
		t3Addr:   t3Addr,
		active:   active,
		queued:   queued,
		release:  release,
		baseline: baseline,
	}
}

func TestT3BulkQueueTeardownOnSleepAndStop(t *testing.T) {
	t.Run("sleep_now_unblocks_queued_and_reactivates", func(t *testing.T) {
		fx := t3NewQueuedBulkFixture(t)
		t3CallWithTimeout(t, 3*time.Second, "SleepNow", fx.env.engine.SleepNow)
		waitForState(t, fx.env.engine, StateStandby, 2*time.Second)

		for i, conn := range fx.queued {
			t3AssertConnClosedPromptly(t, conn, fmt.Sprintf("queued-%d after SleepNow", i+1))
		}
		t3AssertConnClosedPromptly(t, fx.active, "active after SleepNow")

		fx.release.Close()
		waitForCondition(t, 3*time.Second, "bulk gate drained after SleepNow", func() bool {
			return fx.env.engine.bulkGate.InFlight() == 0 && fx.env.engine.bulkGate.Queued() == 0
		})

		dialBefore, _, _, _ := fx.env.counts()
		client := t3NewHTTPClient(t, true)
		res := t3HTTPGetWithTimeout(client, "http://"+fx.t3Addr+"/api/assets/after-sleep.jpg", 5*time.Second)
		if res.err != nil {
			t.Fatalf("post-SleepNow socket activation request: %v", res.err)
		}
		if res.status != http.StatusOK || string(res.body) != "ok:/api/assets/after-sleep.jpg" {
			t.Fatalf("post-SleepNow request = status %d body %q", res.status, res.body)
		}
		waitForState(t, fx.env.engine, StateConnected, 2*time.Second)
		dialAfter, _, _, _ := fx.env.counts()
		if dialAfter <= dialBefore {
			t.Fatalf("SSH dial count after SleepNow = %d, want > %d (socket activation)", dialAfter, dialBefore)
		}
	})

	t.Run("stop_unblocks_queued_without_deadlock", func(t *testing.T) {
		fx := t3NewQueuedBulkFixture(t)
		t3CallWithTimeout(t, 5*time.Second, "Stop", fx.env.engine.Stop)

		st := fx.env.engine.GetStatus()
		if st.State != StateStopped {
			t.Fatalf("state after Stop = %q, want %q", st.State, StateStopped)
		}
		if st.ActiveConnections != 0 {
			t.Fatalf("active_connections after Stop = %d, want 0", st.ActiveConnections)
		}

		for i, conn := range fx.queued {
			t3AssertConnClosedPromptly(t, conn, fmt.Sprintf("queued-%d after Stop", i+1))
		}
		t3AssertConnClosedPromptly(t, fx.active, "active after Stop")

		fx.release.Close()
		waitForCondition(t, 3*time.Second, "bulk gate drained after Stop", func() bool {
			return fx.env.engine.bulkGate.InFlight() == 0 && fx.env.engine.bulkGate.Queued() == 0
		})
		waitGoroutinesAtMost(t, fx.baseline, 4*time.Second)
	})
}

// ---------------------------------------------------------------------------
// 9. Stale SSH retry survives connCtx cancellation
// ---------------------------------------------------------------------------

func t3WrapSSHTransport(env *testEnv, wrap func(net.Conn) net.Conn) {
	env.t.Helper()
	base := env.opts.DialSSHTransport
	if base == nil {
		env.t.Fatal("test env DialSSHTransport is nil")
	}
	env.opts.DialSSHTransport = func(ctx context.Context, sess *r2crypt.SessionEntry, proxyToken string) (sshclient.Transport, error) {
		tr, err := base(ctx, sess, proxyToken)
		if err != nil {
			return nil, err
		}
		return sshclient.TransportFunc{
			Name: tr.Label(),
			Fn: func(dialCtx context.Context) (net.Conn, error) {
				conn, err := tr.Dial(dialCtx)
				if err != nil {
					return nil, err
				}
				return wrap(conn), nil
			},
		}, nil
	}
}

// t3StaleConnSet lets a test mark already-open SSH transports stale so their
// writes fail immediately while their read side keeps the SSH waiter from
// observing EOF first. This deterministically drives the stale-client retry
// path in dialForwardRemote instead of racing connWatcher.
type t3StaleConnSet struct {
	mu    sync.Mutex
	conns []*t3StaleableConn
}

func (s *t3StaleConnSet) wrap(conn net.Conn) net.Conn {
	w := &t3StaleableConn{Conn: conn, closed: make(chan struct{})}
	s.mu.Lock()
	s.conns = append(s.conns, w)
	s.mu.Unlock()
	return w
}

func (s *t3StaleConnSet) markStale() {
	s.mu.Lock()
	for _, c := range s.conns {
		c.stale.Store(true)
	}
	s.mu.Unlock()
}

type t3StaleableConn struct {
	net.Conn
	stale     atomic.Bool
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *t3StaleableConn) Read(p []byte) (int, error) {
	for {
		n, err := c.Conn.Read(p)
		if n > 0 {
			if c.stale.Load() {
				return n, nil
			}
			return n, err
		}
		if err != nil {
			if c.stale.Load() {
				<-c.closed
				return 0, net.ErrClosed
			}
			return 0, err
		}
	}
}

func (c *t3StaleableConn) Write(p []byte) (int, error) {
	if c.stale.Load() {
		return 0, fmt.Errorf("t3_http_test: simulated write failure on stale SSH transport")
	}
	return c.Conn.Write(p)
}

func (c *t3StaleableConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func TestT3HTTPStaleSSHRetrySucceeds(t *testing.T) {
	cases := []struct {
		name  string
		grace int
	}{
		{"grace_0_socket_activation", 0},
		{"grace_30_reconnect_hold", 30},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const wantBody = `{"environment":"stale-retry-ok"}`
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/.well-known/t3/environment" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", strconv.Itoa(len(wantBody)))
				_, _ = w.Write([]byte(wantBody))
			}))
			t.Cleanup(backend.Close)

			staleSet := &t3StaleConnSet{}
			env := newTestEnv(t, func(env *testEnv) {
				grace := tc.grace
				env.cfg.ReconnectGraceSeconds = &grace
				t3PointForward(t, env, "t3", backend)
				t3WrapSSHTransport(env, staleSet.wrap)
			})
			startConnected(t, env)
			t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)
			dialBefore, _, _, _ := env.counts()

			staleSet.markStale()
			env.sshSrv.DropConnections()

			client := t3NewHTTPClient(t, true)
			res := t3HTTPGetWithTimeout(client, "http://"+t3Addr+"/.well-known/t3/environment", 8*time.Second)
			if res.err != nil {
				t.Fatalf("stale-SSH retry GET failed: %v", res.err)
			}
			if res.status != http.StatusOK || string(res.body) != wantBody {
				t.Fatalf("stale-SSH retry GET = status %d body %q, want 200 %q", res.status, res.body, wantBody)
			}
			if got := res.header.Get("Content-Type"); got != "application/json" {
				t.Fatalf("stale-SSH retry Content-Type = %q, want application/json", got)
			}
			waitForState(t, env.engine, StateConnected, 5*time.Second)
			dialAfter, _, _, _ := env.counts()
			if dialAfter <= dialBefore {
				t.Fatalf("SSH dial count after stale retry = %d, want > %d", dialAfter, dialBefore)
			}
			waitForCondition(t, 3*time.Second, "bulk gate clean after stale retry", func() bool {
				return env.engine.bulkGate.InFlight() == 0 && env.engine.bulkGate.Queued() == 0
			})
		})
	}
}

// ---------------------------------------------------------------------------
// 10. Slow shared SSH link: interactive latency during bulk asset burst
// ---------------------------------------------------------------------------

// t3RateLimitedConn paces reads (server->client bytes on the SSH transport) at
// a fixed rate so bulk asset downloads share a realistically constrained link.
type t3RateLimitedConn struct {
	net.Conn
	bytesPerSec int64
	mu          sync.Mutex
	next        time.Time
}

func (c *t3RateLimitedConn) Read(p []byte) (int, error) {
	const maxReadChunk = 16 * 1024
	if len(p) > maxReadChunk {
		p = p[:maxReadChunk]
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		wait := time.Duration(float64(n) / float64(c.bytesPerSec) * float64(time.Second))
		c.mu.Lock()
		now := time.Now()
		if c.next.Before(now) {
			c.next = now
		}
		c.next = c.next.Add(wait)
		delay := time.Until(c.next)
		c.mu.Unlock()
		if delay > 0 {
			time.Sleep(delay)
		}
	}
	return n, err
}

func TestT3SlowLinkInteractiveLatencyDuringAssetBurst(t *testing.T) {
	const (
		numAssets        = 5
		assetSize        = 96 * 1024
		linkRateBps      = 256 * 1024
		envPath          = "/.well-known/t3/environment"
		envBody          = `{"environment":"slow-link"}`
		interactiveBound = 2 * time.Second
	)

	assetBodies := make([][]byte, numAssets)
	for i := range assetBodies {
		body := make([]byte, assetSize)
		for j := range body {
			body[j] = byte((i*53 + j%251) % 251)
		}
		assetBodies[i] = body
	}

	firstAssetStarted := make(chan struct{})
	var firstAssetOnce sync.Once
	var inFlight, maxInFlight atomic.Int32

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/assets/photo-"):
			idxStr := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/assets/photo-"), ".jpg")
			idx, err := strconv.Atoi(idxStr)
			if err != nil || idx < 0 || idx >= numAssets {
				http.NotFound(w, r)
				return
			}
			cur := inFlight.Add(1)
			defer inFlight.Add(-1)
			for {
				old := maxInFlight.Load()
				if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
					break
				}
			}
			firstAssetOnce.Do(func() { close(firstAssetStarted) })
			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("Content-Length", strconv.Itoa(len(assetBodies[idx])))
			_, _ = w.Write(assetBodies[idx])
		case r.URL.Path == envPath:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", strconv.Itoa(len(envBody)))
			_, _ = w.Write([]byte(envBody))
		case r.URL.Path == "/ws":
			upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer ws.Close()
			for {
				mt, msg, err := ws.ReadMessage()
				if err != nil {
					return
				}
				if err := ws.WriteMessage(mt, msg); err != nil {
					return
				}
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(backend.Close)

	env := newTestEnv(t, func(env *testEnv) {
		t3PointForward(t, env, "t3", backend)
		t3WrapSSHTransport(env, func(conn net.Conn) net.Conn {
			return &t3RateLimitedConn{Conn: conn, bytesPerSec: linkRateBps}
		})
	})
	startConnected(t, env)
	t3Addr := localAddr(env.engine.GetStatus().Channels["t3"].Port)

	bulkClient := t3NewHTTPClient(t, true)
	bulkResults := make([]t3HTTPResult, numAssets)
	var bulkWG sync.WaitGroup
	startBurst := make(chan struct{})
	burstStart := time.Now()
	for i := 0; i < numAssets; i++ {
		bulkWG.Add(1)
		go func(i int) {
			defer bulkWG.Done()
			<-startBurst
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			url := "http://" + t3Addr + fmt.Sprintf("/api/assets/photo-%d.jpg", i)
			bulkResults[i] = t3DoGet(ctx, bulkClient, url, nil)
		}(i)
	}
	burstDone := make(chan struct{})
	go func() {
		bulkWG.Wait()
		close(burstDone)
	}()
	close(startBurst)

	select {
	case <-firstAssetStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("first bulk asset never reached backend")
	}
	waitForCondition(t, 3*time.Second, "bulk gate holding exactly one asset", func() bool {
		return env.engine.bulkGate.InFlight() == 1
	})

	const envProbes = 3
	const wsProbes = 2
	type probeResult struct {
		name    string
		latency time.Duration
		err     error
	}
	probes := make([]probeResult, envProbes+wsProbes)
	interactiveClient := t3NewHTTPClient(t, true)
	var probeWG sync.WaitGroup
	for i := 0; i < envProbes; i++ {
		probeWG.Add(1)
		go func(i int) {
			defer probeWG.Done()
			start := time.Now()
			res := t3HTTPGetWithTimeout(interactiveClient, "http://"+t3Addr+envPath, interactiveBound)
			latency := time.Since(start)
			var probeErr error
			if res.err != nil {
				probeErr = res.err
			} else if res.status != http.StatusOK || string(res.body) != envBody {
				probeErr = fmt.Errorf("status %d body %q", res.status, res.body)
			}
			probes[i] = probeResult{name: fmt.Sprintf("env-%d", i), latency: latency, err: probeErr}
		}(i)
	}
	for i := 0; i < wsProbes; i++ {
		probeWG.Add(1)
		go func(i int) {
			defer probeWG.Done()
			start := time.Now()
			var probeErr error
			dialCtx, cancel := context.WithTimeout(context.Background(), interactiveBound)
			dialer := websocket.Dialer{Proxy: nil, HandshakeTimeout: interactiveBound}
			ws, resp, dialErr := dialer.DialContext(dialCtx, "ws://"+t3Addr+"/ws", nil)
			cancel()
			if dialErr != nil {
				if resp != nil {
					_ = resp.Body.Close()
				}
				probeErr = dialErr
			} else {
				payload := fmt.Sprintf("ws-probe-%d", i)
				_ = ws.SetReadDeadline(time.Now().Add(interactiveBound))
				_ = ws.SetWriteDeadline(time.Now().Add(interactiveBound))
				if err := ws.WriteMessage(websocket.TextMessage, []byte(payload)); err != nil {
					probeErr = err
				} else if mt, msg, err := ws.ReadMessage(); err != nil {
					probeErr = err
				} else if mt != websocket.TextMessage || string(msg) != payload {
					probeErr = fmt.Errorf("echo = (%d, %q)", mt, msg)
				}
				_ = ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye"), time.Now().Add(500*time.Millisecond))
				_ = ws.Close()
			}
			probes[envProbes+i] = probeResult{name: fmt.Sprintf("ws-%d", i), latency: time.Since(start), err: probeErr}
		}(i)
	}
	probeWG.Wait()
	probeWindow := time.Since(burstStart)

	select {
	case <-burstDone:
		t.Fatal("interactive probes did not finish before the full 5-asset burst completed")
	default:
	}

	var (
		totalLatency time.Duration
		minLatency   = time.Duration(1<<63 - 1)
		maxLatency   time.Duration
	)
	for _, p := range probes {
		if p.err != nil {
			t.Fatalf("interactive probe %s failed: %v", p.name, p.err)
		}
		if p.latency >= interactiveBound {
			t.Fatalf("interactive probe %s latency = %v, want < %v", p.name, p.latency, interactiveBound)
		}
		if p.latency < minLatency {
			minLatency = p.latency
		}
		if p.latency > maxLatency {
			maxLatency = p.latency
		}
		totalLatency += p.latency
		t.Logf("interactive probe %s latency=%v", p.name, p.latency)
	}
	avgLatency := totalLatency / time.Duration(len(probes))
	t.Logf("interactive latencies: min=%v max=%v avg=%v over %d probes within %v of burst start",
		minLatency, maxLatency, avgLatency, len(probes), probeWindow)

	select {
	case <-burstDone:
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for 5-asset bulk burst to finish")
	}
	burstDuration := time.Since(burstStart)
	t.Logf("bulk burst: %d assets x %d bytes completed in %v maxBackendConcurrency=%d",
		numAssets, assetSize, burstDuration, maxInFlight.Load())
	if burstDuration < time.Second {
		t.Fatalf("bulk burst completed in %v, too fast for a %d B/s rate-limited link", burstDuration, linkRateBps)
	}

	for i := 0; i < numAssets; i++ {
		res := bulkResults[i]
		if res.err != nil {
			t.Fatalf("photo-%d request failed: %v", i, res.err)
		}
		if res.status != http.StatusOK {
			t.Fatalf("photo-%d status = %d, want 200", i, res.status)
		}
		if !bytes.Equal(res.body, assetBodies[i]) {
			t.Fatalf("photo-%d body mismatch: got %d bytes, want %d exact bytes", i, len(res.body), len(assetBodies[i]))
		}
	}
	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("max backend asset concurrency = %d, want exactly 1", got)
	}
	waitForCondition(t, 3*time.Second, "bulk gate drained after slow-link burst", func() bool {
		return env.engine.bulkGate.InFlight() == 0 && env.engine.bulkGate.Queued() == 0
	})

	t3CallWithTimeout(t, 5*time.Second, "Engine.Stop after slow-link burst", env.engine.Stop)
	if st := env.engine.GetStatus(); st.State != StateStopped || st.ActiveConnections != 0 {
		t.Fatalf("status after Stop = state:%s active:%d, want stopped/0", st.State, st.ActiveConnections)
	}
}
