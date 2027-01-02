package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lgwacker/colab-tunnel/core/internal/bundle"
)

const (
	defaultMaxConcurrentBulkAssets = 1
	maxT3HTTPHeaderBytes           = 64 * 1024
	t3HTTPReadBufSize              = 8 * 1024
)

var (
	t3InitialPeekTimeout = 100 * time.Millisecond
	t3FirstHeaderTimeout = 200 * time.Millisecond

	t3ErrHeaderTooLarge = errors.New("tunnel: t3 HTTP header exceeds limit")
	t3ErrMalformedChunk = errors.New("tunnel: malformed chunked body")
)

// bulkWaiter represents one queued bulk asset request waiting for a slot.
type bulkWaiter struct {
	ready   chan struct{}
	granted bool
}

// bulkAssetGate bounds concurrent bulk asset requests on the t3 forward while
// preserving FIFO order and respecting context cancellation and client aborts.
type bulkAssetGate struct {
	mu       sync.Mutex
	limit    int
	inFlight int
	waiters  []*bulkWaiter
}

func newBulkAssetGate(limit int) *bulkAssetGate {
	if limit <= 0 {
		limit = defaultMaxConcurrentBulkAssets
	}
	return &bulkAssetGate{limit: limit}
}

func (g *bulkAssetGate) Acquire(ctx context.Context, clientConn net.Conn, hasBuffered bool) (bool, []byte) {
	if ctx == nil {
		ctx = context.Background()
	}
	if g == nil {
		if ctx.Err() != nil {
			return false, nil
		}
		return true, nil
	}

	g.mu.Lock()
	if ctx.Err() != nil {
		g.mu.Unlock()
		return false, nil
	}
	if g.inFlight < g.limit && len(g.waiters) == 0 {
		g.inFlight++
		g.mu.Unlock()
		return true, nil
	}
	w := &bulkWaiter{ready: make(chan struct{})}
	g.waiters = append(g.waiters, w)
	g.mu.Unlock()

	var (
		watcherStarted bool
		watcherDone    chan struct{}
		abortedCh      chan struct{}
		earlyByte      []byte
		clientAborted  bool
	)
	if !hasBuffered && clientConn != nil {
		watcherStarted = true
		watcherDone = make(chan struct{})
		abortedCh = make(chan struct{})
		go func() {
			defer close(watcherDone)
			var one [1]byte
			n, err := clientConn.Read(one[:])
			if n == 1 {
				earlyByte = []byte{one[0]}
				return
			}
			if err != nil && !t3IsNetTimeout(err) {
				clientAborted = true
				close(abortedCh)
			}
		}()
	}

	select {
	case <-w.ready:
	case <-ctx.Done():
	case <-abortedCh:
	}

	if watcherStarted {
		_ = clientConn.SetReadDeadline(time.Unix(1, 0))
		<-watcherDone
		_ = clientConn.SetReadDeadline(time.Time{})
	}

	g.mu.Lock()
	if ctx.Err() != nil || clientAborted {
		if w.granted {
			g.releaseLocked()
		} else {
			g.removeWaiterLocked(w)
		}
		g.mu.Unlock()
		return false, nil
	}
	if w.granted {
		g.mu.Unlock()
		return true, earlyByte
	}
	g.removeWaiterLocked(w)
	g.mu.Unlock()
	return false, nil
}

func (g *bulkAssetGate) Release() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.releaseLocked()
	g.mu.Unlock()
}

func (g *bulkAssetGate) releaseLocked() {
	if len(g.waiters) > 0 {
		w := g.waiters[0]
		g.waiters[0] = nil
		g.waiters = g.waiters[1:]
		w.granted = true
		close(w.ready)
		return
	}
	if g.inFlight > 0 {
		g.inFlight--
	}
}

func (g *bulkAssetGate) removeWaiterLocked(w *bulkWaiter) {
	for i, cand := range g.waiters {
		if cand == w {
			copy(g.waiters[i:], g.waiters[i+1:])
			g.waiters[len(g.waiters)-1] = nil
			g.waiters = g.waiters[:len(g.waiters)-1]
			return
		}
	}
}

func (g *bulkAssetGate) InFlight() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.inFlight
}

func (g *bulkAssetGate) Queued() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.waiters)
}

func isT3HTTPForward(rule bundle.ForwardRule) bool {
	return strings.EqualFold(strings.TrimSpace(rule.Name), "t3")
}

func couldBeHTTPRequestPrefix(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, method := range [...]string{
		"GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "PATCH ",
		"OPTIONS ", "CONNECT ", "TRACE ",
	} {
		if len(b) >= len(method) {
			if bytes.HasPrefix(b, []byte(method)) {
				return true
			}
			continue
		}
		if bytes.HasPrefix([]byte(method), b) {
			return true
		}
	}
	return false
}

func isUpgradeOrTunnelRequest(req *http.Request) bool {
	if req == nil {
		return false
	}
	if strings.EqualFold(req.Method, http.MethodConnect) {
		return true
	}
	if strings.TrimSpace(req.Header.Get("Upgrade")) != "" {
		return true
	}
	return headerContainsToken(req.Header, "Connection", "upgrade")
}

func isBulkAssetRequest(req *http.Request) bool {
	if req == nil || req.URL == nil || req.Method != http.MethodGet {
		return false
	}
	if isUpgradeOrTunnelRequest(req) {
		return false
	}
	if strings.Contains(strings.ToLower(req.Header.Get("Accept")), "text/event-stream") {
		return false
	}
	p := req.URL.Path
	if p == "" {
		return false
	}
	return strings.HasPrefix(path.Clean(p), "/api/assets/")
}

func headerContainsToken(h http.Header, key, token string) bool {
	for _, value := range h.Values(key) {
		for part := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func hasChunkedTransferEncoding(h http.Header) bool {
	return headerContainsToken(h, "Transfer-Encoding", "chunked")
}

func hasExpectContinue(h http.Header) bool {
	return headerContainsToken(h, "Expect", "100-continue")
}

func t3HasChunkedTransferEncoding(te []string) bool {
	for _, value := range te {
		for part := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), "chunked") {
				return true
			}
		}
	}
	return false
}

func rewriteRequestConnectionClose(rawHead []byte) []byte {
	return t3RewriteConnectionHeader(rawHead, "Connection: close\r\n")
}

func rewriteResponseConnection(rawHead []byte, keepAlive bool, isHTTP10 bool) []byte {
	inject := ""
	if !keepAlive {
		inject = "Connection: close\r\n"
	} else if isHTTP10 {
		inject = "Connection: keep-alive\r\n"
	}
	return t3RewriteConnectionHeader(rawHead, inject)
}

func t3RewriteConnectionHeader(rawHead []byte, inject string) []byte {
	out := make([]byte, 0, len(rawHead)+len(inject))
	inserted := false
	rest := rawHead
	for len(rest) > 0 {
		idx := bytes.IndexByte(rest, '\n')
		var line []byte
		if idx >= 0 {
			line = rest[:idx+1]
			rest = rest[idx+1:]
		} else {
			line = rest
			rest = nil
		}
		if t3IsBlankHeadLine(line) {
			if !inserted && inject != "" {
				out = append(out, inject...)
				inserted = true
			}
			out = append(out, line...)
			out = append(out, rest...)
			return out
		}
		if t3HasConnectionHeaderPrefix(line) {
			continue
		}
		out = append(out, line...)
	}
	if !inserted && inject != "" {
		if len(out) > 0 && !bytes.HasSuffix(out, []byte("\n")) {
			out = append(out, '\r', '\n')
		}
		out = append(out, inject...)
	}
	return out
}

func t3IsBlankHeadLine(line []byte) bool {
	return len(line) == 0 || bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) || bytes.Equal(line, []byte("\r"))
}

func t3HasConnectionHeaderPrefix(line []byte) bool {
	const prefix = "connection:"
	if len(line) < len(prefix) {
		return false
	}
	return bytes.EqualFold(line[:len(prefix)], []byte(prefix))
}

func readRawHTTPHead(br *bufio.Reader, maxBytes int) ([]byte, error) {
	head := make([]byte, 0, 256)
	for len(head) < maxBytes {
		b, err := br.ReadByte()
		if err != nil {
			return head, err
		}
		head = append(head, b)
		n := len(head)
		if n >= 4 &&
			head[n-4] == '\r' && head[n-3] == '\n' &&
			head[n-2] == '\r' && head[n-1] == '\n' {
			return head, nil
		}
	}
	return head, t3ErrHeaderTooLarge
}

func copyChunkedBody(dst io.Writer, src *bufio.Reader, buf []byte) error {
	if len(buf) == 0 {
		buf = make([]byte, relayBufSize)
	}
	for {
		line, err := src.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasSuffix(line, "\r\n") {
			return t3ErrMalformedChunk
		}
		sizePart := line[:len(line)-2]
		if idx := strings.IndexByte(sizePart, ';'); idx >= 0 {
			sizePart = sizePart[:idx]
		}
		sizePart = strings.TrimRight(sizePart, " \t")
		size, err := strconv.ParseUint(sizePart, 16, 63)
		if err != nil {
			return t3ErrMalformedChunk
		}
		if err := t3WriteAll(dst, []byte(line)); err != nil {
			return err
		}
		if size == 0 {
			for {
				trailer, err := src.ReadString('\n')
				if err != nil {
					return err
				}
				if !strings.HasSuffix(trailer, "\r\n") {
					return t3ErrMalformedChunk
				}
				if err := t3WriteAll(dst, []byte(trailer)); err != nil {
					return err
				}
				if trailer == "\r\n" {
					return nil
				}
			}
		}

		remaining := int64(size)
		for remaining > 0 {
			want := len(buf)
			if int64(want) > remaining {
				want = int(remaining)
			}
			n, rerr := src.Read(buf[:want])
			if n > 0 {
				if err := t3WriteAll(dst, buf[:n]); err != nil {
					return err
				}
				remaining -= int64(n)
			}
			if rerr != nil {
				return rerr
			}
		}

		var crlf [2]byte
		if _, err := io.ReadFull(src, crlf[:]); err != nil {
			return err
		}
		if crlf[0] != '\r' || crlf[1] != '\n' {
			return t3ErrMalformedChunk
		}
		if err := t3WriteAll(dst, crlf[:]); err != nil {
			return err
		}
	}
}

func t3WriteAll(dst io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := dst.Write(p)
		if n > 0 {
			p = p[n:]
		}
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func t3IsNetTimeout(err error) bool {
	if err == nil {
		return false
	}
	ne, ok := errors.AsType[net.Error](err)
	return ok && ne.Timeout()
}

// handleT3Conn proxies a local connection on the t3 forward. Plain HTTP/1.1
// requests are parsed so bulk asset downloads can be serialized by the bulk
// gate without head-of-line blocking interactive requests; everything else
// falls back to an opaque byte relay.
func (e *Engine) handleT3Conn(fr *forwardRuntime, conn net.Conn) {
	if e == nil || fr == nil || conn == nil {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(t3InitialPeekTimeout))
	firstBuf := make([]byte, 4096)
	n, err := conn.Read(firstBuf)
	_ = conn.SetReadDeadline(time.Time{})
	if n <= 0 {
		if n == 0 && t3IsNetTimeout(err) {
			e.relayRawForward(fr, conn, nil)
		}
		return
	}
	firstChunk := firstBuf[:n]
	if !couldBeHTTPRequestPrefix(firstChunk) {
		e.relayRawForward(fr, conn, firstChunk)
		return
	}

	br := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(firstChunk), conn), t3HTTPReadBufSize)
	drainPrefix := func(raw []byte) []byte {
		if buffered := br.Buffered(); buffered > 0 {
			tail := make([]byte, buffered)
			copied, _ := io.ReadFull(br, tail)
			raw = append(raw, tail[:copied]...)
		}
		return raw
	}

	for iter := 0; ; iter++ {
		var (
			rawHead []byte
			err     error
		)
		if iter == 0 {
			_ = conn.SetReadDeadline(time.Now().Add(t3FirstHeaderTimeout))
			rawHead, err = readRawHTTPHead(br, maxT3HTTPHeaderBytes)
			_ = conn.SetReadDeadline(time.Time{})
			if err != nil {
				if len(rawHead) == 0 && !t3IsNetTimeout(err) {
					return
				}
				e.relayRawForward(fr, conn, drainPrefix(rawHead))
				return
			}
		} else {
			idleCtx := e.currentSSHContext()
			if idleCtx == nil {
				idleCtx = context.Background()
			}
			stopIdle := context.AfterFunc(idleCtx, func() { _ = conn.Close() })
			rawHead, err = readRawHTTPHead(br, maxT3HTTPHeaderBytes)
			stopIdle()
			if err != nil || idleCtx.Err() != nil {
				return
			}
		}

		req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(rawHead)))
		if err != nil || req.ProtoMajor != 1 {
			if iter == 0 {
				e.relayRawForward(fr, conn, drainPrefix(rawHead))
				return
			}
			return
		}

		if isUpgradeOrTunnelRequest(req) ||
			hasChunkedTransferEncoding(req.Header) ||
			t3HasChunkedTransferEncoding(req.TransferEncoding) ||
			hasExpectContinue(req.Header) {
			e.relayRawForward(fr, conn, drainPrefix(rawHead))
			return
		}

		if isBulkAssetRequest(req) {
			gateCtx := e.currentSSHContext()
			if gateCtx == nil {
				gateCtx = context.Background()
			}
			acquired, earlyByte := e.bulkGate.Acquire(gateCtx, conn, br.Buffered() > 0)
			if !acquired {
				return
			}
			if len(earlyByte) > 0 {
				br = bufio.NewReaderSize(io.MultiReader(bytes.NewReader(earlyByte), conn), t3HTTPReadBufSize)
				_, _ = br.Peek(1)
			}
			keepAlive := func() bool {
				defer e.bulkGate.Release()
				return e.forwardT3HTTPRequest(fr, conn, br, req, rawHead)
			}()
			if !keepAlive {
				return
			}
			continue
		}

		keepAlive := e.forwardT3HTTPRequest(fr, conn, br, req, rawHead)
		if !keepAlive {
			return
		}
	}
}

func (e *Engine) forwardT3HTTPRequest(fr *forwardRuntime, clientConn net.Conn, clientBR *bufio.Reader, req *http.Request, rawHead []byte) bool {
	remote, ok := e.dialForwardRemote(fr)
	if !ok {
		return false
	}
	defer remote.Close()

	reqCtx := e.currentSSHContext()
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	stopRemote := context.AfterFunc(reqCtx, func() { _ = remote.Close() })
	defer stopRemote()

	e.channelActive(fr.rule.Name, 1)
	defer e.channelActive(fr.rule.Name, -1)

	remoteW := &countingWriter{w: remote, onBytes: func(n int64) { e.addBytes(fr.rule.Name, n, 0) }}
	clientW := &countingWriter{w: clientConn, onBytes: func(n int64) { e.addBytes(fr.rule.Name, 0, n) }}

	if err := t3WriteAll(remoteW, rewriteRequestConnectionClose(rawHead)); err != nil {
		return false
	}

	reqBodyFailed := false
	if req.ContentLength > 0 {
		bufPtr := relayBufPool.Get().(*[]byte)
		written, err := io.CopyBuffer(remoteW, io.LimitReader(clientBR, req.ContentLength), *bufPtr)
		relayBufPool.Put(bufPtr)
		if err != nil || written != req.ContentLength {
			reqBodyFailed = true
		}
	}

	remoteBR := bufio.NewReaderSize(remote, t3HTTPReadBufSize)
	var (
		rawRespHead []byte
		resp        *http.Response
	)
	for {
		var err error
		rawRespHead, err = readRawHTTPHead(remoteBR, maxT3HTTPHeaderBytes)
		if err != nil {
			return false
		}
		resp, err = http.ReadResponse(bufio.NewReader(bytes.NewReader(rawRespHead)), &http.Request{Method: req.Method})
		if err != nil {
			return false
		}
		if resp.StatusCode >= 100 && resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols {
			if err := t3WriteAll(clientW, rawRespHead); err != nil {
				return false
			}
			continue
		}
		if resp.StatusCode == http.StatusSwitchingProtocols {
			if err := t3WriteAll(clientW, rawRespHead); err != nil {
				return false
			}
			if buffered := remoteBR.Buffered(); buffered > 0 {
				tail := make([]byte, buffered)
				if _, err := io.ReadFull(remoteBR, tail); err != nil {
					return false
				}
				if err := t3WriteAll(clientW, tail); err != nil {
					return false
				}
			}
			if buffered := clientBR.Buffered(); buffered > 0 {
				tail := make([]byte, buffered)
				if _, err := io.ReadFull(clientBR, tail); err != nil {
					return false
				}
				if err := t3WriteAll(remoteW, tail); err != nil {
					return false
				}
			}
			e.relayStream(fr.rule.Name, clientConn, remote)
			return false
		}
		break
	}

	isHTTP10 := req.ProtoMajor == 1 && req.ProtoMinor == 0
	var clientWantsKeepAlive bool
	if isHTTP10 {
		clientWantsKeepAlive = headerContainsToken(req.Header, "Connection", "keep-alive")
	} else {
		clientWantsKeepAlive = !headerContainsToken(req.Header, "Connection", "close")
	}
	keepAlive := clientWantsKeepAlive && !reqBodyFailed

	bodyless := req.Method == http.MethodHead ||
		resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusNotModified
	switch {
	case bodyless:
		if err := t3WriteAll(clientW, rewriteResponseConnection(rawRespHead, keepAlive, isHTTP10)); err != nil {
			return false
		}
		return keepAlive

	case hasChunkedTransferEncoding(resp.Header) || t3HasChunkedTransferEncoding(resp.TransferEncoding):
		if err := t3WriteAll(clientW, rewriteResponseConnection(rawRespHead, keepAlive, isHTTP10)); err != nil {
			return false
		}
		bufPtr := relayBufPool.Get().(*[]byte)
		defer relayBufPool.Put(bufPtr)
		if err := copyChunkedBody(clientW, remoteBR, *bufPtr); err != nil {
			return false
		}
		return keepAlive

	case resp.ContentLength >= 0:
		if err := t3WriteAll(clientW, rewriteResponseConnection(rawRespHead, keepAlive, isHTTP10)); err != nil {
			return false
		}
		if resp.ContentLength > 0 {
			bufPtr := relayBufPool.Get().(*[]byte)
			defer relayBufPool.Put(bufPtr)
			written, err := io.CopyBuffer(clientW, io.LimitReader(remoteBR, resp.ContentLength), *bufPtr)
			if err != nil || written != resp.ContentLength {
				return false
			}
		}
		return keepAlive

	default:
		if err := t3WriteAll(clientW, rewriteResponseConnection(rawRespHead, false, isHTTP10)); err != nil {
			return false
		}
		bufPtr := relayBufPool.Get().(*[]byte)
		defer relayBufPool.Put(bufPtr)
		_, _ = io.CopyBuffer(clientW, remoteBR, *bufPtr)
		return false
	}
}
