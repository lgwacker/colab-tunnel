// Package socks5 implements a minimal, SSRF-hardened SOCKS5 server supporting
// only the CONNECT command with the NO AUTHENTICATION method (RFC 1928).
package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	socksVersion = 0x05

	methodNoAuth       = 0x00
	methodNoAcceptable = 0xFF

	cmdConnect = 0x01

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSucceeded           = 0x00
	repGeneralFailure      = 0x01
	repNotAllowed          = 0x02
	repHostUnreachable     = 0x04
	repConnectionRefused   = 0x05
	repCommandNotSupported = 0x07
	repAddrNotSupported    = 0x08

	defaultConnectTimeout     = 15 * time.Second
	defaultMaxConcurrentConns = 128

	progressFlushBytes    = 256 * 1024
	progressFlushInterval = 250 * time.Millisecond
)

// DialFunc establishes an outbound connection to addr on the given network.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// LookupIPFunc resolves host to a list of IP addresses.
type LookupIPFunc func(ctx context.Context, network, host string) ([]net.IP, error)

// Options configures a Server. Zero values select sensible defaults.
type Options struct {
	// Dial establishes outbound connections. Defaults to a net.Dialer using
	// ConnectTimeout.
	Dial DialFunc
	// LookupIP resolves domain names from CONNECT requests. Defaults to
	// net.DefaultResolver.LookupIP.
	LookupIP LookupIPFunc
	// OnBytes, when set, is called after a relay finishes with the number of
	// bytes sent from client to upstream (tx) and from upstream to client (rx).
	OnBytes func(tx, rx int64)
	// OnProgress, when set, is called incrementally as chunks are relayed, with
	// the bytes copied in the client->upstream (tx) or upstream->client (rx)
	// direction (the other value is zero). The first chunk is reported
	// immediately, subsequent chunks are batched until ~256 KiB or ~250ms, and
	// any remainder is flushed when the stream direction finishes. Calls are
	// serialized.
	OnProgress func(tx, rx int64)
	// ConnectTimeout bounds the SOCKS5 handshake, name resolution and dialing.
	// Defaults to 15s.
	ConnectTimeout time.Duration
	// MaxConcurrentConns caps concurrently served connections. Values <= 0
	// select defaultMaxConcurrentConns.
	MaxConcurrentConns int
}

// Server is a SOCKS5 CONNECT proxy server with private-network blocking.
// It is safe for concurrent use by multiple connections.
type Server struct {
	dial           DialFunc
	lookupIP       LookupIPFunc
	onBytes        func(tx, rx int64)
	onProgress     func(tx, rx int64)
	connectTimeout time.Duration
	sem            chan struct{}
	onBytesMu      sync.Mutex
}

// NewServer builds a Server from opts, applying defaults for unset fields.
func NewServer(opts Options) *Server {
	timeout := opts.ConnectTimeout
	if timeout <= 0 {
		timeout = defaultConnectTimeout
	}
	maxConns := opts.MaxConcurrentConns
	if maxConns <= 0 {
		maxConns = defaultMaxConcurrentConns
	}
	s := &Server{
		dial:           opts.Dial,
		lookupIP:       opts.LookupIP,
		onBytes:        opts.OnBytes,
		onProgress:     opts.OnProgress,
		connectTimeout: timeout,
		sem:            make(chan struct{}, maxConns),
	}
	if s.dial == nil {
		d := &net.Dialer{Timeout: timeout, KeepAlive: 60 * time.Second}
		s.dial = d.DialContext
	}
	if s.lookupIP == nil {
		s.lookupIP = net.DefaultResolver.LookupIP
	}
	return s
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this" network / unspecified
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT / Tailscale
	netip.MustParsePrefix("127.0.0.0/8"),    // loopback
	netip.MustParsePrefix("169.254.0.0/16"), // link-local / cloud metadata
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918
	netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918
	netip.MustParsePrefix("224.0.0.0/4"),    // multicast
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved / limited broadcast
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 well-known
	netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64 local-use
	netip.MustParsePrefix("2001::/32"),      // Teredo
	netip.MustParsePrefix("2002::/16"),      // 6to4
	netip.MustParsePrefix("::/128"),         // IPv6 unspecified
	netip.MustParsePrefix("::1/128"),        // IPv6 loopback
	netip.MustParsePrefix("fc00::/7"),       // IPv6 ULA
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
	netip.MustParsePrefix("ff00::/8"),       // IPv6 multicast
}

// IsBlockedIP reports whether ip is invalid or falls into a loopback, private,
// link-local, CGNAT, unspecified, multicast, or reserved range. IPv4-mapped
// IPv6 addresses are unmapped before checking so they cannot bypass the rules.
func IsBlockedIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// Serve accepts connections from ln and handles each with ServeConn in its own
// goroutine. It returns nil when the listener is closed.
func (s *Server) Serve(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = s.ServeConn(context.Background(), c)
		}(conn)
	}
}

// ServeConn performs the SOCKS5 handshake on conn and, on an allowed CONNECT
// request, relays traffic bidirectionally. The connection is always closed
// before ServeConn returns.
func (s *Server) ServeConn(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return errors.New("socks5: nil connection")
	}
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return err
	}
	defer conn.Close()
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		return errors.New("socks5: max concurrent connections reached")
	}
	_ = conn.SetReadDeadline(time.Now().Add(s.connectTimeout))
	stopHandshakeCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopHandshakeCancel()

	// Greeting: VER, NMETHODS, METHODS.
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		return fmt.Errorf("socks5: read greeting: %w", err)
	}
	methods := make([]byte, int(greeting[1]))
	if len(methods) > 0 {
		if _, err := io.ReadFull(conn, methods); err != nil {
			return fmt.Errorf("socks5: read auth methods: %w", err)
		}
	}
	if greeting[0] != socksVersion {
		_ = writeFull(conn, []byte{socksVersion, methodNoAcceptable})
		return fmt.Errorf("socks5: unsupported greeting version %d", greeting[0])
	}
	noAuth := false
	for _, m := range methods {
		if m == methodNoAuth {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_ = writeFull(conn, []byte{socksVersion, methodNoAcceptable})
		return errors.New("socks5: client does not offer no-auth method")
	}
	if err := writeFull(conn, []byte{socksVersion, methodNoAuth}); err != nil {
		return fmt.Errorf("socks5: write method selection: %w", err)
	}

	// Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT.
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return fmt.Errorf("socks5: read request: %w", err)
	}
	if req[0] != socksVersion {
		_ = writeReply(conn, repGeneralFailure, nil)
		return fmt.Errorf("socks5: unsupported request version %d", req[0])
	}
	cmd := req[1]
	atyp := req[3]

	var (
		ip     net.IP
		domain string
		port   uint16
	)
	switch atyp {
	case atypIPv4:
		addrBytes := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(conn, addrBytes); err != nil {
			return fmt.Errorf("socks5: read IPv4 address: %w", err)
		}
		ip = net.IP(addrBytes)
		p, err := readPort(conn)
		if err != nil {
			return err
		}
		port = p
	case atypIPv6:
		addrBytes := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(conn, addrBytes); err != nil {
			return fmt.Errorf("socks5: read IPv6 address: %w", err)
		}
		ip = net.IP(addrBytes)
		p, err := readPort(conn)
		if err != nil {
			return err
		}
		port = p
	case atypDomain:
		lengthBytes := make([]byte, 1)
		if _, err := io.ReadFull(conn, lengthBytes); err != nil {
			return fmt.Errorf("socks5: read domain length: %w", err)
		}
		if lengthBytes[0] > 0 {
			name := make([]byte, int(lengthBytes[0]))
			if _, err := io.ReadFull(conn, name); err != nil {
				return fmt.Errorf("socks5: read domain: %w", err)
			}
			domain = string(name)
		}
		p, err := readPort(conn)
		if err != nil {
			return err
		}
		port = p
	default:
		_ = writeReply(conn, repAddrNotSupported, nil)
		return fmt.Errorf("socks5: unsupported address type %d", atyp)
	}

	if cmd != cmdConnect {
		_ = writeReply(conn, repCommandNotSupported, nil)
		return fmt.Errorf("socks5: unsupported command %d", cmd)
	}

	connectCtx, cancelConnect := context.WithTimeout(ctx, s.connectTimeout)
	defer cancelConnect()

	var targetIP net.IP
	if atyp == atypDomain {
		if domain == "" {
			_ = writeReply(conn, repHostUnreachable, nil)
			return errors.New("socks5: empty destination domain")
		}
		ips, err := s.lookupIP(connectCtx, "ip", domain)
		if err != nil {
			_ = writeReply(conn, repHostUnreachable, nil)
			return fmt.Errorf("socks5: resolve %q: %w", domain, err)
		}
		if len(ips) == 0 {
			_ = writeReply(conn, repHostUnreachable, nil)
			return fmt.Errorf("socks5: resolve %q: no addresses returned", domain)
		}
		// Validate every returned address so a mixed public/private answer or
		// DNS rebinding attempt cannot slip through.
		for _, candidate := range ips {
			if IsBlockedIP(candidate) {
				_ = writeReply(conn, repNotAllowed, nil)
				return fmt.Errorf("socks5: blocked resolved address %v for %q", candidate, domain)
			}
		}
		targetIP = canonicalIP(ips[0])
	} else {
		if IsBlockedIP(ip) {
			_ = writeReply(conn, repNotAllowed, nil)
			return fmt.Errorf("socks5: blocked destination address %v", ip)
		}
		targetIP = canonicalIP(ip)
	}

	target := net.JoinHostPort(targetIP.String(), strconv.Itoa(int(port)))
	upstream, err := s.dial(connectCtx, "tcp", target)
	cancelConnect()
	if err != nil {
		_ = writeReply(conn, replyCodeForDialError(err), nil)
		return fmt.Errorf("socks5: dial %s: %w", target, err)
	}
	defer upstream.Close()

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := writeReply(conn, repSucceeded, upstream.LocalAddr()); err != nil {
		return fmt.Errorf("socks5: write success reply: %w", err)
	}

	stopRelayCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		_ = upstream.Close()
	})
	defer stopRelayCancel()

	_ = conn.SetReadDeadline(time.Time{})

	var onProgress func(tx, rx int64)
	if s.onProgress != nil {
		onProgress = func(tx, rx int64) {
			s.onBytesMu.Lock()
			s.onProgress(tx, rx)
			s.onBytesMu.Unlock()
		}
	}
	tx, rx := relay(conn, upstream, onProgress)
	if s.onBytes != nil {
		s.onBytesMu.Lock()
		s.onBytes(tx, rx)
		s.onBytesMu.Unlock()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

// canonicalIP converts IPv4-mapped IPv6 addresses to their IPv4 form.
func canonicalIP(ip net.IP) net.IP {
	if addr, ok := netip.AddrFromSlice(ip); ok {
		addr = addr.Unmap()
		return net.IP(addr.AsSlice())
	}
	return ip
}

func readPort(r io.Reader) (uint16, error) {
	b := make([]byte, 2)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, fmt.Errorf("socks5: read port: %w", err)
	}
	return uint16(b[0])<<8 | uint16(b[1]), nil
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// writeReply sends an RFC 1928 reply. bound is only used on success and falls
// back to 0.0.0.0:0 for non-TCP addresses.
func writeReply(w io.Writer, rep byte, bound net.Addr) error {
	if err := writeFull(w, encodeReply(rep, bound)); err != nil {
		return fmt.Errorf("socks5: write reply: %w", err)
	}
	return nil
}

func encodeReply(rep byte, bound net.Addr) []byte {
	if tcp, ok := bound.(*net.TCPAddr); ok && tcp != nil {
		port := tcp.Port
		if ip4 := tcp.IP.To4(); ip4 != nil {
			return []byte{
				socksVersion, rep, 0x00, atypIPv4,
				ip4[0], ip4[1], ip4[2], ip4[3],
				byte(port >> 8), byte(port),
			}
		}
		if len(tcp.IP) == 0 {
			return []byte{
				socksVersion, rep, 0x00, atypIPv4,
				0, 0, 0, 0,
				byte(port >> 8), byte(port),
			}
		}
		if ip16 := tcp.IP.To16(); ip16 != nil {
			reply := make([]byte, 0, 4+net.IPv6len+2)
			reply = append(reply, socksVersion, rep, 0x00, atypIPv6)
			reply = append(reply, ip16...)
			reply = append(reply, byte(port>>8), byte(port))
			return reply
		}
	}
	return []byte{socksVersion, rep, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}
}

func replyCodeForDialError(err error) byte {
	if errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(strings.ToLower(err.Error()), "connection refused") {
		return repConnectionRefused
	}
	return repHostUnreachable
}

const relayBufSize = 32 * 1024

var relayBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, relayBufSize)
		return &buf
	},
}

// progressWriter reports the bytes of successful writes so long-lived relays
// can be accounted incrementally while the connection is still open. The first
// chunk flushes immediately; later chunks are batched up to progressFlushBytes
// or progressFlushInterval, with Flush ensuring the remainder is reported when
// the stream direction finishes.
type progressWriter struct {
	w          io.Writer
	onProgress func(tx, rx int64)
	isTx       bool
	pending    int64
	lastFlush  time.Time
}

func (w *progressWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if n > 0 && w.onProgress != nil {
		w.pending += int64(n)
		if w.lastFlush.IsZero() || w.pending >= progressFlushBytes || time.Since(w.lastFlush) >= progressFlushInterval {
			w.Flush()
		}
	}
	return n, err
}

// Flush reports any pending bytes immediately.
func (w *progressWriter) Flush() {
	if w.pending <= 0 || w.onProgress == nil {
		return
	}
	n := w.pending
	w.pending = 0
	w.lastFlush = time.Now()
	if w.isTx {
		w.onProgress(n, 0)
	} else {
		w.onProgress(0, n)
	}
}

// relay copies bytes bidirectionally between client and upstream, propagating
// half-closes where supported. When onProgress is non-nil it is invoked after
// the first copied chunk and then in batches with the direction and byte count
// of that batch; any remainder is flushed before relay returns. It returns
// client->upstream bytes (tx) and upstream->client bytes (rx) once both
// directions have finished.
func relay(client, upstream net.Conn, onProgress func(tx, rx int64)) (tx, rx int64) {
	type copyResult struct {
		n int64
	}
	txDone := make(chan copyResult, 1)
	rxDone := make(chan copyResult, 1)

	txWriter := &progressWriter{w: upstream, onProgress: onProgress, isTx: true}
	rxWriter := &progressWriter{w: client, onProgress: onProgress}

	go func() {
		bufPtr := relayBufPool.Get().(*[]byte)
		n, _ := io.CopyBuffer(txWriter, client, *bufPtr)
		relayBufPool.Put(bufPtr)
		txWriter.Flush()
		closeWrite(upstream)
		txDone <- copyResult{n: n}
	}()
	go func() {
		bufPtr := relayBufPool.Get().(*[]byte)
		n, _ := io.CopyBuffer(rxWriter, upstream, *bufPtr)
		relayBufPool.Put(bufPtr)
		rxWriter.Flush()
		closeWrite(client)
		rxDone <- copyResult{n: n}
	}()

	txRes := <-txDone
	rxRes := <-rxDone
	return txRes.n, rxRes.n
}

func closeWrite(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err == nil {
			return
		}
	}
	_ = conn.Close()
}
