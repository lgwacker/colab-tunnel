package socks5

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestIsBlockedIP(t *testing.T) {
	tests := []struct {
		name string
		ip   net.IP
		want bool
	}{
		// Blocked IPv4 ranges.
		{name: "ipv4 loopback 127.0.0.1", ip: net.ParseIP("127.0.0.1"), want: true},
		{name: "ipv4 loopback 127.255.255.254", ip: net.ParseIP("127.255.255.254"), want: true},
		{name: "ipv4 rfc1918 10.1.2.3", ip: net.ParseIP("10.1.2.3"), want: true},
		{name: "ipv4 rfc1918 172.16.0.0", ip: net.ParseIP("172.16.0.0"), want: true},
		{name: "ipv4 rfc1918 172.16.0.1", ip: net.ParseIP("172.16.0.1"), want: true},
		{name: "ipv4 rfc1918 172.31.255.254", ip: net.ParseIP("172.31.255.254"), want: true},
		{name: "ipv4 rfc1918 192.168.1.1", ip: net.ParseIP("192.168.1.1"), want: true},
		{name: "ipv4 metadata 169.254.169.254", ip: net.ParseIP("169.254.169.254"), want: true},
		{name: "ipv4 link-local 169.254.0.1", ip: net.ParseIP("169.254.0.1"), want: true},
		{name: "ipv4 cgnat 100.64.0.0", ip: net.ParseIP("100.64.0.0"), want: true},
		{name: "ipv4 cgnat 100.64.0.1", ip: net.ParseIP("100.64.0.1"), want: true},
		{name: "ipv4 cgnat 100.127.255.254", ip: net.ParseIP("100.127.255.254"), want: true},
		{name: "ipv4 unspecified 0.0.0.0", ip: net.ParseIP("0.0.0.0"), want: true},
		{name: "ipv4 this-network 0.0.0.1", ip: net.ParseIP("0.0.0.1"), want: true},
		{name: "ipv4 multicast 224.0.0.1", ip: net.ParseIP("224.0.0.1"), want: true},
		{name: "ipv4 multicast 239.255.255.255", ip: net.ParseIP("239.255.255.255"), want: true},
		{name: "ipv4 reserved 240.0.0.1", ip: net.ParseIP("240.0.0.1"), want: true},
		{name: "ipv4 broadcast 255.255.255.255", ip: net.ParseIP("255.255.255.255"), want: true},

		// Blocked IPv6 ranges.
		{name: "ipv6 loopback ::1", ip: net.ParseIP("::1"), want: true},
		{name: "ipv6 unspecified ::", ip: net.ParseIP("::"), want: true},
		{name: "ipv6 ula fc00::1", ip: net.ParseIP("fc00::1"), want: true},
		{name: "ipv6 ula fd12::1", ip: net.ParseIP("fd12::1"), want: true},
		{name: "ipv6 link-local fe80::1", ip: net.ParseIP("fe80::1"), want: true},
		{name: "ipv6 link-local febf::1", ip: net.ParseIP("febf::1"), want: true},
		{name: "ipv6 multicast ff02::1", ip: net.ParseIP("ff02::1"), want: true},
		{name: "ipv6 6to4 2002::/16", ip: net.ParseIP("2002:c0a8:101::1"), want: true},
		{name: "ipv6 nat64 well-known 64:ff9b::/96", ip: net.ParseIP("64:ff9b::7f00:1"), want: true},
		{name: "ipv6 nat64 local-use 64:ff9b:1::/48", ip: net.ParseIP("64:ff9b:1::1"), want: true},
		{name: "ipv6 teredo 2001::/32", ip: net.ParseIP("2001::1"), want: true},

		// IPv4-mapped IPv6 must be unmapped and blocked.
		{name: "mapped loopback ::ffff:127.0.0.1", ip: net.ParseIP("::ffff:127.0.0.1"), want: true},
		{name: "mapped loopback hex ::ffff:7f00:1", ip: net.ParseIP("::ffff:7f00:1"), want: true},
		{name: "mapped rfc1918 ::ffff:192.168.0.1", ip: net.ParseIP("::ffff:192.168.0.1"), want: true},
		{name: "mapped rfc1918 ::ffff:10.0.0.5", ip: net.ParseIP("::ffff:10.0.0.5"), want: true},
		{name: "mapped metadata ::ffff:169.254.169.254", ip: net.ParseIP("::ffff:169.254.169.254"), want: true},
		{name: "mapped cgnat ::ffff:100.64.0.1", ip: net.ParseIP("::ffff:100.64.0.1"), want: true},
		{name: "mapped unspecified ::ffff:0.0.0.0", ip: net.ParseIP("::ffff:0.0.0.0"), want: true},

		// Invalid inputs are blocked.
		{name: "nil IP", ip: nil, want: true},
		{name: "empty IP", ip: net.IP{}, want: true},
		{name: "short IP", ip: net.IP{1, 2, 3}, want: true},
		{name: "oversized IP", ip: net.IP(make([]byte, 17)), want: true},

		// Allowed public addresses.
		{name: "public 1.1.1.1", ip: net.ParseIP("1.1.1.1"), want: false},
		{name: "public 8.8.8.8", ip: net.ParseIP("8.8.8.8"), want: false},
		{name: "public 93.184.216.34", ip: net.ParseIP("93.184.216.34"), want: false},
		{name: "public below 172.16/12", ip: net.ParseIP("172.15.255.255"), want: false},
		{name: "public above 172.16/12", ip: net.ParseIP("172.32.0.1"), want: false},
		{name: "public below 100.64/10", ip: net.ParseIP("100.63.255.255"), want: false},
		{name: "public above 100.64/10", ip: net.ParseIP("100.128.0.1"), want: false},
		{name: "public ipv6 cloudflare", ip: net.ParseIP("2606:4700:4700::1111"), want: false},
		{name: "public ipv6 google", ip: net.ParseIP("2001:4860:4860::8888"), want: false},
		{name: "public ipv6 google 2a00", ip: net.ParseIP("2a00:1450:4001:81a::200e"), want: false},
		{name: "mapped public ::ffff:1.1.1.1", ip: net.ParseIP("::ffff:1.1.1.1"), want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsBlockedIP(tc.ip); got != tc.want {
				t.Fatalf("IsBlockedIP(%v) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}
}

type testDialCall struct {
	network     string
	addr        string
	hasDeadline bool
}

type testDialer struct {
	mu    sync.Mutex
	calls []testDialCall
	fn    func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d *testDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	_, hasDeadline := ctx.Deadline()
	d.mu.Lock()
	d.calls = append(d.calls, testDialCall{network: network, addr: addr, hasDeadline: hasDeadline})
	fn := d.fn
	d.mu.Unlock()
	if fn == nil {
		return nil, errors.New("testDialer: no dial function configured")
	}
	return fn(ctx, network, addr)
}

func (d *testDialer) Calls() []testDialCall {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]testDialCall(nil), d.calls...)
}

type testLookupCall struct {
	network string
	host    string
}

type testLookup struct {
	mu    sync.Mutex
	calls []testLookupCall
	fn    func(ctx context.Context, network, host string) ([]net.IP, error)
}

func (l *testLookup) lookup(ctx context.Context, network, host string) ([]net.IP, error) {
	l.mu.Lock()
	l.calls = append(l.calls, testLookupCall{network: network, host: host})
	fn := l.fn
	l.mu.Unlock()
	if fn == nil {
		return nil, errors.New("testLookup: no lookup function configured")
	}
	return fn(ctx, network, host)
}

func (l *testLookup) Calls() []testLookupCall {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]testLookupCall(nil), l.calls...)
}

// testAddrConn overrides LocalAddr/RemoteAddr so tests can verify RFC 1928
// bound address reporting independently of net.Pipe's synthetic addresses.
type testAddrConn struct {
	net.Conn
	local  net.Addr
	remote net.Addr
}

func (c *testAddrConn) LocalAddr() net.Addr {
	if c.local != nil {
		return c.local
	}
	return c.Conn.LocalAddr()
}

func (c *testAddrConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

type testReply struct {
	ver    byte
	rep    byte
	rsv    byte
	atyp   byte
	addr   net.IP
	domain string
	port   uint16
}

func testReadReply(r io.Reader) (testReply, []byte, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return testReply{}, nil, err
	}
	raw := append([]byte(nil), hdr...)
	out := testReply{ver: hdr[0], rep: hdr[1], rsv: hdr[2], atyp: hdr[3]}
	switch hdr[3] {
	case atypIPv4:
		body := make([]byte, 6)
		if _, err := io.ReadFull(r, body); err != nil {
			return out, raw, err
		}
		raw = append(raw, body...)
		out.addr = net.IP(append([]byte(nil), body[:4]...))
		out.port = binary.BigEndian.Uint16(body[4:6])
	case atypIPv6:
		body := make([]byte, 18)
		if _, err := io.ReadFull(r, body); err != nil {
			return out, raw, err
		}
		raw = append(raw, body...)
		out.addr = net.IP(append([]byte(nil), body[:16]...))
		out.port = binary.BigEndian.Uint16(body[16:18])
	case atypDomain:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return out, raw, err
		}
		raw = append(raw, lb...)
		name := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(r, name); err != nil {
			return out, raw, err
		}
		raw = append(raw, name...)
		pb := make([]byte, 2)
		if _, err := io.ReadFull(r, pb); err != nil {
			return out, raw, err
		}
		raw = append(raw, pb...)
		out.domain = string(name)
		out.port = binary.BigEndian.Uint16(pb)
	default:
		return out, raw, fmt.Errorf("unexpected reply ATYP 0x%02x", hdr[3])
	}
	return out, raw, nil
}

func testStartServeConn(t *testing.T, ctx context.Context, srv *Server) (net.Conn, <-chan error) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	done := make(chan error, 1)
	go func() {
		done <- srv.ServeConn(ctx, server)
	}()
	return client, done
}

func testWait(t *testing.T, done <-chan error, timeout time.Duration) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		t.Fatal("ServeConn did not return before timeout")
		return nil
	}
}

func testGreeting(t *testing.T, client net.Conn, greeting []byte) []byte {
	t.Helper()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	if err := writeFull(client, greeting); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(client, resp); err != nil {
		t.Fatalf("read method selection: %v", err)
	}
	return resp
}

func testHandshake(t *testing.T, client net.Conn, req []byte) (testReply, []byte) {
	t.Helper()
	resp := testGreeting(t, client, []byte{socksVersion, 1, methodNoAuth})
	if !bytes.Equal(resp, []byte{socksVersion, methodNoAuth}) {
		t.Fatalf("method selection = %x, want 0500", resp)
	}
	if err := writeFull(client, req); err != nil {
		t.Fatalf("write request: %v", err)
	}
	rep, raw, err := testReadReply(client)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	return rep, raw
}

func testReqIPv4(cmd byte, ip net.IP, port uint16) []byte {
	v4 := ip.To4()
	if v4 == nil {
		panic(fmt.Sprintf("testReqIPv4: %v is not IPv4", ip))
	}
	return []byte{
		socksVersion, cmd, 0x00, atypIPv4,
		v4[0], v4[1], v4[2], v4[3],
		byte(port >> 8), byte(port),
	}
}

func testReqIPv6(cmd byte, ip net.IP, port uint16) []byte {
	v6 := ip.To16()
	if v6 == nil {
		panic(fmt.Sprintf("testReqIPv6: %v is not IPv6", ip))
	}
	b := make([]byte, 0, 4+net.IPv6len+2)
	b = append(b, socksVersion, cmd, 0x00, atypIPv6)
	b = append(b, v6...)
	b = append(b, byte(port>>8), byte(port))
	return b
}

func testReqDomain(cmd byte, host string, port uint16) []byte {
	b := make([]byte, 0, 4+1+len(host)+2)
	b = append(b, socksVersion, cmd, 0x00, atypDomain, byte(len(host)))
	b = append(b, host...)
	b = append(b, byte(port>>8), byte(port))
	return b
}

func testAssertFailureReply(t *testing.T, rep testReply, raw []byte, want byte) {
	t.Helper()
	if rep.ver != socksVersion || rep.rep != want || rep.rsv != 0 || rep.atyp != atypIPv4 {
		t.Fatalf("reply = %+v (raw %x), want ver=5 rep=0x%02x rsv=0 atyp=1", rep, raw, want)
	}
	wantRaw := []byte{socksVersion, want, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}
	if !bytes.Equal(raw, wantRaw) {
		t.Fatalf("raw reply = %x, want %x", raw, wantRaw)
	}
}

// testEchoPipe returns one end of a net.Pipe to be returned by Dial; the other
// end echoes every byte back.
func testEchoPipe(t *testing.T) (net.Conn, <-chan struct{}) {
	t.Helper()
	upstream, peer := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer peer.Close()
		_, _ = io.Copy(peer, peer)
	}()
	t.Cleanup(func() { _ = upstream.Close() })
	return upstream, done
}

type testBytesEvent struct {
	tx, rx int64
}

func TestConnectIPv4Success(t *testing.T) {
	upstream, echoDone := testEchoPipe(t)
	bound := &net.TCPAddr{IP: net.ParseIP("93.184.216.34"), Port: 4242}
	wrapped := &testAddrConn{Conn: upstream, local: bound}

	dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return wrapped, nil
	}}
	lookup := &testLookup{fn: func(ctx context.Context, network, host string) ([]net.IP, error) {
		return nil, errors.New("lookup must not be called for IPv4 request")
	}}

	var (
		mu     sync.Mutex
		events []testBytesEvent
	)
	srv := NewServer(Options{
		Dial:           dialer.dial,
		LookupIP:       lookup.lookup,
		ConnectTimeout: 2 * time.Second,
		OnBytes: func(tx, rx int64) {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, testBytesEvent{tx: tx, rx: rx})
		},
	})

	client, done := testStartServeConn(t, context.Background(), srv)
	rep, raw := testHandshake(t, client, testReqIPv4(cmdConnect, net.ParseIP("1.1.1.1"), 443))
	if rep.ver != socksVersion || rep.rep != repSucceeded || rep.rsv != 0 || rep.atyp != atypIPv4 {
		t.Fatalf("reply = %+v (raw %x), want successful IPv4 reply", rep, raw)
	}
	if !rep.addr.Equal(bound.IP) || rep.port != uint16(bound.Port) {
		t.Fatalf("bound address = %v:%d, want %v:%d", rep.addr, rep.port, bound.IP, bound.Port)
	}

	calls := dialer.Calls()
	if len(calls) != 1 {
		t.Fatalf("Dial called %d times, want 1", len(calls))
	}
	if calls[0].network != "tcp" || calls[0].addr != "1.1.1.1:443" {
		t.Fatalf("Dial args = (%q, %q), want (tcp, 1.1.1.1:443)", calls[0].network, calls[0].addr)
	}
	if !calls[0].hasDeadline {
		t.Fatal("Dial context has no deadline")
	}
	if len(lookup.Calls()) != 0 {
		t.Fatalf("LookupIP called %d times for IPv4 request, want 0", len(lookup.Calls()))
	}

	payload := []byte("hello socks5")
	if err := writeFull(client, payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echoed payload = %q, want %q", got, payload)
	}

	_ = client.Close()
	if err := testWait(t, done, 3*time.Second); err != nil {
		t.Fatalf("ServeConn returned %v, want nil", err)
	}
	select {
	case <-echoDone:
	case <-time.After(2 * time.Second):
		t.Fatal("echo goroutine did not exit")
	}

	mu.Lock()
	defer mu.Unlock()
	want := testBytesEvent{tx: int64(len(payload)), rx: int64(len(payload))}
	if len(events) != 1 || events[0] != want {
		t.Fatalf("OnBytes events = %+v, want [%+v]", events, want)
	}
}

func TestConnectIPv6Success(t *testing.T) {
	upstream, echoDone := testEchoPipe(t)
	boundIP := net.ParseIP("2606:4700:4700::1111")
	bound := &net.TCPAddr{IP: boundIP, Port: 8443}
	wrapped := &testAddrConn{Conn: upstream, local: bound}

	dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return wrapped, nil
	}}
	lookup := &testLookup{fn: func(ctx context.Context, network, host string) ([]net.IP, error) {
		return nil, errors.New("lookup must not be called for IPv6 request")
	}}
	var (
		mu     sync.Mutex
		events []testBytesEvent
	)
	srv := NewServer(Options{
		Dial:     dialer.dial,
		LookupIP: lookup.lookup,
		OnBytes: func(tx, rx int64) {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, testBytesEvent{tx: tx, rx: rx})
		},
	})

	client, done := testStartServeConn(t, context.Background(), srv)
	target := net.ParseIP("2606:4700:4700::1111")
	rep, raw := testHandshake(t, client, testReqIPv6(cmdConnect, target, 443))
	if rep.ver != socksVersion || rep.rep != repSucceeded || rep.rsv != 0 || rep.atyp != atypIPv6 {
		t.Fatalf("reply = %+v (raw %x), want successful IPv6 reply", rep, raw)
	}
	if !rep.addr.Equal(boundIP) || rep.port != uint16(bound.Port) {
		t.Fatalf("bound address = %v:%d, want %v:%d", rep.addr, rep.port, boundIP, bound.Port)
	}

	calls := dialer.Calls()
	if len(calls) != 1 || calls[0].network != "tcp" || calls[0].addr != "[2606:4700:4700::1111]:443" {
		t.Fatalf("Dial calls = %+v, want one call to tcp [2606:4700:4700::1111]:443", calls)
	}
	if len(lookup.Calls()) != 0 {
		t.Fatalf("LookupIP called %d times for IPv6 request, want 0", len(lookup.Calls()))
	}

	payload := []byte("ipv6-payload")
	if err := writeFull(client, payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echoed payload = %q, want %q", got, payload)
	}

	_ = client.Close()
	if err := testWait(t, done, 3*time.Second); err != nil {
		t.Fatalf("ServeConn returned %v, want nil", err)
	}
	select {
	case <-echoDone:
	case <-time.After(2 * time.Second):
		t.Fatal("echo goroutine did not exit")
	}

	mu.Lock()
	defer mu.Unlock()
	want := testBytesEvent{tx: int64(len(payload)), rx: int64(len(payload))}
	if len(events) != 1 || events[0] != want {
		t.Fatalf("OnBytes events = %+v, want [%+v]", events, want)
	}
}

func TestConnectDomainSuccess(t *testing.T) {
	tests := []struct {
		name         string
		domain       string
		port         uint16
		resolved     []net.IP
		wantDialAddr string
	}{
		{
			name:         "public IPv4 chosen first from mixed family",
			domain:       "example.com",
			port:         443,
			resolved:     []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("2606:4700:4700::1111")},
			wantDialAddr: "1.1.1.1:443",
		},
		{
			name:         "public IPv6",
			domain:       "ipv6.example",
			port:         8443,
			resolved:     []net.IP{net.ParseIP("2606:4700:4700::1111")},
			wantDialAddr: "[2606:4700:4700::1111]:8443",
		},
		{
			name:         "public IPv4-mapped IPv6 canonicalized",
			domain:       "mapped.example",
			port:         8080,
			resolved:     []net.IP{net.ParseIP("::ffff:1.1.1.1")},
			wantDialAddr: "1.1.1.1:8080",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			upstream, echoDone := testEchoPipe(t)
			bound := &net.TCPAddr{IP: net.ParseIP("93.184.216.34"), Port: 1234}
			wrapped := &testAddrConn{Conn: upstream, local: bound}

			dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return wrapped, nil
			}}
			lookupCount := 0
			lookup := &testLookup{}
			lookup.fn = func(ctx context.Context, network, host string) ([]net.IP, error) {
				lookupCount++
				if lookupCount > 1 {
					// If the server re-resolved the domain, it would get a
					// blocked address and fail.
					return []net.IP{net.ParseIP("127.0.0.1")}, nil
				}
				return tc.resolved, nil
			}

			var (
				mu     sync.Mutex
				events []testBytesEvent
			)
			srv := NewServer(Options{
				Dial:     dialer.dial,
				LookupIP: lookup.lookup,
				OnBytes: func(tx, rx int64) {
					mu.Lock()
					defer mu.Unlock()
					events = append(events, testBytesEvent{tx: tx, rx: rx})
				},
			})

			client, done := testStartServeConn(t, context.Background(), srv)
			rep, raw := testHandshake(t, client, testReqDomain(cmdConnect, tc.domain, tc.port))
			if rep.ver != socksVersion || rep.rep != repSucceeded || rep.rsv != 0 {
				t.Fatalf("reply = %+v (raw %x), want success", rep, raw)
			}

			lookupCalls := lookup.Calls()
			if len(lookupCalls) != 1 {
				t.Fatalf("LookupIP called %d times, want 1", len(lookupCalls))
			}
			if lookupCalls[0].network != "ip" || lookupCalls[0].host != tc.domain {
				t.Fatalf("LookupIP args = (%q, %q), want (ip, %q)", lookupCalls[0].network, lookupCalls[0].host, tc.domain)
			}
			dialCalls := dialer.Calls()
			if len(dialCalls) != 1 {
				t.Fatalf("Dial called %d times, want 1", len(dialCalls))
			}
			if dialCalls[0].network != "tcp" || dialCalls[0].addr != tc.wantDialAddr {
				t.Fatalf("Dial args = (%q, %q), want (tcp, %q)", dialCalls[0].network, dialCalls[0].addr, tc.wantDialAddr)
			}
			if dialCalls[0].addr == net.JoinHostPort(tc.domain, fmt.Sprint(tc.port)) {
				t.Fatalf("Dial received hostname %q instead of resolved IP literal", dialCalls[0].addr)
			}

			payload := []byte("domain-payload")
			if err := writeFull(client, payload); err != nil {
				t.Fatalf("write payload: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(client, got); err != nil {
				t.Fatalf("read echoed payload: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echoed payload = %q, want %q", got, payload)
			}

			_ = client.Close()
			if err := testWait(t, done, 3*time.Second); err != nil {
				t.Fatalf("ServeConn returned %v, want nil", err)
			}
			select {
			case <-echoDone:
			case <-time.After(2 * time.Second):
				t.Fatal("echo goroutine did not exit")
			}

			if lookupCount != 1 {
				t.Fatalf("LookupIP invocation count = %d, want 1 (must never re-resolve)", lookupCount)
			}
			if len(lookup.Calls()) != 1 {
				t.Fatalf("LookupIP recorded %d calls after relay, want 1", len(lookup.Calls()))
			}

			mu.Lock()
			defer mu.Unlock()
			want := testBytesEvent{tx: int64(len(payload)), rx: int64(len(payload))}
			if len(events) != 1 || events[0] != want {
				t.Fatalf("OnBytes events = %+v, want [%+v]", events, want)
			}
		})
	}
}

func TestBlockedDirectAddresses(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		atyp byte
	}{
		{name: "ipv4 loopback", ip: "127.0.0.1", atyp: atypIPv4},
		{name: "ipv4 rfc1918 10/8", ip: "10.1.2.3", atyp: atypIPv4},
		{name: "ipv4 rfc1918 172.16/12", ip: "172.16.0.1", atyp: atypIPv4},
		{name: "ipv4 rfc1918 192.168/16", ip: "192.168.1.1", atyp: atypIPv4},
		{name: "ipv4 cloud metadata", ip: "169.254.169.254", atyp: atypIPv4},
		{name: "ipv4 cgnat", ip: "100.64.0.1", atyp: atypIPv4},
		{name: "ipv4 this-network", ip: "0.0.0.1", atyp: atypIPv4},
		{name: "ipv4 multicast", ip: "224.0.0.1", atyp: atypIPv4},
		{name: "ipv4 reserved", ip: "240.0.0.1", atyp: atypIPv4},
		{name: "ipv4 broadcast", ip: "255.255.255.255", atyp: atypIPv4},
		{name: "ipv6 loopback", ip: "::1", atyp: atypIPv6},
		{name: "ipv6 unspecified", ip: "::", atyp: atypIPv6},
		{name: "ipv6 ula fc00::/7", ip: "fc00::1", atyp: atypIPv6},
		{name: "ipv6 ula fd12::/8", ip: "fd12::1", atyp: atypIPv6},
		{name: "ipv6 link-local", ip: "fe80::1", atyp: atypIPv6},
		{name: "ipv6 multicast", ip: "ff02::1", atyp: atypIPv6},
		{name: "mapped loopback", ip: "::ffff:127.0.0.1", atyp: atypIPv6},
		{name: "mapped rfc1918 192.168/16", ip: "::ffff:192.168.0.1", atyp: atypIPv6},
		{name: "mapped rfc1918 10/8", ip: "::ffff:10.0.0.5", atyp: atypIPv6},
		{name: "mapped cloud metadata", ip: "::ffff:169.254.169.254", atyp: atypIPv6},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return nil, errors.New("Dial must never be invoked for blocked targets")
			}}
			lookup := &testLookup{fn: func(ctx context.Context, network, host string) ([]net.IP, error) {
				return nil, errors.New("LookupIP must never be invoked for IP literals")
			}}
			srv := NewServer(Options{Dial: dialer.dial, LookupIP: lookup.lookup})
			client, done := testStartServeConn(t, context.Background(), srv)

			ip := net.ParseIP(tc.ip)
			var req []byte
			switch tc.atyp {
			case atypIPv4:
				req = testReqIPv4(cmdConnect, ip, 80)
			case atypIPv6:
				req = testReqIPv6(cmdConnect, ip, 80)
			default:
				t.Fatalf("bad test atyp %d", tc.atyp)
			}

			rep, raw := testHandshake(t, client, req)
			testAssertFailureReply(t, rep, raw, repNotAllowed)

			if err := testWait(t, done, 3*time.Second); err == nil {
				t.Fatal("ServeConn returned nil for a blocked address")
			}
			if calls := dialer.Calls(); len(calls) != 0 {
				t.Fatalf("Dial called %d times for blocked target %s, want 0: %+v", len(calls), tc.ip, calls)
			}
			if calls := lookup.Calls(); len(calls) != 0 {
				t.Fatalf("LookupIP called %d times for blocked IP literal, want 0: %+v", len(calls), calls)
			}
		})
	}
}

func TestDNSRebindingAndMixedRecords(t *testing.T) {
	tests := []struct {
		name      string
		domain    string
		resolved  []net.IP
		lookupErr error
		wantRep   byte
	}{
		{
			name:     "mixed public ipv4 and loopback",
			domain:   "rebind.example",
			resolved: []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("127.0.0.1")},
			wantRep:  repNotAllowed,
		},
		{
			name:     "private only",
			domain:   "internal.example",
			resolved: []net.IP{net.ParseIP("192.168.1.10")},
			wantRep:  repNotAllowed,
		},
		{
			name:     "private first then public",
			domain:   "private-first.example",
			resolved: []net.IP{net.ParseIP("10.0.0.5"), net.ParseIP("1.1.1.1")},
			wantRep:  repNotAllowed,
		},
		{
			name:     "mixed public ipv6 and loopback",
			domain:   "rebind6.example",
			resolved: []net.IP{net.ParseIP("2606:4700:4700::1111"), net.ParseIP("::1")},
			wantRep:  repNotAllowed,
		},
		{
			name:     "mixed public and mapped metadata",
			domain:   "rebind-mapped.example",
			resolved: []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("::ffff:169.254.169.254")},
			wantRep:  repNotAllowed,
		},
		{
			name:     "invalid resolved IP treated as blocked",
			domain:   "invalid-ip.example",
			resolved: []net.IP{{1, 2, 3}},
			wantRep:  repNotAllowed,
		},
		{
			name:      "resolver error is host unreachable",
			domain:    "nxdomain.example",
			lookupErr: errors.New("no such host"),
			wantRep:   repHostUnreachable,
		},
		{
			name:     "empty resolver result is host unreachable",
			domain:   "empty.example",
			resolved: []net.IP{},
			wantRep:  repHostUnreachable,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return nil, errors.New("Dial must never be invoked for rejected resolutions")
			}}
			lookup := &testLookup{fn: func(ctx context.Context, network, host string) ([]net.IP, error) {
				if tc.lookupErr != nil {
					return nil, tc.lookupErr
				}
				return tc.resolved, nil
			}}
			srv := NewServer(Options{Dial: dialer.dial, LookupIP: lookup.lookup})
			client, done := testStartServeConn(t, context.Background(), srv)

			rep, raw := testHandshake(t, client, testReqDomain(cmdConnect, tc.domain, 443))
			testAssertFailureReply(t, rep, raw, tc.wantRep)

			if err := testWait(t, done, 3*time.Second); err == nil {
				t.Fatal("ServeConn returned nil for rejected domain resolution")
			}
			if calls := dialer.Calls(); len(calls) != 0 {
				t.Fatalf("Dial called %d times, want 0: %+v", len(calls), calls)
			}
			lookupCalls := lookup.Calls()
			if len(lookupCalls) != 1 {
				t.Fatalf("LookupIP called %d times, want 1", len(lookupCalls))
			}
			if lookupCalls[0].network != "ip" || lookupCalls[0].host != tc.domain {
				t.Fatalf("LookupIP args = (%q, %q), want (ip, %q)", lookupCalls[0].network, lookupCalls[0].host, tc.domain)
			}
		})
	}
}

func TestUnsupportedCommand(t *testing.T) {
	tests := []struct {
		name string
		req  []byte
	}{
		{name: "BIND", req: testReqIPv4(0x02, net.ParseIP("1.1.1.1"), 80)},
		{name: "UDP ASSOCIATE with domain", req: testReqDomain(0x03, "example.com", 53)},
		{name: "unknown command 0x04 with IPv6", req: testReqIPv6(0x04, net.ParseIP("2606:4700:4700::1111"), 443)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return nil, errors.New("Dial must not be invoked for unsupported commands")
			}}
			lookup := &testLookup{fn: func(ctx context.Context, network, host string) ([]net.IP, error) {
				return nil, errors.New("LookupIP must not be invoked for unsupported commands")
			}}
			srv := NewServer(Options{Dial: dialer.dial, LookupIP: lookup.lookup})
			client, done := testStartServeConn(t, context.Background(), srv)

			rep, raw := testHandshake(t, client, tc.req)
			testAssertFailureReply(t, rep, raw, repCommandNotSupported)

			if err := testWait(t, done, 3*time.Second); err == nil {
				t.Fatal("ServeConn returned nil for unsupported command")
			}
			if calls := dialer.Calls(); len(calls) != 0 {
				t.Fatalf("Dial called %d times, want 0", len(calls))
			}
			if calls := lookup.Calls(); len(calls) != 0 {
				t.Fatalf("LookupIP called %d times, want 0", len(calls))
			}
		})
	}
}

func TestUnsupportedAddressType(t *testing.T) {
	for _, atyp := range []byte{0x00, 0x02, 0x05, 0xFF} {
		t.Run(fmt.Sprintf("atyp 0x%02x", atyp), func(t *testing.T) {
			dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return nil, errors.New("Dial must not be invoked for unsupported ATYP")
			}}
			lookup := &testLookup{fn: func(ctx context.Context, network, host string) ([]net.IP, error) {
				return nil, errors.New("LookupIP must not be invoked for unsupported ATYP")
			}}
			srv := NewServer(Options{Dial: dialer.dial, LookupIP: lookup.lookup})
			client, done := testStartServeConn(t, context.Background(), srv)

			req := []byte{socksVersion, cmdConnect, 0x00, atyp}
			rep, raw := testHandshake(t, client, req)
			testAssertFailureReply(t, rep, raw, repAddrNotSupported)

			if err := testWait(t, done, 3*time.Second); err == nil {
				t.Fatal("ServeConn returned nil for unsupported address type")
			}
			if calls := dialer.Calls(); len(calls) != 0 {
				t.Fatalf("Dial called %d times, want 0", len(calls))
			}
			if calls := lookup.Calls(); len(calls) != 0 {
				t.Fatalf("LookupIP called %d times, want 0", len(calls))
			}
		})
	}
}

func TestAuthMethodNegotiation(t *testing.T) {
	tests := []struct {
		name         string
		greeting     []byte
		wantReply    []byte
		wantAccepted bool
	}{
		{
			name:         "no-auth single method",
			greeting:     []byte{socksVersion, 1, methodNoAuth},
			wantReply:    []byte{socksVersion, methodNoAuth},
			wantAccepted: true,
		},
		{
			name:         "no-auth among multiple methods",
			greeting:     []byte{socksVersion, 3, 0x01, 0x02, methodNoAuth},
			wantReply:    []byte{socksVersion, methodNoAuth},
			wantAccepted: true,
		},
		{
			name:      "username password only",
			greeting:  []byte{socksVersion, 1, 0x02},
			wantReply: []byte{socksVersion, methodNoAcceptable},
		},
		{
			name:      "multiple methods without no-auth",
			greeting:  []byte{socksVersion, 2, 0x01, 0x02},
			wantReply: []byte{socksVersion, methodNoAcceptable},
		},
		{
			name:      "zero methods",
			greeting:  []byte{socksVersion, 0},
			wantReply: []byte{socksVersion, methodNoAcceptable},
		},
		{
			name:      "non-v5 greeting",
			greeting:  []byte{0x04, 1, methodNoAuth},
			wantReply: []byte{socksVersion, methodNoAcceptable},
		},
		{
			name:      "non-v5 greeting zero methods",
			greeting:  []byte{0x04, 0},
			wantReply: []byte{socksVersion, methodNoAcceptable},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return nil, errors.New("Dial must not be invoked during auth negotiation")
			}}
			srv := NewServer(Options{Dial: dialer.dial})
			client, done := testStartServeConn(t, context.Background(), srv)

			reply := testGreeting(t, client, tc.greeting)
			if !bytes.Equal(reply, tc.wantReply) {
				t.Fatalf("method reply = %x, want %x", reply, tc.wantReply)
			}

			if tc.wantAccepted {
				_ = client.Close()
			}
			err := testWait(t, done, 3*time.Second)
			if err == nil {
				t.Fatal("ServeConn returned nil after auth negotiation without a request")
			}
			if calls := dialer.Calls(); len(calls) != 0 {
				t.Fatalf("Dial called %d times, want 0", len(calls))
			}
		})
	}
}

func TestInvalidRequestVersion(t *testing.T) {
	dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("Dial must not be invoked for invalid request version")
	}}
	srv := NewServer(Options{Dial: dialer.dial})
	client, done := testStartServeConn(t, context.Background(), srv)

	resp := testGreeting(t, client, []byte{socksVersion, 1, methodNoAuth})
	if !bytes.Equal(resp, []byte{socksVersion, methodNoAuth}) {
		t.Fatalf("method reply = %x, want 0500", resp)
	}
	// Only the 4-byte request header is sent: the server rejects the version
	// before it knows the address type payload length.
	if err := writeFull(client, []byte{0x04, cmdConnect, 0x00, atypIPv4}); err != nil {
		t.Fatalf("write request header: %v", err)
	}
	rep, raw, err := testReadReply(client)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	testAssertFailureReply(t, rep, raw, repGeneralFailure)

	if err := testWait(t, done, 3*time.Second); err == nil {
		t.Fatal("ServeConn returned nil for invalid request version")
	}
	if calls := dialer.Calls(); len(calls) != 0 {
		t.Fatalf("Dial called %d times, want 0", len(calls))
	}
}

func TestDialFailureReplies(t *testing.T) {
	tests := []struct {
		name    string
		dialErr error
		wantRep byte
	}{
		{
			name:    "connection refused net.OpError",
			dialErr: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
			wantRep: repConnectionRefused,
		},
		{
			name:    "connection refused wrapped",
			dialErr: fmt.Errorf("dial failed: %w", syscall.ECONNREFUSED),
			wantRep: repConnectionRefused,
		},
		{
			name:    "generic unreachable error",
			dialErr: errors.New("no route to host"),
			wantRep: repHostUnreachable,
		},
		{
			name:    "context deadline exceeded",
			dialErr: context.DeadlineExceeded,
			wantRep: repHostUnreachable,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return nil, tc.dialErr
			}}
			var (
				mu     sync.Mutex
				events []testBytesEvent
			)
			srv := NewServer(Options{
				Dial: dialer.dial,
				OnBytes: func(tx, rx int64) {
					mu.Lock()
					defer mu.Unlock()
					events = append(events, testBytesEvent{tx: tx, rx: rx})
				},
			})
			client, done := testStartServeConn(t, context.Background(), srv)

			rep, raw := testHandshake(t, client, testReqIPv4(cmdConnect, net.ParseIP("1.1.1.1"), 443))
			testAssertFailureReply(t, rep, raw, tc.wantRep)

			if err := testWait(t, done, 3*time.Second); err == nil {
				t.Fatal("ServeConn returned nil after dial failure")
			}
			calls := dialer.Calls()
			if len(calls) != 1 || calls[0].addr != "1.1.1.1:443" {
				t.Fatalf("Dial calls = %+v, want one call to 1.1.1.1:443", calls)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(events) != 0 {
				t.Fatalf("OnBytes called %d times on dial failure, want 0", len(events))
			}
		})
	}
}

func TestConnectTimeout(t *testing.T) {
	t.Run("dial observes ConnectTimeout deadline", func(t *testing.T) {
		type observation struct {
			hasDeadline bool
			remaining   time.Duration
			waited      time.Duration
			err         error
		}
		obsCh := make(chan observation, 1)
		timeout := 40 * time.Millisecond
		dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
			deadline, ok := ctx.Deadline()
			var remaining time.Duration
			if ok {
				remaining = time.Until(deadline)
			}
			start := time.Now()
			<-ctx.Done()
			obsCh <- observation{
				hasDeadline: ok,
				remaining:   remaining,
				waited:      time.Since(start),
				err:         ctx.Err(),
			}
			return nil, ctx.Err()
		}}
		srv := NewServer(Options{Dial: dialer.dial, ConnectTimeout: timeout})
		client, done := testStartServeConn(t, context.Background(), srv)
		start := time.Now()
		rep, raw := testHandshake(t, client, testReqIPv4(cmdConnect, net.ParseIP("1.1.1.1"), 443))
		elapsed := time.Since(start)
		testAssertFailureReply(t, rep, raw, repHostUnreachable)
		if err := testWait(t, done, 3*time.Second); err == nil {
			t.Fatal("ServeConn returned nil after dial timeout")
		}

		obs := <-obsCh
		if !obs.hasDeadline {
			t.Fatal("Dial context had no deadline")
		}
		if obs.remaining <= 0 || obs.remaining > 500*time.Millisecond {
			t.Fatalf("Dial deadline remaining = %v, want within (0, 500ms]", obs.remaining)
		}
		if !errors.Is(obs.err, context.DeadlineExceeded) {
			t.Fatalf("Dial context error = %v, want context.DeadlineExceeded", obs.err)
		}
		if elapsed < timeout/2 {
			t.Fatalf("connection failed after %v, expected to wait for ~%v timeout", elapsed, timeout)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("connection took %v, timeout enforcement too slow", elapsed)
		}
	})

	t.Run("lookup observes ConnectTimeout deadline", func(t *testing.T) {
		type observation struct {
			hasDeadline bool
			remaining   time.Duration
			err         error
		}
		obsCh := make(chan observation, 1)
		timeout := 40 * time.Millisecond
		dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("Dial must not be invoked after lookup timeout")
		}}
		lookup := &testLookup{fn: func(ctx context.Context, network, host string) ([]net.IP, error) {
			deadline, ok := ctx.Deadline()
			var remaining time.Duration
			if ok {
				remaining = time.Until(deadline)
			}
			<-ctx.Done()
			obsCh <- observation{hasDeadline: ok, remaining: remaining, err: ctx.Err()}
			return nil, ctx.Err()
		}}
		srv := NewServer(Options{Dial: dialer.dial, LookupIP: lookup.lookup, ConnectTimeout: timeout})
		client, done := testStartServeConn(t, context.Background(), srv)
		start := time.Now()
		rep, raw := testHandshake(t, client, testReqDomain(cmdConnect, "slow.example", 443))
		elapsed := time.Since(start)
		testAssertFailureReply(t, rep, raw, repHostUnreachable)
		if err := testWait(t, done, 3*time.Second); err == nil {
			t.Fatal("ServeConn returned nil after lookup timeout")
		}

		obs := <-obsCh
		if !obs.hasDeadline {
			t.Fatal("LookupIP context had no deadline")
		}
		if obs.remaining <= 0 || obs.remaining > 500*time.Millisecond {
			t.Fatalf("LookupIP deadline remaining = %v, want within (0, 500ms]", obs.remaining)
		}
		if !errors.Is(obs.err, context.DeadlineExceeded) {
			t.Fatalf("LookupIP context error = %v, want context.DeadlineExceeded", obs.err)
		}
		if elapsed < timeout/2 || elapsed > 2*time.Second {
			t.Fatalf("lookup timeout elapsed = %v, want between %v and 2s", elapsed, timeout/2)
		}
		if calls := dialer.Calls(); len(calls) != 0 {
			t.Fatalf("Dial called %d times after lookup timeout, want 0", len(calls))
		}
	})
}

func TestNewServerDefaults(t *testing.T) {
	srv := NewServer(Options{})
	if srv.connectTimeout != defaultConnectTimeout {
		t.Fatalf("default connectTimeout = %v, want %v", srv.connectTimeout, defaultConnectTimeout)
	}
	if defaultConnectTimeout != 15*time.Second {
		t.Fatalf("defaultConnectTimeout = %v, want 15s", defaultConnectTimeout)
	}
	if srv.dial == nil {
		t.Fatal("default Dial is nil")
	}
	if srv.lookupIP == nil {
		t.Fatal("default LookupIP is nil")
	}
	if cap(srv.sem) != defaultMaxConcurrentConns {
		t.Fatalf("default semaphore capacity = %d, want %d", cap(srv.sem), defaultMaxConcurrentConns)
	}

	custom := 123 * time.Millisecond
	srv2 := NewServer(Options{ConnectTimeout: custom})
	if srv2.connectTimeout != custom {
		t.Fatalf("connectTimeout = %v, want %v", srv2.connectTimeout, custom)
	}

	srv3 := NewServer(Options{ConnectTimeout: -time.Second, MaxConcurrentConns: -5})
	if srv3.connectTimeout != defaultConnectTimeout {
		t.Fatalf("negative connectTimeout = %v, want default %v", srv3.connectTimeout, defaultConnectTimeout)
	}
	if cap(srv3.sem) != defaultMaxConcurrentConns {
		t.Fatalf("negative MaxConcurrentConns semaphore capacity = %d, want %d", cap(srv3.sem), defaultMaxConcurrentConns)
	}

	srv4 := NewServer(Options{MaxConcurrentConns: 3})
	if cap(srv4.sem) != 3 {
		t.Fatalf("custom semaphore capacity = %d, want 3", cap(srv4.sem))
	}
}

func TestPublicBoundaryIPsReachDial(t *testing.T) {
	tests := []struct {
		name string
		ip   string
	}{
		{name: "1.1.1.1", ip: "1.1.1.1"},
		{name: "8.8.8.8", ip: "8.8.8.8"},
		{name: "93.184.216.34", ip: "93.184.216.34"},
		{name: "172.15.255.255", ip: "172.15.255.255"},
		{name: "172.32.0.1", ip: "172.32.0.1"},
		{name: "100.63.255.255", ip: "100.63.255.255"},
		{name: "100.128.0.1", ip: "100.128.0.1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return nil, errors.New("stop after dial")
			}}
			srv := NewServer(Options{Dial: dialer.dial})
			client, done := testStartServeConn(t, context.Background(), srv)
			wantAddr := net.JoinHostPort(tc.ip, "443")
			rep, raw := testHandshake(t, client, testReqIPv4(cmdConnect, net.ParseIP(tc.ip), 443))
			testAssertFailureReply(t, rep, raw, repHostUnreachable)
			if err := testWait(t, done, 3*time.Second); err == nil {
				t.Fatal("ServeConn returned nil after dial failure")
			}
			calls := dialer.Calls()
			if len(calls) != 1 || calls[0].addr != wantAddr {
				t.Fatalf("Dial calls = %+v, want one call to %s", calls, wantAddr)
			}
		})
	}
}

func TestRelayAsymmetricByteAccounting(t *testing.T) {
	upClient, upServer := net.Pipe()
	t.Cleanup(func() {
		_ = upClient.Close()
		_ = upServer.Close()
	})
	dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return upClient, nil
	}}
	var (
		mu     sync.Mutex
		events []testBytesEvent
	)
	srv := NewServer(Options{
		Dial: dialer.dial,
		OnBytes: func(tx, rx int64) {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, testBytesEvent{tx: tx, rx: rx})
		},
	})
	client, done := testStartServeConn(t, context.Background(), srv)
	rep, raw := testHandshake(t, client, testReqIPv4(cmdConnect, net.ParseIP("8.8.8.8"), 53))
	if rep.rep != repSucceeded {
		t.Fatalf("reply = %+v (raw %x), want success", rep, raw)
	}

	payload := []byte("hello")                // 5 bytes client -> upstream
	response := []byte("hello from upstream") // 18 bytes upstream -> client

	upstreamErr := make(chan error, 1)
	go func() {
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(upServer, buf); err != nil {
			upstreamErr <- fmt.Errorf("read payload: %w", err)
			return
		}
		if !bytes.Equal(buf, payload) {
			upstreamErr <- fmt.Errorf("upstream got %q, want %q", buf, payload)
			return
		}
		if err := writeFull(upServer, response); err != nil {
			upstreamErr <- fmt.Errorf("write response: %w", err)
			return
		}
		_ = upServer.Close()
		upstreamErr <- nil
	}()

	if err := writeFull(client, payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(response))
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatalf("read response: %v", err)
	}
	if !bytes.Equal(got, response) {
		t.Fatalf("response = %q, want %q", got, response)
	}
	_ = client.Close()

	select {
	case err := <-upstreamErr:
		if err != nil {
			t.Fatalf("upstream failure: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream goroutine did not finish")
	}
	if err := testWait(t, done, 3*time.Second); err != nil {
		t.Fatalf("ServeConn returned %v, want nil", err)
	}

	mu.Lock()
	defer mu.Unlock()
	want := testBytesEvent{tx: int64(len(payload)), rx: int64(len(response))}
	if len(events) != 1 || events[0] != want {
		t.Fatalf("OnBytes events = %+v, want [%+v]", events, want)
	}
}

func TestRelayContextCancellation(t *testing.T) {
	upClient, upServer := net.Pipe()
	t.Cleanup(func() {
		_ = upClient.Close()
		_ = upServer.Close()
	})
	dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return upClient, nil
	}}
	var (
		mu     sync.Mutex
		events []testBytesEvent
	)
	srv := NewServer(Options{
		Dial: dialer.dial,
		OnBytes: func(tx, rx int64) {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, testBytesEvent{tx: tx, rx: rx})
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, done := testStartServeConn(t, ctx, srv)
	rep, raw := testHandshake(t, client, testReqIPv4(cmdConnect, net.ParseIP("1.1.1.1"), 443))
	if rep.rep != repSucceeded {
		t.Fatalf("reply = %+v (raw %x), want success", rep, raw)
	}

	cancel()
	err := testWait(t, done, 3*time.Second)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ServeConn returned %v, want context.Canceled", err)
	}

	// The upstream half must be closed when the context is canceled.
	_ = upServer.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, err := upServer.Read(buf); err == nil {
		t.Fatal("upstream connection still open after context cancellation")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("upstream connection was not closed on context cancellation: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 {
		t.Fatalf("OnBytes called %d times, want 1", len(events))
	}
}

func TestServeConnWithAlreadyCanceledContext(t *testing.T) {
	dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("Dial must not be invoked with canceled context")
	}}
	srv := NewServer(Options{Dial: dialer.dial})
	client, server := net.Pipe()
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := srv.ServeConn(ctx, server)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ServeConn returned %v, want context.Canceled", err)
	}
	if calls := dialer.Calls(); len(calls) != 0 {
		t.Fatalf("Dial called %d times, want 0", len(calls))
	}
}

func TestServeEndToEnd(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if ln == nil {
		t.Fatal("nil listener")
	}

	dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
		upClient, upServer := net.Pipe()
		go func() {
			defer upServer.Close()
			_, _ = io.Copy(upServer, upServer)
		}()
		return upClient, nil
	}}
	bytesCh := make(chan testBytesEvent, 8)
	srv := NewServer(Options{
		Dial: dialer.dial,
		OnBytes: func(tx, rx int64) {
			bytesCh <- testBytesEvent{tx: tx, rx: rx}
		},
	})

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ln)
	}()

	// First connection is kept open to verify Serve handles connections
	// concurrently instead of serially.
	client1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial listener client1: %v", err)
	}
	t.Cleanup(func() { _ = client1.Close() })
	rep1, raw1 := testHandshake(t, client1, testReqIPv4(cmdConnect, net.ParseIP("1.1.1.1"), 80))
	if rep1.ver != socksVersion || rep1.rep != repSucceeded {
		t.Fatalf("client1 reply = %+v (raw %x), want success", rep1, raw1)
	}

	client2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial listener client2: %v", err)
	}
	t.Cleanup(func() { _ = client2.Close() })
	rep2, raw2 := testHandshake(t, client2, testReqIPv4(cmdConnect, net.ParseIP("1.1.1.1"), 80))
	if rep2.ver != socksVersion || rep2.rep != repSucceeded {
		t.Fatalf("client2 reply = %+v (raw %x), want success", rep2, raw2)
	}

	// Echo on client2 while client1 remains open.
	if err := writeFull(client2, []byte("two")); err != nil {
		t.Fatalf("client2 write: %v", err)
	}
	got2 := make([]byte, 3)
	if _, err := io.ReadFull(client2, got2); err != nil {
		t.Fatalf("client2 read: %v", err)
	}
	if string(got2) != "two" {
		t.Fatalf("client2 echo = %q, want two", got2)
	}
	_ = client2.Close()

	if err := writeFull(client1, []byte("one")); err != nil {
		t.Fatalf("client1 write: %v", err)
	}
	got1 := make([]byte, 3)
	if _, err := io.ReadFull(client1, got1); err != nil {
		t.Fatalf("client1 read: %v", err)
	}
	if string(got1) != "one" {
		t.Fatalf("client1 echo = %q, want one", got1)
	}
	_ = client1.Close()

	for i := 0; i < 2; i++ {
		select {
		case ev := <-bytesCh:
			if ev.tx != 3 || ev.rx != 3 {
				t.Fatalf("OnBytes event %d = %+v, want tx=3 rx=3", i, ev)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for OnBytes event %d", i)
		}
	}

	calls := dialer.Calls()
	if len(calls) != 2 {
		t.Fatalf("Dial called %d times, want 2", len(calls))
	}
	for i, c := range calls {
		if c.network != "tcp" || c.addr != "1.1.1.1:80" {
			t.Fatalf("Dial call %d = (%q, %q), want (tcp, 1.1.1.1:80)", i, c.network, c.addr)
		}
	}

	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("Serve returned %v after listener close, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after listener close")
	}
}

type testErrListener struct {
	err error
}

func (l testErrListener) Accept() (net.Conn, error) { return nil, l.err }
func (l testErrListener) Close() error              { return nil }
func (l testErrListener) Addr() net.Addr            { return &net.TCPAddr{} }

func TestServeReturnsAcceptError(t *testing.T) {
	want := errors.New("accept failed")
	srv := NewServer(Options{})
	if err := srv.Serve(testErrListener{err: want}); !errors.Is(err, want) {
		t.Fatalf("Serve returned %v, want %v", err, want)
	}
}

func TestHandshakeReadDeadlineSilentClient(t *testing.T) {
	timeout := 80 * time.Millisecond
	srv := NewServer(Options{ConnectTimeout: timeout})
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- srv.ServeConn(context.Background(), server)
	}()

	var err error
	select {
	case err = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeConn did not return for silent client")
	}
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("ServeConn returned nil for silent client")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("ServeConn error = %v, want timeout error", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("handshake deadline took %v, want ~%v", elapsed, timeout)
	}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, rerr := client.Read(one[:]); rerr == nil {
		t.Fatal("client connection still open after handshake deadline")
	}
}

func TestMaxConcurrentConnsRejectsExcessAndReleasesSlot(t *testing.T) {
	firstUpstream, firstEchoDone := testEchoPipe(t)
	secondUpstream, secondEchoDone := testEchoPipe(t)
	var dialCalls atomic.Int32
	dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dialCalls.Add(1) == 1 {
			return firstUpstream, nil
		}
		return secondUpstream, nil
	}}
	srv := NewServer(Options{Dial: dialer.dial, MaxConcurrentConns: 1})

	client1, done1 := testStartServeConn(t, context.Background(), srv)
	rep, raw := testHandshake(t, client1, testReqIPv4(cmdConnect, net.ParseIP("1.1.1.1"), 443))
	if rep.rep != repSucceeded {
		t.Fatalf("client1 reply = %+v (raw %x), want success", rep, raw)
	}

	client2, server2 := net.Pipe()
	t.Cleanup(func() { _ = client2.Close() })
	done2 := make(chan error, 1)
	go func() {
		done2 <- srv.ServeConn(context.Background(), server2)
	}()
	err := testWait(t, done2, time.Second)
	if err == nil || !strings.Contains(err.Error(), "max concurrent connections reached") {
		t.Fatalf("second ServeConn error = %v, want max concurrent connections rejection", err)
	}
	_ = client2.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, rerr := client2.Read(one[:]); rerr == nil {
		t.Fatal("rejected client connection was not closed")
	}

	// Closing the first connection must release its slot.
	_ = client1.Close()
	if err := testWait(t, done1, 3*time.Second); err != nil {
		t.Fatalf("client1 ServeConn returned %v, want nil", err)
	}
	select {
	case <-firstEchoDone:
	case <-time.After(2 * time.Second):
		t.Fatal("first echo goroutine did not exit")
	}

	client3, done3 := testStartServeConn(t, context.Background(), srv)
	rep3, raw3 := testHandshake(t, client3, testReqIPv4(cmdConnect, net.ParseIP("1.1.1.1"), 443))
	if rep3.rep != repSucceeded {
		t.Fatalf("client3 reply = %+v (raw %x), want success after slot release", rep3, raw3)
	}
	payload := []byte("slot-released")
	if err := writeFull(client3, payload); err != nil {
		t.Fatalf("client3 write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(client3, got); err != nil {
		t.Fatalf("client3 read echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("client3 echo = %q, want %q", got, payload)
	}
	_ = client3.Close()
	if err := testWait(t, done3, 3*time.Second); err != nil {
		t.Fatalf("client3 ServeConn returned %v, want nil", err)
	}
	select {
	case <-secondEchoDone:
	case <-time.After(2 * time.Second):
		t.Fatal("second echo goroutine did not exit")
	}
}

func TestOnProgressBatchesMultiMiBTransfer(t *testing.T) {
	upstream, echoDone := testEchoPipe(t)
	bound := &net.TCPAddr{IP: net.ParseIP("93.184.216.34"), Port: 4242}
	wrapped := &testAddrConn{Conn: upstream, local: bound}
	dialer := &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return wrapped, nil
	}}
	var (
		progressCalls atomic.Int64
		progressTx    atomic.Int64
		progressRx    atomic.Int64
		bytesCalls    atomic.Int64
		bytesTx       atomic.Int64
		bytesRx       atomic.Int64
	)
	srv := NewServer(Options{
		Dial: dialer.dial,
		OnProgress: func(tx, rx int64) {
			progressCalls.Add(1)
			progressTx.Add(tx)
			progressRx.Add(rx)
		},
		OnBytes: func(tx, rx int64) {
			bytesCalls.Add(1)
			bytesTx.Add(tx)
			bytesRx.Add(rx)
		},
	})
	client, done := testStartServeConn(t, context.Background(), srv)
	rep, raw := testHandshake(t, client, testReqIPv4(cmdConnect, net.ParseIP("1.1.1.1"), 443))
	if rep.rep != repSucceeded {
		t.Fatalf("reply = %+v (raw %x), want success", rep, raw)
	}

	payload := bytes.Repeat([]byte{0x5a}, 4*1024*1024)
	writeErr := make(chan error, 1)
	go func() {
		if err := client.SetWriteDeadline(time.Now().Add(20 * time.Second)); err != nil {
			writeErr <- err
			return
		}
		_, err := client.Write(payload)
		writeErr <- err
	}()
	got := make([]byte, len(payload))
	if err := client.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatalf("read echoed multi-MiB payload: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write multi-MiB payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echoed multi-MiB payload mismatch")
	}
	_ = client.Close()
	if err := testWait(t, done, 5*time.Second); err != nil {
		t.Fatalf("ServeConn returned %v, want nil", err)
	}
	select {
	case <-echoDone:
	case <-time.After(2 * time.Second):
		t.Fatal("echo goroutine did not exit")
	}

	want := int64(len(payload))
	if progressTx.Load() != want || progressRx.Load() != want {
		t.Fatalf("OnProgress totals = (%d, %d), want (%d, %d)", progressTx.Load(), progressRx.Load(), want, want)
	}
	if bytesCalls.Load() != 1 || bytesTx.Load() != want || bytesRx.Load() != want {
		t.Fatalf("OnBytes = calls=%d (%d, %d), want calls=1 (%d, %d)", bytesCalls.Load(), bytesTx.Load(), bytesRx.Load(), want, want)
	}
	unbatchedCallbacks := int64(2 * (len(payload) / relayBufSize))
	if calls := progressCalls.Load(); calls <= 0 || calls >= unbatchedCallbacks/2 {
		t.Fatalf("OnProgress calls = %d, want batched (< %d; unbatched chunk callbacks ~%d)", calls, unbatchedCallbacks/2, unbatchedCallbacks)
	}
}
