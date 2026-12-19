package sni

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/greyhavenhq/greyproxy/internal/gostcore/bypass"
	"github.com/greyhavenhq/greyproxy/internal/gostcore/chain"
	"github.com/greyhavenhq/greyproxy/internal/gostcore/handler"
	"github.com/greyhavenhq/greyproxy/internal/gostcore/hosts"
	"github.com/greyhavenhq/greyproxy/internal/gostcore/logger"
	xchain "github.com/greyhavenhq/greyproxy/internal/gostx/chain"
	xctx "github.com/greyhavenhq/greyproxy/internal/gostx/ctx"
	xlogger "github.com/greyhavenhq/greyproxy/internal/gostx/logger"
	mdx "github.com/greyhavenhq/greyproxy/internal/gostx/metadata"
)

func TestMain(m *testing.M) {
	// The router and greyproxy's plugins log through the default logger.
	logger.SetDefault(xlogger.Nop())
	os.Exit(m.Run())
}

// testNames are the server names the upstream's certificate covers.
var testNames = []string{"upstream.test", "allowed.test", "denied.test", "pending.test", "silent.test"}

// upstream is a TLS server standing in for the real destination. It records
// the server name each client asked for and counts accepted connections.
type upstream struct {
	srv      *httptest.Server
	port     int
	pool     *x509.CertPool
	cert     *x509.Certificate
	accepted atomic.Int32

	mu   sync.Mutex
	seen []string
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "upstream.test"},
		DNSNames:              testNames,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	u := &upstream{pool: x509.NewCertPool(), cert: cert}
	u.pool.AddCert(cert)

	u.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello from "+r.TLS.ServerName)
	}))
	u.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			u.accepted.Add(1)
		}
	}
	u.srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			u.mu.Lock()
			u.seen = append(u.seen, hello.ServerName)
			u.mu.Unlock()
			return nil, nil
		},
	}
	u.srv.StartTLS()
	t.Cleanup(u.srv.Close)

	_, p, _ := net.SplitHostPort(u.srv.Listener.Addr().String())
	u.port, _ = strconv.Atoi(p)
	return u
}

func (u *upstream) serverNames() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.seen...)
}

// staticHosts maps names to IPs, as gost's hosts mapper does.
type staticHosts map[string]net.IP

func (m staticHosts) Lookup(_ context.Context, _, host string, _ ...hosts.Option) ([]net.IP, bool) {
	if ip, ok := m[host]; ok {
		return []net.IP{ip}, true
	}
	return nil, false
}

type bypassCall struct {
	addr     string
	service  string
	src      string
	clientID string
}

// recordingBypass blocks when block is set and records what it was asked.
type recordingBypass struct {
	block bool

	mu    sync.Mutex
	calls []bypassCall
}

func (b *recordingBypass) IsWhitelist() bool { return false }

func (b *recordingBypass) Contains(ctx context.Context, _, addr string, opts ...bypass.Option) bool {
	var o bypass.Options
	for _, opt := range opts {
		opt(&o)
	}
	c := bypassCall{addr: addr, service: o.Service, clientID: string(xctx.ClientIDFromContext(ctx))}
	if src := xctx.SrcAddrFromContext(ctx); src != nil {
		c.src = src.String()
	}
	b.mu.Lock()
	b.calls = append(b.calls, c)
	b.mu.Unlock()
	return b.block
}

func (b *recordingBypass) recorded() []bypassCall {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]bypassCall(nil), b.calls...)
}

// proxy runs the handler behind a listener on 127.0.0.1, as a gost service
// would: each connection's context carries its source address.
type proxy struct {
	addr     string
	port     int
	accepted atomic.Int32
	errs     chan error
}

func startProxy(t *testing.T, bp bypass.Bypass, names staticHosts, md map[string]any) *proxy {
	t.Helper()
	opts := []handler.Option{
		handler.RouterOption(xchain.NewRouter(
			chain.HostMapperRouterOption(names),
			chain.TimeoutRouterOption(5*time.Second),
		)),
		handler.LoggerOption(xlogger.Nop()),
		handler.ServiceOption("sni-proxy"),
	}
	if bp != nil {
		opts = append(opts, handler.BypassOption(bp))
	}
	h := NewHandler(opts...)
	if err := h.Init(mdx.NewMetadata(md)); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	p := &proxy{addr: ln.Addr().String(), port: ln.Addr().(*net.TCPAddr).Port, errs: make(chan error, 16)}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			p.accepted.Add(1)
			go func() {
				ctx := xctx.ContextWithSrcAddr(context.Background(), conn.RemoteAddr())
				p.errs <- h.Handle(ctx, conn)
			}()
		}
	}()
	return p
}

// nextErr returns the next value Handle returned.
func (p *proxy) nextErr(t *testing.T) error {
	t.Helper()
	select {
	case err := <-p.errs:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("handler did not return")
		return nil
	}
}

// get connects through the proxy with TLS for serverName, verified against
// pool, and returns the response body and the server's leaf certificate.
func get(addr, serverName string, pool *x509.CertPool) (string, *x509.Certificate, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: serverName, RootCAs: pool})
	if err != nil {
		return "", nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+serverName+"\r\nConnection: close\r\n\r\n"); err != nil {
		return "", nil, err
	}
	b, err := io.ReadAll(conn)
	if err != nil {
		return "", nil, err
	}
	return string(b), conn.ConnectionState().PeerCertificates[0], nil
}

func TestForwardsByServerNameWithTLSEndToEnd(t *testing.T) {
	up := newUpstream(t)
	bp := &recordingBypass{}
	p := startProxy(t, bp, staticHosts{"upstream.test": net.IPv4(127, 0, 0, 1)}, map[string]any{"targetPort": up.port})

	body, leaf, err := get(p.addr, "upstream.test", up.pool)
	if err != nil {
		t.Fatalf("request through the SNI proxy: %v", err)
	}
	if !strings.Contains(body, "200 OK") || !strings.HasSuffix(body, "hello from upstream.test") {
		t.Fatalf("unexpected response %q", body)
	}
	// The client verified the upstream's own certificate: the proxy holds no
	// key and terminated nothing.
	if !leaf.Equal(up.cert) {
		t.Fatal("client saw a certificate other than the upstream's")
	}
	if got := up.serverNames(); len(got) != 1 || got[0] != "upstream.test" {
		t.Fatalf("upstream saw server names %v, want [upstream.test]", got)
	}

	calls := bp.recorded()
	if len(calls) != 1 {
		t.Fatalf("bypass consulted %d times, want 1", len(calls))
	}
	want := net.JoinHostPort("upstream.test", strconv.Itoa(up.port))
	if c := calls[0]; c.addr != want || c.service != "sni-proxy" || c.clientID != "" || !strings.HasPrefix(c.src, "127.0.0.1:") {
		t.Fatalf("bypass call %+v, want addr %s, service sni-proxy, no client ID and the client's source address", c, want)
	}
	if err := p.nextErr(t); err != nil {
		t.Fatalf("handler: %v", err)
	}
}

func TestDefaultTargetPortIsTheListenersPort(t *testing.T) {
	bp := &recordingBypass{block: true}
	p := startProxy(t, bp, staticHosts{}, nil)

	_, _, err := get(p.addr, "upstream.test", nil)
	if err == nil {
		t.Fatal("blocked request succeeded")
	}
	calls := bp.recorded()
	if want := net.JoinHostPort("upstream.test", strconv.Itoa(p.port)); len(calls) != 1 || calls[0].addr != want {
		t.Fatalf("bypass calls %+v, want one for %s", calls, want)
	}
}

func TestRefusesClientHelloWithoutServerName(t *testing.T) {
	up := newUpstream(t)
	bp := &recordingBypass{}
	p := startProxy(t, bp, staticHosts{}, map[string]any{"targetPort": up.port})

	// Dialing by IP: Go sends no SNI.
	conn, err := tls.Dial("tcp", p.addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // the handshake is meant to fail
	if err == nil {
		conn.Close()
		t.Fatal("handshake without SNI succeeded")
	}
	if !strings.Contains(err.Error(), "unrecognized name") {
		t.Fatalf("error %q, want a TLS unrecognized_name alert", err)
	}
	if err := p.nextErr(t); !errors.Is(err, errNoServerName) {
		t.Fatalf("handler error %v, want %v", err, errNoServerName)
	}
	if n := len(bp.recorded()); n != 0 {
		t.Fatalf("bypass consulted %d times, want 0", n)
	}
	if n := up.accepted.Load(); n != 0 {
		t.Fatalf("upstream accepted %d connections, want 0", n)
	}
}

func TestRefusesBlockedDestination(t *testing.T) {
	up := newUpstream(t)
	bp := &recordingBypass{block: true}
	p := startProxy(t, bp, staticHosts{"upstream.test": net.IPv4(127, 0, 0, 1)}, map[string]any{"targetPort": up.port})

	_, _, err := get(p.addr, "upstream.test", up.pool)
	if err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("error %v, want a TLS access_denied alert", err)
	}
	if n := up.accepted.Load(); n != 0 {
		t.Fatalf("upstream accepted %d connections, want 0", n)
	}
}

func TestDropsNonTLSAtOnce(t *testing.T) {
	bp := &recordingBypass{}
	p := startProxy(t, bp, staticHosts{}, nil)

	conn, err := net.Dial("tcp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: upstream.test\r\n\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	// Closing with the client's bytes unread resets the connection; either
	// that or EOF is a close. A timeout is not.
	b, err := io.ReadAll(conn)
	if err != nil && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("read: %v (the proxy should close, not wait)", err)
	}
	if len(b) != 0 {
		t.Fatalf("proxy answered %q to plain HTTP", b)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("closed after %s, want at once", time.Since(start))
	}
	if err := p.nextErr(t); !errors.Is(err, errNotTLS) {
		t.Fatalf("handler error %v, want %v", err, errNotTLS)
	}
	if n := len(bp.recorded()); n != 0 {
		t.Fatalf("bypass consulted %d times, want 0", n)
	}
}

// A destination name that resolves back to the proxy (a resolver that
// answers the alias pointing clients here) must not loop.
func TestRefusesDestinationThatResolvesToItself(t *testing.T) {
	bp := &recordingBypass{}
	p := startProxy(t, bp, staticHosts{"upstream.test": net.IPv4(127, 0, 0, 1)}, nil)

	_, _, err := get(p.addr, "upstream.test", nil)
	if err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("error %v, want a TLS access_denied alert", err)
	}

	// Two handler runs: the client's (refused as a loop) and the one dial
	// back into the listener, closed before it received a byte.
	var loops, others int
	for i := 0; i < 2; i++ {
		if errors.Is(p.nextErr(t), errLoop) {
			loops++
		} else {
			others++
		}
	}
	if loops != 1 {
		t.Fatalf("%d handler runs reported the loop, want 1", loops)
	}
	time.Sleep(200 * time.Millisecond)
	if n := p.accepted.Load(); n != 2 {
		t.Fatalf("listener accepted %d connections, want 2 (client + one refused dial back)", n)
	}
	if n := len(bp.recorded()); n != 1 {
		t.Fatalf("bypass consulted %d times, want 1", n)
	}
}

func TestServerName(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"github.com", "github.com", true},
		{"Login.MicrosoftOnline.com.", "login.microsoftonline.com", true},
		{"n8n.access.example.com", "n8n.access.example.com", true},
		{"", "", false},
		{"10.0.0.1", "", false},
		{"::1", "", false},
		{"bad name", "", false},
		{"under_score!.example", "", false},
	}
	for _, tt := range tests {
		got, ok := serverName(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("serverName(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestIsOwnListener(t *testing.T) {
	local := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 443}
	tests := []struct {
		name   string
		remote net.Addr
		want   bool
	}{
		{"loopback, same port", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, true},
		{"the listener's own address", &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 443}, true},
		{"loopback, other port", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8443}, false},
		{"remote host, same port", &net.TCPAddr{IP: net.IPv4(198, 51, 100, 9), Port: 443}, false},
	}
	if addrs, _ := net.InterfaceAddrs(); len(addrs) > 0 {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() {
				tests = append(tests, struct {
					name   string
					remote net.Addr
					want   bool
				}{"an interface address, same port", &net.TCPAddr{IP: n.IP, Port: 443}, true})
				break
			}
		}
	}
	for _, tt := range tests {
		if got := isOwnListener(tt.remote, local); got != tt.want {
			t.Errorf("%s: isOwnListener(%v) = %v, want %v", tt.name, tt.remote, got, tt.want)
		}
	}
}

func TestTargetPortOutOfRange(t *testing.T) {
	h := NewHandler()
	if err := h.Init(mdx.NewMetadata(map[string]any{"targetPort": 70000})); err == nil {
		t.Fatal("Init accepted targetPort 70000")
	}
}
