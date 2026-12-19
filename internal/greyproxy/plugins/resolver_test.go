package plugins

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/greyhavenhq/greyproxy/internal/gostcore/logger"
	xlogger "github.com/greyhavenhq/greyproxy/internal/gostx/logger"
	greyproxy "github.com/greyhavenhq/greyproxy/internal/greyproxy"
)

func init() {
	if logger.Default() == nil {
		logger.SetDefault(xlogger.Nop())
	}
}

// fakeDNS is a UDP DNS server answering A queries from a fixed table
// (NXDOMAIN otherwise) and counting the queries it gets.
type fakeDNS struct {
	addr    string
	queries atomic.Int32
}

func startFakeDNS(t *testing.T, answers map[string]string) *fakeDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDNS{addr: pc.LocalAddr().String()}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		f.queries.Add(1)
		m := new(dns.Msg)
		m.SetReply(req)
		q := req.Question[0]
		ip, ok := answers[q.Name]
		switch {
		case !ok:
			m.Rcode = dns.RcodeNameError
		case q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(ip),
			})
		}
		_ = w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return f
}

// deadDNS returns the address of a UDP port nothing listens on.
func deadDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

func resolveOne(t *testing.T, r *Resolver, host string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ips, err := r.Resolve(ctx, "ip4", host)
	if err != nil {
		return "", err
	}
	return ips[0].String(), nil
}

// The loop hazard: inside the egress container, Docker's embedded DNS
// answers a network alias with the proxy's own address. The system resolver
// path follows it; the upstream-only resolver never asks it.
func TestUpstreamResolverIgnoresTheSystemResolversAliases(t *testing.T) {
	docker := startFakeDNS(t, map[string]string{"github.com.": "172.18.0.2"}) // the alias: the proxy itself
	upstream := startFakeDNS(t, map[string]string{"github.com.": "140.82.114.4"})

	system := NewResolver(greyproxy.NewDNSCache(nil), docker.addr)
	if got, err := resolveOne(t, system, "github.com"); err != nil || got != "172.18.0.2" {
		t.Fatalf("system resolver: %s, %v; want the alias address (this is the hazard)", got, err)
	}

	r := NewUpstreamResolver(greyproxy.NewDNSCache(nil), []string{upstream.addr})
	if got, err := resolveOne(t, r, "github.com"); err != nil || got != "140.82.114.4" {
		t.Fatalf("upstream resolver: %s, %v; want 140.82.114.4", got, err)
	}
	if n := docker.queries.Load(); n != 1 { // the system resolver's A query only
		t.Fatalf("system resolver got %d queries, want 1 (none from the upstream resolver)", n)
	}
}

func TestUpstreamResolverTriesServersInOrder(t *testing.T) {
	// dns-01 knows the internal name; the second server (the gateway) doesn't.
	first := startFakeDNS(t, map[string]string{"n8n.access.example.com.": "10.1.12.29"})
	second := startFakeDNS(t, map[string]string{"github.com.": "140.82.114.4"})
	r := NewUpstreamResolver(greyproxy.NewDNSCache(nil), []string{deadDNS(t), first.addr, second.addr})

	if got, err := resolveOne(t, r, "n8n.access.example.com"); err != nil || got != "10.1.12.29" {
		t.Fatalf("n8n: %s, %v; want 10.1.12.29 from the first live server", got, err)
	}
	if got, err := resolveOne(t, r, "github.com"); err != nil || got != "140.82.114.4" {
		t.Fatalf("github.com: %s, %v; want 140.82.114.4 from the next server", got, err)
	}
	if n := second.queries.Load(); n != 1 {
		t.Fatalf("second server got %d queries, want 1 (only for github.com)", n)
	}
}

func TestUpstreamResolverHasNoOSFallback(t *testing.T) {
	dead := deadDNS(t)

	// "localhost" resolves through the OS resolver (/etc/hosts)...
	if got, err := resolveOne(t, NewResolver(greyproxy.NewDNSCache(nil), dead), "localhost"); err != nil || net.ParseIP(got) == nil || !net.ParseIP(got).IsLoopback() {
		t.Fatalf("system resolver with OS fallback: %s, %v; want a loopback address", got, err)
	}
	// ...but never through an upstream-only resolver.
	if got, err := resolveOne(t, NewUpstreamResolver(greyproxy.NewDNSCache(nil), []string{dead}), "localhost"); err == nil {
		t.Fatalf("upstream-only resolver answered %s with every server down", got)
	}
}

func TestResolverPassesIPLiteralsThrough(t *testing.T) {
	upstream := startFakeDNS(t, nil)
	r := NewUpstreamResolver(greyproxy.NewDNSCache(nil), []string{upstream.addr})
	for _, ip := range []string{"10.1.12.29", "2001:db8::1"} {
		ips, err := r.Resolve(context.Background(), "ip", ip)
		if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP(ip)) {
			t.Fatalf("Resolve(%s) = %v, %v", ip, ips, err)
		}
	}
	if n := upstream.queries.Load(); n != 0 {
		t.Fatalf("IP literals caused %d DNS queries, want 0", n)
	}
}

func TestParseUpstreamDNS(t *testing.T) {
	got, err := ParseUpstreamDNS([]string{"10.1.12.22", " 10.1.12.250:5353 ", "fd00::53", "[fd00::54]:53"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.1.12.22:53", "10.1.12.250:5353", "[fd00::53]:53", "[fd00::54]:53"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}

	for _, bad := range []string{"dns-01.example.com", "10.1.12.22:0", "10.1.12.22:99999", "10.1.12.22:dns", ""} {
		if _, err := ParseUpstreamDNS([]string{bad}); err == nil {
			t.Errorf("ParseUpstreamDNS(%q) accepted", bad)
		}
	}
	if got, err := ParseUpstreamDNS(nil); err != nil || len(got) != 0 {
		t.Fatalf("ParseUpstreamDNS(nil) = %v, %v; want empty", got, err)
	}
}
