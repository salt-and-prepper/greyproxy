package sni

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	greyproxy "github.com/greyhavenhq/greyproxy/internal/greyproxy"
	"github.com/greyhavenhq/greyproxy/internal/greyproxy/plugins"

	_ "modernc.org/sqlite"
)

// ruleEngine is greyproxy's own bypass plugin over a fresh database: the
// rules, pending requests, silent mode and request log the HTTP and SOCKS5
// listeners use.
type ruleEngine struct {
	db       *greyproxy.DB
	bus      *greyproxy.EventBus
	allowAll *greyproxy.AllowAllManager
	bypass   *plugins.Bypass
}

func newRuleEngine(t *testing.T) *ruleEngine {
	t.Helper()
	db, err := greyproxy.OpenDB(filepath.Join(t.TempDir(), "greyproxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	bus := greyproxy.NewEventBus()
	allowAll := greyproxy.NewAllowAllManager(bus)
	return &ruleEngine{
		db:       db,
		bus:      bus,
		allowAll: allowAll,
		bypass: plugins.NewBypass(db, greyproxy.NewDNSCache(db), bus, greyproxy.NewWaiterTracker(bus),
			greyproxy.NewConnTracker(), nil, allowAll),
	}
}

func (e *ruleEngine) rule(t *testing.T, dest, action string) *greyproxy.Rule {
	t.Helper()
	r, err := greyproxy.CreateRule(e.db, greyproxy.RuleCreateInput{
		ContainerPattern: "*", DestinationPattern: dest, PortPattern: "*",
		RuleType: "permanent", Action: action, CreatedBy: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// logEntry waits for the request log row for dest (written asynchronously).
func (e *ruleEngine) logEntry(t *testing.T, dest string) greyproxy.RequestLog {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		logs, _, err := greyproxy.QueryLogs(e.db, greyproxy.LogFilter{Destination: dest})
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range logs {
			if l.DestinationHost == dest {
				return l
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no request log entry for %s", dest)
	return greyproxy.RequestLog{}
}

func checkLog(t *testing.T, l greyproxy.RequestLog, port int, result string, ruleID *int64) {
	t.Helper()
	if l.Method.String != "SNI" || l.Result != result || int(l.DestinationPort.Int64) != port {
		t.Fatalf("log entry method=%q result=%q port=%d, want SNI %s %d", l.Method.String, l.Result, l.DestinationPort.Int64, result, port)
	}
	// No auther on an SNI listener: the client is named by its source IP.
	if l.ContainerName != "unknown-127.0.0.1" {
		t.Fatalf("log entry client %q, want unknown-127.0.0.1", l.ContainerName)
	}
	if ruleID == nil && l.RuleID.Valid || ruleID != nil && (!l.RuleID.Valid || l.RuleID.Int64 != *ruleID) {
		t.Fatalf("log entry rule %v, want %v", l.RuleID, ruleID)
	}
}

func TestRuleEngineAllowAndDenyBySNIHost(t *testing.T) {
	up := newUpstream(t)
	e := newRuleEngine(t)
	lo := net.IPv4(127, 0, 0, 1)
	p := startProxy(t, e.bypass, staticHosts{"allowed.test": lo, "denied.test": lo}, map[string]any{"targetPort": up.port})

	allow := e.rule(t, "allowed.test", "allow")
	deny := e.rule(t, "denied.test", "deny")

	body, _, err := get(p.addr, "allowed.test", up.pool)
	if err != nil || !strings.HasSuffix(body, "hello from allowed.test") {
		t.Fatalf("allowed host: %q, %v", body, err)
	}
	checkLog(t, e.logEntry(t, "allowed.test"), up.port, "allowed", &allow.ID)

	if _, _, err := get(p.addr, "denied.test", up.pool); err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("denied host: error %v, want access denied", err)
	}
	checkLog(t, e.logEntry(t, "denied.test"), up.port, "blocked", &deny.ID)

	if got := up.serverNames(); len(got) != 1 || got[0] != "allowed.test" {
		t.Fatalf("upstream saw %v, want only allowed.test", got)
	}
}

// With no matching rule the connection is held and listed as pending; a
// person allowing it in the dashboard lets the held connection through.
func TestRuleEnginePendingThenApproved(t *testing.T) {
	up := newUpstream(t)
	e := newRuleEngine(t)
	p := startProxy(t, e.bypass, staticHosts{"pending.test": net.IPv4(127, 0, 0, 1)}, map[string]any{"targetPort": up.port})

	type result struct {
		body string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		body, _, err := get(p.addr, "pending.test", up.pool)
		done <- result{body, err}
	}()

	var pending *greyproxy.PendingRequest
	for deadline := time.Now().Add(5 * time.Second); pending == nil && time.Now().Before(deadline); {
		items, _, err := greyproxy.GetPendingRequests(e.db, greyproxy.PendingFilter{Destination: "pending.test"})
		if err != nil {
			t.Fatal(err)
		}
		if len(items) > 0 {
			pending = &items[0]
		} else {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if pending == nil {
		t.Fatal("no pending request for pending.test")
	}
	if pending.ContainerName != "unknown-127.0.0.1" || pending.DestinationPort != up.port {
		t.Fatalf("pending %s:%d from %s, want pending.test:%d from unknown-127.0.0.1", pending.DestinationHost, pending.DestinationPort, pending.ContainerName, up.port)
	}

	rule, err := greyproxy.AllowPending(e.db, pending.ID, "exact", "permanent", nil)
	if err != nil {
		t.Fatal(err)
	}
	e.bus.Publish(greyproxy.Event{Type: greyproxy.EventPendingAllowed, Data: map[string]any{"pending_id": pending.ID}})

	select {
	case r := <-done:
		if r.err != nil || !strings.HasSuffix(r.body, "hello from pending.test") {
			t.Fatalf("held request after approval: %q, %v", r.body, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("held request did not complete after approval")
	}
	checkLog(t, e.logEntry(t, "pending.test"), up.port, "allowed", &rule.ID)
}

// Monitor mode: silent allow-all passes every server name and logs it.
func TestRuleEngineSilentAllowAll(t *testing.T) {
	up := newUpstream(t)
	e := newRuleEngine(t)
	e.allowAll.Enable(0, greyproxy.SilentModeAllow)
	p := startProxy(t, e.bypass, staticHosts{"silent.test": net.IPv4(127, 0, 0, 1)}, map[string]any{"targetPort": up.port})

	body, _, err := get(p.addr, "silent.test", up.pool)
	if err != nil || !strings.HasSuffix(body, "hello from silent.test") {
		t.Fatalf("silent mode: %q, %v", body, err)
	}
	checkLog(t, e.logEntry(t, "silent.test"), up.port, "allowed", nil)
}
