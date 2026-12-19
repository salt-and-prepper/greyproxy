// Package sni implements greyproxy's TLS SNI forwarding handler.
//
// A client that is pointed at the proxy by name (a DNS record or Docker
// network alias for the real hostname resolving to the proxy) connects to it
// as if it were the destination. The handler reads the TLS ClientHello, takes
// the server name (SNI) as the destination, applies the service's bypass
// (greyproxy's rule engine: allow/deny, pending, silent mode and the request
// log, keyed by that hostname), dials <server name>:<port> itself and replays
// the ClientHello. TLS is never terminated: the handshake and everything after
// it pass through untouched, end to end between the client and the real
// server.
//
// Modelled on go-gost/x handler/sni (MIT, Copyright (c) 2016 ginuerzh), cut
// down to the TLS pass-through path: no HTTP Host routing, no MITM, no
// sniffing of the server's reply.
//
// The handler refuses, with a TLS alert where one helps the client report the
// problem:
//   - anything that isn't a TLS ClientHello (closed);
//   - a ClientHello without a server name, or whose server name is an IP
//     literal or not a DNS name (alert unrecognized_name);
//   - a destination the bypass blocks (alert access_denied);
//   - a destination that resolves back to this proxy's own listener, which
//     would otherwise loop (alert access_denied).
package sni

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/greyhavenhq/greyproxy/internal/gostcore/bypass"
	"github.com/greyhavenhq/greyproxy/internal/gostcore/handler"
	"github.com/greyhavenhq/greyproxy/internal/gostcore/logger"
	md "github.com/greyhavenhq/greyproxy/internal/gostcore/metadata"
	"github.com/greyhavenhq/greyproxy/internal/gostcore/observer/stats"
	"github.com/greyhavenhq/greyproxy/internal/gostcore/recorder"
	xbypass "github.com/greyhavenhq/greyproxy/internal/gostx/bypass"
	xctx "github.com/greyhavenhq/greyproxy/internal/gostx/ctx"
	ictx "github.com/greyhavenhq/greyproxy/internal/gostx/internal/ctx"
	xnet "github.com/greyhavenhq/greyproxy/internal/gostx/internal/net"
	rate_limiter "github.com/greyhavenhq/greyproxy/internal/gostx/limiter/rate"
	xstats "github.com/greyhavenhq/greyproxy/internal/gostx/observer/stats"
	stats_wrapper "github.com/greyhavenhq/greyproxy/internal/gostx/observer/stats/wrapper"
	xrecorder "github.com/greyhavenhq/greyproxy/internal/gostx/recorder"
	"github.com/greyhavenhq/greyproxy/internal/gostx/registry"
	dissector "github.com/greyhavenhq/greyproxy/internal/tlsdissector"
)

func init() {
	registry.HandlerRegistry().Register("sni", NewHandler)
}

var (
	errRouterNotAvailable = errors.New("sni: router not available")
	errNotTLS             = errors.New("sni: not a TLS handshake")
	errNoServerName       = errors.New("sni: ClientHello has no usable server name")
	errLoop               = errors.New("sni: destination resolves to this proxy's own listener")
)

// TLS record and alert constants (RFC 8446 §5.1, §6).
const (
	recordTypeHandshake   byte = 22
	recordTypeAlert       byte = 21
	recordHeaderLen            = 5
	maxRecordLen               = 1<<14 + 256 // TLSPlaintext limit, with room for old clients' padding
	alertLevelFatal       byte = 2
	alertAccessDenied     byte = 49
	alertInternalError    byte = 80
	alertUnrecognizedName byte = 112

	defaultClientHelloWait = 15 * time.Second
)

type sniHandler struct {
	md       metadata
	options  handler.Options
	recorder recorder.RecorderObject
}

func NewHandler(opts ...handler.Option) handler.Handler {
	options := handler.Options{}
	for _, opt := range opts {
		opt(&options)
	}

	return &sniHandler{
		options: options,
	}
}

func (h *sniHandler) Init(md md.Metadata) error {
	if err := h.parseMetadata(md); err != nil {
		return err
	}

	for _, ro := range h.options.Recorders {
		if ro.Record == xrecorder.RecorderServiceHandler {
			h.recorder = ro
			break
		}
	}

	return nil
}

func (h *sniHandler) Handle(ctx context.Context, conn net.Conn, opts ...handler.HandleOption) (err error) {
	defer conn.Close()

	start := time.Now()

	ro := &xrecorder.HandlerRecorderObject{
		Service:    h.options.Service,
		RemoteAddr: conn.RemoteAddr().String(),
		LocalAddr:  conn.LocalAddr().String(),
		Network:    "tcp",
		Proto:      "tls",
		Time:       start,
		SID:        xctx.SidFromContext(ctx).String(),
	}
	if srcAddr := xctx.SrcAddrFromContext(ctx); srcAddr != nil {
		ro.ClientAddr = srcAddr.String()
	}

	log := h.options.Logger.WithFields(map[string]any{
		"network": ro.Network,
		"remote":  conn.RemoteAddr().String(),
		"local":   conn.LocalAddr().String(),
		"client":  ro.ClientAddr,
		"sid":     ro.SID,
	})
	log.Infof("%s <> %s", conn.RemoteAddr(), conn.LocalAddr())

	pStats := xstats.Stats{}
	conn = stats_wrapper.WrapConn(conn, &pStats)

	defer func() {
		if err != nil {
			ro.Err = err.Error()
		}
		ro.InputBytes = pStats.Get(stats.KindInputBytes)
		ro.OutputBytes = pStats.Get(stats.KindOutputBytes)
		ro.Duration = time.Since(start)
		if err := ro.Record(ctx, h.recorder.Recorder); err != nil {
			log.Errorf("record: %v", err)
		}

		log.WithFields(map[string]any{
			"duration":    time.Since(start),
			"inputBytes":  ro.InputBytes,
			"outputBytes": ro.OutputBytes,
		}).Infof("%s >< %s", conn.RemoteAddr(), conn.LocalAddr())
	}()

	if !h.checkRateLimit(conn.RemoteAddr()) {
		return rate_limiter.ErrRateLimit
	}

	if h.options.Router == nil {
		log.Error(errRouterNotAvailable)
		return errRouterNotAvailable
	}

	// Read the ClientHello under a deadline, keeping every byte to replay
	// to the destination. Only the first TLS record is read; a ClientHello
	// split across records is refused. The record header is checked first,
	// so anything that isn't TLS is dropped at once.
	var hello bytes.Buffer
	_ = conn.SetReadDeadline(time.Now().Add(h.md.readTimeout))
	info, err := readClientHello(conn, &hello)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return err
	}

	ro.TLS = &xrecorder.TLSRecorderObject{
		ServerName: info.ServerName,
	}
	if len(info.SupportedProtos) > 0 {
		ro.TLS.Proto = info.SupportedProtos[0]
	}

	host, ok := serverName(info.ServerName)
	if !ok {
		writeAlert(conn, alertUnrecognizedName)
		log.Debugf("sni: refused ClientHello with server name %q", info.ServerName)
		return errNoServerName
	}

	port := h.md.targetPort
	if port == 0 {
		port = portOf(conn.LocalAddr())
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	ro.Host = addr

	log = log.WithFields(map[string]any{
		"dst":  addr,
		"host": addr,
	})
	log.Debugf("%s >> %s", conn.RemoteAddr(), addr)

	if h.options.Bypass != nil {
		bypassResult := &xctx.BypassResult{}
		checkCtx := xctx.ContextWithBypassResult(ctx, bypassResult)
		if h.options.Bypass.Contains(checkCtx, "tcp", addr, bypass.WithService(h.options.Service)) {
			writeAlert(conn, alertAccessDenied)
			log.Debug("bypass: ", addr)
			return xbypass.ErrBypass
		}

		// Register this connection for cancellation if the rule is later deleted.
		if bypassResult.RuleID != 0 && bypassResult.Tracker != nil {
			var pipeCancel context.CancelFunc
			ctx, pipeCancel = context.WithCancel(ctx)
			connID := bypassResult.Tracker.Register(bypassResult.RuleID, pipeCancel)
			defer func() {
				bypassResult.Tracker.Unregister(bypassResult.RuleID, connID)
				pipeCancel()
			}()
		}
	}

	cc, err := h.dial(ctx, addr, ro, log)
	if err != nil {
		writeAlert(conn, alertInternalError)
		return err
	}
	defer cc.Close()

	// The destination name may resolve to this proxy (a resolver that knows
	// the alias that points clients here). Dialing it would feed the
	// connection back into this listener, so refuse before sending anything.
	if isOwnListener(cc.RemoteAddr(), conn.LocalAddr()) {
		writeAlert(conn, alertAccessDenied)
		log.Errorf("sni: %s resolved to %s, this proxy's own listener; refused", host, cc.RemoteAddr())
		return errLoop
	}

	log = log.WithFields(map[string]any{"src": cc.LocalAddr().String(), "dst": cc.RemoteAddr().String()})

	if _, err := hello.WriteTo(cc); err != nil {
		return err
	}

	t := time.Now()
	log.Infof("%s <-> %s", conn.RemoteAddr(), addr)
	_ = xnet.Pipe(ctx, conn, cc)
	log.WithFields(map[string]any{
		"duration": time.Since(t),
	}).Infof("%s >-< %s", conn.RemoteAddr(), addr)

	return nil
}

func (h *sniHandler) Close() error {
	return nil
}

func (h *sniHandler) dial(ctx context.Context, addr string, ro *xrecorder.HandlerRecorderObject, log logger.Logger) (net.Conn, error) {
	ctx = ictx.ContextWithRecorderObject(ctx, ro)
	ctx = ictx.ContextWithLogger(ctx, log)

	var buf bytes.Buffer
	cc, err := h.options.Router.Dial(ictx.ContextWithBuffer(ctx, &buf), "tcp", addr)
	ro.Route = buf.String()
	if cc != nil {
		ro.SrcAddr = cc.LocalAddr().String()
		ro.DstAddr = cc.RemoteAddr().String()
	}
	return cc, err
}

func (h *sniHandler) checkRateLimit(addr net.Addr) bool {
	if h.options.RateLimiter == nil || addr == nil {
		return true
	}
	host, _, _ := net.SplitHostPort(addr.String())
	if limiter := h.options.RateLimiter.Limiter(host); limiter != nil {
		return limiter.Allow(1)
	}

	return true
}

// readClientHello reads one TLS record from r, which must hold a ClientHello,
// and copies every byte read into raw.
func readClientHello(r io.Reader, raw *bytes.Buffer) (*dissector.ClientHelloInfo, error) {
	hdr := make([]byte, recordHeaderLen)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, fmt.Errorf("sni: read ClientHello: %w", err)
	}
	raw.Write(hdr)
	if n := int(binary.BigEndian.Uint16(hdr[3:5])); hdr[0] != recordTypeHandshake || n == 0 || n > maxRecordLen {
		return nil, errNotTLS
	}
	info, err := dissector.ParseClientHello(io.MultiReader(bytes.NewReader(hdr), io.TeeReader(r, raw)))
	if err != nil {
		return nil, fmt.Errorf("sni: read ClientHello: %w", err)
	}
	return info, nil
}

// serverName normalises a ClientHello server name and reports whether it can
// be a destination: a DNS name, not an IP literal (RFC 6066 §3 forbids those
// in SNI) and not empty.
func serverName(name string) (string, bool) {
	host := strings.ToLower(strings.TrimSuffix(name, "."))
	if host == "" || net.ParseIP(host) != nil || !govalidator.IsDNSName(host) {
		return "", false
	}
	return host, true
}

func portOf(addr net.Addr) int {
	if a, ok := addr.(*net.TCPAddr); ok {
		return a.Port
	}
	_, p, _ := net.SplitHostPort(addr.String())
	port, _ := strconv.Atoi(p)
	return port
}

// isOwnListener reports whether remote, the address a destination was dialed
// at, is the listener the client reached: the same port, on a loopback or
// unspecified address or one of this host's interface addresses.
func isOwnListener(remote, local net.Addr) bool {
	r, ok := remote.(*net.TCPAddr)
	if !ok || r == nil {
		return false
	}
	if r.Port != portOf(local) {
		return false
	}
	if r.IP.IsLoopback() || r.IP.IsUnspecified() {
		return true
	}
	if l, ok := local.(*net.TCPAddr); ok && l.IP.Equal(r.IP) {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(r.IP) {
			return true
		}
	}
	return false
}

// writeAlert sends a fatal TLS alert record, so the client reports why the
// handshake failed instead of a bare connection reset. Best effort.
func writeAlert(w io.Writer, desc byte) {
	_, _ = w.Write([]byte{recordTypeAlert, 0x03, 0x03, 0x00, 0x02, alertLevelFatal, desc})
}
