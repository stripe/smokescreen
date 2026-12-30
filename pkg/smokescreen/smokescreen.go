package smokescreen

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
	"github.com/rs/xid"
	"github.com/stripe/goproxy"
	"github.com/stripe/smokescreen/v2/internal/einhorn"
	"github.com/stripe/smokescreen/v2/internal/logging"
	acl "github.com/stripe/smokescreen/v2/pkg/smokescreen/acl/v2"
	"github.com/stripe/smokescreen/v2/pkg/smokescreen/conntrack"
	"github.com/stripe/smokescreen/v2/pkg/smokescreen/hostport"
	"github.com/stripe/smokescreen/v2/pkg/smokescreen/metrics"
)

const (
	ipAllowDefault ipType = iota
	ipAllowUserConfigured
	ipDenyNotGlobalUnicast
	ipDenyPrivateRange
	ipDenyUserConfigured
	ipDenyCGNAT
	ipDenyIPv6Embedding
	ipDenySelfConnection

	denyMsgTmpl = "Egress proxying is denied to host '%s': %s."

	httpProxy    = "http"
	connectProxy = "connect"
)

const (
	LogFieldID                   = "id"
	LogFieldOutLocalAddr         = "outbound_local_addr"
	LogFieldOutRemoteAddr        = "outbound_remote_addr"
	LogFieldInRemoteAddr         = "inbound_remote_addr"
	LogFieldProxyType            = "proxy_type"
	LogFieldRequestedHost        = "requested_host"
	LogFieldEvaluatedDestination = "evaluated_destination"
	LogFieldStartTime            = "start_time"
	LogFieldTraceID              = "trace_id"
	LogFieldInRemoteX509CN       = "inbound_remote_x509_cn"
	LogFieldInRemoteX509OU       = "inbound_remote_x509_ou"
	LogFieldRole                 = "role"
	LogFieldProject              = "project"
	LogFieldContentLength        = "content_length"
	LogFieldDecisionReason       = "decision_reason"
	LogFieldEnforceWouldDeny     = "enforce_would_deny"
	LogFieldAllow                = "allow"
	LogFieldError                = "error"
	CanonicalProxyDecision       = "CANONICAL-PROXY-DECISION"
	LogFieldConnEstablishMS      = "conn_establish_time_ms"
	LogFieldDNSLookupTime        = "dns_lookup_time_ms"
	LogMitmReqUrl                = "mitm_req_url"
	LogMitmReqMethod             = "mitm_req_method"
	LogMitmReqHeaders            = "mitm_req_headers"
)

type ipType int

type ACLDecision struct {
	Reason, Role, Project, OutboundHost string
	ResolvedAddr                        *net.TCPAddr
	allow                               bool
	enforceWouldDeny                    bool
	MitmConfig                          *acl.MitmConfig
	SelectedUpstreamProxy               string // The proxy that will be used (from selector or client)
	ClientRequestedProxy                string // The proxy requested by the client via X-Upstream-Https-Proxy header
}

type SmokescreenContext struct {
	cfg           *Config
	start         time.Time
	Decision      *ACLDecision
	ProxyType     string
	Logger        *slog.Logger
	RequestedHost string
	// logAttrs mirrors the attributes Smokescreen binds to Logger.
	logAttrs   []slog.Attr
	dialAttrs  []slog.Attr
	statusCode int

	// Time spent resolving the requested hostname
	lookupTime time.Duration
	// This is an explicit flag that ensures role reuse only for CONNECT MITM requests
	// and prevents attacks that try to reuse the role for traditional HTTP proxy requests.
	isConnectMitm bool
	// req is the edge CONNECT request from the client. Populated for MITM inner
	// evaluations for custom EgressACL deciders
	req *http.Request
	// tunnelSlotAcquired indicates whether a tunnel limiter slot was acquired for this connection.
	// If true, the slot must be released when the connection closes.
	tunnelSlotAcquired bool
}

type smokescreenContextKey struct{}

// SmokescreenContextFromContext returns the request context supplied to Resolver
// callbacks, or (nil, false) if no non-nil *SmokescreenContext is present.
// It is the live, phase-specific request context, not a finalized snapshot:
// resolution, upstream proxy selection, and dial results may not yet be available.
// Consumers must treat it as read-only and must not retain it for asynchronous access.
func SmokescreenContextFromContext(ctx context.Context) (*SmokescreenContext, bool) {
	sctx, ok := ctx.Value(smokescreenContextKey{}).(*SmokescreenContext)
	return sctx, ok && sctx != nil
}

// LogAttrs returns a copy of the request attributes Smokescreen attaches to
// this context's records: those bound to Logger, followed by the latest dial
// results once an upstream connection has been attempted.
func (sctx *SmokescreenContext) LogAttrs() []slog.Attr {
	attrs := make([]slog.Attr, 0, len(sctx.logAttrs)+len(sctx.dialAttrs))
	attrs = append(attrs, sctx.logAttrs...)
	return append(attrs, sctx.dialAttrs...)
}

// withLogAttrs binds attrs to Logger for all future records.
func (sctx *SmokescreenContext) withLogAttrs(attrs []slog.Attr) {
	if len(attrs) == 0 {
		return
	}
	sctx.logAttrs = append(sctx.logAttrs, attrs...)
	sctx.Logger = slog.New(sctx.Logger.Handler().WithAttrs(attrs))
}

// diagnosticLogger snapshots changing fields without binding them to Logger.
func (sctx *SmokescreenContext) diagnosticLogger() *slog.Logger {
	attrs := append([]slog.Attr(nil), sctx.dialAttrs...)
	if sctx.statusCode != 0 {
		attrs = append(attrs, slog.Int("status_code", sctx.statusCode))
	}
	if len(attrs) == 0 {
		return sctx.Logger
	}
	return slog.New(sctx.Logger.Handler().WithAttrs(attrs))
}

// ExitStatus is used to log Smokescreen's connection status at shutdown time
type ExitStatus int

const (
	Closed ExitStatus = iota
	Idle
	Timeout
)

func (e ExitStatus) String() string {
	switch e {
	case Closed:
		return "All connections closed"
	case Idle:
		return "All connections idle"
	case Timeout:
		return "Timed out waiting for connections to become idle"
	default:
		return "Unknown exit status"
	}
}

type denyError struct {
	error
}

type tunnelLimitError struct {
	error
}

func (t ipType) IsAllowed() bool {
	return t == ipAllowDefault || t == ipAllowUserConfigured
}

func (t ipType) String() string {
	switch t {
	case ipAllowDefault:
		return "Allow: Default"
	case ipAllowUserConfigured:
		return "Allow: User Configured"
	case ipDenyNotGlobalUnicast:
		return "Deny: Not Global Unicast"
	case ipDenyPrivateRange:
		return "Deny: Private Range"
	case ipDenyUserConfigured:
		return "Deny: User Configured"
	case ipDenyCGNAT:
		return "Deny: CGNAT Range"
	case ipDenyIPv6Embedding:
		return "Deny: IPv6 Embedding"
	case ipDenySelfConnection:
		return "Deny: Self Connection"
	default:
		panic(fmt.Errorf("unknown ip type %d", t))
	}
}

func (t ipType) statsdString() string {
	switch t {
	case ipAllowDefault:
		return "resolver.allow.default"
	case ipAllowUserConfigured:
		return "resolver.allow.user_configured"
	case ipDenyNotGlobalUnicast:
		return "resolver.deny.not_global_unicast"
	case ipDenyPrivateRange:
		return "resolver.deny.private_range"
	case ipDenyUserConfigured:
		return "resolver.deny.user_configured"
	case ipDenyCGNAT:
		return "resolver.deny.cgnat_range"
	case ipDenyIPv6Embedding:
		return "resolver.deny.ipv6_embedding"
	case ipDenySelfConnection:
		return "resolver.deny.self_connection"
	default:
		panic(fmt.Errorf("unknown ip type %d", t))
	}
}

const errorHeader = "X-Smokescreen-Error"
const roleHeader = "X-Smokescreen-Role"
const traceHeader = "X-Smokescreen-Trace-ID"

func addrIsInRuleRange(ranges []RuleRange, addr *net.TCPAddr) bool {
	for _, rng := range ranges {
		// If the range specifies a port and the port doesn't match,
		// then this range doesn't match
		if rng.Port != 0 && addr.Port != rng.Port {
			continue
		}

		if rng.Net.Contains(addr.IP) {
			return true
		}
	}
	return false
}

var cgnatRange *net.IPNet
var nat64WellKnownPrefix *net.IPNet
var nat64LocalUsePrefix *net.IPNet
var sixToFourPrefix *net.IPNet
var teredoPrefix *net.IPNet

func init() {
	var err error
	// RFC 6598 CGNAT range
	_, cgnatRange, err = net.ParseCIDR("100.64.0.0/10")
	if err != nil {
		panic(fmt.Sprintf("smokescreen internal error: could not parse CGNAT range: %v", err))
	}

	// RFC 6052 NAT64 well-known prefix
	_, nat64WellKnownPrefix, err = net.ParseCIDR("64:ff9b::/96")
	if err != nil {
		panic(fmt.Sprintf("smokescreen internal error: could not parse NAT64 prefix: %v", err))
	}

	// RFC 8215 NAT64 local-use prefix
	_, nat64LocalUsePrefix, err = net.ParseCIDR("64:ff9b:1::/48")
	if err != nil {
		panic(fmt.Sprintf(
			"smokescreen internal error: could not parse NAT64 local-use prefix: %v",
			err,
		))
	}

	// RFC 3056 6to4 prefix (embeds IPv4 address)
	_, sixToFourPrefix, err = net.ParseCIDR("2002::/16")
	if err != nil {
		panic(fmt.Sprintf("smokescreen internal error: could not parse 6to4 prefix: %v", err))
	}

	// RFC 4380 Teredo prefix (embeds IPv4 addresses)
	_, teredoPrefix, err = net.ParseCIDR("2001::/32")
	if err != nil {
		panic(fmt.Sprintf("smokescreen internal error: could not parse Teredo prefix: %v", err))
	}
}

// addrIsCGNAT checks if an address is within the Carrier-Grade NAT range.
func addrIsCGNAT(addr *net.TCPAddr) bool {
	return cgnatRange.Contains(addr.IP)
}

// addrIsNAT64 checks if an IPv6 address is within the NAT64 well-known prefix.
// These addresses embed IPv4 addresses and can bypass IPv4 safety checks.
func addrIsNAT64(addr *net.TCPAddr) bool {
	// Only check IPv6 addresses (skip IPv4)
	if addr.IP.To4() != nil {
		return false
	}
	return nat64WellKnownPrefix.Contains(addr.IP) ||
		nat64LocalUsePrefix.Contains(addr.IP)
}

// addrIs6to4 checks if an IPv6 address is within the 6to4 prefix.
// These addresses embed IPv4 addresses in bits 16-47.
func addrIs6to4(addr *net.TCPAddr) bool {
	// Only check IPv6 addresses (skip IPv4)
	if addr.IP.To4() != nil {
		return false
	}
	return sixToFourPrefix.Contains(addr.IP)
}

// addrIsTeredo checks if an IPv6 address is within the Teredo prefix.
// These addresses embed IPv4 addresses (both client and server).
func addrIsTeredo(addr *net.TCPAddr) bool {
	// Only check IPv6 addresses (skip IPv4)
	if addr.IP.To4() != nil {
		return false
	}
	return teredoPrefix.Contains(addr.IP)
}

// addrHasIPv6Embedding checks if an IPv6 address uses any IPv4 embedding scheme.
// Note: IPv4-mapped IPv6 addresses (::ffff:0:0/96) are automatically converted to IPv4
// by Go's net.ParseIP and are handled by regular IPv4 safety checks, so we don't
// need to check for them explicitly.
func addrHasIPv6Embedding(addr *net.TCPAddr) bool {
	return addrIsNAT64(addr) || addrIs6to4(addr) || addrIsTeredo(addr)
}

func addrIsTemporarilyDeferred(temporarilyDeferredIPs []string, addr *net.TCPAddr) bool {
	for _, ipRange := range temporarilyDeferredIPs {
		if ip := net.ParseIP(ipRange); ip != nil {
			if addr.IP.Equal(ip) {
				return true
			}
		}
	}
	return false
}

// Check for self-connection: prevent proxy from connecting to itself
// This blocks recursive proxy attacks where destination resolves to proxy's own IP
func addrIsLocalIp(config *Config, addr *net.TCPAddr) bool {
	for _, localIP := range config.LocalIPs {
		if addr.IP.Equal(localIP) {
			return true
		}
	}
	return false
}

func bypassIPFiltersForHost(config *Config, host string) bool {
	for _, domain := range config.IPFilterBypassedDomains {
		if acl.HostMatchesGlob(host, domain) {
			return true
		}
	}
	return false
}

func classifyAddr(config *Config, addr *net.TCPAddr, host string) ipType {
	if !config.AllowSelfConnections && addrIsLocalIp(config, addr) {
		return ipDenySelfConnection
	}
	if bypassIPFiltersForHost(config, host) {
		return ipAllowUserConfigured
	}
	if config.MostSpecificIPRules {
		return mostSpecificIPPolicy{}.classify(config, addr)
	}
	return allowFirstIPPolicy{}.classify(config, addr)
}

func resolveTCPAddr(ctx context.Context, config *Config, network, addr string) (*net.TCPAddr, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("unknown network type %q", network)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	dnsTimeout := config.DNSTimeout
	if dnsTimeout == 0 {
		dnsTimeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	resolvedPort, err := config.Resolver.LookupPort(ctx, network, port)
	if err != nil {
		return nil, err
	}

	ips, err := config.Resolver.LookupIP(ctx, config.Network, host)
	if err != nil {
		return nil, err
	}
	if len(ips) < 1 {
		return nil, fmt.Errorf("no IPs resolved")
	}

	// Select the best IP using prioritization logic
	selectedAddr, err := selectTargetAddr(config, ips, resolvedPort, host)
	if err != nil {
		return nil, err
	}
	return selectedAddr, nil
}

// logFallbackIP logs when a deferred IP is selected as fallback
func logFallbackIP(config *Config, addr *net.TCPAddr) {
	config.Log.With(slog.String("ip", addr.IP.String()),
		slog.Int("port", addr.Port),
		slog.String("reason", "all lookup IPs are in deferred list")).Info("Using temporarily deferred IP as fallback")
}

// selectFallbackAddr attempts to select a fallback address from temporarily deferred IPs
//
// Input Expectations:
// - config: Must contain a valid TemporarilyDeferredIPs list (can be empty)
// - fallbackTargets: Pre-filtered list of *net.TCPAddr that are:
//   - ACL-allowed addresses
//   - Present in the TemporarilyDeferredIPs configuration
//   - Collected during the first pass of IP selection
//
// It prioritizes IPs in the order they appear in config.TemporarilyDeferredIPs
// Returns the first matching address found, or nil if no fallback is available
func selectFallbackAddr(config *Config, fallbackTargets []*net.TCPAddr) *net.TCPAddr {
	for _, ipString := range config.TemporarilyDeferredIPs {
		for _, addr := range fallbackTargets {
			parsedIP := net.ParseIP(ipString)
			if parsedIP != nil && addr.IP.Equal(parsedIP) {
				logFallbackIP(config, addr)
				return addr
			}
		}
	}
	return nil
}

// selectTargetAddr chooses the best target address from a list of resolved IPs.
// It prioritizes addresses that are allowed by ACL rules and not in the temporarily deferred list.
// If no preferred addresses are available, it falls back to temporarily deferred addresses.
// Returns an error if no valid addresses are found.
func selectTargetAddr(config *Config, ips []net.IP, port int, host string) (*net.TCPAddr, error) {
	var fallbackTargets []*net.TCPAddr
	var denialReasons []string

	// First pass: look for preferred IPs (allowed and not temporarily deferred)
	for _, ip := range ips {
		targetAddr := &net.TCPAddr{
			IP:   ip,
			Port: port,
		}

		classification := classifyAddr(config, targetAddr, host)
		if classification.IsAllowed() {
			if len(config.TemporarilyDeferredIPs) > 0 && addrIsTemporarilyDeferred(config.TemporarilyDeferredIPs, targetAddr) {
				// IP is allowed but temporarily deferred, save for fallback
				config.Log.With(slog.String("ip", targetAddr.IP.String()),
					slog.Int("port", targetAddr.Port),
					slog.String("reason", "IP is temporarily deny-listed")).Info("Temporarily denying IP, will be used as fallback")
				fallbackTargets = append(fallbackTargets, targetAddr)
				continue
			}
			// IP is allowed and preferred, use it immediately
			return targetAddr, nil
		} else {
			denialReasons = append(denialReasons, fmt.Sprintf("%s denied by rule '%s'", ip.String(), classification))
		}
	}

	// Second pass: if no preferred IPs found, try to use a fallback target
	if len(fallbackTargets) > 0 {
		if fallbackAddr := selectFallbackAddr(config, fallbackTargets); fallbackAddr != nil {
			return fallbackAddr, nil
		}
	}

	// If no IP passes validation, return denyError with details about denials
	if len(denialReasons) > 0 {
		return nil, denyError{fmt.Errorf("no valid IP found among resolved addresses - %s", denialReasons[0])}
	}

	return nil, fmt.Errorf("no IP addresses to evaluate")
}

func safeResolve(config *Config, sctx *SmokescreenContext, network, addr string) (*net.TCPAddr, string, error) {
	config.MetricsClient.Incr("resolver.attempts_total", 1)

	// Carry request metadata while keeping DNS cancellation independent of the request.
	ctx := context.Background()
	if sctx != nil {
		ctx = context.WithValue(ctx, smokescreenContextKey{}, sctx)
	}
	resolveStart := time.Now()
	resolved, err := resolveTCPAddr(ctx, config, network, addr)
	resolveDuration := time.Since(resolveStart)
	if err != nil {
		config.MetricsClient.Incr("resolver.errors_total", 1)
		return nil, "", err
	}
	config.MetricsClient.Timing("resolver.lookup_time", resolveDuration, 0.5)

	// The classification is already done in resolveTCPAddr, so we just need to log it
	host, _, _ := net.SplitHostPort(addr)
	classification := classifyAddr(config, resolved, host)
	config.MetricsClient.Incr(classification.statsdString(), 1)

	return resolved, classification.String(), nil
}

func proxyContext(ctx context.Context) (*goproxy.ProxyCtx, bool) {
	pctx, ok := ctx.Value(goproxy.ProxyContextKey).(*goproxy.ProxyCtx)
	return pctx, ok
}

type transportDialKey struct{}

// transportDial carries the log attributes of a dial that net/http's Transport
// runs for a request. The Transport dials on its own goroutine and can finish
// the dial after RoundTrip returns, so that dial must not read or write the
// request's mutable SmokescreenContext fields.
type transportDial struct {
	// logger is the request's logger when RoundTrip started.
	logger *slog.Logger

	mu    sync.Mutex
	attrs []slog.Attr
}

func (td *transportDial) setAttrs(attrs []slog.Attr) {
	td.mu.Lock()
	defer td.mu.Unlock()
	td.attrs = attrs
}

func (td *transportDial) takeAttrs() []slog.Attr {
	td.mu.Lock()
	defer td.mu.Unlock()
	attrs := td.attrs
	td.attrs = nil
	return attrs
}

func dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	pctx, ok := proxyContext(ctx)
	if !ok {
		return nil, fmt.Errorf("dialContext missing required *goproxy.ProxyCtx")
	}

	sctx, ok := pctx.UserData.(*SmokescreenContext)
	if !ok {
		return nil, fmt.Errorf("dialContext missing required *SmokescreenContext")
	}
	d := sctx.Decision
	td, _ := ctx.Value(transportDialKey{}).(*transportDial)

	// If an address hasn't been resolved, does not match the original OutboundHost,
	// or is not tcp we must re-resolve it before establishing the connection.
	resolvedAddr := d.ResolvedAddr
	if resolvedAddr == nil || d.OutboundHost != addr || network != "tcp" {
		var reason string
		var err error
		resolvedAddr, reason, err = safeResolve(sctx.cfg, sctx, network, addr)
		// A CONNECT dial runs on the request goroutine, so it records the
		// result in the decision. A Transport dial can still run after the
		// request reads its decision, so its result stays local.
		if td == nil {
			d.ResolvedAddr, d.Reason = resolvedAddr, reason
		}
		if err != nil {
			if _, ok := err.(denyError); ok {
				sctx.cfg.Log.With(slog.String("address", addr),
					slog.String("error", logging.Error(err))).Error("unexpected illegal address in dialer")
			}
			return nil, err
		}
	}

	// This represents the elapsed time between the proxy request being received until
	// we attempt to dial the remote host. This is intended to measure the latency
	// cost incurred by Smokescreen.
	sctx.cfg.MetricsClient.Timing("proxy_duration_ms", time.Since(sctx.start), 1)

	// For CONNECT tunnels, acquire a tunnel limiter slot before dialing.
	// Unlike the rate limiter, this tracks actual long-lived tunnel connections.
	if sctx.ProxyType == connectProxy && sctx.cfg.TunnelLimiter != nil {
		if !sctx.cfg.TunnelLimiter.Acquire() {
			return nil, tunnelLimitError{ErrTunnelLimitExceeded}
		}
		sctx.tunnelSlotAcquired = true
	}

	var conn net.Conn
	var err error

	event := DialErrorEvent{
		Network:            network,
		TargetAddr:         addr,
		ResolvedAddr:       resolvedAddr.String(),
		RequestDestination: d.OutboundHost,
	}
	start := time.Now()
	if sctx.cfg.ProxyDialTimeout == nil {
		conn, err = net.DialTimeout(network, event.ResolvedAddr, sctx.cfg.ConnectTimeout)
	} else {
		conn, err = sctx.cfg.ProxyDialTimeout(ctx, network, event.ResolvedAddr, sctx.cfg.ConnectTimeout)
	}
	event.CompletedAt = time.Now()
	event.Err = err
	connTime := time.Since(start)
	dialAttrs := dialContextLoggerFields(pctx, sctx, conn, connTime)
	if td != nil {
		td.setAttrs(dialAttrs)
	} else {
		sctx.dialAttrs = dialAttrs
	}

	if sctx.cfg.TimeConnect {
		sctx.cfg.MetricsClient.Timing("cn.atpt.connect.time", connTime, 1)
	}

	if err != nil {
		sctx.cfg.MetricsClient.IncrWithTags("cn.atpt.total", map[string]string{"success": "false"}, 1)
		sctx.cfg.ConnTracker.RecordAttempt(sctx.RequestedHost, false)
		metrics.ReportConnError(sctx.cfg.MetricsClient, err)

		// Release tunnel slot if acquired since connection failed
		if sctx.tunnelSlotAcquired && sctx.cfg.TunnelLimiter != nil {
			sctx.cfg.TunnelLimiter.Release()
			sctx.tunnelSlotAcquired = false
		}

		if sctx.cfg.OnDialError != nil {
			sctx.cfg.OnDialError(ctx, event)
		}

		return nil, err
	}
	sctx.cfg.MetricsClient.IncrWithTags("cn.atpt.total", map[string]string{"success": "true"}, 1)
	sctx.cfg.ConnTracker.RecordAttempt(sctx.RequestedHost, true)

	// Only wrap CONNECT conns with an InstrumentedConn. Connections used for traditional HTTP proxy
	// requests are pooled and reused by net.Transport.
	if sctx.ProxyType == connectProxy {
		var logger *slog.Logger
		if td != nil {
			logger = slog.New(td.logger.Handler().WithAttrs(dialAttrs))
		} else {
			logger = sctx.diagnosticLogger()
		}
		ic := sctx.cfg.ConnTracker.NewInstrumentedConnWithTimeout(conn, sctx.cfg.IdleTimeout, logger, d.Role, d.OutboundHost, sctx.ProxyType, d.Project)
		pctx.ConnErrorHandler = ic.Error

		// Set up tunnel limiter release callback.
		// The slot was acquired above right before dialing, and must be released when the connection closes.
		if sctx.tunnelSlotAcquired && sctx.cfg.TunnelLimiter != nil {
			ic.OnClose = func() {
				sctx.cfg.TunnelLimiter.Release()
				sctx.tunnelSlotAcquired = false
			}
		}

		conn = ic
	} else {
		conn = NewTimeoutConn(conn, sctx.cfg.IdleTimeout)
	}

	return conn, nil
}
func dialContextLoggerFields(pctx *goproxy.ProxyCtx, sctx *SmokescreenContext, conn net.Conn, connTime time.Duration) []slog.Attr {
	fields := []slog.Attr{
		slog.Int64(LogFieldConnEstablishMS, connTime.Milliseconds()),
	}
	if conn != nil {
		if addr := conn.LocalAddr(); addr != nil {
			fields = append(fields, slog.String(LogFieldOutLocalAddr, addr.String()))
		}

		if addr := conn.RemoteAddr(); addr != nil {
			fields = append(fields, slog.String(LogFieldOutRemoteAddr, addr.String()))
		}
	}
	// If we have a MITM and option is enabled, we can add detailed Request log fields
	if pctx.ConnectAction == goproxy.ConnectMitm && sctx.Decision.MitmConfig != nil && sctx.Decision.MitmConfig.DetailedHttpLogs {
		fields = append(fields, slog.String(LogMitmReqUrl, logging.URL(pctx.Req.URL.String())))
		fields = append(fields, slog.String(LogMitmReqMethod, pctx.Req.Method))
		fields = append(fields, slog.Any(LogMitmReqHeaders, redactHeaders(pctx.Req.Header, sctx.Decision.MitmConfig.DetailedHttpLogsFullHeaders)))
	}

	return fields
}

// HTTPErrorHandler allows returning a custom error response when smokescreen
// fails to connect to the proxy target.
func HTTPErrorHandler(w io.WriteCloser, pctx *goproxy.ProxyCtx, err error) {
	sctx := pctx.UserData.(*SmokescreenContext)
	resp := rejectResponse(pctx, err)

	if err := resp.Write(w); err != nil {
		sctx.diagnosticLogger().Error(fmt.Sprintf("Failed to write HTTP error response: %s", logging.Error(err)))
	}

	if err := w.Close(); err != nil {
		sctx.diagnosticLogger().Error(fmt.Sprintf("Failed to close proxy client connection: %s", logging.Error(err)))
	}
}

func rejectResponse(pctx *goproxy.ProxyCtx, err error) *http.Response {
	sctx := pctx.UserData.(*SmokescreenContext)

	var msg, logMsg, status string
	var code int

	if e, ok := err.(net.Error); ok {
		// net.Dial timeout
		if e.Timeout() {
			status = "Gateway timeout"
			code = http.StatusGatewayTimeout
			msg = "Timed out connecting to remote host: " + e.Error()
			logMsg = "Timed out connecting to remote host: " + logging.Error(e)

		} else if dnsErr, ok := err.(*net.DNSError); ok {
			status = "Bad gateway"
			code = http.StatusBadGateway
			msg = "Failed to resolve remote hostname: " + dnsErr.Error()
			logMsg = "Failed to resolve remote hostname: " + logging.Error(dnsErr)
		} else {
			status = "Bad gateway"
			code = http.StatusBadGateway
			msg = "Failed to connect to remote host: " + e.Error()
			logMsg = "Failed to connect to remote host: " + logging.Error(e)
		}
	} else if e, ok := err.(denyError); ok {
		status = "Request rejected by proxy"
		code = http.StatusProxyAuthRequired
		msg = fmt.Sprintf(denyMsgTmpl, pctx.Req.Host, e.Error())
	} else if e, ok := err.(tunnelLimitError); ok {
		status = "Too Many Requests"
		code = http.StatusTooManyRequests
		msg = e.Error()
		logMsg = logging.Error(e)
	} else {
		status = "Internal server error"
		code = http.StatusInternalServerError
		msg = "An unexpected error occurred: " + err.Error()
		logMsg = "An unexpected error occurred: " + logging.Error(err)
		sctx.diagnosticLogger().With(slog.String("error", logging.Error(err))).Warn("rejectResponse called with unexpected error")
	}
	sctx.statusCode = code

	// Do not double log deny errors, they are logged in a previous call to logProxy.
	if _, ok := err.(denyError); !ok {
		sctx.diagnosticLogger().Error(logMsg)
	}

	if sctx.cfg.AdditionalErrorMessageOnDeny != "" {
		msg = fmt.Sprintf("%s\n\n%s\n", msg, sctx.cfg.AdditionalErrorMessageOnDeny)
	}

	resp := goproxy.NewResponse(pctx.Req, goproxy.ContentTypeText, code, msg+"\n")
	resp.Status = status
	resp.ProtoMajor = pctx.Req.ProtoMajor
	resp.ProtoMinor = pctx.Req.ProtoMinor
	resp.Header.Set(errorHeader, msg)

	// Add Retry-After header for tunnel limit errors
	if _, ok := err.(tunnelLimitError); ok {
		resp.Header.Set("Retry-After", "1")
	}
	if sctx.cfg.RejectResponseHandler != nil {
		sctx.cfg.RejectResponseHandler(resp)
	}
	if sctx.cfg.RejectResponseHandlerWithCtx != nil {
		sctx.cfg.RejectResponseHandlerWithCtx(sctx, resp)
	}
	return resp
}

func configureTransport(tr *http.Transport, cfg *Config) {
	if cfg.TransportMaxIdleConns != 0 {
		tr.MaxIdleConns = cfg.TransportMaxIdleConns
	}

	if cfg.TransportMaxIdleConnsPerHost != 0 {
		tr.MaxIdleConnsPerHost = cfg.TransportMaxIdleConnsPerHost
	}

	if cfg.IdleTimeout != 0 {
		tr.IdleConnTimeout = cfg.IdleTimeout
	}
}

func newContext(cfg *Config, proxyType string, req *http.Request) *SmokescreenContext {
	start := time.Now()

	fields := []slog.Attr{
		slog.String(LogFieldID, xid.New().String()),
		slog.String(LogFieldInRemoteAddr, req.RemoteAddr),
		slog.String(LogFieldProxyType, proxyType),
		slog.String(LogFieldRequestedHost, logging.URL(req.Host)),
		slog.Time(LogFieldStartTime, start.UTC()),
		slog.String(LogFieldTraceID, req.Header.Get(traceHeader)),
	}

	// Add TLS fields immediately if available
	if req.TLS != nil && len(req.TLS.PeerCertificates) > 0 {
		fields = append(fields, slog.String(LogFieldInRemoteX509CN, req.TLS.PeerCertificates[0].Subject.CommonName))
		var ouEntries = req.TLS.PeerCertificates[0].Subject.OrganizationalUnit
		if len(ouEntries) > 0 {
			fields = append(fields, slog.String(LogFieldInRemoteX509OU, ouEntries[0]))
		}
	}

	sctx := &SmokescreenContext{
		cfg:           cfg,
		Logger:        logging.OrDefault(cfg.Log),
		ProxyType:     proxyType,
		start:         start,
		RequestedHost: req.Host,
		req:           req,
	}
	sctx.withLogAttrs(fields)
	return sctx
}

func BuildProxy(config *Config) *goproxy.ProxyHttpServer {
	config.Log = logging.OrDefault(config.Log)
	opts := []goproxy.ProxyHttpServerOptions{goproxy.WithAddServerIpHeader(config.AddServerIpHeader)}
	if addr := config.UpstreamHttpProxyAddr; addr != "" {
		opts = append(opts, goproxy.WithHttpProxyAddr(&addr))
	}
	if addr := config.UpstreamHttpsProxyAddr; addr != "" {
		opts = append(opts, goproxy.WithHttpsProxyAddr(&addr))
	}
	if config.UpstreamNoProxy != nil {
		opts = append(opts, goproxy.WithNoProxy(*config.UpstreamNoProxy))
	}
	proxy := goproxy.NewProxyHttpServer(opts...)
	proxy.Logger = logging.StdLogger(config.Log)
	proxy.Verbose = false
	proxy.KeepAcceptEncoding = true
	configureTransport(proxy.Tr, config)

	// dialContext will be invoked for both CONNECT and traditional proxy requests
	proxy.Tr.DialContext = dialContext

	// Use a custom goproxy.RoundTripperFunc to ensure that the correct context is attached to the request.
	// This is only used for non-CONNECT HTTP proxy requests. For connect requests, goproxy automatically
	// attaches goproxy.ProxyCtx prior to calling dialContext.
	rtFn := goproxy.RoundTripperFunc(func(req *http.Request, pctx *goproxy.ProxyCtx) (*http.Response, error) {
		ctx := context.WithValue(req.Context(), goproxy.ProxyContextKey, pctx)
		sctx, ok := pctx.UserData.(*SmokescreenContext)
		if !ok {
			return proxy.Tr.RoundTrip(req.WithContext(ctx))
		}
		td := &transportDial{logger: sctx.Logger}
		ctx = context.WithValue(ctx, transportDialKey{}, td)
		resp, err := proxy.Tr.RoundTrip(req.WithContext(ctx))
		// Keep the attributes of a dial that finished during RoundTrip. A
		// dial that finishes later does not change the request's records.
		if attrs := td.takeAttrs(); attrs != nil {
			sctx.dialAttrs = attrs
		}
		return resp, err
	})

	// Associate a timeout with the CONNECT proxy client connection
	if config.IdleTimeout != 0 {
		proxy.ConnectClientConnHandler = func(conn net.Conn) net.Conn {
			return NewTimeoutConn(conn, config.IdleTimeout)
		}
	}

	// Set upstream proxy hooks if configured
	if config.UpstreamProxyTLSConfigHandler != nil {
		proxy.UpstreamProxyTLSConfigHandler = config.UpstreamProxyTLSConfigHandler
	}
	if config.UpstreamProxyConnectReqHandler != nil {
		proxy.UpstreamProxyConnectReqHandler = config.UpstreamProxyConnectReqHandler
	}

	// Handle traditional HTTP proxy and MITM outgoing requests (smokescreen - remote )
	proxy.OnRequest().DoFunc(func(req *http.Request, pctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		// Set this on every request as every request mints a new goproxy.ProxyCtx
		pctx.RoundTripper = rtFn

		var sctx *SmokescreenContext
		// In the context of MITM request, reuse the existing SmokescreenContext (which has the role from CONNECT)
		// but perform ACL check on the new destination
		if pctx.ConnectAction == goproxy.ConnectMitm {
			existingSctx, ok := pctx.UserData.(*SmokescreenContext)
			if !ok || existingSctx.Decision == nil {
				config.Log.With(slog.Bool("context_valid", ok),
					slog.Bool("decision_present", existingSctx != nil && existingSctx.Decision != nil)).Error("MITM request missing required context or decision from CONNECT phase - rejecting request")
				err := errors.New("MITM request missing context from CONNECT phase")
				pctx.Error = denyError{err}
				return req, rejectResponse(pctx, pctx.Error)
			}
			role := existingSctx.Decision.Role
			config.Log.With(slog.String("role", role)).Info("MITM request, reusing role from CONNECT but checking new destination")
			sctx = newContext(config, connectProxy, req)
			sctx.Decision = &ACLDecision{Role: role}
			sctx.isConnectMitm = true
			sctx.req = existingSctx.req
		} else {
			// We are intentionally *not* setting pctx.HTTPErrorHandler because with traditional HTTP
			// proxy requests we are able to specify the request during the call to OnResponse().
			sctx = newContext(config, httpProxy, req)
		}

		// Attach SmokescreenContext to goproxy.ProxyCtx
		pctx.UserData = sctx

		// Delete Smokescreen specific headers before goproxy forwards the request
		defer func() {
			req.Header.Del(roleHeader)
			req.Header.Del(traceHeader)
		}()

		if req.URL == nil {
			pctx.Error = denyError{errors.New("could not determine destination URL")}
			return req, rejectResponse(pctx, pctx.Error)
		}
		// Build an address parsable by net.ResolveTCPAddr
		var destination hostport.HostPort
		var err error
		if sctx.isConnectMitm {
			// The transport dials req.URL, so the ACL must be evaluated for that
			// destination, and it must agree with the HTTP authority (req.Host).
			destination, err = mitmDestination(req)
			if err == nil {
				sctx.RequestedHost = destination.String()
				sctx.withLogAttrs([]slog.Attr{slog.String(LogFieldEvaluatedDestination, destination.String())})
			}
		} else {
			destination, err = hostport.NewWithScheme(req.Host, req.URL.Scheme, false)
		}
		if err != nil {
			pctx.Error = denyError{err}
			return req, rejectResponse(pctx, pctx.Error)
		}

		sctx.Decision, sctx.lookupTime, pctx.Error = checkIfRequestShouldBeProxied(config, sctx, req, destination)
		setUpstreamProxyHeader(req, sctx.Decision.SelectedUpstreamProxy)

		// Returning any kind of response in this handler is goproxy's way of short circuiting
		// the request. The original request will never be sent, and goproxy will invoke our
		// response filter attached via the OnResponse() handler.
		if pctx.Error != nil {
			return req, rejectResponse(pctx, pctx.Error)
		}
		if !sctx.Decision.allow {
			return req, rejectResponse(pctx, denyError{errors.New(sctx.Decision.Reason)})
		}

		// Call the custom request handler if it exists
		if config.PostDecisionRequestHandler != nil {
			err = config.PostDecisionRequestHandler(req)
			if err != nil {
				pctx.Error = denyError{err}
				return req, rejectResponse(pctx, pctx.Error)
			}
		}

		if sctx.isConnectMitm {
			// The approved destination must survive any request mutation.
			approved, err := mitmDestination(req)
			if err != nil || approved != destination {
				pctx.Error = denyError{errors.New("MITM request destination changed after authorization")}
				return req, rejectResponse(pctx, pctx.Error)
			}
			// Destination-scoped headers come from this request's approved policy.
			if mitm := sctx.Decision.MitmConfig; mitm != nil {
				for k, v := range mitm.AddHeaders {
					req.Header.Set(k, v)
				}
			}
		}

		// Proceed with proxying the request
		return req, nil
	})

	// Handle CONNECT proxy to TLS & other TCP protocols destination
	proxy.OnRequest().HandleConnectFunc(func(_ string, pctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		pctx.UserData = newContext(config, connectProxy, pctx.Req)
		pctx.HTTPErrorHandler = HTTPErrorHandler

		// Defer logging the proxy event here because logProxy relies
		// on state set in handleConnect
		defer logProxy(pctx)
		defer pctx.Req.Header.Del(traceHeader)

		connectAction, destination, err := handleConnect(config, pctx)
		if err != nil {
			pctx.Resp = rejectResponse(pctx, err)
			return goproxy.RejectConnect, ""
		}
		return connectAction, destination
	})

	// Strangely, goproxy can invoke this same function twice for a single HTTP request.
	//
	// If a proxy request is rejected due to an ACL denial, the response passed to this
	// function was created by Smokescreen's call to rejectResponse() in the OnRequest()
	// handler. This only happens once. This is also the behavior for an allowed request
	// which is completed successfully.
	//
	// If a proxy request is allowed, but the RoundTripper returns an error fulfulling
	// the HTTP request, goproxy will invoke this OnResponse() filter twice. First this
	// function will be called with a nil response, and as a result this function will
	// return a response to send back to the proxy client using rejectResponse(). This
	// function will be called again with the previously returned response, which will
	// simply trigger the logHTTP function and return.
	proxy.OnResponse().DoFunc(func(resp *http.Response, pctx *goproxy.ProxyCtx) *http.Response {
		sctx := pctx.UserData.(*SmokescreenContext)

		if resp != nil && pctx.Error == nil && sctx.Decision.allow {
			if resp.Header.Get(errorHeader) != "" {
				resp.Header.Del(errorHeader)
			}
			if sctx.cfg.AcceptResponseHandler != nil {
				sctx.cfg.AcceptResponseHandler(sctx, resp)
			}
		}

		if resp == nil && pctx.Error != nil {
			return rejectResponse(pctx, pctx.Error)
		}

		// We don't want to log if the connection is a MITM as it will be done in HandleConnectFunc
		if pctx.ConnectAction != goproxy.ConnectMitm {
			// In case of an error, this function is called a second time to filter the
			// response we generate so this Logger will be called once.
			logProxy(pctx)
		}
		return resp
	})

	// This function will be called on the response to a successful https CONNECT request.
	// The goproxy OnResponse() function above is only called for non-https responses.
	if config.AcceptResponseHandler != nil {
		proxy.ConnectRespHandler = func(pctx *goproxy.ProxyCtx, resp *http.Response) error {

			sctx, ok := pctx.UserData.(*SmokescreenContext)
			if !ok {
				return fmt.Errorf("goproxy ProxyContext missing required UserData *SmokescreenContext")
			}
			return config.AcceptResponseHandler(sctx, resp)
		}
	}

	return proxy
}

func logProxy(pctx *goproxy.ProxyCtx) {
	sctx := pctx.UserData.(*SmokescreenContext)
	decision := sctx.Decision
	err := pctx.Error
	level := canonicalDecisionLevel(decision, err)
	if !sctx.Logger.Enabled(context.Background(), level) {
		return
	}
	attrs := []slog.Attr{slog.Int64(LogFieldDNSLookupTime, sctx.lookupTime.Milliseconds())}
	if pctx.Resp != nil {
		attrs = append(attrs, slog.Int64(LogFieldContentLength, pctx.Resp.ContentLength))
	}
	if decision != nil {
		attrs = append(attrs, slog.String(LogFieldDecisionReason, decision.Reason), slog.Bool(LogFieldEnforceWouldDeny, decision.enforceWouldDeny), slog.Bool(LogFieldAllow, decision.allow))
	}
	if err != nil {
		attrs = append(attrs, slog.String(LogFieldError, logging.Error(err)))
	}
	if sctx.statusCode != 0 {
		attrs = append(attrs, slog.Int("status_code", sctx.statusCode))
	}
	attrs = append(attrs, sctx.dialAttrs...)
	sctx.Logger.LogAttrs(context.Background(), level, CanonicalProxyDecision, attrs...)
}

func extractContextLogFields(sctx *SmokescreenContext) []slog.Attr {
	var fields []slog.Attr

	// Retrieve information from the ACL decision
	decision := sctx.Decision
	if sctx.Decision != nil {
		fields = append(fields, slog.String(LogFieldRole, decision.Role))
		fields = append(fields, slog.String(LogFieldProject, decision.Project))
	}

	return fields
}

// mitmDestination returns the normalized destination of a request forwarded
// over a MITM'd CONNECT tunnel. It is derived from the outbound URL, which is
// what the transport dials, and must agree with the HTTP authority (req.Host)
// on hostname and effective port. Anything else is rejected.
func mitmDestination(req *http.Request) (hostport.HostPort, error) {
	var zero hostport.HostPort
	if req == nil || req.URL == nil {
		return zero, errors.New("could not determine destination URL")
	}
	if req.URL.Scheme != "https" {
		return zero, errors.New("MITM request has unsupported URL scheme")
	}
	if req.URL.Host == "" || req.Host == "" {
		return zero, errors.New("MITM request is missing destination host")
	}
	urlDest, err := hostport.NewWithScheme(req.URL.Host, req.URL.Scheme, false)
	if err != nil {
		return zero, err
	}
	hostDest, err := hostport.NewWithScheme(req.Host, req.URL.Scheme, false)
	if err != nil {
		return zero, err
	}
	if urlDest != hostDest {
		return zero, errors.New("MITM request URL and Host header disagree")
	}
	return urlDest, nil
}

func handleConnect(config *Config, pctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string, error) {
	sctx := pctx.UserData.(*SmokescreenContext)

	// Check if requesting Role is allowed to talk to remote
	destination, err := hostport.New(pctx.Req.Host, false)
	if err != nil {
		pctx.Error = denyError{err}
		return nil, "", pctx.Error
	}

	// checkIfRequestShouldBeProxied can return an error if either the resolved address is disallowed,
	// or if there is a DNS resolution failure, or if the subsequent proxy host (specified by the
	// X-Https-Upstream-Proxy header in the CONNECT request to _this_ proxy) is disallowed.
	sctx.Decision, sctx.lookupTime, pctx.Error = checkIfRequestShouldBeProxied(config, sctx, pctx.Req, destination)
	setUpstreamProxyHeader(pctx.Req, sctx.Decision.SelectedUpstreamProxy)

	if pctx.Error != nil {
		// DNS resolution failure
		return nil, "", pctx.Error
	}

	if !sctx.Decision.allow {
		return nil, "", denyError{errors.New(sctx.Decision.Reason)}
	}

	// Call the custom request handler if it exists
	if config.PostDecisionRequestHandler != nil {
		err = config.PostDecisionRequestHandler(pctx.Req)
		if err != nil {
			pctx.Error = denyError{err}
			return nil, "", pctx.Error
		}
	}

	connectAction := goproxy.OkConnect
	// If the ACLDecision matched a MITM rule
	if sctx.Decision.MitmConfig != nil {
		if config.MitmTLSConfig == nil {
			deny := denyError{errors.New("ACLDecision specified MITM but Smokescreen doesn't have MITM enabled")}
			sctx.Decision.allow = false
			sctx.Decision.MitmConfig = nil
			sctx.Decision.Reason = deny.Error()
			return nil, "", deny
		}

		// Destination-scoped headers are applied per inner request, after that
		// request's destination is authorized.
		connectAction = &goproxy.ConnectAction{
			Action:    goproxy.ConnectMitm,
			TLSConfig: config.MitmTLSConfig,
		}
	}

	return connectAction, destination.String(), nil
}

func findListener(ip string, defaultPort uint16) (net.Listener, error) {
	if einhorn.IsWorker() {
		listener, err := einhorn.GetListener(0)
		if err != nil {
			return nil, err
		}

		return &einhornListener{Listener: listener}, err
	} else {
		return net.Listen("tcp", fmt.Sprintf("%s:%d", ip, defaultPort))
	}
}

func proxyProtocolListener(listener net.Listener) net.Listener {
	return &proxyproto.Listener{
		Listener: listener,
		ConnPolicy: func(proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			// Accept both PROXY protocol and direct connections.
			return proxyproto.USE, nil
		},
	}
}

func StartWithConfig(config *Config, quit <-chan interface{}) {
	config.Log = logging.OrDefault(config.Log)
	config.Log.Info("starting")
	var err error

	if err = config.Validate(); err != nil {
		config.Log.Error(fmt.Sprint("invalid config", logging.Error(err)))
		os.Exit(1)
	}
	if err = config.applyGlobalMetricTags(config.MetricsClient); err != nil {
		config.Log.Error(fmt.Sprint("invalid config", logging.Error(err)))
		os.Exit(1)
	}

	// Initialize self-connection detection to prevent recursive proxy attacks
	if err = config.InitializeSelfConnectionDetection(); err != nil {
		config.Log.With(slog.String("error", logging.Error(err))).Warn("Failed to initialize self-connection detection - continuing with reduced protection")
	}

	proxy := BuildProxy(config)
	listener := config.Listener

	if listener == nil {
		listener, err = findListener(config.Ip, config.Port)
		if err != nil {
			config.Log.Error(fmt.Sprint("can't find listener", logging.Error(err)))
			os.Exit(1)
		}
	}

	if config.SupportProxyProtocol {
		listener = proxyProtocolListener(listener)
	}

	var handler http.Handler = proxy

	// Apply rate and concurrency limiting if configured
	if config.MaxConcurrentRequests > 0 || config.MaxRequestRate > 0 {
		handler = NewRateLimitedHandler(handler, config)
		config.Log.Info(fmt.Sprintf("Rate and concurrency limiting enabled (max_concurrent=%d, max_rate=%.0f req/s, max_request_burst=%d)",
			config.MaxConcurrentRequests, config.MaxRequestRate, config.MaxRequestBurst))
	}

	if config.MaxConcurrentConnectTunnels > 0 {
		config.initializeTunnelLimiter()
		if config.TunnelLimiter != nil {
			config.Log.Info(fmt.Sprintf("CONNECT tunnel limiting enabled (max_concurrent_tunnels=%d)",
				config.MaxConcurrentConnectTunnels))
		}
	}

	if config.Healthcheck != nil {
		handler = &HealthcheckMiddleware{
			Proxy:       handler,
			Healthcheck: config.Healthcheck,
		}
	}

	// TLS support
	if config.TlsConfig != nil {
		listener = tls.NewListener(listener, config.TlsConfig)
	}

	// Setup connection tracking if not already set in config
	if config.ConnTracker == nil {
		config.ConnTracker = conntrack.NewTracker(config.IdleTimeout, config.MetricsClient, config.ShuttingDown, nil)
	}

	server := http.Server{
		Handler:           handler,
		ErrorLog:          logging.StdLogger(config.Log),
		ReadHeaderTimeout: config.ReadHeaderTimeout,
		ReadTimeout:       config.ReadTimeout,
		WriteTimeout:      config.WriteTimeout,
	}

	// This sets an IdleTimeout on _all_ client connections. CONNECT requests
	// hijacked by goproxy inherit the deadline set here. The deadlines are
	// reset by the proxy.ConnectClientConnHandler, which wraps the hijacked
	// connection in a TimeoutConn which bumps the deadline for every read/write.
	if config.IdleTimeout != 0 {
		server.IdleTimeout = config.IdleTimeout
	}

	config.MetricsClient.SetStarted()
	config.ShuttingDown.Store(false)
	runServer(config, &server, listener, quit)
}

func runServer(config *Config, server *http.Server, listener net.Listener, quit <-chan interface{}) {
	// Runs the server and shuts it down when it receives a signal.
	//
	// Why aren't we using goji's graceful shutdown library? Great question!
	//
	// There are several things we might want to do when shutting down gracefully:
	// 1. close the listening socket (so that we don't accept *new* connections)
	// 2. close *existing* keepalive connections once they become idle
	//
	// goproxy hijacks the socket and interferes with goji's ability to do the
	// latter.  We instead pass InstrumentedConn objects, which wrap net.Conn,
	// into goproxy.  ConnTracker keeps a reference to these, which allows us to
	// know exactly how long to wait until the connection has become idle, and
	// then Close it.

	if len(config.StatsSocketDir) > 0 {
		config.StatsServer = StartStatsServer(config)
	}

	// Only runs when CRL files are configured.
	defer config.startCrlWatcher()()

	// Client connections that have not sent a request yet.
	var newConns sync.Map
	server.ConnState = func(conn net.Conn, state http.ConnState) {
		// A custom Listener can return a type that doesn't work as a map key.
		if !reflect.ValueOf(conn).Comparable() {
			return
		}
		if state == http.StateNew {
			newConns.Store(conn, nil)
		} else {
			newConns.Delete(conn)
		}
	}

	graceful := true
	kill := make(chan os.Signal, 1)
	signal.Notify(kill, syscall.SIGUSR2, syscall.SIGTERM, syscall.SIGHUP)
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)

		select {
		case <-kill:
			config.Log.Info("quitting gracefully")

		case <-quit:
			config.Log.Info("quitting now")
			graceful = false
		}
		config.ShuttingDown.Store(true)

		// Shutdown() will block until all connections are closed unless we
		// provide it with a cancellation context.
		timeout := config.ExitTimeout
		if !graceful {
			timeout = 10 * time.Second
		}

		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		err := server.Shutdown(ctx)
		if err != nil {
			config.Log.Error(fmt.Sprintf("error shutting down http server: %s", logging.Error(err)))
		}
	}()

	err := server.Serve(listener)
	if err != http.ErrServerClosed {
		config.Log.Error(fmt.Sprintf("http serve error: %s", logging.Error(err)))
	}

	if graceful {
		// Wait for all connections to close or become idle before
		// continuing in an attempt to shutdown gracefully.
		exit := make(chan ExitStatus, 1)

		// Always wait for a maximum of config.ExitTimeout
		time.AfterFunc(config.ExitTimeout, func() {
			config.Log.Info(fmt.Sprintf("ExitTimeout %v reached - timing out", config.ExitTimeout))
			exit <- Timeout
		})

		// Serve returns as soon as Shutdown starts. ConnTracker only knows about
		// CONNECT tunnels, so wait for Shutdown to let other requests finish. If
		// Serve failed on its own, Shutdown isn't running.
		if err == http.ErrServerClosed {
			// Shutdown gives a connection without a request 5 seconds, although
			// the server doesn't answer new requests anymore.
			newConns.Range(func(conn, _ any) bool {
				conn.(net.Conn).Close()
				return true
			})
			<-shutdownDone
		}

		// This subroutine blocks until all connections close.
		go func() {
			config.Log.Info("Waiting for all connections to close...")
			config.ConnTracker.Wg().Wait()
			config.Log.Info("All connections are closed. Continuing with shutdown...")
			exit <- Closed
		}()

		// Sometimes, connections don't close and remain in the idle state. This subroutine
		// waits until all open connections are idle before sending the exit signal.
		go func() {
			config.Log.Info("Waiting for all connections to become idle...")
			beginTs := time.Now()

			// If idleTimeout is set to 0, fall back to using the exit timeout to avoid
			// immediately closing active connections.
			idleTimeout := config.IdleTimeout
			if idleTimeout == 0 {
				idleTimeout = config.ExitTimeout
			}

			for {
				checkAgainIn := config.ConnTracker.MaybeIdleIn(idleTimeout)
				if checkAgainIn > 0 {
					if time.Since(beginTs) > config.ExitTimeout {
						config.Log.Info(fmt.Sprintf("Timed out at %v while waiting for all open connections to become idle.", config.ExitTimeout))
						exit <- Timeout
						break
					} else {
						config.Log.Info(fmt.Sprintf("There are still active connections. Waiting %v before checking again.", checkAgainIn))
						time.Sleep(checkAgainIn)
					}
				} else {
					config.Log.Info("All connections are idle. Continuing with shutdown...")
					exit <- Idle
					break
				}
			}
		}()

		// Wait for the exit signal.
		reason := <-exit
		config.Log.Info(fmt.Sprintf("%s: closing all remaining connections.", reason.String()))
	}

	// Close all open (and idle) connections to send their metrics to log.
	config.ConnTracker.Range(func(k, v interface{}) bool {
		k.(*conntrack.InstrumentedConn).Close()
		return true
	})

	if config.StatsServer != nil {
		config.StatsServer.Shutdown()
	}
}

// Extract the client's ACL Role from the HTTP request, using the configured
// RoleFromRequest function.  Returns the Role, or an error if the Role cannot
// be determined (including no RoleFromRequest configured), unless
// AllowMissingRole is configured, in which case an empty Role and no error is
// returned.
func getRole(config *Config, req *http.Request) (string, error) {
	var role string
	var err error

	if config.RoleFromRequest != nil {
		role, err = config.RoleFromRequest(req)
	} else {
		err = MissingRoleError("RoleFromRequest is not configured")
	}

	switch {
	case err == nil:
		return role, nil
	case IsMissingRoleError(err) && config.AllowMissingRole:
		return "", nil
	default:
		config.Log.With(slog.String("error", logging.Error(err)),
			slog.Bool("is_missing_role", IsMissingRoleError(err)),
			slog.Bool("allow_missing_role", config.AllowMissingRole)).Error("Unable to get role for request")
		return "", err
	}
}

// setUpstreamProxyHeader sets the X-Upstream-Https-Proxy header on the request if a proxy is configured.
func setUpstreamProxyHeader(req *http.Request, proxyURL string) {
	if proxyURL != "" {
		req.Header.Set("X-Upstream-Https-Proxy", proxyURL)
	}
}

func selectUpstreamProxy(config *Config, sctx *SmokescreenContext, decision *ACLDecision) {
	if config.UpstreamProxySelector != nil {
		proxyURL := config.UpstreamProxySelector(sctx, decision)
		if proxyURL != "" {
			decision.SelectedUpstreamProxy = proxyURL
			config.MetricsClient.Incr("upstream_proxy_selector.proxy_selected", 1)
			return
		}
	}
	decision.SelectedUpstreamProxy = decision.ClientRequestedProxy
}

func checkIfRequestShouldBeProxied(config *Config, sctx *SmokescreenContext, req *http.Request, destination hostport.HostPort) (*ACLDecision, time.Duration, error) {
	decision := checkACLsForRequest(config, sctx, req, destination)
	sctx.Decision = decision
	sctx.withLogAttrs(extractContextLogFields(sctx))

	var lookupTime time.Duration
	if decision.allow {
		start := time.Now()
		hostPort := destination.String()
		resolved, reason, err := safeResolve(config, sctx, "tcp", hostPort)
		lookupTime = time.Since(start)
		if err != nil {
			if _, ok := err.(denyError); !ok {
				return decision, lookupTime, err
			}
			decision.Reason = fmt.Sprintf("%s. %s", err.Error(), reason)
			decision.allow = false
			decision.enforceWouldDeny = true
		} else {
			decision.ResolvedAddr = resolved
			selectUpstreamProxy(config, sctx, decision)
		}
	}

	return decision, lookupTime, nil
}

func checkACLsForRequest(config *Config, sctx *SmokescreenContext, req *http.Request, destination hostport.HostPort) *ACLDecision {
	decision := &ACLDecision{
		OutboundHost: destination.String(),
	}

	// X-Upstream-Https-Proxy is a header that can be set by the client to specify
	// a _subsequent_ proxy to use for the CONNECT request. This is used to allow traffic
	// flow as in: client -(TLS)-> smokescreen -(TLS)-> external proxy -(TLS)-> destination.
	// Without this header, there's no way for the client to specify a subsequent proxy.
	// Also note - Get returns the first value for a given header, or the empty string,
	// which is the behavior we want here.
	clientProvidedProxy := req.Header.Get("X-Upstream-Https-Proxy")
	decision.ClientRequestedProxy = clientProvidedProxy

	if config.EgressACL == nil {
		decision.allow = true
		decision.Reason = "Egress ACL is not configured"
		return decision
	}

	var role string
	var roleErr error

	// Check if role is already populated in SmokescreenContext (e.g., from CONNECT in MITM mode)
	if sctx.isConnectMitm {
		if sctx.Decision == nil || sctx.Decision.Role == "" {
			config.Log.With(slog.Bool("decision_nil", sctx.Decision == nil),
				slog.Bool("role_empty", sctx.Decision != nil && sctx.Decision.Role == "")).Error("MITM request missing required role from CONNECT phase")
			config.MetricsClient.Incr("acl.role_not_determined", 1)
			decision.Reason = "Client role cannot be determined"
			return decision
		}
		role = sctx.Decision.Role
		config.Log.With(slog.String("role", role),
			slog.String("destination", destination.String())).Info("Reusing existing role from context (MITM)")
	} else {
		role, roleErr = getRole(config, req)
		if roleErr != nil {
			config.MetricsClient.Incr("acl.role_not_determined", 1)
			decision.Reason = "Client role cannot be determined"
			return decision
		}
	}

	decision.Role = role

	// This host validation prevents IPv6 addresses from being used as destinations.
	// Added for backwards compatibility.
	if strings.ContainsAny(destination.Host, ":") {
		decision.Reason = "Destination host cannot be determined"
		return decision
	}

	if clientProvidedProxy != "" {
		connectProxyUrl, err := url.Parse(clientProvidedProxy)
		if err == nil && connectProxyUrl.Hostname() == "" {
			err = errors.New("proxy header contains invalid URL. The correct format is https://[username:password@]my.proxy.srv:12345")
		}

		if err != nil {
			config.Log.With(slog.String("error", logging.Error(err)),
				slog.String("role", role),
				slog.String("upstream_proxy_name", logging.URL(req.Header.Get("X-Upstream-Https-Proxy"))),
				slog.String("destination_host", destination.Host),
				slog.String("kind", "parse_failure")).Error("Unable to parse X-Upstream-Https-Proxy header.")

			config.MetricsClient.Incr("acl.upstream_proxy_parse_error", 1)
			return decision
		}

		clientProvidedProxy = connectProxyUrl.Hostname()
	}

	var connectReq *http.Request
	if sctx.isConnectMitm {
		connectReq = sctx.req
	}

	ACLDecision, err := config.EgressACL.Decide(acl.DecideArgs{
		Req:              req,
		ConnectReq:       connectReq,
		Service:          role,
		Host:             destination.Host,
		ConnectProxyHost: clientProvidedProxy,
	})
	decision.Project = ACLDecision.Project
	decision.Reason = ACLDecision.Reason
	decision.MitmConfig = ACLDecision.MitmConfig
	if err != nil {
		config.Log.With(slog.String("error", logging.Error(err)),
			slog.String("role", role)).Warn("EgressAcl.Decide returned an error.")

		config.MetricsClient.Incr("acl.decide_error", 1)
		return decision
	}

	tags := map[string]string{
		"role":     metrics.SanitizeTagValue(decision.Role),
		"def_rule": strconv.FormatBool(ACLDecision.Default),
		"project":  ACLDecision.Project,
	}

	switch ACLDecision.Result {
	case acl.Deny:
		decision.enforceWouldDeny = true
		config.MetricsClient.IncrWithTags("acl.deny", tags, 1)

	case acl.AllowAndReport:
		decision.enforceWouldDeny = true
		config.MetricsClient.IncrWithTags("acl.report", tags, 1)
		decision.allow = true

	case acl.Allow:
		// Well, everything is going as expected.
		decision.allow = true
		decision.enforceWouldDeny = false
		config.MetricsClient.IncrWithTags("acl.allow", tags, 1)
	default:
		config.Log.With(slog.String("role", role),
			slog.String("destination", destination.Host),
			slog.String("action", ACLDecision.Result.String())).Warn("Unknown ACL action")
		decision.Reason = "Internal error"
		config.MetricsClient.IncrWithTags("acl.unknown_error", tags, 1)
	}

	return decision
}

func redactHeaders(originalHeaders http.Header, allowedHeaders []string) http.Header {
	// Create a new map to store the redacted headers
	redactedHeaders := make(http.Header)

	// Convert allowedHeaders to a map for faster lookup
	allowedHeadersMap := make(map[string]bool)
	for _, h := range allowedHeaders {
		allowedHeadersMap[strings.ToLower(h)] = true
	}

	// Iterate through the original headers
	for key, values := range originalHeaders {
		lowerKey := strings.ToLower(key)
		if allowedHeadersMap[lowerKey] {
			// If the header is in the allowed list, copy it as is
			redactedHeaders[key] = append([]string(nil), values...)
		} else {
			// If not, redact the values
			redactedValues := make([]string, len(values))
			for i := range values {
				redactedValues[i] = "[REDACTED]"
			}
			redactedHeaders[key] = redactedValues
		}
	}

	return redactedHeaders
}

func canonicalDecisionLevel(decision *ACLDecision, err error) slog.Level {
	level := slog.LevelWarn
	if _, denied := err.(denyError); !denied && err != nil {
		level = slog.LevelError
	} else if decision != nil && decision.allow {
		level = slog.LevelInfo
	}
	return level
}
