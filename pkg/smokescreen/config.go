package smokescreen

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stripe/goproxy"
	"github.com/stripe/smokescreen/v2/internal/logging"
	aclv1 "github.com/stripe/smokescreen/v2/pkg/smokescreen/acl/v1"
	acl "github.com/stripe/smokescreen/v2/pkg/smokescreen/acl/v2"
	"github.com/stripe/smokescreen/v2/pkg/smokescreen/conntrack"
	"github.com/stripe/smokescreen/v2/pkg/smokescreen/metrics"
	"go.yaml.in/yaml/v3"
)

// Configuration defaults
const (
	// Server defaults
	DefaultPort                uint16 = 4750
	DefaultConnectTimeout             = 10 * time.Second
	DefaultExitTimeout                = 500 * time.Minute
	DefaultNetwork                    = "ip"
	DefaultStatsSocketFileMode        = 0700

	// HTTP server timeouts
	DefaultReadHeaderTimeout = 300 * time.Second
	DefaultReadTimeout       = 300 * time.Second
	DefaultWriteTimeout      = 300 * time.Second

	// DNS
	DefaultDNSTimeout = 5 * time.Second

	// Prometheus defaults
	DefaultPrometheusEndpoint = "/metrics"
	DefaultPrometheusListenIP = "127.0.0.1"
	DefaultPrometheusPort     = "9810"

	// Statsd defaults
	DefaultStatsdAddress = "127.0.0.1:8200"

	// Rate limiting defaults
	DefaultMaxConcurrentRequests       = 0   // 0 = unlimited
	DefaultMaxRequestRate              = 0.0 // 0 = unlimited
	DefaultMaxRequestBurst             = -1  // -1 = use 2x rate
	DefaultMaxConcurrentConnectTunnels = 0   // 0 = unlimited
)

type RuleRange struct {
	Net  net.IPNet
	Port int
}

// Resolver implements the interface needed by smokescreen and implemented by *net.Resolver
// This will allow different resolvers to also be provided
type Resolver interface {
	LookupPort(ctx context.Context, network, service string) (port int, err error)
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

// DialErrorEvent describes a failed outbound dial. Addresses are snapshotted
// before dialing and do not imply a route classification.
type DialErrorEvent struct {
	Network            string    // Network passed to the dialer.
	TargetAddr         string    // Actual target before resolution; may be an upstream proxy.
	ResolvedAddr       string    // Address passed to the underlying dialer.
	RequestDestination string    // Original ACL destination with port, or empty if unavailable.
	Err                error     // Original dial error, retaining its type and wrapping.
	CompletedAt        time.Time // Captured immediately after the dial returns.
}

type Config struct {
	Ip       string
	Port     uint16
	Listener net.Listener
	// MostSpecificIPRules selects longest-prefix precedence; false preserves allow-first.
	MostSpecificIPRules  bool
	DenyRanges           []RuleRange
	AllowRanges          []RuleRange
	Resolver             Resolver
	ConnectTimeout       time.Duration
	ExitTimeout          time.Duration
	MetricsClient        metrics.MetricsClientInterface
	globalMetricTags     map[string]string
	EgressACL            acl.Decider
	SupportProxyProtocol bool
	TlsConfig            *tls.Config
	CrlByAuthorityKeyId  map[string]*pkix.CertificateList
	revokedCertSerials   map[string]map[string]bool
	// CrlReloadInterval is how often CRL files are checked for changes (0 = 5m, <0 = off).
	CrlReloadInterval            time.Duration
	crlMu                        sync.RWMutex // guards the CRL fields below and CrlByAuthorityKeyId/revokedCertSerials
	crlFiles                     []string
	crlStats                     map[string]os.FileInfo
	RoleFromRequest              func(subject *http.Request) (string, error)
	clientCasBySubjectKeyId      map[string]*x509.Certificate
	AdditionalErrorMessageOnDeny string
	// Log selects the logging handler. Nil uses instance-local JSON to stderr.
	// The caller owns handler buffering, flushing, and closing.
	// Fatal startup exits do not flush buffered handlers or run deferred cleanup.
	// Use slog.HandlerOptions.ReplaceAttr with JSON/TextHandler, or a standard
	// slog.Handler wrapper, for additional application-specific redaction.
	Log                      *slog.Logger
	DisabledAclPolicyActions []string
	AllowMissingRole         bool
	StatsSocketDir           string
	StatsSocketFileMode      os.FileMode
	StatsServer              *StatsServer // StatsServer
	ConnTracker              conntrack.TrackerInterface
	Healthcheck              http.Handler // User defined http.Handler for optional requests to a /healthcheck endpoint
	ShuttingDown             atomic.Value // Stores a boolean value indicating whether the proxy is actively shutting down

	// AclCompat loads an egress ACL whose service allow entries overlap the
	// global deny list without override_global_policy, and lets those entries
	// win over the global deny list as they did in v1, logging a warning for
	// each one. Without it, such an ACL fails to load.
	AclCompat bool

	// AclAllowUnknownFields makes the ACL file an extension point: keys that
	// the v2 format does not define are ignored, as in v1, so that the file
	// can also carry keys that other tools read and validate. Without it, an
	// unknown key is a load error, which also catches misspelled keys.
	AclAllowUnknownFields bool

	// IPFilterBypassedDomains bypass IP filters, but not ACLs or self-connection protection.
	IPFilterBypassedDomains []string

	// Network type to use when performing DNS lookups. Must be one of "ip", "ip4" or "ip6".
	Network string

	// A connection is idle if it has been inactive (no bytes in/out) for this many seconds.
	IdleTimeout time.Duration

	// HTTP server timeouts to prevent DoS attacks
	ReadHeaderTimeout time.Duration // Maximum time to read request headers
	ReadTimeout       time.Duration // Maximum time to read entire request
	WriteTimeout      time.Duration // Maximum time to write response

	// These are *only* used for traditional HTTP proxy requests
	TransportMaxIdleConns        int
	TransportMaxIdleConnsPerHost int

	// Upstream proxy addresses and bypass list.
	UpstreamHttpProxyAddr  string
	UpstreamHttpsProxyAddr string
	UpstreamNoProxy        *string

	// Used for logging connection time
	TimeConnect bool

	// Custom Dial Timeout function to be called
	ProxyDialTimeout func(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error)

	// OnDialError runs once per failed default or custom dial, after accounting
	// and cleanup, before returning the error. Nil disables it; failures before
	// dialing or after connection establishment are excluded.
	// It runs synchronously and may run concurrently; return promptly without
	// blocking I/O. It cannot alter the error or request a retry. Panics are not recovered here.
	OnDialError func(context.Context, DialErrorEvent)

	// Custom handler to allow clients to modify reject responses
	// Deprecated: RejectResponseHandler is deprecated.Please use RejectResponseHandlerWithCtx instead.
	RejectResponseHandler func(*http.Response)

	// Custom handler to allow clients to modify reject responses
	// In case RejectResponseHandler is set, this cannot be used.
	RejectResponseHandlerWithCtx func(*SmokescreenContext, *http.Response)

	// Custom handler to allow clients to modify successful CONNECT responses
	AcceptResponseHandler func(*SmokescreenContext, *http.Response) error

	// UnsafeAllowPrivateRanges inverts the default behavior, telling smokescreen to allow private IP
	// ranges by default (exempting loopback and unicast ranges)
	// This setting can be used to configure Smokescreen with a blocklist, rather than an allowlist
	UnsafeAllowPrivateRanges bool

	// TemporarilyDeferredIPs contains a list of IP addresses that should be temporarily
	// deferred during resolution but can be used as fallback if no other IPs are available
	TemporarilyDeferredIPs []string

	// Custom handler for users to allow running code per requests, users can pass in custom methods to verify requests based
	// on headers, code for metrics etc.
	// If smokescreen denies a request, this handler is not called.
	// If the handler returns an error, smokescreen will deny the request.
	PostDecisionRequestHandler func(*http.Request) error
	// MitmCa is used to provide a custom CA for MITM
	MitmTLSConfig func(host string, ctx *goproxy.ProxyCtx) (*tls.Config, error)

	// AddServerIpHeader configures goproxy to add X-Server-Ip header to HTTP CONNECT response
	// populated with the remote server IP address
	AddServerIpHeader bool

	// UpstreamProxySelector allows dynamically selecting an upstream proxy for a request.
	// Called after ACL decision and DNS resolution, but before establishing the connection.
	//
	// Return value should be a complete proxy URL (e.g., "https://proxy.example.com:8080")
	// or empty string to fall back to the client-requested proxy (if any) or direct connection.
	//
	// Selection priority: UpstreamProxySelector > client X-Upstream-Https-Proxy header > direct connection
	//
	// IMPORTANT: This function is trusted and returned URLs are NOT validated. Ensure your
	// implementation returns only safe, verified proxy URLs. The function must be thread-safe
	// as it will be called concurrently for multiple requests.
	UpstreamProxySelector func(sctx *SmokescreenContext, decision *ACLDecision) (proxyURL string)

	// MaxConcurrentRequests limits the number of requests that can be processed simultaneously.
	// Set to 0 to disable concurrency limiting.
	MaxConcurrentRequests int

	// MaxRequestRate limits the number of requests per second.
	// Set to 0 to disable rate limiting.
	MaxRequestRate float64

	// MaxRequestBurst is the maximum number of requests allowed in a burst.
	// Set to 0 to use default (2x MaxRequestRate).
	MaxRequestBurst int

	// MaxConcurrentConnectTunnels limits the number of active CONNECT tunnels.
	// Unlike MaxConcurrentRequests which only limits request processing time,
	// this limits the actual number of long-lived tunnel connections.
	// Set to 0 to disable tunnel limiting.
	MaxConcurrentConnectTunnels int

	// TunnelLimiter is used internally to enforce MaxConcurrentConnectTunnels.
	TunnelLimiter *TunnelLimiter

	// DNSTimeout is the maximum time to wait for DNS resolution.
	// Set to 0 to use default (5 seconds).
	DNSTimeout time.Duration

	// UpstreamProxyTLSConfigHandler allows customization of TLS config for upstream proxy connections.
	// This is passed through to goproxy's UpstreamProxyTLSConfigHandler.
	//
	// If this handler returns an error, the connection is closed and the error is returned to the client.
	// The function must be thread-safe as it will be called concurrently for multiple requests.
	UpstreamProxyTLSConfigHandler func(ctx *goproxy.ProxyCtx, baseConfig *tls.Config, proxyURL *url.URL) (*tls.Config, error)

	// UpstreamProxyConnectReqHandler allows modification of CONNECT request to upstream proxy.
	// This is passed through to goproxy's UpstreamProxyConnectReqHandler.
	//
	// If this handler returns an error, the connection is closed and the error is returned to the client.
	// The function must be thread-safe as it will be called concurrently for multiple requests.
	UpstreamProxyConnectReqHandler func(ctx *goproxy.ProxyCtx, req *http.Request) error

	// Self-connection detection field to prevent recursive proxy attacks
	// LocalIPs contains all IP addresses assigned to network interfaces on this host
	LocalIPs []net.IP

	// AllowSelfConnections disables the self-connection guard on every port,
	// including the listening port. Normal IP and ACL checks still apply.
	// Defaults to false.
	AllowSelfConnections bool

	// aclFilePath is the file most recently passed to SetupEgressAcl, if any.
	aclFilePath string
}

type missingRoleError struct {
	error
}

func MissingRoleError(s string) error {
	return missingRoleError{errors.New(s)}
}

func IsMissingRoleError(err error) bool {
	_, ok := err.(missingRoleError)
	return ok
}

func parseRanges(rangeStrings []string) ([]RuleRange, error) {
	outRanges := make([]RuleRange, len(rangeStrings))
	for i, str := range rangeStrings {
		_, ipnet, err := net.ParseCIDR(str)
		if err != nil {
			return outRanges, err
		}
		outRanges[i].Net = *ipnet
	}
	return outRanges, nil
}

func parseAddresses(addressStrings []string) ([]RuleRange, error) {
	outRanges := make([]RuleRange, len(addressStrings))
	for i, str := range addressStrings {
		ip := net.ParseIP(str)
		if ip == nil {
			ipStr, portStr, err := net.SplitHostPort(str)
			if err != nil {
				return outRanges, fmt.Errorf("address must be in the form ip[:port], got %s", str)
			}

			ip = net.ParseIP(ipStr)
			if ip == nil {
				return outRanges, fmt.Errorf("invalid IP address '%s'", ipStr)
			}

			port, err := strconv.Atoi(portStr)
			if err != nil {
				return outRanges, fmt.Errorf("invalid port number '%s'", portStr)
			}

			outRanges[i].Port = port
		}

		var mask net.IPMask
		if ip.To4() != nil {
			mask = net.CIDRMask(32, 32)
		} else {
			mask = net.CIDRMask(128, 128)
		}

		outRanges[i].Net = net.IPNet{
			IP:   ip,
			Mask: mask,
		}
	}
	return outRanges, nil
}

func (config *Config) SetDenyRanges(rangeStrings []string) error {
	var err error
	ranges, err := parseRanges(rangeStrings)
	if err != nil {
		return err
	}
	config.DenyRanges = append(config.DenyRanges, ranges...)
	return nil
}

func (config *Config) SetAllowRanges(rangeStrings []string) error {
	var err error
	ranges, err := parseRanges(rangeStrings)
	if err != nil {
		return err
	}
	config.AllowRanges = append(config.AllowRanges, ranges...)
	return nil
}

func (config *Config) SetDenyAddresses(addressStrings []string) error {
	var err error
	ranges, err := parseAddresses(addressStrings)
	if err != nil {
		return err
	}
	config.DenyRanges = append(config.DenyRanges, ranges...)
	return nil
}

func (config *Config) SetAllowAddresses(addressStrings []string) error {
	var err error
	ranges, err := parseAddresses(addressStrings)
	if err != nil {
		return err
	}
	config.AllowRanges = append(config.AllowRanges, ranges...)
	return nil
}

func (config *Config) SetResolverAddresses(resolverAddresses []string) error {
	// No resolver specified, use the system resolver
	if len(resolverAddresses) == 0 {
		return nil
	}

	addrs := make([]string, len(resolverAddresses))
	for i, addr := range resolverAddresses {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("invalid resolver address %q: %w", addr, err)
		}
		addrs[i] = addr
	}

	r := net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{}
			return d.DialContext(ctx, "udp", addrs[rand.IntN(len(addrs))])
		},
	}
	config.Resolver = &r
	return nil
}

// SetRateLimits configures the rate and concurrency limits for the proxy.
// maxConcurrent limits simultaneous requests (0 = unlimited).
// maxRate limits requests per second (0 = unlimited).
// maxRequestBurst: -1 = use default (2x rate), >=0 = must be greater than maxRate.
func (config *Config) SetRateLimits(maxConcurrent int, maxRate float64, maxRequestBurst int) error {
	if maxConcurrent < 0 {
		return fmt.Errorf("maxConcurrent must be >= 0, got %d", maxConcurrent)
	}
	if maxRate < 0 {
		return fmt.Errorf("maxRate must be >= 0, got %.2f", maxRate)
	}

	if maxRequestBurst >= 0 && maxRate > 0 && float64(maxRequestBurst) <= maxRate {
		return fmt.Errorf("maxRequestBurst (%d) must be greater than maxRequestRate (%.2f); omit to use default (2x rate)", maxRequestBurst, maxRate)
	}

	// Apply default: 2x rate when not explicitly configured or configured negative
	if maxRequestBurst < 0 {
		maxRequestBurst = int(maxRate * 2)
	}

	config.MaxConcurrentRequests = maxConcurrent
	config.MaxRequestRate = maxRate
	config.MaxRequestBurst = maxRequestBurst
	return nil
}

// initializeTunnelLimiter creates the TunnelLimiter if MaxConcurrentConnectTunnels
// is set but the limiter hasn't been initialized yet.
func (config *Config) initializeTunnelLimiter() {
	if config.MaxConcurrentConnectTunnels > 0 && config.TunnelLimiter == nil {
		config.TunnelLimiter = NewTunnelLimiter(config.MaxConcurrentConnectTunnels, config)
	}
}

// RFC 5280,  4.2.1.1
type authKeyId struct {
	Id []byte `asn1:"optional,tag:0"`
}

func NewConfig() *Config {
	return &Config{
		Resolver:                &net.Resolver{},
		CrlByAuthorityKeyId:     make(map[string]*pkix.CertificateList),
		revokedCertSerials:      make(map[string]map[string]bool),
		clientCasBySubjectKeyId: make(map[string]*x509.Certificate),
		Log:                     logging.OrDefault(nil),
		Port:                    DefaultPort,
		ConnectTimeout:          DefaultConnectTimeout,
		ExitTimeout:             DefaultExitTimeout,
		StatsSocketFileMode:     os.FileMode(DefaultStatsSocketFileMode),
		ShuttingDown:            atomic.Value{},
		MetricsClient:           metrics.NewNoOpMetricsClient(),
		Network:                 DefaultNetwork,
		// Set secure defaults to prevent DoS attacks
		ReadHeaderTimeout: DefaultReadHeaderTimeout,
		ReadTimeout:       DefaultReadTimeout,
		WriteTimeout:      DefaultWriteTimeout,
		DNSTimeout:        DefaultDNSTimeout,
	}
}

// Gathers all local IP addresses to prevent recursive proxy attacks.
// Skipped if config.LocalIPs is already set.
func (config *Config) InitializeSelfConnectionDetection() error {
	config.Log = logging.OrDefault(config.Log)
	if config.LocalIPs != nil {
		return nil
	}

	localIPs, err := getAllLocalIPs(config.Log)
	if err != nil {
		return fmt.Errorf("failed to get local IPs for self-connection detection: %w", err)
	}
	config.LocalIPs = localIPs

	ipStrings := make([]string, len(config.LocalIPs))
	for i, ip := range config.LocalIPs {
		ipStrings[i] = ip.String()
	}
	config.Log.With(slog.String("listening_ip", config.Ip),
		slog.Int("listening_port", int(config.Port)),
		slog.Any("local_ips", ipStrings)).Info("Self-connection detection initialized")

	return nil
}

// getNetInterfaces is a var that can be overridden in tests
var getNetInterfaces = net.Interfaces

// getAllLocalIPs returns all IP addresses assigned to network interfaces on this host.
// This includes loopback, private, public, and any other IPs.
func getAllLocalIPs(logger *slog.Logger) ([]net.IP, error) {
	logger = logging.OrDefault(logger)
	localIPs := []net.IP{}

	interfaces, err := getNetInterfaces()
	if err != nil {
		return nil, fmt.Errorf("failed to get network interfaces: %w", err)
	}

	for _, iface := range interfaces {
		addrs, err := iface.Addrs()
		if err != nil {
			logger.With(slog.String("interface", iface.Name),
				slog.String("error", logging.Error(err))).Warn("Failed to get addresses for network interface, skipping")
			continue
		}

		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			localIPs = append(localIPs, ip)
		}
	}

	if len(localIPs) == 0 {
		logger.Warn("No local IPs detected for self-connection detection")
	}

	return localIPs, nil
}

func (config *Config) SetupCrls(crlFiles []string) error {
	config.Log = logging.OrDefault(config.Log)
	crls, serials, stats, err := config.loadCrls(crlFiles)
	if err != nil {
		return err
	}

	config.crlMu.Lock()
	config.CrlByAuthorityKeyId = crls
	config.revokedCertSerials = serials
	config.crlFiles = append([]string(nil), crlFiles...)
	config.crlStats = stats
	config.crlMu.Unlock()

	// Verify that all CAs loaded have a CRL
	for k := range config.clientCasBySubjectKeyId {
		_, ok := crls[k]
		if !ok {
			config.Log.Info(fmt.Sprintf("warn: no CRL loaded for Authority ID '%s'\n", hex.EncodeToString([]byte(k))))
		}
	}
	return nil
}

// loadCrls verifies every CRL file and returns new maps, leaving config untouched.
func (config *Config) loadCrls(crlFiles []string) (map[string]*pkix.CertificateList, map[string]map[string]bool, map[string]os.FileInfo, error) {
	crls := make(map[string]*pkix.CertificateList)
	serials := make(map[string]map[string]bool)
	stats := make(map[string]os.FileInfo, len(crlFiles))
	for _, crlFile := range crlFiles {
		// Stat before reading so a change during the read is seen next check.
		info, err := os.Stat(crlFile)
		if err != nil {
			return nil, nil, nil, err
		}
		stats[crlFile] = info

		crlBytes, err := os.ReadFile(crlFile)
		if err != nil {
			return nil, nil, nil, err
		}

		//lint:ignore SA1019 CrlByAuthorityKeyId exposes *pkix.CertificateList; migrating to x509.RevocationList changes public API.
		certList, err := x509.ParseCRL(crlBytes)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("failed to parse CRL %q: %w", crlFile, err)
		}

		// find the X509v3 Authority Key Identifier in the extensions (2.5.29.35)
		crlIssuerId := ""
		extensionOid := []int{2, 5, 29, 35}
		for _, v := range certList.TBSCertList.Extensions {
			if v.Id.Equal(extensionOid) { // Hurray, we found it
				// Boo, it's ASN.1.
				var crlAuthorityKey authKeyId
				_, err := asn1.Unmarshal(v.Value, &crlAuthorityKey)
				if err != nil {
					return nil, nil, nil, fmt.Errorf("failed to parse Authority Key Identifier in CRL %q: %w", crlFile, err)
				}
				crlIssuerId = string(crlAuthorityKey.Id)
				break
			}
		}
		if crlIssuerId == "" {
			return nil, nil, nil, fmt.Errorf("CRL %q has no Authority Key Identifier", crlFile)
		}

		// Make sure we have a CA for this CRL or warn
		caCert, ok := config.clientCasBySubjectKeyId[crlIssuerId]

		if !ok {
			return nil, nil, nil, fmt.Errorf("CRL %q has Authority Key Identifier %q, but no matching client CA is loaded", crlFile, hex.EncodeToString([]byte(crlIssuerId)))
		}

		// At this point, we have the CA certificate and the CRL. All that's left before evicting the CRL we currently trust is to verify the new CRL's signature
		//lint:ignore SA1019 see ParseCRL above.
		err = caCert.CheckCRLSignature(certList)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("failed to verify signature for CRL %q: %w", crlFile, err)
		}

		// At this point, we have a new CRL which we trust. Let's evict the old one.
		crls[crlIssuerId] = certList

		serialSet := make(map[string]bool, len(certList.TBSCertList.RevokedCertificates))
		for _, revoked := range certList.TBSCertList.RevokedCertificates {
			serialSet[revoked.SerialNumber.String()] = true
		}
		serials[crlIssuerId] = serialSet

		if next := certList.TBSCertList.NextUpdate; !next.IsZero() && time.Now().After(next) {
			config.Log.Warn("CRL is past its NextUpdate time and may be stale",
				slog.String("crl_file", crlFile),
				slog.Time("next_update", next))
		}

		config.Log.Info(fmt.Sprintf("info: Loaded CRL for Authority ID '%s'\n", hex.EncodeToString([]byte(crlIssuerId))))
	}
	return crls, serials, stats, nil
}

const defaultCrlReloadInterval = 5 * time.Minute

// startCrlWatcher reloads changed CRL files. It starts nothing unless CRL files are configured.
func (config *Config) startCrlWatcher() (stop func()) {
	config.crlMu.RLock()
	configured := len(config.crlFiles) > 0
	config.crlMu.RUnlock()
	if !configured || config.CrlReloadInterval < 0 {
		return func() {}
	}

	interval := config.CrlReloadInterval
	if interval == 0 {
		interval = defaultCrlReloadInterval
	}

	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				config.reloadCrlsIfChanged()
			case <-done:
				return
			}
		}
	}()
	return func() { close(done) }
}

// reloadCrlsIfChanged reloads CRLs if a file changed; on failure it keeps the old ones and retries.
func (config *Config) reloadCrlsIfChanged() {
	config.crlMu.RLock()
	files, prev := config.crlFiles, config.crlStats
	config.crlMu.RUnlock()

	if !config.crlFilesChanged(files, prev) {
		return
	}

	crls, serials, stats, err := config.loadCrls(files)
	if err != nil {
		config.Log.Error("failed to reload CRLs, keeping the previous ones", slog.String(LogFieldError, logging.Error(err)))
		return
	}

	config.crlMu.Lock()
	config.CrlByAuthorityKeyId = crls
	config.revokedCertSerials = serials
	config.crlStats = stats
	config.crlMu.Unlock()
	config.Log.Info("reloaded CRLs", slog.Int("crl_files", len(files)))
}

func (config *Config) crlFilesChanged(files []string, prev map[string]os.FileInfo) bool {
	for _, f := range files {
		cur, err := os.Stat(f)
		if err != nil {
			config.Log.Warn("cannot stat CRL file", slog.String("crl_file", f), slog.String(LogFieldError, logging.Error(err)))
			continue
		}
		old := prev[f]
		if old == nil || !os.SameFile(old, cur) || !old.ModTime().Equal(cur.ModTime()) || old.Size() != cur.Size() {
			return true
		}
	}
	return false
}

func (config *Config) SetupStatsdWithNamespace(addr, namespace string) error {
	if addr == "" {
		logging.OrDefault(config.Log).Warn("no statsd addr provided, using noop client")
		config.MetricsClient = metrics.NewNoOpMetricsClient()
		return nil
	}

	mc, err := metrics.NewStatsdMetricsClient(addr, namespace)
	if err != nil {
		return err
	}
	if err := mc.SetGlobalMetricTags(config.globalMetricTags); err != nil {
		mc.StatsdClient().Close()
		return err
	}
	config.MetricsClient = mc
	return nil
}

// SetGlobalMetricTags configures default tags for every metric emitted by the
// active metrics client. The built-in StatsD and Prometheus clients support
// this optional capability; custom clients must implement
// metrics.GlobalMetricTagsSetter when nonempty tags are configured.
func (config *Config) SetGlobalMetricTags(tags map[string]string) error {
	copied, err := metrics.CopyAndValidateGlobalMetricTags(tags)
	if err != nil {
		return err
	}
	setter, ok := config.MetricsClient.(metrics.GlobalMetricTagsSetter)
	if ok {
		if err := setter.SetGlobalMetricTags(copied); err != nil {
			return err
		}
	} else if len(copied) > 0 {
		return fmt.Errorf("metrics client %T does not support global metric tags", config.MetricsClient)
	}
	config.globalMetricTags = copied
	return nil
}

func (config *Config) applyGlobalMetricTags(client metrics.MetricsClientInterface) error {
	if config.globalMetricTags == nil {
		return nil
	}
	setter, ok := client.(metrics.GlobalMetricTagsSetter)
	if !ok {
		if len(config.globalMetricTags) == 0 {
			return nil
		}
		return fmt.Errorf("metrics client %T does not support global metric tags", client)
	}
	return setter.SetGlobalMetricTags(config.globalMetricTags)
}

func (config *Config) SetupStatsd(addr string) error {
	return config.SetupStatsdWithNamespace(addr, DefaultStatsdNamespace)
}

func (config *Config) SetupEgressAcl(aclFile string) error {
	config.Log = logging.OrDefault(config.Log)
	if aclFile == "" {
		config.EgressACL = nil
		config.aclFilePath = ""
		return nil
	}

	config.Log.Info(fmt.Sprintf("Loading egress ACL from %s", aclFile))

	opts := acl.Options{
		Compat:             config.AclCompat,
		AllowUnknownFields: config.AclAllowUnknownFields,
		Warn:               func(msg string) { config.Log.Warn(msg) },
	}
	for _, action := range config.DisabledAclPolicyActions {
		mode, err := acl.ModeFromString(action)
		if err != nil {
			return err
		}
		opts.DisabledModes = append(opts.DisabledModes, mode)
	}
	egressACL, err := config.loadEgressACL(aclFile, opts)
	if err != nil {
		config.Log.Info(logging.Error(err))
		return err
	}
	config.EgressACL = egressACL
	config.aclFilePath = aclFile

	return nil
}

// loadEgressACL loads aclFile with the loader for its version key. A v2 file
// loads directly. A v1 file loads with the v1 loader and is converted to an
// equivalent v2 policy, so existing v1 files keep working on the v2 engine.
func (config *Config) loadEgressACL(aclFile string, opts acl.Options) (*acl.Engine, error) {
	data, err := os.ReadFile(aclFile)
	if err != nil {
		return nil, err
	}
	var head struct {
		Version string `yaml:"version"`
	}
	if err := yaml.Unmarshal(data, &head); err != nil {
		return nil, fmt.Errorf("%s: %w", aclFile, err)
	}
	if head.Version != "v1" {
		return acl.Load(opts, aclFile)
	}
	v1ACL, err := aclv1.New(config.Log, aclv1.NewYAMLLoader(aclFile), config.DisabledAclPolicyActions)
	if err != nil {
		return nil, err
	}
	config.Log.Warn(fmt.Sprintf("Egress ACL %s uses the v1 format and was converted to v2. Move it to the v2 format.", aclFile))
	return v1ACL.Engine(opts)
}

// ReloadEgressAcl re-validates the last-loaded ACL file against the current
// DisabledAclPolicyActions. No-op if no ACL file has been loaded.
func (config *Config) ReloadEgressAcl() error {
	if config.aclFilePath == "" {
		return nil
	}
	return config.SetupEgressAcl(config.aclFilePath)
}

func addCertsFromFile(config *Config, pool *x509.CertPool, fileName string) error {
	data, err := os.ReadFile(fileName)

	//TODO this is a bit awkward
	config.populateClientCaMap(data)

	if err != nil {
		return err
	}
	ok := pool.AppendCertsFromPEM(data)
	if !ok {
		return fmt.Errorf("failed to load any certificates from file '%s'", fileName)
	}
	return nil
}

// certFile and keyFile may be the same file containing concatenated PEM blocks
func (config *Config) SetupTls(certFile, keyFile string, clientCAFiles []string) error {
	config.Log = logging.OrDefault(config.Log)
	if certFile == "" || keyFile == "" {
		return errors.New("both certificate and key files must be specified to set up TLS")
	}

	serverCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}

	clientAuth := tls.NoClientCert
	clientCAs := x509.NewCertPool()

	if len(clientCAFiles) != 0 {
		clientAuth = tls.VerifyClientCertIfGiven
		for _, caFile := range clientCAFiles {
			err = addCertsFromFile(config, clientCAs, caFile)
			if err != nil {
				return err
			}
		}
	}

	config.TlsConfig = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   clientAuth,
		ClientCAs:    clientCAs,
		VerifyConnection: func(cs tls.ConnectionState) error {
			// Reloads swap the whole map, so this snapshot is safe to read unlocked.
			config.crlMu.RLock()
			revokedCertSerials := config.revokedCertSerials
			config.crlMu.RUnlock()

			if len(revokedCertSerials) == 0 || len(cs.VerifiedChains) == 0 {
				return nil
			}

			for _, chain := range cs.VerifiedChains {
				if len(chain) == 0 {
					continue
				}

				revoked := false

				// The final certificate is the trust anchor. Check every certificate
				// before it, including intermediate CA certificates.
				for i := 0; i+1 < len(chain); i++ {
					cert := chain[i]
					issuer := chain[i+1]

					serials, ok := revokedCertSerials[string(issuer.SubjectKeyId)]
					if !ok {
						continue
					}

					if serials[cert.SerialNumber.String()] {
						revoked = true
						break
					}
				}

				if !revoked {
					return nil
				}
			}

			return errors.New("all verified certificate chains contain a revoked certificate")
		},
	}

	return nil
}

func (config *Config) SetIPFilterBypassedDomains(domains []string) error {
	if err := validateIPFilterBypassedDomains(domains); err != nil {
		return err
	}
	config.IPFilterBypassedDomains = append([]string(nil), domains...)
	return nil
}

func validateIPFilterBypassedDomains(domains []string) error {
	for _, domain := range domains {
		if err := acl.ValidateDomainGlob("unsafe_ip_filter_bypassed_domains", domain); err != nil {
			return err
		}
		if net.ParseIP(strings.TrimPrefix(domain, "*.")) != nil {
			return fmt.Errorf("unsafe_ip_filter_bypassed_domains must contain hostnames, not IP addresses: %q", domain)
		}
	}
	return nil
}

func (config *Config) Validate() error {
	if _, err := metrics.CopyAndValidateGlobalMetricTags(config.globalMetricTags); err != nil {
		return err
	}
	if len(config.globalMetricTags) > 0 {
		if _, ok := config.MetricsClient.(metrics.GlobalMetricTagsSetter); !ok {
			return fmt.Errorf("metrics client %T does not support global metric tags", config.MetricsClient)
		}
	}
	if err := validateIPFilterBypassedDomains(config.IPFilterBypassedDomains); err != nil {
		return err
	}
	if config.RejectResponseHandler != nil && config.RejectResponseHandlerWithCtx != nil {
		return errors.New("RejectResponseHandler and RejectResponseHandlerWithCtx cannot be used together")
	}
	return nil
}

func (config *Config) populateClientCaMap(pemCerts []byte) (ok bool) {

	for len(pemCerts) > 0 {
		var block *pem.Block
		block, pemCerts = pem.Decode(pemCerts)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			continue
		}

		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		config.Log.Info(fmt.Sprintf("info: Loaded CA with Authority ID '%s'\n", hex.EncodeToString(cert.SubjectKeyId)))
		config.clientCasBySubjectKeyId[string(cert.SubjectKeyId)] = cert
		ok = true
	}
	return
}
