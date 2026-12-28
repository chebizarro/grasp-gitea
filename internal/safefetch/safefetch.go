// Package safefetch provides SSRF-resistant outbound HTTP and Git URL validation.
package safefetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

const maxRedirects = 10

type ipResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type guard struct {
	resolver  ipResolver
	dialer    net.Dialer
	denyHosts []string
	// internal holds "host:port" endpoints the operator runs beside this
	// service. Their names may resolve to private addresses; HTTPS, the
	// certificate check and every other rule still apply to them.
	internal []string
}

type guardedTransport struct {
	guard *guard
	base  http.RoundTripper
}

var deniedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata.
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// NewClient returns an HTTP client that permits only HTTPS requests and rejects
// every target whose DNS results include a private, loopback, link-local,
// metadata, multicast, unspecified, or otherwise reserved address.
//
// The same validation runs for the initial request and every redirect. The
// transport dials a previously validated literal address, so a second,
// unvalidated DNS lookup cannot bypass the guard. Callers should additionally
// use request contexts or set Client.Timeout for workload-specific deadlines.
// PublicDialContext resolves, validates, and pins the literal address for a
// public outbound dial. WebSocket clients must also forbid redirects and proxies.
func PublicDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	g := guard{resolver: net.DefaultResolver, dialer: net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}}
	return g.dialContext(ctx, network, address)
}

func NewClient() *http.Client {
	return newClient(net.DefaultResolver)
}

// NewClientWithInternal is NewClient, except that the named HTTPS origins may
// resolve to private addresses. It is for a service the operator runs on the
// same network under a public name, such as a Blossom server that split DNS
// points at a LAN address. Only the exact host and port are relaxed: loopback,
// link-local, metadata and reserved addresses stay refused, and a redirect to
// any other host must still be public. With no origins it equals NewClient.
func NewClientWithInternal(origins ...string) (*http.Client, error) {
	internal, err := internalEndpoints(origins)
	if err != nil {
		return nil, err
	}
	return newPolicyClient(net.DefaultResolver, nil, nil, internal), nil
}

func internalEndpoints(origins []string) ([]string, error) {
	var endpoints []string
	for _, origin := range origins {
		u, err := parseURL(origin)
		if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil ||
			(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("internal origin %q must be an HTTPS origin such as https://blossom.example", origin)
		}
		host := canonicalHost(u.Hostname())
		if _, err := netip.ParseAddr(host); err == nil || ValidatePublicHost(host) != nil {
			return nil, fmt.Errorf("internal origin %q must name a host by its public DNS name", origin)
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		endpoints = append(endpoints, net.JoinHostPort(host, port))
	}
	return endpoints, nil
}

// NewClientExcluding blocks deployment origins by hostname and by every
// literal or resolved address, including aliases. roots optionally supplies
// the trust store; it never weakens URL or dial policy.
func NewClientExcluding(roots *x509.CertPool, origins ...string) (*http.Client, error) {
	var hosts []string
	for _, origin := range origins {
		if origin == "" {
			continue
		}
		u, err := url.Parse(origin)
		if err != nil || u.Hostname() == "" {
			return nil, errors.New("invalid excluded outbound origin")
		}
		hosts = append(hosts, canonicalHost(u.Hostname()))
	}
	return newPolicyClient(net.DefaultResolver, roots, hosts, nil), nil
}

func newClient(resolver ipResolver) *http.Client { return newPolicyClient(resolver, nil, nil, nil) }

func newPolicyClient(resolver ipResolver, roots *x509.CertPool, hosts, internal []string) *http.Client {
	g := &guard{
		resolver:  resolver,
		denyHosts: hosts,
		internal:  internal,
		dialer: net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		},
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           g.dialContext,
		ForceAttemptHTTP2:     len(hosts) == 0,
		DisableKeepAlives:     len(hosts) != 0,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
	}
	client := &http.Client{
		Transport: &guardedTransport{guard: g, base: transport},
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		if err := g.validateURL(req.Context(), req.URL); err != nil {
			return fmt.Errorf("unsafe redirect target: %w", err)
		}
		return nil
	}
	return client
}

// ValidateHTTPSURL verifies that rawURL is an HTTPS URL whose current DNS
// results are all safe for public egress. HTTP callers should use NewClient as
// well, because validation must be repeated at dial time and after redirects.
func ValidateHTTPSURL(ctx context.Context, rawURL string) error {
	return validateHTTPSURL(ctx, rawURL, net.DefaultResolver)
}

// ValidateGitCloneURL validates a Nostr-supplied Git clone URL. Only public
// HTTPS URLs without credentials, query parameters, or fragments are accepted.
// Call this immediately before invoking Git. For complete DNS-rebinding
// resistance, deployments should also enforce the same policy at the network
// egress boundary.
func ValidateGitCloneURL(ctx context.Context, rawURL string) error {
	return validateGitCloneURL(ctx, rawURL, net.DefaultResolver)
}

func validateHTTPSURL(ctx context.Context, rawURL string, resolver ipResolver) error {
	u, err := parseURL(rawURL)
	if err != nil {
		return err
	}
	g := &guard{resolver: resolver}
	return g.validateURL(ctx, u)
}

func validateGitCloneURL(ctx context.Context, rawURL string, resolver ipResolver) error {
	u, err := parseURL(rawURL)
	if err != nil {
		return fmt.Errorf("invalid git clone URL: %w", err)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("invalid git clone URL: query parameters and fragments are not allowed")
	}
	if u.EscapedPath() == "" || u.EscapedPath() == "/" {
		return fmt.Errorf("invalid git clone URL: repository path is required")
	}
	g := &guard{resolver: resolver}
	if err := g.validateURL(ctx, u); err != nil {
		return fmt.Errorf("invalid git clone URL: %w", err)
	}
	return nil
}

func parseURL(rawURL string) (*url.URL, error) {
	if strings.TrimSpace(rawURL) != rawURL || rawURL == "" {
		return nil, fmt.Errorf("URL must be non-empty and contain no surrounding whitespace")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse URL: %w", err)
	}
	if !u.IsAbs() || !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("only absolute HTTPS URLs are allowed")
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("URL host is required")
	}
	if u.User != nil {
		return nil, fmt.Errorf("URL credentials are not allowed")
	}
	if u.Opaque != "" {
		return nil, fmt.Errorf("opaque URLs are not allowed")
	}
	return u, nil
}

func (t *guardedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("nil outbound request")
	}
	if err := t.guard.validateURL(req.Context(), req.URL); err != nil {
		return nil, fmt.Errorf("unsafe outbound URL: %w", err)
	}
	return t.base.RoundTrip(req)
}

func (g *guard) validateURL(ctx context.Context, u *url.URL) error {
	if u == nil {
		return fmt.Errorf("%w: nil URL", ErrPolicy)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%w: scheme %q is not allowed; HTTPS is required", ErrPolicy, u.Scheme)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%w: URL host is required", ErrPolicy)
	}
	if u.User != nil {
		return fmt.Errorf("%w: URL credentials are not allowed", ErrPolicy)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if _, err := g.resolveIPs(ctx, u.Hostname(), port); err != nil {
		return fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	return nil
}

// resolveIPs returns the addresses a request to host:port may dial: public
// ones, or for an operator-named internal endpoint, public or private ones.
func (g *guard) resolveIPs(ctx context.Context, host, port string) ([]netip.Addr, error) {
	if !slices.Contains(g.internal, net.JoinHostPort(canonicalHost(host), port)) {
		return g.resolvePublicIPs(ctx, host)
	}
	ips, err := g.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve host %q: %v", ErrDNS, host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("host %q resolved to no addresses", host)
	}
	for _, ip := range ips {
		if err := validateAddr(ip, true); err != nil {
			return nil, fmt.Errorf("host %q resolved to unsafe address %s: %w", host, ip, err)
		}
	}
	return ips, nil
}

// ErrPolicy marks a URL/host rejected by safefetch policy (non-HTTPS,
// private/reserved/loopback address, credentials in URL, IP zone). Callers
// use errors.Is to distinguish a permanent policy rejection from a transient
// network failure, rather than matching error text.
var ErrPolicy = errors.New("safefetch policy rejection")

// ErrDNS marks a failed lookup: fail closed, but callers may try again later.
var ErrDNS = errors.New("safefetch DNS lookup failure")

func canonicalHost(host string) string { return strings.ToLower(strings.TrimSuffix(host, ".")) }

func (g *guard) resolvePublicIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	for _, blocked := range g.denyHosts {
		if canonicalHost(host) == blocked {
			return nil, fmt.Errorf("%w: excluded deployment hostname", ErrPolicy)
		}
	}
	ips, err := g.publicIPs(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, blocked := range g.denyHosts {
		addresses := []netip.Addr{}
		if ip, err := netip.ParseAddr(blocked); err == nil {
			addresses = append(addresses, ip)
		} else {
			addresses, err = g.resolver.LookupNetIP(ctx, "ip", blocked)
			if err != nil || len(addresses) == 0 {
				return nil, fmt.Errorf("%w: excluded deployment address lookup failed", ErrDNS)
			}
		}
		for _, candidate := range ips {
			for _, excluded := range addresses {
				if candidate.Unmap() == excluded.Unmap() {
					return nil, fmt.Errorf("%w: excluded deployment address", ErrPolicy)
				}
			}
		}
	}
	return ips, nil
}

func (g *guard) publicIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if err := validateIP(ip); err != nil {
			return nil, fmt.Errorf("host %q: %w", host, err)
		}
		return []netip.Addr{ip}, nil
	}
	if strings.Contains(host, "%") {
		return nil, fmt.Errorf("IP zones are not allowed")
	}
	ips, err := g.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve host %q: %v", ErrDNS, host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("host %q resolved to no addresses", host)
	}
	for _, ip := range ips {
		if err := validateIP(ip); err != nil {
			return nil, fmt.Errorf("host %q resolved to unsafe address %s: %w", host, ip, err)
		}
	}
	return ips, nil
}

// ValidatePublicHost rejects obviously local targets without a DNS lookup.
// PublicDialContext must still validate DNS answers at connection time.
func ValidatePublicHost(host string) error {
	if ip, err := netip.ParseAddr(host); err == nil {
		return validateIP(ip)
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !strings.Contains(host, ".") || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".onion") {
		return fmt.Errorf("local or unsupported hostname")
	}
	return nil
}

func validateIP(addr netip.Addr) error { return validateAddr(addr, false) }

func validateAddr(addr netip.Addr, privateAllowed bool) error {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() {
		return fmt.Errorf("non-global-unicast address is not allowed")
	}
	if addr.IsPrivate() && !privateAllowed {
		return fmt.Errorf("private, loopback, link-local, multicast, or unspecified address is not allowed")
	}
	for _, prefix := range deniedPrefixes {
		if prefix.Contains(addr) {
			return fmt.Errorf("reserved or metadata address is not allowed")
		}
	}
	return nil
}

func (g *guard) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("split dial address %q: %w", address, err)
	}
	ips, err := g.resolveIPs(ctx, host, port)
	if err != nil {
		return nil, err
	}

	var dialErrs []error
	for _, ip := range ips {
		if network == "tcp4" && !ip.Is4() {
			continue
		}
		if network == "tcp6" && ip.Is4() {
			continue
		}
		conn, dialErr := g.dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		dialErrs = append(dialErrs, dialErr)
	}
	if len(dialErrs) == 0 {
		return nil, fmt.Errorf("host %q has no addresses for network %q", host, network)
	}
	return nil, fmt.Errorf("dial validated host %q: %w", host, errors.Join(dialErrs...))
}
