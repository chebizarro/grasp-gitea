// Package clientip derives the client address used for per-client admission
// control. Forwarded-address headers are honoured only from configured
// trusted proxies (NIP46_TRUSTED_PROXY_CIDRS), so an untrusted peer can never
// choose the address it is counted under.
package clientip

import (
	"net"
	"net/http"
	"strings"
)

type Resolver struct{ trusted []*net.IPNet }

// New ignores entries that are not valid CIDRs.
func New(cidrs []string) Resolver {
	trusted := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		if _, network, err := net.ParseCIDR(strings.TrimSpace(cidr)); err == nil {
			trusted = append(trusted, network)
		}
	}
	return Resolver{trusted: trusted}
}

// IP returns the peer address, or, when the peer is a trusted proxy, the
// nearest untrusted address in X-Forwarded-For.
func (r Resolver) IP(req *http.Request) string {
	peer := parseRemoteIP(req.RemoteAddr)
	if peer == nil || !r.trustedProxy(peer) {
		if peer == nil {
			return "unknown"
		}
		return peer.String()
	}
	// Walk the proxy chain from nearest to farthest and select the first
	// untrusted address. This prevents a client-supplied leftmost value from
	// overriding the address appended by a trusted reverse proxy.
	forwarded := strings.Split(req.Header.Get("X-Forwarded-For"), ",")
	for i := len(forwarded) - 1; i >= 0; i-- {
		candidate := net.ParseIP(strings.TrimSpace(forwarded[i]))
		if candidate != nil && !r.trustedProxy(candidate) {
			return candidate.String()
		}
	}
	return peer.String()
}

func (r Resolver) trustedProxy(ip net.IP) bool {
	for _, network := range r.trusted {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func parseRemoteIP(remoteAddr string) net.IP {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err == nil {
		return net.ParseIP(host)
	}
	return net.ParseIP(strings.TrimSpace(remoteAddr))
}
