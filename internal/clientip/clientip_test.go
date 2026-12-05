package clientip

import (
	"net/http/httptest"
	"testing"
)

func TestResolverTrustsForwardedOnlyFromTrustedProxies(t *testing.T) {
	r := New([]string{"10.0.0.0/8", "not-a-cidr"})
	for _, tc := range []struct{ peer, forwarded, want string }{
		{"203.0.113.9:4000", "198.51.100.1", "203.0.113.9"},              // untrusted peer: header ignored
		{"10.1.2.3:4000", "198.51.100.1", "198.51.100.1"},                // trusted proxy
		{"10.1.2.3:4000", "198.51.100.66, 198.51.100.1", "198.51.100.1"}, // a client-supplied leftmost value loses
		{"10.1.2.3:4000", "198.51.100.1, 10.9.9.9", "198.51.100.1"},      // skip trusted hops
		{"10.1.2.3:4000", "garbage", "10.1.2.3"},                         // nothing usable: the proxy
		{"bogus", "", "unknown"},
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = tc.peer
		if tc.forwarded != "" {
			req.Header.Set("X-Forwarded-For", tc.forwarded)
		}
		if got := r.IP(req); got != tc.want {
			t.Errorf("peer %s, XFF %q: got %s, want %s", tc.peer, tc.forwarded, got, tc.want)
		}
	}
}
