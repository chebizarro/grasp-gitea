package safefetch

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"testing"
)

type exclusionDNS struct{ aliasLookups int }

func (d *exclusionDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host == "alias.example" {
		d.aliasLookups++
		if d.aliasLookups == 1 {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		}
	}
	return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
}

func TestExcludedDeploymentAliasRejectedAtDial(t *testing.T) {
	dns := &exclusionDNS{}
	g := &guard{resolver: dns, denyHosts: []string{"gitea.example"}}
	u, err := url.Parse("https://alias.example/repository")
	if err != nil {
		t.Fatal(err)
	}
	if err = g.validateURL(t.Context(), u); err != nil {
		t.Fatalf("initial public resolution: %v", err)
	}
	// Cancel the actual socket context as defense in depth: the fixture resolver
	// ignores cancellation so a missing dial-time check fails without connecting.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if conn, err := g.dialContext(ctx, "tcp", "alias.example:443"); !errors.Is(err, ErrPolicy) {
		if conn != nil {
			conn.Close()
		}
		t.Fatalf("rebound alias was not rejected by the dial policy: %v", err)
	}
	if lenResult, err := g.resolvePublicIPs(t.Context(), "GITEA.EXAMPLE."); !errors.Is(err, ErrPolicy) || len(lenResult) != 0 {
		t.Fatalf("direct origin was not rejected: %v %v", lenResult, err)
	}
	g.denyHosts = []string{"1.1.1.1"}
	if _, err := g.resolvePublicIPs(t.Context(), "alias.example"); !errors.Is(err, ErrPolicy) {
		t.Fatalf("literal deployment address was not excluded: %v", err)
	}
}
