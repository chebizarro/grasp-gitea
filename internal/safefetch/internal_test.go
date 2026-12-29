package safefetch

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestInternalOriginMayResolveToPrivateAddress(t *testing.T) {
	internal, err := internalEndpoints([]string{"https://Blossom.Example/", "https://logs.example:8443"})
	if err != nil {
		t.Fatal(err)
	}
	g := &guard{internal: internal, resolver: fakeResolver{
		"blossom.example":  {netip.MustParseAddr("192.168.40.104")},
		"logs.example":     {netip.MustParseAddr("10.1.2.3")},
		"other.example":    {netip.MustParseAddr("192.168.40.104")},
		"loopback.example": {netip.MustParseAddr("127.0.0.1")},
		"public.example":   {netip.MustParseAddr("93.184.216.34")},
	}}
	ctx := context.Background()
	for raw, allowed := range map[string]bool{
		"https://blossom.example/abc":    true,
		"https://blossom.example:443/a":  true,
		"https://logs.example:8443/a":    true,
		"https://public.example/a":       true,
		"https://logs.example/a":         false, // only the named port
		"https://blossom.example:8443/a": false,
		"https://other.example/a":        false, // same address, not named
		"http://blossom.example/a":       false, // HTTPS only
		"https://user@blossom.example/a": false,
		"https://192.168.40.104/a":       false,
		"https://loopback.example/a":     false,
		"https://blossom.example.evil/a": false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		err = g.validateURL(ctx, u)
		if allowed && err != nil {
			t.Errorf("%s refused: %v", raw, err)
		}
		if !allowed && !errors.Is(err, ErrPolicy) {
			t.Errorf("%s accepted or wrong error: %v", raw, err)
		}
	}
}

func TestInternalOriginNeverReachesLocalOrMetadataAddresses(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "169.254.169.254", "::1", "0.0.0.0", "100.100.100.200", "fe80::1"} {
		g := &guard{internal: []string{"blossom.example:443"}, resolver: fakeResolver{"blossom.example": {netip.MustParseAddr(address)}}}
		if _, err := g.resolveIPs(context.Background(), "blossom.example", "443"); err == nil {
			t.Errorf("internal origin resolving to %s was accepted", address)
		}
	}
}

func TestInternalRedirectToAnotherHostMustBePublic(t *testing.T) {
	client := newPolicyClient(fakeResolver{
		"blossom.example": {netip.MustParseAddr("192.168.40.104")},
		"gitea.example":   {netip.MustParseAddr("192.168.40.105")},
	}, nil, nil, []string{"blossom.example:443"})
	g := client.Transport.(*guardedTransport).guard
	if err := g.validateURL(context.Background(), &url.URL{Scheme: "https", Host: "gitea.example", Path: "/api/v1/admin"}); err == nil {
		t.Fatal("redirect target on the private network was accepted")
	}
}

func TestInternalOriginsMustBePublicHTTPSNames(t *testing.T) {
	for _, origin := range []string{
		"http://blossom.example", "https://blossom.example/path", "https://blossom.example?x=1",
		"https://user@blossom.example", "https://192.168.40.104", "https://localhost", "https://blossom", "blossom.example", "",
	} {
		if _, err := NewClientWithInternal(origin); err == nil || !strings.Contains(err.Error(), "internal origin") {
			t.Errorf("origin %q accepted: %v", origin, err)
		}
	}
	if client, err := NewClientWithInternal(); err != nil || len(client.Transport.(*guardedTransport).guard.internal) != 0 {
		t.Fatalf("no origins must equal the public-only client: %v", err)
	}
}
