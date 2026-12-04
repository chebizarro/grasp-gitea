package safefetch

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

type flippingDNS struct{ lookups atomic.Int32 }

func (r *flippingDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	if r.lookups.Add(1) == 1 {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func TestGitHTTPRejectsRebindingAtDial(t *testing.T) {
	r := &flippingDNS{}
	client := newClient(r)
	req, e := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.test/repo.git/info/refs?service=git-upload-pack", nil)
	if e != nil {
		t.Fatal(e)
	}
	resp, e := client.Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if e == nil || !strings.Contains(e.Error(), "127.0.0.1") || r.lookups.Load() != 2 {
		t.Fatalf("expected the actual dial to reject the second answer; err=%v lookups=%d", e, r.lookups.Load())
	}
}

func TestGitHTTPRejectsAllRedirects(t *testing.T) {
	c := GitHTTPClient()
	req, e := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.test/other.git", nil)
	if e != nil {
		t.Fatal(e)
	}
	if err := c.CheckRedirect(req, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("redirect permitted: %v", err)
	}
	for _, bad := range []string{"https://x:y@example.test/repo.git", "https://example.test/a/../repo.git", "https://example.test/repo.git?", "file:///repo.git", "https://example.test/repo.git#secret"} {
		if _, err := GitCloneEndpoint(bad); !errors.Is(err, ErrPolicy) {
			t.Fatalf("clone endpoint not refused: %s %v", bad, err)
		}
	}
}
