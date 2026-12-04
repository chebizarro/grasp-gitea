package safefetch

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// GitCloneEndpoint parses the untrusted repository root. Address policy is
// enforced by GitHTTPClient on the actual HTTP request and literal dial.
func GitCloneEndpoint(raw string) (*url.URL, error) {
	u, err := parseURL(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid clone endpoint", ErrPolicy)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.EscapedPath() == "" || u.EscapedPath() == "/" || strings.ContainsAny(u.Path, "\\\x00") {
		return nil, fmt.Errorf("%w: invalid clone repository path", ErrPolicy)
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." {
			return nil, fmt.Errorf("%w: invalid clone repository path", ErrPolicy)
		}
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = strings.TrimRight(u.RawPath, "/")
	return u, nil
}

// GitHTTPClient limits public smart HTTP to the configured repository's
// origin. It deliberately rejects all redirects (including same-origin
// relocations) so Git cannot be handed off to an unvalidated transport.
func GitHTTPClient() *http.Client {
	c := NewClient()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}
