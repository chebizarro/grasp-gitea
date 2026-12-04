package proactivesync

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

const maxGitTransferBytes = 512 << 20

var errGitTransferLimit = errors.New("hydration Git transfer exceeds pass budget")
var errGitRateLimit = errors.New("git destination rate limited")

// Git's network access is limited to an ephemeral loopback adapter that
// speaks only upload-pack. The adapter owns the real outbound dial and never
// relays Location or credentials back to Git. Dumb HTTP is not supported.
type smartGitProxy struct {
	url      string
	limited  atomic.Bool
	exceeded atomic.Bool
	close    func()
}

type gitTransferReader struct {
	source io.Reader
	total  *atomic.Int64
	job    *hydrationLimits
}

func (r *gitTransferReader) Read(p []byte) (int, error) {
	n, err := r.source.Read(p)
	if r.total.Add(int64(n)) > maxGitTransferBytes || (r.job != nil && r.job.transferred.Add(int64(n)) > maxHydrationJobBytes) {
		return 0, errGitTransferLimit
	}
	return n, err
}

func startSmartGitProxy(ctx context.Context, client *http.Client, destination *url.URL) (*smartGitProxy, error) {
	// Enforce this at the adapter boundary too: it must never accept bytes
	// from a redirected repository, including when supplied a test client.
	pinnedClient := *client
	pinnedClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		listener.Close()
		return nil, err
	}
	prefix := "/" + hex.EncodeToString(secret)
	p := &smartGitProxy{url: "http://" + listener.Addr().String() + prefix}
	upstreamCtx, cancel := context.WithCancel(ctx)
	var readBytes atomic.Int64
	job := jobLimits(ctx)
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10, BaseContext: func(net.Listener) context.Context { return upstreamCtx }}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var media string
		suffix, ok := strings.CutPrefix(r.URL.EscapedPath(), prefix)
		if !ok {
			http.NotFound(w, r)
			return
		}
		switch {
		case r.Method == http.MethodGet && suffix == "/info/refs" && r.URL.RawQuery == "service=git-upload-pack":
			media = "application/x-git-upload-pack-advertisement"
		case r.Method == http.MethodPost && suffix == "/git-upload-pack" && r.URL.RawQuery == "" && r.Header.Get("Content-Type") == "application/x-git-upload-pack-request":
			media = "application/x-git-upload-pack-result"
		default:
			http.NotFound(w, r)
			return
		}
		target := *destination
		target.Path += suffix
		if target.RawPath != "" {
			target.RawPath += suffix
		}
		target.RawQuery = r.URL.RawQuery
		req, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		req.ContentLength = r.ContentLength
		for _, h := range []string{"Content-Type", "Git-Protocol"} {
			if value := r.Header.Get(h); value != "" {
				req.Header.Set(h, value)
			}
		}
		resp, err := pinnedClient.Do(req)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode == http.StatusServiceUnavailable && resp.Header.Get("Retry-After") != "") {
			p.limited.Store(true)
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != media {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if resp.ContentLength > maxGitTransferBytes-readBytes.Load() || (job != nil && resp.ContentLength > maxHydrationJobBytes-job.transferred.Load()) {
			p.exceeded.Store(true)
			cancel()
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", media)
		bound := &gitTransferReader{source: resp.Body, total: &readBytes, job: job}
		if _, err := io.Copy(w, bound); err != nil {
			if errors.Is(err, errGitTransferLimit) {
				p.exceeded.Store(true)
				cancel()
			}
			panic(http.ErrAbortHandler)
		}
	})
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(listener) }()
	p.close = func() { cancel(); _ = server.Close(); <-done }
	return p, nil
}
