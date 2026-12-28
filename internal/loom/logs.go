package loom

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode"

	"github.com/sharegap/grasp-gitea/internal/safefetch"
)

const (
	defaultBlossomMaxBytes = int64(1 << 20)
	defaultLogTailBytes    = 160
)

// LogArtifact is returned only after size and digest verification succeed.
type LogArtifact struct {
	URL    string
	Digest string
	Size   int64
	Tail   string
}

type LogFetcher interface {
	Fetch(context.Context, string) (LogArtifact, error)
}

type BlossomFetcher struct {
	client   *http.Client
	maxBytes int64
	tailSize int
}

// NewBlossomFetcher fetches logs from public HTTPS addresses only.
// internalOrigins names Blossom servers the operator runs on the bridge's own
// network: their names may resolve to private addresses (see
// safefetch.NewClientWithInternal). The SHA-256 check applies to every log.
func NewBlossomFetcher(maxBytes int64, internalOrigins ...string) (*BlossomFetcher, error) {
	client, err := safefetch.NewClientWithInternal(internalOrigins...)
	if err != nil {
		return nil, fmt.Errorf("LOOM_LOG_INTERNAL_ORIGINS: %w", err)
	}
	return newBlossomFetcher(client, maxBytes), nil
}

func newBlossomFetcher(client *http.Client, maxBytes int64) *BlossomFetcher {
	if maxBytes <= 0 {
		maxBytes = defaultBlossomMaxBytes
	}
	return &BlossomFetcher{client: client, maxBytes: maxBytes, tailSize: defaultLogTailBytes}
}

// Fetch accepts only canonical Blossom URLs whose final path segment is the
// expected 32-byte SHA-256 digest, optionally followed by a file extension.
func (f *BlossomFetcher) Fetch(ctx context.Context, rawURL string) (LogArtifact, error) {
	if f == nil || f.client == nil {
		return LogArtifact{}, fmt.Errorf("Blossom fetcher is not configured")
	}
	digest, err := blossomDigest(rawURL)
	if err != nil {
		return LogArtifact{}, err
	}
	fetchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return LogArtifact{}, err
	}
	req.Header.Set("Accept", "text/plain, application/octet-stream")
	resp, err := f.client.Do(req)
	if err != nil {
		return LogArtifact{}, fmt.Errorf("guarded Blossom fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return LogArtifact{}, fmt.Errorf("Blossom response status %d", resp.StatusCode)
	}
	if resp.ContentLength > f.maxBytes {
		return LogArtifact{}, fmt.Errorf("Blossom log exceeds %d-byte cap", f.maxBytes)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBytes+1))
	if err != nil {
		return LogArtifact{}, fmt.Errorf("read Blossom log: %w", err)
	}
	if int64(len(body)) > f.maxBytes {
		return LogArtifact{}, fmt.Errorf("Blossom log exceeds %d-byte cap", f.maxBytes)
	}
	sum := sha256.Sum256(body)
	actual := hex.EncodeToString(sum[:])
	if actual != digest {
		return LogArtifact{}, fmt.Errorf("Blossom SHA-256 mismatch")
	}
	return LogArtifact{URL: rawURL, Digest: digest, Size: int64(len(body)), Tail: logTail(body, f.tailSize)}, nil
}

func blossomDigest(rawURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !u.IsAbs() || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" ||
		u.User != nil || u.Fragment != "" {
		return "", fmt.Errorf("invalid Blossom HTTPS URL")
	}
	digest := path.Base(u.EscapedPath())
	decoded, err := url.PathUnescape(digest)
	if err != nil {
		return "", fmt.Errorf("Blossom URL must reference a SHA-256 digest")
	}
	// BUD-01 serves a blob at /<sha256> with an optional file extension, and
	// workers publish logs as <sha256>.txt. The extension does not weaken the
	// check: the body must still hash to the digest.
	if name, ext, found := strings.Cut(decoded, "."); found && len(name) == 64 && blossomExtension(ext) {
		decoded = name
	}
	if len(decoded) != 64 {
		return "", fmt.Errorf("Blossom URL must reference a SHA-256 digest")
	}
	raw, err := hex.DecodeString(decoded)
	if err != nil || len(raw) != sha256.Size {
		return "", fmt.Errorf("Blossom URL must reference a SHA-256 digest")
	}
	return strings.ToLower(decoded), nil
}

func blossomExtension(ext string) bool {
	if len(ext) == 0 || len(ext) > 16 {
		return false
	}
	for _, r := range ext {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

func logTail(body []byte, limit int) string {
	if limit <= 0 || len(body) == 0 {
		return ""
	}
	if len(body) > limit {
		body = body[len(body)-limit:]
		for len(body) > 0 && body[0]&0xc0 == 0x80 {
			body = body[1:]
		}
	}
	var b strings.Builder
	space := false
	for _, r := range strings.ToValidUTF8(string(body), "�") {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
