package blossomkeeper

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/safefetch"
)

const maxBlobBytes = 256 << 20

// Client owns only the keeper key's claims. Sources never receive that key's
// credentials; verified local uploads replace server-side fetch of event URLs.
type Client struct {
	base   string
	host   string
	key    nostr.SecretKey
	http   *http.Client
	source *http.Client
}

func NewClient(origin string, key nostr.SecretKey, forbidden ...string) (*Client, error) {
	return newClient(origin, key, nil, forbidden...)
}

func newClient(origin string, key nostr.SecretKey, roots *x509.CertPool, forbidden ...string) (*Client, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || (u.EscapedPath() != "" && u.EscapedPath() != "/") || key == (nostr.SecretKey{}) {
		return nil, errors.New("keeper requires an HTTPS origin and dedicated signer")
	}
	h, err := safefetch.NewClientExcluding(roots)
	if err != nil {
		return nil, err
	}
	source, err := safefetch.NewClientExcluding(roots, forbidden...)
	if err != nil {
		return nil, err
	}
	denyRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	h.CheckRedirect, source.CheckRedirect = denyRedirect, denyRedirect
	return &Client{strings.TrimSuffix(origin, "/"), strings.ToLower(u.Hostname()), key, h, source}, nil
}

func (c *Client) request(ctx context.Context, method, path, action, digest string, body *verifiedBody) (*http.Response, error) {
	var encoded []byte
	if action != "" {
		now := time.Now().Unix()
		e := nostr.Event{Kind: nostr.KindBlobs, CreatedAt: nostr.Timestamp(now), Content: "GRASP Blossom retention", Tags: nostr.Tags{{"t", action}, {"server", c.host}, {"expiration", strconv.FormatInt(now+300, 10)}}}
		if digest != "" {
			e.Tags = append(e.Tags, nostr.Tag{"x", digest})
		}
		if err := e.Sign(c.key); err != nil {
			return nil, errors.New("keeper credential signing failed")
		}
		var err error
		encoded, err = json.Marshal(e)
		if err != nil {
			return nil, errors.New("keeper credential encoding failed")
		}
	}
	for i, encoding := range []*base64.Encoding{base64.RawURLEncoding, base64.StdEncoding} {
		var reader io.Reader
		if body != nil {
			reader = io.NewSectionReader(body.file, 0, body.size)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
		if err != nil {
			return nil, errors.New("invalid keeper request")
		}
		if encoded != nil {
			req.Header.Set("Authorization", "Nostr "+encoding.EncodeToString(encoded))
		}
		if body != nil {
			req.ContentLength = body.size
			if body.size == 0 {
				req.Body = http.NoBody
			}
			req.Header.Set("Content-Type", "application/octet-stream")
			req.Header.Set("X-SHA-256", digest)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, errors.New("keeper transport failed")
		}
		if i == 0 && encoded != nil && (resp.StatusCode == 400 || resp.StatusCode == 401 || resp.StatusCode == 404) {
			resp.Body.Close()
			continue
		}
		return resp, nil
	}
	panic("unreachable")
}

func (c *Client) head(ctx context.Context, digest string) (bool, error) {
	resp, err := c.request(ctx, http.MethodHead, "/"+digest, "", "", nil)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 200:
		return true, nil
	case 404:
		return false, nil
	default:
		return false, fmt.Errorf("keeper HEAD status %d", resp.StatusCode)
	}
}

type verifiedBody struct {
	file *os.File
	size int64
}

func (b *verifiedBody) close() { b.file.Close() }

func (c *Client) fetch(ctx context.Context, source, digest string, limit int64, fromKeeper bool) (*verifiedBody, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid blob source", errPermanent)
	}
	transport := c.source
	if fromKeeper {
		transport = c.http
	}
	resp, err := transport.Do(req)
	if err != nil {
		if errors.Is(err, safefetch.ErrPolicy) && !errors.Is(err, safefetch.ErrDNS) {
			return nil, fmt.Errorf("%w: outbound source policy", errPermanent)
		}
		return nil, errors.New("blob source transport failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		if resp.StatusCode < 500 && resp.StatusCode != 408 && resp.StatusCode != 429 {
			return nil, fmt.Errorf("%w: blob source status %d", errPermanent, resp.StatusCode)
		}
		return nil, fmt.Errorf("blob source status %d", resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("%w: blob exceeds byte limit", errPermanent)
	}
	f, err := os.CreateTemp("", "grasp-keeper-*")
	if err != nil {
		return nil, errors.New("could not spool blob")
	}
	// Upload readers share the open descriptor. Unlink now so a killed
	// process cannot leave partial or verified source bytes in temp storage.
	if err := os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, errors.New("could not unlink blob spool")
	}
	body := &verifiedBody{file: f}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(resp.Body, limit+1))
	if err != nil || n > limit || hex.EncodeToString(hash.Sum(nil)) != digest {
		body.close()
		switch {
		case err != nil:
			return nil, errors.New("blob stream failed")
		case n > limit:
			return nil, fmt.Errorf("%w: blob exceeds byte limit", errPermanent)
		default:
			return nil, fmt.Errorf("%w: blob digest mismatch", errPermanent)
		}
	}
	body.size = n
	return body, nil
}

type descriptor struct {
	Digest   string `json:"sha256"`
	Size     int64  `json:"size"`
	Uploaded int64  `json:"uploaded"`
}

func decodeBounded(r io.Reader, max int64, dest any) error {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil || int64(len(data)) > max || json.Unmarshal(data, dest) != nil {
		return errors.New("invalid keeper response")
	}
	return nil
}

func (c *Client) upload(ctx context.Context, digest string, body *verifiedBody) error {
	resp, err := c.request(ctx, http.MethodPut, "/upload", "upload", digest, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("keeper upload status %d", resp.StatusCode)
	}
	var d descriptor
	if err := decodeBounded(resp.Body, 16<<10, &d); err != nil || d.Digest != digest || d.Size != body.size {
		return errors.New("keeper upload descriptor mismatch")
	}
	return nil
}

func (c *Client) release(ctx context.Context, digest string) error {
	resp, err := c.request(ctx, http.MethodDelete, "/"+digest, "delete", digest, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 200, 204:
		return nil
	case 202, 404:
		resp.Body.Close()
		listed, err := c.list(ctx)
		if err != nil {
			return err
		}
		if listed[digest] {
			return errors.New("keeper release not confirmed by listing")
		}
		return nil
	}
	return fmt.Errorf("keeper DELETE status %d", resp.StatusCode)
}

func (c *Client) list(ctx context.Context) (map[string]bool, error) {
	const page = 256
	result := make(map[string]bool)
	query := url.Values{"limit": {strconv.Itoa(page)}}
	for {
		resp, err := c.request(ctx, http.MethodGet, "/list/"+c.key.Public().Hex()+"?"+query.Encode(), "list", "", nil)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode/100 != 2 {
			resp.Body.Close()
			return nil, fmt.Errorf("keeper list status %d", resp.StatusCode)
		}
		var blobs []descriptor
		err = decodeBounded(resp.Body, 4<<20, &blobs)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if blobs == nil || len(blobs) > page || len(result)+len(blobs) > 1_000_000 {
			return nil, errors.New("keeper list exceeds bound")
		}
		for _, b := range blobs {
			if normalizeDigest(b.Digest) != b.Digest || b.Digest == "" || result[b.Digest] || b.Size < 0 {
				return nil, errors.New("invalid or non-advancing keeper list")
			}
			result[b.Digest] = true
		}
		if len(blobs) < page {
			return result, nil
		}
		last := blobs[len(blobs)-1]
		query.Set("until", strconv.FormatInt(last.Uploaded, 10))
		query.Set("cursor", last.Digest)
	}
}
