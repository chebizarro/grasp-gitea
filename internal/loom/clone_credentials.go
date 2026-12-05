package loom

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const maxCloneCredentialFileBytes = 64 << 10

// CloneCredentials are delivered only as NIP-44 encrypted kind-5100 secret
// tags. They must never be added to a command line, log field, or durable
// dispatch record in plaintext.
type CloneCredentials struct {
	Username string
	Password string
}

// CloneCredentialResolver resolves a service-scoped read credential for one
// immutable dispatch. Implementations must scope the credential to CloneURL.
type CloneCredentialResolver interface {
	Resolve(context.Context, DispatchRequest) (CloneCredentials, error)
}

type fileCloneCredentialResolver struct {
	path string
}

type cloneCredentialFile struct {
	Host     string `json:"host"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// NewFileCloneCredentialResolver returns a resolver backed by a mounted secret
// file. The file is read for each new dispatch so rotations do not require
// rebuilding or storing credentials in Grasp's durable state.
func NewFileCloneCredentialResolver(path string) (CloneCredentialResolver, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("LOOM_GIT_CREDENTIALS_FILE must be an absolute path")
	}
	resolver := &fileCloneCredentialResolver{path: filepath.Clean(path)}
	// Validate at startup as well as dispatch time. This makes a missing,
	// partial, or unsafe secret file a boot failure instead of a latent outage.
	if _, err := resolver.Resolve(context.Background(), DispatchRequest{CloneURL: "https://validation.invalid/repository.git"}); err != nil && !errors.Is(err, errCloneCredentialHostMismatch) {
		return nil, err
	}
	return resolver, nil
}

var errCloneCredentialHostMismatch = errors.New("clone credential host does not match repository host")

func (r *fileCloneCredentialResolver) Resolve(_ context.Context, req DispatchRequest) (CloneCredentials, error) {
	cloneURL, err := url.Parse(strings.TrimSpace(req.CloneURL))
	if err != nil || !cloneURL.IsAbs() || !strings.EqualFold(cloneURL.Scheme, "https") || cloneURL.Hostname() == "" ||
		cloneURL.User != nil || cloneURL.RawQuery != "" || cloneURL.Fragment != "" {
		return CloneCredentials{}, errors.New("clone credentials require an absolute credential-free HTTPS repository URL")
	}

	before, err := os.Lstat(r.path)
	if err != nil {
		return CloneCredentials{}, fmt.Errorf("read Loom clone credential file: %w", err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return CloneCredentials{}, errors.New("Loom clone credential file must be a regular non-symlink file")
	}
	if before.Mode().Perm()&0o077 != 0 {
		return CloneCredentials{}, errors.New("Loom clone credential file must not be accessible by group or other users")
	}
	file, err := os.Open(r.path)
	if err != nil {
		return CloneCredentials{}, fmt.Errorf("read Loom clone credential file: %w", err)
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return CloneCredentials{}, fmt.Errorf("stat Loom clone credential file: %w", err)
	}
	if !os.SameFile(before, after) {
		return CloneCredentials{}, errors.New("Loom clone credential file changed while opening")
	}
	if after.Size() > maxCloneCredentialFileBytes {
		return CloneCredentials{}, errors.New("Loom clone credential file exceeds size limit")
	}

	raw, err := io.ReadAll(io.LimitReader(file, maxCloneCredentialFileBytes+1))
	if err != nil {
		return CloneCredentials{}, fmt.Errorf("read Loom clone credential file: %w", err)
	}
	defer clear(raw)
	if len(raw) > maxCloneCredentialFileBytes {
		return CloneCredentials{}, errors.New("Loom clone credential file exceeds size limit")
	}
	var parsed cloneCredentialFile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&parsed); err != nil {
		return CloneCredentials{}, errors.New("decode Loom clone credential file")
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return CloneCredentials{}, errors.New("decode Loom clone credential file")
	}
	host := strings.TrimSpace(parsed.Host)
	username := strings.TrimSpace(parsed.Username)
	if host == "" || username == "" || parsed.Password == "" {
		return CloneCredentials{}, errors.New("Loom clone credential file requires host, username, and password")
	}
	parsedHost, hostErr := url.Parse("https://" + host)
	if hostErr != nil || parsedHost.Hostname() == "" || parsedHost.User != nil || parsedHost.RawQuery != "" ||
		parsedHost.Fragment != "" || parsedHost.Path != "" || !strings.EqualFold(parsedHost.Hostname(), host) {
		return CloneCredentials{}, errors.New("Loom clone credential file host must be a hostname without scheme, port, path, query, or fragment")
	}
	if !strings.EqualFold(host, cloneURL.Hostname()) {
		return CloneCredentials{}, errCloneCredentialHostMismatch
	}
	return CloneCredentials{Username: username, Password: parsed.Password}, nil
}

func ensureJSONEOF(decoder *json.Decoder) error {
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}
