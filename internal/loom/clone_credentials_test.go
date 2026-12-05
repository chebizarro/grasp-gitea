package loom

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileCloneCredentialResolverScopesToExactHTTPSHost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clone-credential.json")
	if err := os.WriteFile(path, []byte(`{"host":"git.example","username":"ci-reader","password":"sensitive-password"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	resolver, err := NewFileCloneCredentialResolver(path)
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := resolver.Resolve(context.Background(), DispatchRequest{CloneURL: "https://git.example/team/repo.git"})
	if err != nil {
		t.Fatal(err)
	}
	if credentials.Username != "ci-reader" || credentials.Password != "sensitive-password" {
		t.Fatal("clone credential did not round-trip")
	}
	for _, raw := range []string{
		"http://git.example/team/repo.git",
		"https://user@git.example/team/repo.git",
		"https://git.example/team/repo.git?token=forbidden",
		"https://other.example/team/repo.git",
	} {
		if _, err := resolver.Resolve(context.Background(), DispatchRequest{CloneURL: raw}); err == nil {
			t.Fatalf("credential disclosed for %q", raw)
		}
	}
}

func TestFileCloneCredentialResolverFailsClosed(t *testing.T) {
	dir := t.TempDir()
	tests := map[string]string{
		"partial":  `{"host":"git.example","username":"ci-reader"}`,
		"bad-host": `{"host":"git.example/path","username":"ci-reader","password":"pw"}`,
		"unknown":  `{"host":"git.example","username":"ci-reader","password":"pw","token":"leak"}`,
		"trailing": `{"host":"git.example","username":"ci-reader","password":"pw"}{}`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name+".json")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := NewFileCloneCredentialResolver(path); err == nil {
				t.Fatal("invalid clone credential was accepted")
			} else if strings.Contains(err.Error(), "ci-reader") || strings.Contains(err.Error(), "pw") {
				t.Fatalf("credential leaked in error: %v", err)
			}
		})
	}

	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte(`{"host":"git.example","username":"user","password":"password"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileCloneCredentialResolver(link); err == nil {
		t.Fatal("symlink clone credential was accepted")
	}
	worldReadable := filepath.Join(dir, "world-readable.json")
	if err := os.WriteFile(worldReadable, []byte(`{"host":"git.example","username":"user","password":"password"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileCloneCredentialResolver(worldReadable); err == nil {
		t.Fatal("world-readable clone credential was accepted")
	}

	large := filepath.Join(dir, "large.json")
	if err := os.WriteFile(large, []byte(strings.Repeat("x", maxCloneCredentialFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileCloneCredentialResolver(large); err == nil {
		t.Fatal("oversized clone credential was accepted")
	}
}

func TestFileCloneCredentialResolverRequiresAbsolutePath(t *testing.T) {
	if _, err := NewFileCloneCredentialResolver("relative.json"); err == nil {
		t.Fatal("relative clone credential path was accepted")
	}
	resolver, err := NewFileCloneCredentialResolver("")
	if err != nil || resolver != nil {
		t.Fatalf("empty path = %#v, %v", resolver, err)
	}
}
