//go:build full

package blossomkeeper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
)

func TestKeeperBootConfiguration(t *testing.T) {
	dir := t.TempDir()
	for env, value := range map[string]string{
		"GITEA_ADMIN_TOKEN": "fixture", "CLONE_PREFIX": "https://git.example",
		"RELAY_URLS": "wss://relay.example/", "EMBEDDED_RELAY": "true",
		"GRASP_CONFIG_PATH": filepath.Join(dir, "missing.json"), "DB_PATH": filepath.Join(dir, "bridge.sqlite"),
		"GRASP_BLOSSOM_KEEPER_URL": "", "GRASP_BLOSSOM_KEEPER_SIGNER_FILE": "",
	} {
		t.Setenv(env, value)
	}
	cfg, err := config.Load()
	must(t, err)
	if cfg.GRASPBlossomKeeperURL != "" || cfg.GRASPBlossomKeeperSignerFile != "" {
		t.Fatal("keeper was enabled by default")
	}
	serviceKey := nostr.SecretKey{31: 3}
	keeperKey := nostr.SecretKey{31: 4}
	write := func(name string, key nostr.SecretKey) string {
		path := filepath.Join(dir, name)
		must(t, os.WriteFile(path, []byte(nip19.EncodeNsec(key)), 0600))
		return path
	}
	keeper := write("keeper", keeperKey)
	refusal := func(want string) {
		t.Helper()
		if _, err := config.Load(); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v; want %s", err, want)
		}
	}
	t.Setenv("GRASP_BLOSSOM_KEEPER_SIGNER_FILE", keeper)
	refusal("must be configured together")
	t.Setenv("GRASP_BLOSSOM_KEEPER_SIGNER_FILE", "")
	t.Setenv("GRASP_BLOSSOM_KEEPER_URL", "https://keeper.example/")
	refusal("must be configured together")
	t.Setenv("GRASP_BLOSSOM_KEEPER_SIGNER_FILE", keeper)
	cfg, err = config.Load()
	must(t, err)
	key, err := cfg.OpenBlossomKeeperSigner()
	must(t, err)
	if key != keeperKey {
		t.Fatal("wrong keeper signer")
	}
	if _, err := cfg.OpenBlossomKeeperSigner(keeperKey.Public().Hex()); err == nil || !strings.Contains(err.Error(), "connected bridge signer") {
		t.Fatalf("active signer reuse was not rejected: %v", err)
	}
	_, err = cfg.OpenBlossomKeeperSigner(serviceKey.Public().Hex())
	must(t, err)
	t.Setenv("GRASP02_ENABLED", "true")
	t.Setenv("GRASP08_ENABLED", "true")
	t.Setenv("GRASP_PRIVATE_PUBLIC_ORIGIN", "https://grasp.example")
	t.Setenv("GRASP_PRIVATE_MEMBERS", serviceKey.Public().Hex())
	t.Setenv("GRASP_SERVICE_SIGNER_FILE", write("service", serviceKey))
	refusal("unapproved Blossom keeper origin")
}
