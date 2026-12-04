package config

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
)

func parityTestEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	setEnvs(t, map[string]string{
		"GITEA_ADMIN_TOKEN": "test", "CLONE_PREFIX": "https://git.example",
		"RELAY_URLS": "wss://relay.example/", "EMBEDDED_RELAY": "false",
		"GRASP_CONFIG_PATH": filepath.Join(dir, "missing.json"), "DB_PATH": filepath.Join(dir, "bridge.db"),
		"POSTGRES_DSN": "", "BRIDGE_NSEC": "", "GRASP05_ARCHIVE_MODE": "true",
	})
}

func parityTestSigner(t *testing.T, n byte) (string, string) {
	t.Helper()
	sk := nostr.SecretKey{31: n}
	nsec := nip19.EncodeNsec(sk)
	path := filepath.Join(t.TempDir(), "signer")
	if err := os.WriteFile(path, []byte(nsec+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, nsec
}

func TestParityDefaultsLeaveLegacyArchiveUntouched(t *testing.T) {
	parityTestEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ArchiveMode || cfg.GRASP02Enabled || cfg.GRASP03Enabled || cfg.GRASP05Enabled || cfg.GRASP06Enabled || cfg.GRASP08Enabled || cfg.GRASPLifecycleEnabled || cfg.GRASPCIEnabled || cfg.GRASPCINixEnabled || cfg.GRASPArchiveAll || cfg.GRASPDeletionDisrespector || cfg.GRASPBlossomKeeperURL != "" || cfg.GRASPBlossomKeeperSignerFile != "" {
		t.Fatal("unexpected capability enabled")
	}
	if !cfg.GRASPArchiveReadOnly || cfg.GRASPCIExecutionPolicy != "automatic" || cfg.GRASPCIStateMode != "single" || cfg.GRASPHoldingRetention != 90*24*time.Hour || cfg.GRASSPRSMaxPushBytes != 128<<20 || cfg.GRASSPRSMaxRefs != 64 || cfg.GRASSPRSMaxDiskBytes != 10<<30 || cfg.GRASPBlossomMemberBytes != 50<<30 || cfg.GRASPBlossomNonmemberBytes != 10<<30 {
		t.Fatal("incorrect parity defaults")
	}
	if cfg.GRASSPRSRoot != filepath.Join(filepath.Dir(cfg.DBPath), "prs") || len(cfg.GRASP03BootstrapRelays) != 1 || len(cfg.GRASPCIRelays) != 1 {
		t.Fatal("data-path or relay defaults not derived from bridge config")
	}
}

func TestParityRejectsMalformedAndUnsafeSettings(t *testing.T) {
	for _, tc := range []struct{ key, value, want string }{
		{"GRASP02_ENABLED", "perhaps", "GRASP02_ENABLED"},
		{"GRASP_REPO_BLACKLIST", "npub1broken/foo", "GRASP_REPO_BLACKLIST"},
		{"GRASP_ARCHIVE_SERVICES", "https://git.example/path", "GRASP_ARCHIVE_SERVICES"},
		{"GRASP03_BOOTSTRAP_RELAYS", "wss://user@relay.example", "GRASP03_BOOTSTRAP_RELAYS"},
		{"GRASP_PRS_MAX_PUSH_BYTES", "-1", "GRASP_PRS_MAX_PUSH_BYTES"},
		{"GRASP_HOLDING_RETENTION", "0s", "GRASP_HOLDING_RETENTION"},
		{"GRASP_CI_EXECUTION_POLICY", "open", "GRASP_CI_EXECUTION_POLICY"},
		{"GRASP_CI_STATE_MODE", "shared", "requires POSTGRES_DSN"},
		{"GRASP_CI_SECRET_INBOX_RELAYS", "wss://secret.example/", "must be configured together"},
		{"GRASP_CI_COORDINATOR_SIGNER_FILE", "relative-key", "must be absolute"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			parityTestEnv(t)
			t.Setenv(tc.key, tc.value)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v; want %s", err, tc.want)
			}
		})
	}
}

func TestParityDependencyAndBuildGates(t *testing.T) {
	parityTestEnv(t)
	service, _ := parityTestSigner(t, 1)
	t.Setenv("GRASP_SERVICE_SIGNER_FILE", service)
	t.Setenv("GRASP03_ENABLED", "true")
	want := "requires build tag 'full'"
	if parityFullBuild {
		want = "require GRASP02_ENABLED"
	}
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("expected %q, got %v", want, err)
	}
	if !parityFullBuild {
		return
	}
	t.Setenv("GRASP02_ENABLED", "true")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "enabled embedded relay") {
		t.Fatalf("expected embedded-relay gate, got %v", err)
	}
	t.Setenv("EMBEDDED_RELAY", "true")
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRASP06_ENABLED", "true")
	t.Setenv("GRASP08_ENABLED", "true")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("expected incompatible profiles, got %v", err)
	}
}

func TestLifecycleRequiresGRASP02(t *testing.T) {
	parityTestEnv(t)
	t.Setenv("GRASP_LIFECYCLE_ENABLED", "true")
	want := "requires build tag 'full'"
	if parityFullBuild {
		want = "GRASP_LIFECYCLE_ENABLED requires GRASP02_ENABLED"
	}
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("expected %q, got %v", want, err)
	}
}

func TestParityPRSRejectsWritableAncestor(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(base, "writable")
	root := filepath.Join(parent, "prs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := validatePRSRoot(root); err == nil || !strings.Contains(err.Error(), "group/world-writable") {
		t.Fatalf("expected rejection of writable ancestor, got %v", err)
	}
}

func TestParitySignerSeparation(t *testing.T) {
	parityTestEnv(t)
	service, nsec := parityTestSigner(t, 1)
	coordinator, _ := parityTestSigner(t, 1)
	t.Setenv("GRASP_SERVICE_SIGNER_FILE", service)
	t.Setenv("GRASP_CI_COORDINATOR_SIGNER_FILE", coordinator)
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "must not reuse the GRASP_SERVICE_SIGNER_FILE signer") {
		t.Fatalf("expected rejection of identical identity from distinct files, got %v", err)
	}
	coordinator, _ = parityTestSigner(t, 2)
	t.Setenv("GRASP_CI_COORDINATOR_SIGNER_FILE", coordinator)
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIDGE_NSEC", nsec)
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "must not reuse the BRIDGE_NSEC signer") {
		t.Fatalf("expected bridge signer separation, got %v", err)
	}
}

func TestParityDisabledPreservesMalformedSignerDiagnostic(t *testing.T) {
	parityTestEnv(t)
	path := filepath.Join(t.TempDir(), "malformed")
	if err := os.WriteFile(path, []byte("not an nsec"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRASP_SERVICE_SIGNER_FILE", path)
	if _, err := Load(); err == nil || err.Error() != "GRASP_SERVICE_SIGNER_FILE must contain a valid nsec" {
		t.Fatalf("startup diagnostic = %v", err)
	}
}

func TestCIStorageKeyRejectsCopiedSigningScalar(t *testing.T) {
	signer := nostr.SecretKey{31: 1}
	dir := t.TempDir()
	signerPath := filepath.Join(dir, "signer")
	storagePath := filepath.Join(dir, "storage")
	if err := os.WriteFile(signerPath, []byte(nip19.EncodeNsec(signer)), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{ParityConfig: ParityConfig{GRASPCICoordinatorSignerFile: signerPath, GRASPCISecretStorageKeyFile: storagePath}}
	for _, raw := range [][]byte{signer[:], []byte(hex.EncodeToString(signer[:]) + "\n")} {
		if err := os.WriteFile(storagePath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := cfg.validateParityCredentials(); err == nil || !strings.Contains(err.Error(), "must not reuse GRASP_CI_COORDINATOR_SIGNER_FILE") {
			t.Fatalf("copied key accepted: %v", err)
		}
	}
}
