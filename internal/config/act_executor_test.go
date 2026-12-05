package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestActExecutorManifest(t *testing.T) {
	valid := `{"schema_version":1,"lanes":{"act:linux":{"runtime_endpoint":"unix:///run/grasp-act/linux.sock","image":"registry.example.org/ci/linux@sha256:` + strings.Repeat("a", 64) + `","act_binary":"/usr/local/bin/act","act_version":"0.2.99","isolation":"container","resources":{"cpu_quota_millis":1000,"memory_mib":256,"scratch_mib":256,"output_bytes":1048576,"pids":64,"timeout_seconds":120}}}}`
	dir := t.TempDir()
	f := filepath.Join(dir, "act.json")
	write := func(body string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(f, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(f, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(valid, 0600)
	m, err := LoadActExecutorManifest(f)
	if err != nil {
		t.Fatal(err)
	}
	p := ParityConfig{GRASPCIEnabled: true, GRASPCIActExecutor: m, GRASPCIActSelectors: []string{"act:linux", "act:missing"}}
	if _, ok := p.ActLane("act:linux"); !ok {
		t.Fatal("manifest lane not selected")
	}
	if _, ok := p.ActLane("act:missing"); ok {
		t.Fatal("selector lacking a lane was selected")
	}
	p.GRASPCIEnabled = false
	if _, ok := p.ActLane("act:linux"); ok {
		t.Fatal("disabled CI resolved a parity lane")
	}
	t.Setenv("GRASP_CI_ENABLED", "false")
	t.Setenv("GRASP_CI_ACT_EXECUTOR_FILE", "/nonexistent")
	c := Config{}
	if err := c.loadParity(); err != nil || c.GRASPCIActExecutor != nil {
		t.Fatalf("off read executor manifest: %v", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(f, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, "act.json", dir} {
		if _, err := LoadActExecutorManifest(p); err == nil {
			t.Errorf("accepted unsafe file %q", p)
		}
	}
	contributor := strings.Replace(valid, `"schema_version":1`, `"schema_version":1,"contributor_lane":"act:linux"`, 1)
	write(strings.Replace(contributor, `"isolation":"container"`, `"isolation":"hardware-vm"`, 1), 0600)
	if m, err := LoadActExecutorManifest(f); err != nil || m.ContributorLane != "act:linux" {
		t.Fatalf("hardware contributor lane not loaded: %v", err)
	}
	write(valid, 0644)
	if _, err := LoadActExecutorManifest(f); err == nil {
		t.Fatal("accepted publicly readable file")
	}
	for name, body := range map[string]string{
		"contributor_container": contributor,
		"contributor_missing":   strings.Replace(contributor, `"contributor_lane":"act:linux"`, `"contributor_lane":"act:missing"`, 1),
		"schema":                strings.Replace(valid, `"schema_version":1`, `"schema_version":2`, 1),
		"duplicate":             strings.Replace(valid, `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1),
		"unknown":               strings.Replace(valid, `"isolation":`, `"secret":"value","isolation":`, 1),
		"shared_socket":         strings.Replace(valid, `/run/grasp-act/linux.sock`, `/var/run/docker.sock`, 1),
		"socket_traversal":      strings.Replace(valid, `/run/grasp-act/linux.sock`, `/run/grasp-act/../shared.sock`, 1),
		"tag":                   strings.Replace(valid, `@sha256:`+strings.Repeat("a", 64), `:latest`, 1),
		"unqualified_version":   strings.Replace(valid, `0.2.99`, `0.2.98`, 1),
		"unbounded":             strings.Replace(valid, `"pids":64,`, "", 1),
		"empty":                 `{}`,
		"trailing":              valid + ` {}`,
	} {
		t.Run(name, func(t *testing.T) {
			write(body, 0600)
			if _, err := LoadActExecutorManifest(f); err == nil {
				t.Fatal("accepted invalid manifest")
			}
		})
	}
}
