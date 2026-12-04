package hooks

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveGuardRemovedOnFeatureDisable(t *testing.T) {
	root := t.TempDir()
	gitDir := filepath.Join(root, "owner", "repository.git")
	if out, err := exec.Command("git", "init", "--bare", gitDir).CombinedOutput(); err != nil {
		t.Fatalf("init: %v %s", err, out)
	}
	i := NewInstaller(root, "/bin/true", "ws://relay.example")
	plain, err := i.renderHook("npub", "repository", true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "GRASP_HOOK_ARCHIVE_ACCESS") {
		t.Fatal("legacy hook was altered")
	}
	i.SetArchiveAccess(true)
	if err := i.InstallAt("owner", "repository", "npub", "repository"); err != nil {
		t.Fatal(err)
	}
	i.SetArchiveAccess(false)
	if err := i.RefreshArchiveAccess("owner", "repository", "npub", "repository"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(gitDir, "hooks", "pre-receive"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != plain {
		t.Fatalf("disabled hook did not return to the legacy script: %s", raw)
	}
}
