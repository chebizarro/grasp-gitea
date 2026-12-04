package provisioner

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/hooks"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestRecoverLifecycleQuiesceAfterVisibilityCommit(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	path := filepath.Join(root, "ledger.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pk := (nostr.SecretKey{31: 1}).Public()
	npub := nip19.EncodeNpub(pk)
	if err := st.UpsertMapping(ctx, store.Mapping{Npub: npub, Pubkey: pk.Hex(), RepoID: "repo", Owner: "tenant", RepoName: "repo"}); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(root, "tenant", "repo.git")
	if err := os.MkdirAll(filepath.Join(repo, "hooks"), 0700); err != nil {
		t.Fatal(err)
	}
	installer := hooks.NewInstaller(root, "/bin/true", "wss://relay.example")
	if err := writeLifecycleQuiesceReceipt(repo); err != nil {
		t.Fatal(err)
	}
	if err := installer.QuiesceAt("tenant", "repo", npub, "repo"); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	coordinate := "30617:" + pk.Hex() + ":repo"
	if _, err := db.Exec(`INSERT INTO repo_lifecycle(coordinate,visibility,disposition,revival_cutoff) VALUES(?,'parked','listed',10)`, coordinate); err != nil {
		t.Fatal(err)
	}
	svc := &Service{cfg: config.Config{GiteaRepositoriesDir: root}, store: st, installer: installer}
	if err := svc.RecoverLifecycleQuiesce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(repo, "grasp-migrating")); err != nil {
		t.Fatalf("parked fence changed: %v", err)
	}
	// Model the interruption after visibility commit and before marker cleanup.
	if _, err := db.Exec(`UPDATE repo_lifecycle SET visibility='active',active_state_id='installed' WHERE coordinate=?`, coordinate); err != nil {
		t.Fatal(err)
	}
	if err := svc.RecoverLifecycleQuiesce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(repo, "grasp-migrating")); err != nil {
		t.Fatalf("disabled lifecycle removed fence: %v", err)
	}
	svc.cfg.GRASPLifecycleEnabled = true
	if err := svc.RecoverLifecycleQuiesce(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"grasp-migrating", lifecycleQuiesceReceipt} {
		if _, err := os.Stat(filepath.Join(repo, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("reopened repository retains %s: %v", name, err)
		}
	}
}
