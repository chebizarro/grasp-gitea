package proactivesync

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"fiatjaf.com/nostr"
)

const hydrationHealthInterval = 30 * time.Second

func probeGitInstall(path string) error {
	if path == "" {
		return fmt.Errorf("no repository volume configured")
	}
	file, err := os.CreateTemp(path, ".grasp-hydration-probe-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err = file.Write([]byte{0}); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	linked := file.Name() + ".link"
	if err = os.Link(file.Name(), linked); err != nil {
		return err
	}
	return os.Remove(linked)
}

func (h *Hydrator) probeGitReadiness(ctx context.Context) error {
	if _, err := exec.LookPath("git"); err != nil {
		return err
	}
	if h.provision != nil {
		root := filepath.Dir(h.admission.HydrationStage(nostr.ID{}))
		if err := ensureAnnouncementStageRoot(root); err != nil {
			return err
		}
		if err := probeGitInstall(root); err != nil {
			return err
		}
	}
	if err := probeGitInstall(h.sync.repositoriesDir); err != nil {
		return err
	}
	mappings, err := h.ledger.ListMappings(ctx)
	if err != nil {
		return err
	}
	for _, m := range mappings {
		if err := ctx.Err(); err != nil {
			return err
		}
		if m.HookInstalled && !m.Migrating {
			coord := "30617:" + m.Pubkey + ":" + m.RepoID
			_, visible, err := h.ledger.RepositoryVisibility(ctx, coord)
			if err != nil {
				return err
			}
			if !visible {
				continue // a parked placement is not a Git installation target
			}
			objects := filepath.Join(repoPathForMapping(h.sync.repositoriesDir, m), "objects")
			probe := filepath.Join(objects, "pack")
			if _, err := os.Stat(probe); os.IsNotExist(err) {
				probe = objects
			}
			if err := probeGitInstall(probe); err != nil {
				_, stillVisible, lookupErr := h.ledger.RepositoryVisibility(ctx, coord)
				if lookupErr != nil {
					return lookupErr
				}
				if stillVisible {
					return err
				}
			}
		}
	}
	return nil
}
