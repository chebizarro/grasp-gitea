package proactivesync

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/purgatory"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

const softAnnouncementRetention = 24 * time.Hour

// A placeholder is a bridge-owned bare staging directory, not a Gitea
// placement. No Git endpoint or admission visibility points at this path.
func ensureAnnouncementStageRoot(root string) error {
	if err := os.Mkdir(root, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("unsafe hydration staging root")
	}
	return nil
}

func (h *Hydrator) cleanupAnnouncementStages(ctx context.Context) error {
	root := filepath.Dir(h.admission.HydrationStage(nostr.ID{}))
	if err := ensureAnnouncementStageRoot(root); err != nil {
		return err
	}
	files, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, file := range files {
		raw, ok := strings.CutSuffix(file.Name(), ".git")
		if !ok {
			continue
		}
		id, err := nostr.IDFromHex(raw)
		if err != nil || id.Hex() != raw {
			continue
		}
		lock := &h.stageLocks[id[0]]
		lock.Lock()
		a, err := h.ledger.Admission(ctx, raw)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && a.Phase != "held" && a.Phase != "intent") {
			err = removeAnnouncementStage(filepath.Join(root, file.Name()))
		}
		lock.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

func (h *Hydrator) prepareAnnouncementStage(ctx context.Context, path string) error {
	if err := ensureAnnouncementStageRoot(filepath.Dir(path)); err != nil {
		return err
	}
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("unsafe hydration staging directory")
	}
	if _, err = os.Stat(filepath.Join(path, "objects")); err == nil {
		return nil
	}
	_, err = hydrationGit(ctx, h.sync.logger, path, gitOutputLimit, "init", "--bare", "--template=", ".")
	return err
}

func removeAnnouncementStage(stage string) error {
	info, err := os.Lstat(filepath.Dir(stage))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("unsafe hydration staging root")
	}
	return os.RemoveAll(stage)
}

func (h *Hydrator) hydrateAnnouncement(ctx context.Context, job store.HydrationWork, a store.AdmissionRecord, rows []store.AdmissionRecord, attempted *bool) (time.Time, bool, error) {
	now := h.now()
	var hard time.Time
	retry := func() time.Time {
		next := h.now().Add(hydrationBackoff(job.Attempts))
		if !hard.IsZero() && hard.Before(next) {
			return hard
		}
		return next
	}
	persisted, err := h.ledger.HeldAnnouncementByID(ctx, a)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return retry(), false, err
	}
	id, err := nostr.IDFromHex(a.ID)
	if err != nil {
		return retry(), false, err
	}
	stage := h.admission.HydrationStage(id)
	stageLock := &h.stageLocks[id[0]]
	removeStage := func() error { stageLock.Lock(); defer stageLock.Unlock(); return removeAnnouncementStage(stage) }
	final := persisted.Expires
	if !persisted.SoftExpired {
		final = final.Add(softAnnouncementRetention)
	}
	if !final.After(now) {
		if err := removeStage(); err != nil {
			return retry(), false, err
		}
		if err := h.ledger.ExpireHydrationHold(ctx, a.ID, final); err != nil {
			return retry(), false, err
		}
		h.admission.NotifySyncPrerequisiteChange()
		return time.Time{}, false, nil
	}
	held, ev, err := h.admission.CurrentHeldAnnouncement(ctx, a.ID)
	if errors.Is(err, repoadmission.ErrRejected) {
		// Keep deduplication until final expiry. Drop only our own placeholder.
		return final, false, removeStage()
	}
	if err != nil {
		return retry(), false, err
	}
	var state repoadmission.GitDemand
	for _, row := range rows {
		if row.Kind != int(nostr.KindRepositoryState) || row.Phase != "held" {
			continue
		}
		demand, err := h.admission.CurrentGitDemand(ctx, row)
		if err == nil && demand.PendingAnnouncement == a.ID {
			state = demand
			break
		}
	}
	if !held.Expires.After(now) && !held.SoftExpired {
		soft := held.Expires.Add(softAnnouncementRetention)
		if err := removeStage(); err != nil {
			return retry(), false, err
		}
		if err := h.ledger.ChangeHeldAnnouncement(ctx, held, soft, true); err != nil {
			return retry(), false, err
		}
		held.Expires, held.SoftExpired = soft, true
	}
	if held.SoftExpired {
		if state.PendingAnnouncement == "" || state.ReceivedAt.Before(held.Expires.Add(-softAnnouncementRetention)) {
			return held.Expires, false, removeStage()
		}
		if err := h.ledger.ChangeHeldAnnouncement(ctx, held, now.Add(purgatory.DefaultTTL), false); err != nil {
			return retry(), false, err
		}
		h.admission.NotifySyncPrerequisiteChange()
		held.Expires = now.Add(purgatory.DefaultTTL)
	}
	// Local Git data (if the Gitea mapping already exists) wins during grace.
	if err := h.admission.PromoteGitDemand(ctx, a.ID); err != nil {
		return retry(), false, err
	}
	if active, err := h.ledger.Admission(ctx, a.ID); err == nil && active.Phase == "active" {
		return now, true, removeStage()
	}
	due := repoadmission.HydrationDue(repoadmission.Origin(a.Origin), time.UnixMilli(a.Received))
	if state.PendingAnnouncement != "" {
		d := repoadmission.HydrationDue(state.Origin, state.ReceivedAt)
		if d.Before(due) {
			due = d
		}
	}
	if due.After(now) && h.stageContent(ctx, stage) == "" {
		if held.Expires.Before(due) {
			due = held.Expires
		}
		return due, false, nil
	}
	hard = held.Expires
	*attempted = true
	// A state on the admission-only subscription supplies exact OIDs. Before
	// such a state is available, one advertised tip is enough to prove content.
	wants := purgatory.RequiredSHAs(&state.Event)
	sources := append(tagValues(state.Event.Tags, "clone"), tagValues(ev.Tags, "clone")...)
	eligibility, err := h.admission.CurrentGitDemand(ctx, a)
	if err != nil {
		return retry(), false, err
	}
	if len(eligibility.ArchiveSources) > 0 {
		sources = eligibility.ArchiveSources
	}
	hasProof := func() bool { return repoadmission.HasArchiveProof(ctx, stage, eligibility.ArchiveSources) }
	stageTip := func() string { return h.stageContent(ctx, stage) }
	authorize := func(ctx context.Context, source string) error {
		current, ann, err := h.admission.CurrentHeldAnnouncement(ctx, a.ID)
		if err != nil {
			return err
		}
		if current.SoftExpired || !current.Expires.After(h.now()) {
			return errors.New("announcement stage expired")
		}
		fresh, err := h.admission.CurrentGitDemand(ctx, a)
		if err != nil {
			return err
		}
		if !slices.Equal(fresh.ArchiveSources, eligibility.ArchiveSources) {
			return errors.New("archive source policy changed during hydration")
		}
		if len(fresh.ArchiveSources) > 0 {
			if source == "" && repoadmission.HasArchiveProof(ctx, stage, fresh.ArchiveSources) || source != "" && slices.Contains(fresh.ArchiveSources, source) {
				return nil
			}
			return errors.New("approved archive clone source has not proved repository data")
		}
		if source == "" || slices.Contains(tagValues(ann.Tags, "clone"), source) {
			return nil
		}
		if state.PendingAnnouncement != "" {
			r, err := h.ledger.Admission(ctx, state.Event.ID.Hex())
			if err != nil {
				return err
			}
			d, err := h.admission.CurrentGitDemand(ctx, r)
			if err == nil && d.PendingAnnouncement == a.ID && slices.Contains(tagValues(d.Event.Tags, "clone"), source) {
				return nil
			}
		}
		return errors.New("announcement clone source no longer authorized")
	}
	complete := func() bool {
		return hasProof() && (len(wants) > 0 || stageTip() != "") && len(h.missing(ctx, stage, wants)) == 0
	}
	runGitWaves(ctx, boundedSources(sources, job.Attempts), func(ctx context.Context, source string) {
		missing := h.missing(ctx, stage, wants)
		if len(wants) > 0 && len(missing) == 0 && hasProof() {
			return
		}
		_ = h.git.pass(ctx, source, missing, func() error { return authorize(ctx, source) }, func(objects string, oids []string) error {
			stageLock.Lock()
			defer stageLock.Unlock()
			if err := authorize(ctx, source); err != nil {
				return err
			}
			initQuota, err := h.reserveStage(ctx, job.Coordinate, 1<<20)
			if err != nil {
				return err
			}
			defer initQuota()
			if err := h.prepareAnnouncementStage(ctx, stage); err != nil {
				return err
			}
			if err := h.installStage(ctx, job.Coordinate, objects, filepath.Join(stage, "objects")); err != nil {
				return err
			}
			for _, oid := range oids {
				if len(h.missing(ctx, stage, []string{oid})) > 0 {
					continue
				}
				if len(eligibility.ArchiveSources) > 0 {
					if _, err := hydrationGit(ctx, h.sync.logger, stage, gitOutputLimit, "update-ref", repoadmission.ArchiveProofRef(source), oid); err != nil {
						return err
					}
				}
				_, err := hydrationGit(ctx, h.sync.logger, stage, gitOutputLimit, "update-ref", repoadmission.HydrationContentRef, oid)
				return err
			}
			return errGitMissing
		})
	}, complete)
	if stageTip() == "" && len(wants) > 0 && len(h.missing(ctx, stage, wants)) == 0 {
		if _, err := hydrationGit(ctx, h.sync.logger, stage, gitOutputLimit, "update-ref", repoadmission.HydrationContentRef, wants[0]); err != nil {
			return retry(), false, err
		}
	}
	if stageTip() == "" || !hasProof() {
		return retry(), false, nil
	}
	if err := authorize(ctx, ""); err != nil {
		return retry(), false, err
	}
	if err := h.finishAnnouncementStage(ctx, eligibility.Event.ID); err != nil {
		return retry(), false, err
	}
	return now, true, nil
}

// finishAnnouncementStage is shared by local receive-pack completion and Git
// hydration. Provisioning stays outside the placement fence; only verified
// local installation and admission take it.
func (h *Hydrator) finishAnnouncementStage(ctx context.Context, id nostr.ID) error {
	stage := h.admission.HydrationStage(id)
	stageLock := &h.stageLocks[id[0]]
	cleanup := func() error {
		stageLock.Lock()
		defer stageLock.Unlock()
		return removeAnnouncementStage(stage)
	}
	a, err := h.ledger.Admission(ctx, id.Hex())
	if err != nil {
		return err
	}
	if a.Phase == "active" {
		return cleanup()
	}
	if a.Phase != "held" {
		return repoadmission.ErrRejected
	}
	demand, err := h.admission.CurrentGitDemand(ctx, a)
	if err != nil {
		return err
	}
	if !repoadmission.HasArchiveProof(ctx, stage, demand.ArchiveSources) {
		return errGitMissing
	}
	if demand.Disposition == "archive" && h.archive != nil {
		if err := h.archive.ChargeArchive(ctx, a.Coordinate, demand.RepoPath, filepath.Join(stage, "objects"), true); err != nil {
			return err
		}
	}
	if h.provision == nil {
		return errors.New("announcement provisioner unavailable")
	}
	if err := h.provision(ctx, &demand.Event, a.Source); err != nil {
		return err
	}
	demand, err = h.admission.CurrentGitDemand(ctx, a)
	if err != nil {
		return err
	}
	if err := h.admission.WithGitDestination(ctx, demand, func(path string) error {
		stageLock.Lock()
		defer stageLock.Unlock()
		if h.stageContent(ctx, stage) == "" || !repoadmission.HasArchiveProof(ctx, stage, demand.ArchiveSources) {
			return errGitMissing
		}
		if demand.Disposition == "archive" && h.archive != nil {
			if err := h.archive.ChargeArchive(ctx, a.Coordinate, path, filepath.Join(stage, "objects"), true); err != nil {
				return err
			}
		}
		return installJobObjects(ctx, filepath.Join(stage, "objects"), filepath.Join(path, "objects"))
	}); err != nil {
		// A concurrent completion may already have moved the repository
		// into active admission and removed the staging directory.
		if active, lookupErr := h.ledger.Admission(ctx, a.ID); lookupErr == nil && active.Phase == "active" {
			return cleanup()
		}
		return err
	}
	if err := h.admission.PromoteGitDemand(ctx, a.ID); err != nil {
		return err
	}
	active, err := h.ledger.Admission(ctx, a.ID)
	if err != nil {
		return err
	}
	if active.Phase != "active" {
		return errGitMissing
	}
	return cleanup()
}
