package proactivesync

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/purgatory"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/safefetch"
	"github.com/sharegap/grasp-gitea/internal/store"
)

const hydrationWorkers = 4

type gitTimer func(time.Duration) (<-chan time.Time, func())

func newGitTimer(delay time.Duration) (<-chan time.Time, func()) {
	timer := time.NewTimer(delay)
	return timer.C, func() { timer.Stop() }
}

// Hydrator owns Git acquisition only. It has no relay client, and writes
// served refs only by replaying the admission-checked Git feed application.
type archiveAccounting interface {
	ChargeArchive(context.Context, string, string, string, bool) error
	ReleaseListedArchive(context.Context, string) error
	ReclaimArchiveReservations(context.Context) error
}

type Hydrator struct {
	archive            archiveAccounting
	sync               *Service
	admission          *repoadmission.Service
	ledger             *store.SQLiteStore
	git                gitObjects
	now                func() time.Time
	interval           time.Duration
	wake               chan struct{}
	mu                 sync.Mutex
	databases          []os.FileInfo
	stageLocks         [256]sync.Mutex
	stagingQuota       stagingQuota
	receiveSlots       chan struct{}
	pendingReadSources ReceiveSourceSlots
	pendingReadSlots   chan struct{}
	provision          func(context.Context, *nostr.Event, string) error
	ready              func(bool)
	timer              gitTimer
}

func NewHydrator(sync *Service, admission *repoadmission.Service, ledger *store.SQLiteStore, interval time.Duration) *Hydrator {
	now := time.Now
	return &Hydrator{sync: sync, admission: admission, ledger: ledger, now: now, interval: NormalizeSyncInterval(interval), wake: make(chan struct{}, 1), receiveSlots: make(chan struct{}, 4), pendingReadSlots: make(chan struct{}, 4), git: gitObjects{client: safefetch.GitHTTPClient(), log: sync.logger, budget: gitBudget{now: now}}}
}

// SetGitHTTPClient installs the boot-selected transport before workers start.
func (h *Hydrator) SetGitHTTPClient(client *http.Client) { h.git.client = client }

func (h *Hydrator) SetAnnouncementProvisioner(fn func(context.Context, *nostr.Event, string) error) {
	h.provision = fn
}

func (h *Hydrator) SetArchiveAccounting(account archiveAccounting) { h.archive = account }

func (h *Hydrator) SetReady(fn func(bool)) { h.ready = fn }

func (h *Hydrator) Wake() {
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

// ObserveLocalPush is driven by Gitea's authenticated post-receive webhook.
// A delivery is only a wake hint after the object is verified locally.
func (h *Hydrator) ObserveLocalPush(ctx context.Context, m store.Mapping, oid string) error {
	if m.Migrating || m.Pubkey == "" || m.RepoID == "" || !validHex.MatchString(oid) {
		return nil
	}
	path := repoPathForMapping(h.sync.repositoriesDir, m)
	ok, err := h.sync.git.ObjectExists(ctx, path, oid)
	if err != nil || !ok {
		return err
	}
	coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: m.Pubkey, RepoID: m.RepoID}.String()
	generation, _, err := h.ledger.RepositoryVisibility(ctx, coord)
	if err != nil {
		return err
	}
	if err := h.ledger.QueueHydration(ctx, coord, generation, h.now()); err != nil {
		return err
	}
	h.Wake()
	return nil
}

// CompleteMappedReceive rechecks locally satisfied holds before the
// canonical Git response is sent. This never fetches from other services.
func (h *Hydrator) CompleteMappedReceive(ctx context.Context, m store.Mapping, refs ...string) error {
	ctx, cancel := context.WithTimeout(ctx, maxHydrationJobTime)
	defer cancel()
	c := nostrauthz.RepositoryCoordinate{OwnerPubkey: m.Pubkey, RepoID: m.RepoID}
	current, err := h.ledger.GetProvisionedMappingByRepoAddr(ctx, c.OwnerPubkey, c.RepoID)
	if err != nil {
		return err
	}
	if current.Migrating || current.GiteaRepoID != m.GiteaRepoID || current.Owner != m.Owner || current.RepoName != m.RepoName {
		return repoadmission.ErrRejected
	}
	// Ref status comes from the completed receive-pack report. Look up PRs
	// by exact event ID rather than inspecting every row in the repository.
	var stateTouched, mismatch bool
	seen := make(map[string]bool)
	for _, ref := range refs {
		stateTouched = stateTouched || strings.HasPrefix(ref, "refs/heads/") || strings.HasPrefix(ref, "refs/tags/")
		id, ok := strings.CutPrefix(ref, "refs/nostr/")
		if !ok || seen[id] {
			continue
		}
		seen[id] = true
		if _, err := nostr.IDFromHex(id); err != nil {
			continue
		}
		row, err := h.ledger.Admission(ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if row.Coordinate != c.String() || (row.Kind != int(nostr.KindGitPullRequest) && row.Kind != int(nostr.KindGitPullRequestUpdate)) {
			continue
		}
		contributor, err := h.ledger.IsContributorAdmission(ctx, id)
		if err != nil {
			return err
		}
		if contributor {
			continue
		}
		d, err := h.admission.CurrentGitDemand(ctx, row)
		if errors.Is(err, repoadmission.ErrRejected) {
			continue
		}
		if err != nil {
			return err
		}
		removed, err := h.admission.CheckReceivedPR(ctx, d)
		if errors.Is(err, repoadmission.ErrRejected) {
			continue
		}
		if err != nil {
			return err
		}
		mismatch = mismatch || removed
		if len(h.missing(ctx, d.RepoPath, purgatory.RequiredSHAs(&d.Event))) == 0 {
			if err := h.releaseReceived(ctx, c, d.Event); err != nil && !errors.Is(err, repoadmission.ErrRejected) {
				return err
			}
		}
	}
	if stateTouched {
		ev, err := h.admission.GitPushState(ctx, c)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if ev != nil {
			if err := h.releaseReceived(ctx, c, *ev); err != nil && !errors.Is(err, repoadmission.ErrRejected) {
				return err
			}
		}
	}
	if mismatch {
		return errors.New("received a PR ref that conflicts with its signed tip")
	}
	return nil
}

func (h *Hydrator) releaseReceived(ctx context.Context, c nostrauthz.RepositoryCoordinate, ev nostr.Event) error {
	if err := h.admission.PromoteGitDemand(ctx, ev.ID.Hex()); err != nil {
		return err
	}
	return h.sync.ApplyGitFeed(ctx, h.admission, repoadmission.FeedItem{Event: ev, EventID: ev.ID.Hex(), Coordinate: c, Visible: true})
}

func (h *Hydrator) Accept(ctx context.Context, item repoadmission.FeedItem) error {
	if !item.Visible || item.Contributor || item.Coordinate.OwnerPubkey == "" {
		return nil
	}
	if h.archive != nil && item.Event.Kind == nostr.KindRepositoryAnnouncement && item.Disposition != "maintainer" {
		if err := h.archive.ReleaseListedArchive(ctx, item.Coordinate.String()); err != nil {
			return err
		}
	}
	switch item.Event.Kind {
	case nostr.KindRepositoryState, nostr.KindGitPullRequest, nostr.KindGitPullRequestUpdate:
		if err := h.ledger.QueueHydration(ctx, item.Coordinate.String(), item.PlacementGeneration, h.now()); err != nil {
			return err
		}
		h.Wake()
	}
	return nil
}

func hydrationBackoff(attempt int) time.Duration {
	return min(120*time.Second, 20*time.Second<<min(attempt, 3))
}

func (h *Hydrator) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait(); h.git.client.CloseIdleConnections() }()
	if h.provision != nil {
		if err := h.cleanupAnnouncementStages(ctx); err != nil {
			h.sync.logger.Warn("hydration staging recovery incomplete", "error", err)
		}
	}
	if err := h.ledger.SeedHydrationHolds(ctx); err != nil {
		return err
	}
	nextSweep := h.now()
	nextHealth := nextSweep
	var healthy bool
	var probeFailed int
	var firstProbe = true
	if h.ready != nil {
		defer h.ready(false)
	}
	type result struct {
		work     store.HydrationWork
		next     time.Time
		attempts int
	}
	done := make(chan result, hydrationWorkers)
	running := map[string]bool{}
	for ctx.Err() == nil {
		now := h.now()
		if !nextSweep.After(now) {
			if err := h.ledger.SeedHydrationAccepted(ctx, now); err != nil {
				return err
			}
			if err := h.ledger.ReapHydrationExpirations(ctx, now); err != nil {
				return err
			}
			if h.archive != nil {
				if err := h.archive.ReclaimArchiveReservations(ctx); err != nil && ctx.Err() == nil {
					h.sync.logger.Warn("archive capacity reclaim failed", "error", err)
				}
			}
			nextSweep = now.Add(h.interval)
		}
		wake := h.admission.SyncPrerequisiteChanges()
		next := nextSweep
		if h.ready != nil {
			if !nextHealth.After(now) {
				wasHealthy := healthy
				if err := h.probeGitReadiness(ctx); err != nil {
					probeFailed++
					if probeFailed >= 2 {
						healthy = false
					}
					if firstProbe || wasHealthy != healthy {
						h.sync.logger.Warn("Git hydration prerequisites not ready", "error", err)
					}
				} else {
					probeFailed = 0
					healthy = true
				}
				if firstProbe || wasHealthy != healthy {
					h.ready(healthy)
					firstProbe = false
				}
				nextHealth = h.now().Add(hydrationHealthInterval)
			}
			if nextHealth.Before(next) {
				next = nextHealth
			}
		}
		if len(running) < hydrationWorkers {
			jobs, err := h.ledger.HydrationQueue(ctx, hydrationWorkers+1)
			if err != nil {
				return err
			}
			for _, job := range jobs {
				if running[job.Coordinate] {
					continue
				}
				if job.Due.After(now) {
					if job.Due.Before(next) {
						next = job.Due
					}
					break
				}
				running[job.Coordinate] = true
				workers.Go(func() { when, attempts := h.process(ctx, job); done <- result{job, when, attempts} })
				if len(running) >= hydrationWorkers {
					break
				}
			}
		}
		start := h.timer
		if start == nil {
			start = newGitTimer
		}
		timer, stopTimer := start(max(0, next.Sub(h.now())))
		var err error
		select {
		case <-ctx.Done():
		case <-wake:
		case <-h.wake:
		case <-timer:
		case r := <-done:
			delete(running, r.work.Coordinate)
			err = h.ledger.FinishHydration(ctx, r.work, r.next, r.attempts)
		}
		stopTimer()
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (h *Hydrator) lockDatabase(path string) (func(), os.FileInfo, error) {
	info, err := os.Stat(filepath.Join(path, "objects"))
	if err != nil {
		return nil, nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, active := range h.databases {
		if os.SameFile(active, info) {
			return nil, nil, errGitBudget
		}
	}
	h.databases = append(h.databases, info)
	return func() {
		h.mu.Lock()
		h.databases = slices.DeleteFunc(h.databases, func(active os.FileInfo) bool { return active == info })
		h.mu.Unlock()
	}, info, nil
}

func (h *Hydrator) process(ctx context.Context, job store.HydrationWork) (time.Time, int) {
	ctx, cancel := context.WithTimeout(ctx, maxHydrationJobTime)
	defer cancel()
	ctx = context.WithValue(ctx, hydrationLimitsKey{}, &hydrationLimits{})
	now := h.now()
	retry := func() time.Time { return h.now().Add(hydrationBackoff(job.Attempts)) }
	rows, err := h.ledger.HydrationRecords(ctx, job.Coordinate)
	if err != nil {
		h.sync.logger.Warn("read hydration demand", "error", err)
		return retry(), job.Attempts + 1
	}
	var next time.Time
	schedule := func(t time.Time) {
		if next.IsZero() || t.Before(next) {
			next = t
		}
	}
	var announcements []store.AdmissionRecord
	var stateSelected bool
	var triedAnnouncement bool
	type task struct {
		input        repoadmission.GitDemand
		forceClosure bool
		sources      []string
		wants        []string
	}
	var tasks []task
	for _, a := range rows {
		if a.Kind == int(nostr.KindRepositoryAnnouncement) && a.Phase == "held" && h.provision != nil {
			when, changed, err := h.hydrateAnnouncement(ctx, job, a, rows, &triedAnnouncement)
			if err != nil && ctx.Err() == nil {
				triedAnnouncement = true
				h.sync.logger.Warn("announcement hydration incomplete", "coordinate", job.Coordinate)
			}
			if changed {
				return h.now(), 0
			}
			if !when.IsZero() {
				schedule(when)
			}
			continue
		}
		if a.Kind == int(nostr.KindRepositoryAnnouncement) {
			if a.Phase == "active" {
				announcements = append(announcements, a)
			}
			continue
		}
		d, err := h.admission.CurrentGitDemand(ctx, a)
		if errors.Is(err, repoadmission.ErrInertState) {
			if a.Phase == "held" {
				expires := time.UnixMilli(a.Received).Add(purgatory.DefaultTTL)
				if expires.After(now) {
					schedule(expires)
				} else if err := h.ledger.ExpireHydrationHold(ctx, a.ID, expires); err != nil {
					schedule(retry())
				}
			}
			continue
		}
		if err != nil {
			if !errors.Is(err, repoadmission.ErrRejected) {
				schedule(retry())
			}
			continue
		}
		if d.PendingAnnouncement != "" {
			continue
		} // operated by its announcement worker
		if d.RepoPath == "" {
			schedule(retry())
			continue
		}
		if d.Event.Kind == nostr.KindRepositoryState && !d.Held {
			if stateSelected {
				continue
			}
			stateSelected = true
		}
		oids := purgatory.RequiredSHAs(&d.Event)
		missing := h.missing(ctx, d.RepoPath, oids)
		forceClosure := false
		if len(missing) == 0 {
			err := h.release(ctx, d)
			if errors.Is(err, repolifecycle.ErrIncompleteState) && len(oids) != 0 {
				// A present tip can have missing reachable objects. Fetch the
				// signed wants into the ordinary empty scratch object store.
				missing = oids
				forceClosure = true
			} else {
				if err != nil && !errors.Is(err, repoadmission.ErrRejected) {
					schedule(retry())
				}
				continue
			}
		}
		if d.Held {
			due := repoadmission.HydrationDue(d.Origin, d.ReceivedAt)
			if due.After(now) {
				schedule(due)
				continue
			}
		}
		sources := tagValues(d.Event.Tags, "clone")
		sources = append(sources, d.LifecycleSources...)
		tasks = append(tasks, task{input: d, wants: missing, sources: sources, forceClosure: forceClosure})
	}
	for _, a := range announcements {
		var ev nostr.Event
		if json.Unmarshal(a.Raw, &ev) != nil {
			continue
		}
		if _, err := h.admission.CurrentGitDemand(ctx, a); err != nil {
			continue
		}
		for i := range tasks {
			if tasks[i].input.Event.Kind == nostr.KindRepositoryState {
				tasks[i].sources = append(tasks[i].sources, tagValues(ev.Tags, "clone")...)
			}
		}
	}
	if len(tasks) == 0 {
		if triedAnnouncement {
			return next, job.Attempts + 1
		}
		return next, 0
	}
	// Build a source-ordered union of the wants. A PR contributes only to its
	// own signed sources; a state additionally uses its current announcement.
	type sourceDemand struct {
		demands      []repoadmission.GitDemand
		forceClosure bool
		wants        []string
	}
	bySource := map[string]*sourceDemand{}
	var sources []string
	for _, task := range tasks {
		seen := map[string]bool{}
		for _, source := range task.sources {
			if seen[source] {
				continue
			}
			seen[source] = true
			if bySource[source] == nil {
				bySource[source] = &sourceDemand{}
				sources = append(sources, source)
			}
			s := bySource[source]
			s.demands = append(s.demands, task.input)
			s.wants = append(s.wants, task.wants...)
			s.forceClosure = s.forceClosure || task.forceClosure
		}
	}
	base := tasks[0].input
	unlock, database, err := h.lockDatabase(base.RepoPath)
	if err != nil {
		schedule(retry())
		return next, job.Attempts + 1
	}
	defer unlock()
	var closureFetched atomic.Bool
	complete := func() bool {
		for _, task := range tasks {
			if task.forceClosure && !closureFetched.Load() {
				return false
			}
			if len(h.missing(ctx, base.RepoPath, task.wants)) > 0 {
				return false
			}
		}
		return true
	}
	runGitWaves(ctx, boundedSources(sources, job.Attempts), func(ctx context.Context, source string) {
		s := bySource[source]
		wants := slices.Clone(s.wants)
		slices.Sort(wants)
		wants = slices.Compact(wants)
		if !s.forceClosure || closureFetched.Load() {
			wants = h.missing(ctx, base.RepoPath, wants)
		}
		if len(wants) == 0 {
			return
		}
		recheck := func() error {
			for _, d := range s.demands {
				a, err := h.ledger.Admission(ctx, d.Event.ID.Hex())
				if err != nil {
					return err
				}
				latest, err := h.admission.CurrentGitDemand(ctx, a)
				if err != nil {
					return err
				}
				if latest.RepoPath != base.RepoPath || latest.Generation != base.Generation {
					return errors.New("hydration placement changed")
				}
				if slices.Contains(tagValues(latest.Event.Tags, "clone"), source) || slices.Contains(latest.LifecycleSources, source) {
					continue
				}
				allowed := false
				for _, announce := range announcements {
					current, err := h.ledger.Admission(ctx, announce.ID)
					if err != nil {
						return err
					}
					ad, err := h.admission.CurrentGitDemand(ctx, current)
					if err == nil && slices.Contains(tagValues(ad.Event.Tags, "clone"), source) {
						allowed = true
						break
					}
				}
				if !allowed {
					return errors.New("hydration clone source no longer authorized")
				}
			}
			return nil
		}
		install := func(objects string, _ []string) error {
			if err := recheck(); err != nil {
				return err
			}
			if err := h.admission.WithGitDestination(ctx, s.demands[0], func(path string) error {
				if err := recheck(); err != nil {
					return err
				}
				dir := filepath.Join(path, "objects")
				current, err := os.Stat(dir)
				if err != nil {
					return err
				}
				if !os.SameFile(database, current) {
					return errors.New("hydration object database changed")
				}
				if h.archive != nil {
					if err := h.archive.ChargeArchive(ctx, job.Coordinate, path, objects, false); err != nil {
						return err
					}
				}
				return installJobObjects(ctx, objects, dir)
			}); err != nil {
				return err
			}
			if s.forceClosure {
				closureFetched.Store(true)
			}
			h.admission.NotifySyncPrerequisiteChange()
			for _, task := range tasks {
				if len(h.missing(ctx, base.RepoPath, task.wants)) == 0 {
					_ = h.release(ctx, task.input)
				}
			}
			return nil
		}
		if err := h.git.pass(ctx, source, wants, recheck, install); err != nil && ctx.Err() == nil {
			h.sync.logger.Debug("hydration source incomplete", "coordinate", job.Coordinate)
		}
	}, complete)
	for _, task := range tasks {
		if len(h.missing(ctx, base.RepoPath, task.wants)) > 0 {
			schedule(retry())
			continue
		}
		if err := h.release(ctx, task.input); err != nil && !errors.Is(err, repoadmission.ErrRejected) {
			schedule(retry())
		}
	}
	return next, job.Attempts + 1
}

func (h *Hydrator) missing(ctx context.Context, path string, oids []string) []string {
	var missing []string
	for _, oid := range oids {
		if ok, err := h.sync.git.ObjectExists(ctx, path, oid); err != nil || !ok {
			missing = append(missing, oid)
		}
	}
	return missing
}

func (h *Hydrator) release(ctx context.Context, d repoadmission.GitDemand) error {
	if d.Held {
		return h.admission.PromoteGitDemand(ctx, d.Event.ID.Hex())
	}
	return h.sync.ApplyGitFeed(ctx, h.admission, repoadmission.FeedItem{Event: d.Event, EventID: d.Event.ID.Hex(), Coordinate: d.Coordinate, PlacementGeneration: d.Generation, Visible: true})
}
