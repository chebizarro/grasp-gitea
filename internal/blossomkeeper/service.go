package blossomkeeper

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

const Consumer = "blossom-keeper"

type Admission interface {
	RunConsumer(context.Context, string, *slog.Logger, func(context.Context, repoadmission.FeedItem) error)
	Visible(context.Context, nostr.Event) (string, bool, error)
	WalkVisibleCoordinates(context.Context, nostr.Filter, func(nostr.Event, string)) error
}

type Service struct {
	db        *store.SQLiteStore
	admission Admission
	ci        *store.ParityCILedger
	client    *Client
	journal   *journal
	quotas    store.BlossomQuotas
	log       *slog.Logger
	// Serialize index decisions with feed ingestion. DELETE is fenced with
	// new refs for its duration; no admission lock or SQL transaction spans it.
	// Run has exactly one worker for remote side effects.
	mu                  sync.Mutex
	wake                chan struct{}
	now                 func() time.Time
	maxBytes            int64
	deferredCI          map[string]nostrauthz.RepositoryCoordinate
	releaseSnapshotHead int64
}

func New(db *store.SQLiteStore, admission Admission, ci *store.ParityCILedger, client *Client, quotas store.BlossomQuotas, logger *slog.Logger, journalPath string) (*Service, error) {
	j, err := openJournal(journalPath, client.base, client.key.Public().Hex())
	if err != nil {
		return nil, err
	}
	return &Service{db: db, admission: admission, ci: ci, client: client, journal: j, quotas: quotas, log: logger, wake: make(chan struct{}, 1), now: time.Now, maxBytes: maxBlobBytes, deferredCI: make(map[string]nostrauthz.RepositoryCoordinate)}, nil
}

func (s *Service) notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Service) Handle(ctx context.Context, item repoadmission.FeedItem) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.notify()
	if item.Coordinate.OwnerPubkey == "" {
		return nil
	}
	if !item.Visible {
		ev, err := s.load(ctx, item.EventID)
		if err != nil {
			return err
		}
		coord := item.Coordinate.String()
		// Old removals can be replayed after a later revival. Do not erase
		// the now-visible reason, or a reason rehomed to another coordinate.
		if live, err := s.live(ctx, ev, coord); err != nil || live {
			return err
		}
		delete(s.deferredCI, item.EventID)
		if err := s.drop(ctx, item.EventID, coord); err != nil {
			return err
		}
		if ev.Kind == nostr.KindRepositoryAnnouncement {
			return s.reclassify(ctx, item.Coordinate)
		}
		return nil
	}
	ev := item.Event
	if ev.ID == (nostr.ID{}) {
		// Restore transitions carry an ID but no parsed event.
		var err error
		ev, err = s.load(ctx, item.EventID)
		if err != nil {
			return err
		}
	}
	if ev.Kind == wire.WorkflowResult && s.ci != nil && ev.PubKey.Hex() == s.ci.CoordinatorIdentity() {
		// Final workflow evidence can become visible after an early job result.
		for _, tag := range ev.Tags {
			if len(tag) < 5 || tag[0] != "q" || normalizeDigest(tag[1]) != tag[1] {
				continue
			}
			job, err := s.load(ctx, tag[1])
			if err != nil {
				return err
			}
			if job.Kind == wire.JobResult {
				if err := s.track(ctx, job, item.Coordinate); err != nil {
					return err
				}
			}
		}
	}
	if ev.Kind == wire.WorkflowResult {
		return nil
	}
	if ev.Kind == nostr.KindRepositoryAnnouncement {
		if err := s.reclassify(ctx, item.Coordinate); err != nil {
			return err
		}
	}
	return s.track(ctx, ev, item.Coordinate)
}

func (s *Service) reclassify(ctx context.Context, coord nostrauthz.RepositoryCoordinate) error {
	ids, err := s.db.BlossomCoordinateEvents(ctx, coord.String())
	if err != nil {
		return err
	}
	for _, id := range ids {
		ev, err := s.load(ctx, id)
		if err != nil {
			return err
		}
		if err = s.track(ctx, ev, coord); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) load(ctx context.Context, id string) (nostr.Event, error) {
	var ev nostr.Event
	row, err := s.db.Admission(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return ev, nil
	}
	if err != nil {
		return ev, err
	}
	if json.Unmarshal(row.Raw, &ev) != nil {
		return nostr.Event{}, nil
	}
	return ev, nil
}

func (s *Service) live(ctx context.Context, ev nostr.Event, coordinate string) (bool, error) {
	if ev.ID == (nostr.ID{}) {
		return false, nil
	}
	c, ok, err := s.admission.Visible(ctx, ev)
	if err != nil || !ok || c != coordinate {
		return false, err
	}
	parked, err := s.db.IsCoordinateParked(ctx, coordinate)
	if err != nil || parked {
		return false, err
	}
	coord, err := nostrauthz.ParseRepositoryCoordinate(coordinate)
	if err != nil {
		return false, nil
	}
	m, err := s.db.GetProvisionedMappingByRepoAddr(ctx, coord.OwnerPubkey, coord.RepoID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && m.GiteaRepoID > 0, err
}

func (s *Service) track(ctx context.Context, ev nostr.Event, coord nostrauthz.RepositoryCoordinate) error {
	refs := references(ev)
	if len(refs) == 0 {
		return nil
	}
	raw := coord.String()
	live, err := s.live(ctx, ev, raw)
	if err != nil || !live {
		return err
	}
	if ciKind(ev.Kind) {
		if s.ci == nil {
			return nil
		}
		keys, _ := wire.JobRoutes(ev)
		if !slices.Contains(keys, s.ci.CoordinatorIdentity()) {
			return nil
		}
		ok, err := s.validatedCI(ctx, ev, raw)
		if err != nil {
			s.log.Warn("keeper CI validation evidence unavailable")
		}
		if err != nil || !ok {
			if len(s.deferredCI) < 4096 {
				s.deferredCI[ev.ID.Hex()] = coord
			}
			return nil
		}
		delete(s.deferredCI, ev.ID.Hex())
	}
	var announcements []nostr.Event
	filter := nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}, Tags: nostr.TagMap{"d": {coord.RepoID}}}
	if err := s.admission.WalkVisibleCoordinates(ctx, filter, func(e nostr.Event, _ string) { announcements = append(announcements, e) }); err != nil {
		return err
	}
	pool := "nonmember"
	if graspci.ConfirmedMaintainers(coord, announcements)[ev.PubKey.Hex()] {
		pool = "member"
	}
	reason := store.BlossomRef{EventID: ev.ID.Hex(), Coordinate: raw, Pool: pool}
	row, err := s.db.Admission(ctx, reason.EventID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	digests := make([]string, 0, len(refs))
	for digest := range refs {
		digests = append(digests, digest)
	}
	slices.Sort(digests)
	for _, digest := range digests {
		_, hasClaim := s.journal.Claims[digest]
		if err := s.db.BlossomTrack(ctx, digest, reason, row.Received, s.now(), hasClaim); errors.Is(err, store.ErrBlossomPending) {
			s.log.Warn("keeper pending limit reached", "coordinate", raw)
		} else if err != nil {
			return err
		} else if err := s.syncCharge(ctx, digest); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) validatedCI(ctx context.Context, ev nostr.Event, coordinate string) (bool, error) {
	ok, err := s.ci.BlossomValidatedCI(ctx, ev.ID.Hex(), ev.PubKey.Hex(), coordinate, ev.Kind == wire.JobProgress)
	if ok || err != nil || ev.Kind != wire.JobResult {
		return ok, err
	}
	// Locally signed Act results are already vetted by the execution owner
	// and persisted in its outbox, not in the Nix evidence table.
	job, err := wire.ParseJobBinding(&ev, nil, nostr.Timestamp(s.now().Unix()))
	if err != nil || job.AllocID != "" || job.Coordinator != s.ci.CoordinatorIdentity() || job.Repository != coordinate {
		return false, nil
	}
	run, found, err := s.ci.Run(ctx, job.RunID)
	if err != nil || !found || run.Family != "act" || run.Coordinate != coordinate || run.Commit != job.Commit || run.WorkflowPath != job.Workflow || run.WorkflowSHA256 != job.WorkflowSHA256 {
		return false, err
	}
	payload, err := s.ci.RetainedWorkflowResult(ctx, ev.ID.Hex())
	var published nostr.Event
	return err == nil && json.Unmarshal(payload, &published) == nil && published.ID == ev.ID && published.CheckID() && published.VerifySignature(), err
}

// sources rechecks visibility immediately before using hints. It also
// removes expired claims even when expiry generates no feed transition.
func (s *Service) sources(ctx context.Context, digest string) (int, []string, error) {
	refs, err := s.db.BlossomRefs(ctx, digest)
	if err != nil {
		return 0, nil, err
	}
	count := 0
	var sources []string
	for _, r := range refs {
		ev, err := s.load(ctx, r.EventID)
		if err != nil {
			return 0, nil, err
		}
		live, err := s.live(ctx, ev, r.Coordinate)
		if err != nil {
			return 0, nil, err
		}
		if !live {
			if err = s.drop(ctx, r.EventID, r.Coordinate); err != nil {
				return 0, nil, err
			}
			continue
		}
		count++
		for _, u := range references(ev)[digest] {
			if len(sources) < 8 && !slices.Contains(sources, u) {
				sources = append(sources, u)
			}
		}
	}
	return count, sources, nil
}

var errPermanent = errors.New("permanent keeper refusal")
var errFeedLag = errors.New("accepted feed has not caught up")

// No new acquisitions can race these single-pool journal updates. A role
// migration may fill the destination pool; the reference preserves the live
// blob and refuses new admissions rather than evicting the surviving edge.
func (s *Service) syncCharge(ctx context.Context, digest string) error {
	c, owned := s.journal.Claims[digest]
	if !owned {
		return nil
	}
	pool, err := s.chargedPool(ctx, digest)
	if err != nil || pool == "" || pool == c.Pool {
		return err
	}
	c.Pool = pool
	return s.journal.replace(digest, &c)
}

func (s *Service) drop(ctx context.Context, id, coordinate string) error {
	digests, err := s.db.BlossomEventDigests(ctx, id, coordinate)
	if err != nil {
		return err
	}
	if err = s.db.BlossomDrop(ctx, id, coordinate); err != nil {
		return err
	}
	for _, digest := range digests {
		if err = s.syncCharge(ctx, digest); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) chargedPool(ctx context.Context, digest string) (string, error) {
	refs, err := s.db.BlossomRefs(ctx, digest)
	if err != nil || len(refs) == 0 {
		return "", err
	}
	for _, ref := range refs {
		if ref.Pool == "member" {
			return "member", nil
		}
	}
	return "nonmember", nil
}

func (s *Service) step(ctx context.Context) (bool, error) {
	b, ok, err := s.db.BlossomNext(ctx, s.now())
	if err != nil || !ok {
		return ok, err
	}
	// Bound the whole attempt, not just individual requests against a rotating
	// list of attacker-controlled source hints.
	attempt, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err = s.drive(attempt, b); err != nil && ctx.Err() == nil {
		s.log.Warn("keeper work failed", "digest", b.Digest, "operation", b.State, "error", err)
		if errors.Is(err, errPermanent) {
			return true, s.db.BlossomStop(ctx, b.Digest, b.Revision)
		}
		delay := 5 * time.Second << min(b.Attempts, 9)
		if errors.Is(err, errFeedLag) {
			delay = time.Second
		}
		return true, s.db.BlossomRetry(ctx, b.Digest, b.Revision, s.now().Add(delay))
	}
	return true, err
}

func (s *Service) drive(ctx context.Context, b store.BlossomBlob) error {
	s.mu.Lock()
	count, sources, err := s.sources(ctx, b.Digest)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	if count == 0 {
		s.mu.Unlock()
		return s.releaseOrphan(ctx, b.Digest)
	}
	c, journaled := s.journal.Claims[b.Digest]
	s.mu.Unlock()
	if !journaled || c.Confirmed {
		listed, err := s.client.list(ctx)
		if err != nil {
			return err
		}
		if listed[b.Digest] {
			if !journaled {
				return fmt.Errorf("%w: keeper already lists an unjournaled claim", errPermanent)
			}
			// A previously confirmed claim can be revived without re-uploading.
			return s.db.BlossomRetained(ctx, b.Digest)
		}
	}
	present, err := s.client.head(ctx, b.Digest)
	if err != nil {
		return err
	}
	if present {
		sources = append([]string{s.client.base + "/" + b.Digest}, sources...)
	}
	var body *verifiedBody
	var transient error
	err = fmt.Errorf("%w: no available blob source", errPermanent)
	for _, source := range sources {
		body, err = s.client.fetch(ctx, source, b.Digest, s.maxBytes, present && source == s.client.base+"/"+b.Digest)
		if err == nil {
			break
		}
		if !errors.Is(err, errPermanent) {
			transient = err
		}
	}
	if err != nil {
		if transient != nil {
			return transient
		}
		return err
	}
	defer body.close()
	s.mu.Lock()
	n, _, err := s.sources(ctx, b.Digest)
	if err == nil && n != 0 {
		err = s.prepareUpload(ctx, b.Digest, body.size)
	}
	s.mu.Unlock()
	if err != nil || n == 0 {
		return err
	}
	if err := s.client.upload(ctx, b.Digest, body); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c = s.journal.Claims[b.Digest]
	c.Confirmed = true
	if err := s.journal.replace(b.Digest, &c); err != nil {
		return err
	}
	return s.db.BlossomRetained(ctx, b.Digest)
}

func (s *Service) releaseOrphan(ctx context.Context, digest string) error {
	for pass := 0; pass < 2; pass++ {
		s.mu.Lock()
		n, _, err := s.sources(ctx, digest)
		if err != nil || n != 0 {
			s.mu.Unlock()
			return err
		}
		c, owned := s.journal.Claims[digest]
		if !owned || !c.Confirmed {
			err = s.db.BlossomReleased(ctx, digest)
			s.mu.Unlock()
			return err
		}
		// Observe the head after pruning the last edge; a later head must
		// pass the fence again. Do not hold the projection lock during catch-up.
		head, err := s.db.AdmissionFeedHead(ctx)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		caught, err := s.db.BlossomCaughtUp(ctx, Consumer, head)
		if err != nil || !caught {
			s.mu.Unlock()
			if err != nil {
				return err
			}
			return errFeedLag
		}
		if head > s.releaseSnapshotHead {
			s.mu.Unlock()
			if pass != 0 {
				return errFeedLag
			}
			// A previously cap-refused edge can now attach to a proved claim even
			// at capacity. Refresh once per head before issuing any DELETE.
			if err = s.refresh(ctx); err != nil {
				return err
			}
			s.releaseSnapshotHead = head // only accessed by the single work driver
			continue
		}
		defer s.mu.Unlock()
		deletion, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := s.client.release(deletion, digest); err != nil {
			return err
		}
		if err := s.journal.replace(digest, nil); err != nil {
			return err
		}
		return s.db.BlossomReleased(ctx, digest)
	}
	return errFeedLag
}

func (s *Service) prepareUpload(ctx context.Context, digest string, size int64) error {
	for existing := range s.journal.Claims {
		if err := s.syncCharge(ctx, existing); err != nil {
			return err
		}
	}
	pool, err := s.chargedPool(ctx, digest)
	if err != nil {
		return err
	}
	if pool == "" {
		return errors.New("keeper reference disappeared before upload")
	}
	c, have := s.journal.Claims[digest]
	if !have {
		c = claim{Size: size, Pool: pool}
		if !s.journal.fits(digest, c, s.quotas) {
			return store.ErrBlossomQuota
		}
		if err = s.journal.replace(digest, &c); err != nil {
			return err
		}
	} else if c.Size != size {
		return errors.New("verified size differs from claim journal")
	} else if !s.journal.fits(digest, c, s.quotas) {
		return store.ErrBlossomQuota
	}
	return s.db.BlossomVerified(ctx, digest, size)
}

// Dynamic blacklist reloads and NIP-40 expiry are evaluated by the local
// visibility predicate, not always represented by a feed transition. Repair
// the projection from the same accepted journal (never poll a relay).
func (s *Service) refresh(ctx context.Context) error {
	var after int64
	for ctx.Err() == nil {
		ids, next, err := s.db.BlossomSnapshot(ctx, after)
		if err != nil || len(ids) == 0 {
			return err
		}
		for _, id := range ids {
			row, err := s.db.Admission(ctx, id)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			coord, err := nostrauthz.ParseRepositoryCoordinate(row.Coordinate)
			if err != nil {
				continue
			}
			var ev nostr.Event
			if json.Unmarshal(row.Raw, &ev) != nil {
				continue
			}
			s.mu.Lock()
			err = s.track(ctx, ev, coord)
			s.mu.Unlock()
			if err != nil {
				return err
			}
		}
		after = next
	}
	return ctx.Err()
}

func (s *Service) reconcile(ctx context.Context) error {
	s.releaseSnapshotHead = 0
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	// Repair first so keeper objects with live local references aren't
	// classified as unknown after a policy change or process restart.
	if err := s.refresh(ctx); err != nil {
		return err
	}
	listed, listErr := s.client.list(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.notify()
	index, err := s.db.BlossomIndex(ctx)
	if err != nil {
		return err
	}
	for _, b := range index {
		if _, _, err := s.sources(ctx, b.Digest); err != nil {
			return err
		}
	}
	if listErr != nil {
		return listErr
	}
	for _, b := range index {
		if !listed[b.Digest] && b.State == "retained" {
			if err := s.db.BlossomMissing(ctx, b.Digest, s.now()); err != nil {
				return err
			}
		}
		if err := s.syncCharge(ctx, b.Digest); err != nil {
			return err
		}
	}
	for digest := range listed {
		c, have := s.journal.Claims[digest]
		if !have || !c.Confirmed {
			s.log.Warn("keeper listed a claim without confirmed ownership; leaving untouched", "digest", digest)
		}
	}
	for digest, c := range s.journal.Claims {
		if c.Confirmed {
			// Restore release work after a projection loss, never from a list entry alone.
			if err := s.db.BlossomOrphan(ctx, digest); err != nil {
				return err
			}
		} else if !listed[digest] {
			refs, err := s.db.BlossomRefs(ctx, digest)
			if err != nil {
				return err
			}
			if len(refs) == 0 {
				if err = s.journal.replace(digest, nil); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Coordinator validation is async to feed delivery. Retry only local proof
// lookups (not relay queries). The accepted snapshot rebuilds this bounded
// working set on restart and periodically revisits overflow.
func (s *Service) retryCI(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, coord := range s.deferredCI {
		if ctx.Err() != nil {
			return
		}
		ev, err := s.load(ctx, id)
		if err == nil {
			var live bool
			live, err = s.live(ctx, ev, coord.String())
			if err == nil && (!live || int64(ev.CreatedAt) < s.now().Add(-time.Hour).Unix()) {
				delete(s.deferredCI, id)
				continue
			}
		}
		if err == nil {
			err = s.track(ctx, ev, coord)
		}
		if err != nil {
			s.log.Warn("keeper deferred CI lookup unavailable")
			return
		}
	}
}

func (s *Service) Run(ctx context.Context, policyChanges func() <-chan struct{}) {
	var feed sync.WaitGroup
	feed.Go(func() { s.admission.RunConsumer(ctx, Consumer, s.log, s.Handle) })
	defer feed.Wait()
	nextList := time.Time{}
	var ciTicks <-chan time.Time
	if s.ci != nil {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		ciTicks = ticker.C
	}
	changes := policyChanges()
	for ctx.Err() == nil {
		if !s.now().Before(nextList) {
			if err := s.reconcile(ctx); err != nil && ctx.Err() == nil {
				s.log.Warn("keeper reconciliation failed", "error", err)
				nextList = s.now().Add(time.Minute)
			} else {
				nextList = s.now().Add(time.Hour)
			}
		}
		worked, err := s.step(ctx)
		if worked && err == nil {
			continue
		}
		due := nextList
		if err == nil {
			var job time.Time
			job, err = s.db.BlossomDeadline(ctx)
			if !job.IsZero() && job.Before(due) {
				due = job
			}
		}
		if err != nil && ctx.Err() == nil {
			s.log.Warn("keeper work index unavailable", "error", err)
			due = s.now().Add(time.Second)
		}
		timer := time.NewTimer(due.Sub(s.now()))
		select {
		case <-ctx.Done():
		case <-s.wake:
		case <-ciTicks:
			s.retryCI(ctx)
		case <-changes:
			changes = policyChanges()
			nextList = time.Time{}
		case <-timer.C:
		}
		timer.Stop()
	}
}
