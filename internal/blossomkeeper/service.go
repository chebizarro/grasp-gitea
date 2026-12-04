package blossomkeeper

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"fiatjaf.com/nostr"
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
	quotas    store.BlossomQuotas
	log       *slog.Logger
	// Serialize index decisions with feed ingestion. DELETE is fenced with
	// new refs for its duration; no admission lock or SQL transaction spans it.
	// Run has exactly one worker for remote side effects.
	mu         sync.Mutex
	wake       chan struct{}
	now        func() time.Time
	maxBytes   int64
	deferredCI map[string]nostrauthz.RepositoryCoordinate
}

func New(db *store.SQLiteStore, admission Admission, ci *store.ParityCILedger, client *Client, quotas store.BlossomQuotas, logger *slog.Logger) *Service {
	return &Service{db: db, admission: admission, ci: ci, client: client, quotas: quotas, log: logger, wake: make(chan struct{}, 1), now: time.Now, maxBytes: maxBlobBytes, deferredCI: make(map[string]nostrauthz.RepositoryCoordinate)}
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
		return s.db.BlossomDrop(ctx, item.EventID, coord)
	}
	ev := item.Event
	if ev.ID == (nostr.ID{}) {
		// Restore transitions carry an ID but no parsed event.
		var err error
		ev, err = s.load(ctx, item.EventID)
		if err != nil {
			return err
		}
		item.Contributor, err = s.db.IsContributorAdmission(ctx, item.EventID)
		if err != nil {
			return err
		}
	}
	if ev.Kind == 9842 && s.ci != nil {
		// Final workflow evidence can become visible after an early job result.
		for _, tag := range ev.Tags {
			if len(tag) < 5 || tag[0] != "q" || normalizeDigest(tag[1]) != tag[1] {
				continue
			}
			job, err := s.load(ctx, tag[1])
			if err != nil {
				return err
			}
			if job.Kind == 9841 {
				if err := s.track(ctx, job, item.Coordinate, true); err != nil {
					return err
				}
			}
		}
	}
	return s.track(ctx, ev, item.Coordinate, item.Contributor)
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
	return !parked && err == nil, err
}

func (s *Service) track(ctx context.Context, ev nostr.Event, coord nostrauthz.RepositoryCoordinate, requireHosted bool) error {
	refs := references(ev)
	if len(refs) == 0 {
		return nil
	}
	raw := coord.String()
	live, err := s.live(ctx, ev, raw)
	if err != nil || !live {
		return err
	}
	if requireHosted || ciKind(ev.Kind) {
		if _, err := s.db.GetProvisionedMappingByRepoAddr(ctx, coord.OwnerPubkey, coord.RepoID); errors.Is(err, sql.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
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
	if auth, err := nostrauthz.NewResolver(announcements).Resolve(raw); err == nil && auth.IsAuthorized(ev.PubKey.Hex()) {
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
		if err := s.db.BlossomTrack(ctx, digest, reason, s.quotas, row.Received, s.now()); errors.Is(err, store.ErrBlossomQuota) {
			s.log.Warn("keeper quota refused shared reference", "event", reason.EventID, "pool", pool)
		} else if err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) validatedCI(ctx context.Context, ev nostr.Event, coordinate string) (bool, error) {
	ok, err := s.ci.BlossomValidatedCI(ctx, ev.ID.Hex(), ev.PubKey.Hex(), coordinate, ev.Kind == 39846)
	if ok || err != nil || ev.Kind != 9841 {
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
			if err = s.db.BlossomDrop(ctx, r.EventID, r.Coordinate); err != nil {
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
		delay := 5 * time.Second << min(b.Attempts, 9)
		return true, s.db.BlossomRetry(ctx, b.Digest, s.now().Add(delay))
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
		// A new reason must not become durable between the last-ref
		// decision and deleting the keeper's claim.
		defer s.mu.Unlock()
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := s.client.release(ctx, b.Digest); err != nil {
			return err
		}
		return s.db.BlossomReleased(ctx, b.Digest)
	}
	s.mu.Unlock()
	present, err := s.client.head(ctx, b.Digest)
	if err != nil {
		return err
	}
	if present {
		sources = append([]string{s.client.base + "/" + b.Digest}, sources...)
	}
	var body *verifiedBody
	err = errors.New("no available blob source")
	for _, source := range sources {
		body, err = s.client.fetch(ctx, source, b.Digest, s.maxBytes)
		if err == nil {
			break
		}
	}
	if err != nil {
		return err
	}
	defer body.close()
	s.mu.Lock()
	n, _, err := s.sources(ctx, b.Digest)
	if err == nil && n != 0 {
		err = s.db.BlossomReserve(ctx, b.Digest, body.size, s.quotas)
	}
	s.mu.Unlock()
	if err != nil || n == 0 {
		return err
	}
	if err := s.client.upload(ctx, b.Digest, body); err != nil {
		return err
	}
	return s.db.BlossomRetained(ctx, b.Digest)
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
			contributor, err := s.db.IsContributorAdmission(ctx, id)
			if err != nil {
				return err
			}
			s.mu.Lock()
			err = s.track(ctx, ev, coord, contributor)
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
		delete(listed, b.Digest)
	}
	for digest := range listed {
		if err := s.db.BlossomUnknown(ctx, digest, s.now()); err != nil {
			return err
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
			err = s.track(ctx, ev, coord, true)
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
