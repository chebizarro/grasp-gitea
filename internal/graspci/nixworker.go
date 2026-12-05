package graspci

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/nixprovider"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/store"
)

const nixLease = time.Minute

type NixAuthorization struct {
	Allowed, CacheWrite, Secrets bool
	Request                      *store.ParityCIControl
}

type NixWorker struct {
	Ledger     *store.ParityCILedger
	Catalog    *nixprovider.Catalog
	Dialer     nixprovider.Dialer
	Publisher  NixWorkflowPublisher
	Prefix     string
	Authorize  func(context.Context, NixPlanBinding) (NixAuthorization, error)
	Secrets    func(context.Context, NixPlanBinding, *RunSecretKeys, []string) (map[string][]byte, error)
	Report     func(error)
	mu         sync.Mutex
	changed    chan struct{}
	renewEvery time.Duration
}

func (w *NixWorker) changedChannel() <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.changed == nil {
		w.changed = make(chan struct{})
	}
	return w.changed
}
func (w *NixWorker) Wake() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.changed != nil {
		close(w.changed)
	}
	w.changed = make(chan struct{})
}

type nixParked struct {
	until          time.Time
	wake, provider <-chan struct{}
}

func (*nixParked) Error() string { return "Nix run is parked pending a scheduler event" }
func parkedReady(p *nixParked) bool {
	if !p.until.IsZero() && !time.Now().Before(p.until) {
		return true
	}
	select {
	case <-p.wake:
		return true
	case <-p.provider:
		return true
	default:
		return false
	}
}

// Run owns bounded workflow drivers. The recovery sweep only discovers expired
// DB leases; it neither queries relays nor wakes catalog-capacity waiters.
func (w *NixWorker) Run(ctx context.Context) error {
	if w.Ledger == nil || w.Catalog == nil || w.Dialer == nil || w.Authorize == nil || w.Publisher.Sign == nil {
		return errors.New("incomplete Nix worker configuration")
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	if err := w.Ledger.WakeNixParked(ctx); err != nil {
		return err
	}
	watchFailure := make(chan error, 1)
	wg.Go(func() {
		if err := w.Ledger.WatchNixCommits(ctx, func() { w.Catalog.Wake(); w.Wake() }); err != nil && ctx.Err() == nil {
			watchFailure <- err
		}
	})
	sweep := time.NewTicker(15 * time.Second)
	defer sweep.Stop()
	type outcome struct {
		id  string
		err error
	}
	done := make(chan outcome, 32)
	active := map[string]bool{}
	parked := map[string]*nixParked{}
	late := map[string]context.CancelFunc{}
	for {
		wake, provider := w.changedChannel(), w.Catalog.Changed()
		var exclude []string
		var until time.Time
		for id, p := range parked {
			if parkedReady(p) {
				delete(parked, id)
				continue
			}
			exclude = append(exclude, id)
			if !p.until.IsZero() && (until.IsZero() || p.until.Before(until)) {
				until = p.until
			}
		}
		if len(active) < 32 {
			ids, err := w.Ledger.NixRunnable(ctx, 32-len(active), exclude...)
			if err != nil {
				return err
			}
			for _, id := range ids {
				if active[id] {
					continue
				}
				active[id] = true
				wg.Go(func() {
					err := w.driveRun(ctx, id)
					select {
					case done <- outcome{id, err}:
					case <-ctx.Done():
					}
				})
			}
		}
		if err := w.updateLate(ctx, &wg, late); err != nil {
			return err
		}
		var timer *time.Timer
		var deadline <-chan time.Time
		if !until.IsZero() {
			timer = time.NewTimer(time.Until(until))
			deadline = timer.C
		}
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return context.Cause(ctx)
		case <-provider:
			if err := w.Ledger.WakeNixParked(ctx); err != nil {
				return err
			}
		case <-deadline:
		case err := <-watchFailure:
			if timer != nil {
				timer.Stop()
			}
			return err
		case <-sweep.C:
		case <-wake:
			if err := w.Ledger.WakeNixParked(ctx); err != nil {
				return err
			}
		case result := <-done:
			delete(active, result.id)
			var wait *nixParked
			if errors.As(result.err, &wait) {
				if parkedReady(wait) {
					if err := w.Ledger.WakeNixParked(ctx); err != nil {
						return err
					}
				} else {
					parked[result.id] = wait
				}
			} else if result.err != nil && ctx.Err() == nil && w.Report != nil {
				w.Report(result.err)
			}
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// updateLate groups exact allocation references by relay and signed provider.
// Changing a set opens replacement streams; unchanged scopes stay live.
func (w *NixWorker) updateLate(ctx context.Context, wg *sync.WaitGroup, live map[string]context.CancelFunc) error {
	owners, err := w.Ledger.NixLateOwners(ctx, 4097)
	if err != nil {
		return err
	}
	if len(owners) > 4096 {
		return errors.New("Nix late-evidence quota exceeded")
	}
	type route struct{ relay, provider string }
	routes := map[route][]string{}
	byID := map[string]store.CINixLateOwner{}
	for _, owner := range owners {
		byID[owner.AllocationID] = owner
		for _, endpoint := range owner.Relays {
			key := route{endpoint, owner.Provider}
			routes[key] = append(routes[key], owner.AllocationID)
		}
	}
	wanted := map[string]bool{}
	for key, ids := range routes {
		author, err := nostr.PubKeyFromHex(key.provider)
		if err != nil {
			return err
		}
		slices.Sort(ids)
		for chunk := range slices.Chunk(ids, 64) {
			fingerprint := key.relay + "\x00" + key.provider + ":" + strings.Join(chunk, ",")
			wanted[fingerprint] = true
			if _, existing := live[fingerprint]; existing {
				continue
			}
			life, stop := context.WithCancel(ctx)
			live[fingerprint] = stop
			d := nixprovider.Delivery{Dialer: w.Dialer, ObserverError: w.Report}
			wg.Go(func() {
				err := d.WatchLateResults(life, key.relay, author, chunk, func(ctx context.Context, event nostr.Event) error {
					_, allocations := wire.JobRoutes(event)
					if len(allocations) != 1 {
						return nil
					}
					owner, ok := byID[allocations[0].Hex()]
					if !ok {
						return nil
					}
					if err := w.acceptLate(ctx, owner, event, key.relay); err != nil && w.Report != nil {
						w.Report(err)
					}
					return nil
				})
				if err != nil && life.Err() == nil && w.Report != nil {
					w.Report(err)
				}
			})
		}
	}
	for key, stop := range live {
		if !wanted[key] {
			stop()
			delete(live, key)
		}
	}
	return nil
}

func (w *NixWorker) acceptLate(ctx context.Context, owner store.CINixLateOwner, event nostr.Event, destination string) error {
	rows, err := w.Ledger.NixAllocations(ctx, owner.RunID)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row.ID != owner.AllocationID || row.AcceptedResult != "" {
			continue
		}
		a, err := signedNixAllocation(row)
		if err != nil {
			return err
		}
		v := nixprovider.NewValidator()
		var prior *nixprovider.Observation
		old, endpoint, err := w.Ledger.LatestNixProgress(ctx, row.RunID, row.ID)
		if err != nil {
			return err
		}
		if len(old) > 0 {
			var event nostr.Event
			if err := json.Unmarshal(old, &event); err != nil {
				return err
			}
			p, err := v.Validate(ctx, a, event, endpoint, event.CreatedAt, nil)
			if err != nil {
				return err
			}
			prior = &p
		}
		obs, err := v.Validate(ctx, a, event, destination, nostr.Now(), prior)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(event)
		if err != nil {
			return err
		}
		ok, err := w.Ledger.AcceptLateNixResult(ctx, row.RunID, store.CINixEvidence{Allocation: row.ID, ID: event.ID.Hex(), Signer: event.PubKey.Hex(), Relay: destination, Raw: raw, Terminal: true, Conclusion: obs.Binding.Conclusion})
		if ok {
			w.Catalog.Wake()
			w.Wake()
		}
		return err
	}
	return nil
}

func (w *NixWorker) driveRun(ctx context.Context, id string) error {
	run, found, err := w.Ledger.Run(ctx, id)
	if err != nil || !found {
		return err
	}
	var lease store.ParityCILease
	var ok bool
	initialOwner := run.State == "queued"
	if initialOwner {
		lease, ok, err = w.Ledger.Claim(ctx, id, run.Revision, nixLease)
	} else {
		lease, ok, err = w.Ledger.Recover(ctx, id, run.Revision, nixLease)
	}
	if err != nil || !ok {
		return err
	}
	var b NixPlanBinding
	var plan NixPlanDocument
	decoder := json.NewDecoder(strings.NewReader(run.Plan))
	decoder.UseNumber()
	if json.Unmarshal([]byte(run.Binding), &b) != nil || decoder.Decode(&plan) != nil || b.Version != 1 || plan.Version != 1 || len(plan.Jobs) == 0 {
		return errors.New("invalid durable Nix plan")
	}
	attemptCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
		if ctx.Err() != nil {
			release, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			if err := w.Ledger.ReleaseNixLease(release, lease); err != nil && w.Report != nil {
				w.Report(err)
			}
		}
	}()
	type attemptExit struct {
		id  string
		err error
	}
	keys := &RunSecretKeys{}
	var required []string
	for _, job := range plan.Jobs {
		if job == nil {
			return errors.New("invalid durable Nix job plan")
		}
		required = append(required, job.Secrets...)
	}
	slices.Sort(required)
	required = slices.Compact(required)
	preflightDone, preflightFailed := len(required) == 0, false
	defer keys.Close() // Clear before waiting for observation goroutines on exit.
	finish := make(chan attemptExit, 256)
	observing := map[string]bool{}
	interval := w.renewEvery
	if interval <= 0 {
		interval = nixLease / 3
	}
	renew := time.NewTicker(interval)
	defer renew.Stop()
	validator := nixprovider.NewValidator()
	last := store.NixProgressTimestamp(run.Binding)
	publishedActive := false
	noCapacity := map[string]bool{}
	for {
		wake, providerWake := w.changedChannel(), w.Catalog.Changed()
		current, state, binding, ok, err := w.Ledger.RefreshLease(ctx, lease)
		if err != nil {
			return err
		}
		if !ok {
			return ErrNixObservationLease
		}
		lease = current
		if state == "cancelling" {
			keys.Close()
		}
		var handoff struct {
			Request       *store.ParityCIControl `json:"nix_request"`
			SecretFailure bool                   `json:"nix_secret_startup_failure"`
		}
		if err := json.Unmarshal([]byte(binding), &handoff); err != nil {
			return err
		}
		request := handoff.Request
		if handoff.SecretFailure {
			preflightDone, preflightFailed = true, true
			keys.Close()
		}
		if state == "interrupted" {
			if ok, err := w.Ledger.ResumeNixRun(ctx, lease); err != nil || !ok {
				return err
			}
			state = "active"
		}
		jobs, err := w.Ledger.NixJobs(ctx, id)
		if err != nil {
			return err
		}
		rows, err := w.Ledger.NixAllocations(ctx, id)
		if err != nil {
			return err
		}
		byJob := map[string][]store.CINixAllocation{}
		var deadline time.Time
		book := func(t time.Time) {
			if !t.IsZero() && (deadline.IsZero() || t.Before(deadline)) {
				deadline = t
			}
		}
		for _, row := range rows {
			byJob[row.JobID] = append(byJob[row.JobID], row)
		}
		for _, row := range rows {
			if row.AcceptedResult != "" {
				continue
			}
			driver := NixAttemptDriver{Ledger: w.Ledger, Dialer: w.Dialer, Validator: validator, Wake: func() { w.Catalog.Wake(); w.Wake() }, ReceiptWake: w.Wake, InvalidEvidence: w.Report,
				Authorize: func(ctx context.Context, row store.CINixAllocation) (bool, error) {
					return w.authorizeAllocation(ctx, b, plan.Jobs[row.JobID], row)
				},
				Retry: func(ctx context.Context, row store.CINixAllocation, o nixprovider.Observation) (bool, error) {
					var until time.Time
					for _, job := range jobs {
						if job.ID == row.JobID {
							until = job.WaitUntil
							break
						}
					}
					attempts := 0
					for _, prior := range byJob[row.JobID] {
						if prior.ID == row.ID {
							break
						}
						if prior.AcceptedResult == "" {
							attempts++
							continue
						}
						proof, e := w.Ledger.NixProof(ctx, prior.AcceptedResult)
						if e != nil {
							return false, e
						}
						var event nostr.Event
						if json.Unmarshal(proof.Raw, &event) != nil {
							return false, errors.New("invalid retained Nix retry proof")
						}
						if tagValue(event, "conclusion") != "startup_failure" || tagValue(event, "started_at") != "" {
							attempts++
						}
					}
					if !o.NotStarted {
						attempts++
					}
					return NixMayRetry(plan.Jobs[row.JobID], &o, attempts, until, time.Now(), false), nil
				}}
			if state == "cancelling" || row.Cancellation == "requested" {
				queued, err := driver.Cancel(ctx, lease, row, w.Publisher.Sign)
				if err != nil {
					return err
				}
				if queued {
					w.Wake()
				}
			}
			if !observing[row.ID] && len(observing) < 256 {
				observing[row.ID] = true
				launchLease := lease
				wg.Go(func() {
					e := driver.Drive(attemptCtx, launchLease, row)
					select {
					case finish <- attemptExit{row.ID, e}:
					case <-attemptCtx.Done():
					}
				})
			}
		}
		ready, err := w.Ledger.NixReadyJobs(ctx, id, 256)
		if err != nil {
			return err
		}
		permiss, err := w.Authorize(ctx, b)
		if err != nil {
			return err
		}
		if initialOwner && !preflightDone && permiss.Allowed && state == "active" {
			ok, err := w.checkSecretLease(ctx, lease, keys)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			preflightFailed = b.PRBound || !permiss.Secrets || w.Secrets == nil
			if !preflightFailed {
				values, err := w.Secrets(ctx, b, keys, required)
				for _, v := range values {
					clear(v)
				}
				preflightFailed = err != nil
			}
			ok, err = w.checkSecretLease(ctx, lease, keys)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			preflightDone = true
			if preflightFailed {
				keys.Close()
				if err := w.Ledger.MarkNixSecretStartupFailure(ctx, lease); err != nil {
					return err
				}
			}
		}
		// A recovered owner without any effect cannot prove the original
		// owner completed preflight. Do not start an independent job then.
		if !initialOwner && !preflightDone && len(rows) == 0 && state == "active" {
			preflightDone, preflightFailed = true, true
			if err := w.Ledger.MarkNixSecretStartupFailure(ctx, lease); err != nil {
				return err
			}
		}
		activeJobs, changed, conclusion := 0, false, "success"
		var quotes nostr.Tags
		pendingSecrets := false
	jobsLoop:
		for _, j := range jobs {
			if j.ResultID != "" {
				proof, err := w.Ledger.NixProof(ctx, j.ResultID)
				if err != nil {
					return err
				}
				var ev nostr.Event
				if json.Unmarshal(proof.Raw, &ev) != nil {
					return errors.New("invalid retained Nix job evidence")
				}
				outcome := tagValue(ev, "conclusion")
				quotes = append(quotes, nostr.Tag{"q", ev.ID.Hex(), proof.Relay, ev.PubKey.Hex(), j.ID, outcome})
				if outcome != "success" && outcome != "neutral" && tagValue(ev, "skip-reason") != "condition" && !(outcome == "failure" && plan.Jobs[j.ID].ContinueOnError) {
					conclusion = combineNixConclusions(conclusion, outcome)
				}
				continue
			}
			if j.State == "uncertain" {
				conclusion = combineNixConclusions(conclusion, "timed_out")
				continue
			}
			activeJobs++
			job := plan.Jobs[j.ID]
			if job == nil {
				return fmt.Errorf("missing durable Nix job %q", j.ID)
			}
			switch j.State {
			case "allocated", "running":
				history := byJob[j.ID]
				if len(history) == 0 {
					return errors.New("allocated job has no signed allocation")
				}
				row := history[len(history)-1]
				quotes = append(quotes, nostr.Tag{"q", "39846:" + row.Provider + ":" + row.ID, row.ResultRelays[0], row.Provider, j.ID})
				until := row.CompletionDeadline
				if state == "cancelling" {
					until = row.CleanupDeadline
				}
				if !time.Now().Before(until) {
					executionAttempts := 0
					for _, attempt := range history {
						if attempt.AcceptedResult == "" {
							executionAttempts++
							continue
						}
						proof, err := w.Ledger.NixProof(ctx, attempt.AcceptedResult)
						if err != nil {
							return err
						}
						var event nostr.Event
						if json.Unmarshal(proof.Raw, &event) != nil {
							return errors.New("invalid previous attempt evidence")
						}
						if tagValue(event, "conclusion") != "startup_failure" || tagValue(event, "started_at") != "" {
							executionAttempts++
						}
					}
					retry := NixMayRetry(job, nil, executionAttempts, j.WaitUntil, time.Now(), state == "cancelling")
					ok, err := w.Ledger.MarkNixTimeout(ctx, lease, j.ID, row.ID, retry)
					if err != nil {
						return err
					}
					changed = changed || ok
					if retry {
						delete(noCapacity, j.ID)
					}
				} else {
					book(until)
				}
			case "pending":
				if state == "cancelling" {
					if err := w.diagnostic(ctx, lease, b, j.ID, "cancelled", "cancelled", false); err != nil {
						return err
					}
					changed = true
					continue
				}
				if preflightFailed || len(job.Secrets) > 0 {
					if preflightFailed || !initialOwner {
						// No key survives a lease boundary. Observe existing allocations,
						// but never open a second bunker session for a pending grant.
						if err := w.diagnostic(ctx, lease, b, j.ID, "failed", "startup_failure", false); err != nil {
							return err
						}
						changed = true
						continue
					}
					pendingSecrets = true
				}
				if !permiss.Allowed || !containsNixJob(ready, j.ID) {
					continue
				}
				gates, err := w.gates(ctx, validator, id, j.ID)
				if err != nil {
					return err
				}
				decision := EvaluateNixGates(job, gates)
				if !decision.Ready {
					if !decision.Waiting {
						if err := w.diagnostic(ctx, lease, b, j.ID, "skipped", "skipped", decision.ConditionSkipped); err != nil {
							return err
						}
						changed = true
					}
					continue
				}
				if j.WaitUntil.IsZero() {
					j.WaitUntil, err = w.Ledger.NixWait(ctx, lease, j.ID, time.Now().Add(30*time.Minute))
					if err != nil {
						return err
					}
				}
				if !time.Now().Before(j.WaitUntil) {
					if err := w.diagnostic(ctx, lease, b, j.ID, "failed", "startup_failure", false); err != nil {
						return err
					}
					changed = true
					continue
				}
				book(j.WaitUntil)
				if noCapacity[j.ID] {
					continue
				}
				reserved, err := w.reserve(ctx, lease, b, j, job, decision.Inputs, keys, byJob[j.ID])
				if errors.Is(err, ErrSecretStartupFailure) {
					preflightFailed = true
					keys.Close()
					if err := w.Ledger.MarkNixSecretStartupFailure(ctx, lease); err != nil {
						return err
					}
					changed = true
					break jobsLoop
				}
				if err != nil {
					return err
				}
				noCapacity[j.ID] = !reserved
				changed = changed || reserved
			}
		}
		if changed {
			continue
		}
		// Parking gives up the fence and would also give up the ability to
		// allocate pending secret jobs, even if no unwrap has happened yet.
		if activeJobs > 0 && len(observing) == 0 && state == "active" && !pendingSecrets {
			ok, err := w.Ledger.ParkNixRun(ctx, lease, deadline)
			if err != nil {
				return err
			}
			if !ok {
				return ErrNixObservationLease
			}
			return &nixParked{until: deadline, wake: wake, provider: providerWake}
		}
		now := w.Publisher.now()
		if activeJobs == 0 {
			keys.Close()
			if state == "cancelling" {
				conclusion = "cancelled"
			} else if preflightFailed {
				conclusion = "startup_failure"
			}
			result, err := w.Publisher.Terminal(b, id, conclusion, request, quotes, last)
			if err == nil {
				intent, err := statusIntent(run, w.Prefix, conclusion)
				if err != nil {
					return err
				}
				completed, err := w.Ledger.ConcludeWithStatus(ctx, lease, conclusion, result.Signed, intent)
				if err != nil {
					return err
				}
				if completed {
					w.Wake()
					return nil
				}
				continue
			}
			if now > last {
				return err
			}
			book((last + 1).Time())
		} else if (len(rows) > 0 || state == "cancelling") && (!publishedActive || now-last >= 900) {
			out, err := w.Publisher.Progress(b, id, "in_progress", "", request, quotes, last)
			if err != nil {
				return err
			}
			if err = w.Ledger.NixProgress(ctx, lease, out); err != nil {
				return err
			}
			if len(out) > 0 {
				last = now
				publishedActive = true
			} else {
				book((last + 1).Time())
			}
		}
		if publishedActive && last != 0 && activeJobs > 0 {
			book((last + 900).Time())
		}
		var timer *time.Timer
		var tick <-chan time.Time
		if !deadline.IsZero() {
			timer = time.NewTimer(time.Until(deadline))
			tick = timer.C
		}
		for {
			select {
			case <-renew.C:
				latest, changed, err := w.renewLease(ctx, lease)
				if err != nil {
					if timer != nil {
						timer.Stop()
					}
					return err
				}
				lease = latest
				if !changed {
					continue
				}
			case <-wake:
			case <-providerWake:
				clear(noCapacity)
			case <-tick:
			case outcome := <-finish:
				delete(observing, outcome.id)
				if outcome.err != nil && !errors.Is(outcome.err, ErrNixObservationLease) {
					if timer != nil {
						timer.Stop()
					}
					return outcome.err
				}
			case <-ctx.Done():
				if timer != nil {
					timer.Stop()
				}
				return context.Cause(ctx)
			}
			break
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (w *NixWorker) renewLease(ctx context.Context, lease store.ParityCILease) (store.ParityCILease, bool, error) {
	latest, _, _, ok, err := w.Ledger.RefreshLease(ctx, lease)
	if err == nil && ok {
		ok, err = w.Ledger.Renew(ctx, latest, nixLease)
	}
	if err != nil {
		return latest, false, err
	}
	if !ok {
		return latest, false, ErrNixObservationLease
	}
	return latest, latest.Revision != lease.Revision, nil
}

func containsNixJob(jobs []string, id string) bool {
	for _, job := range jobs {
		if job == id {
			return true
		}
	}
	return false
}
func tagValue(event nostr.Event, name string) string {
	for _, tag := range event.Tags {
		if len(tag) >= 2 && tag[0] == name {
			return tag[1]
		}
	}
	return ""
}

func combineNixConclusions(a, b string) string {
	weight := map[string]int{"success": 0, "neutral": 0, "skipped": 1, "startup_failure": 2, "failure": 3, "timed_out": 4, "cancelled": 5}
	if weight[b] > weight[a] {
		return b
	}
	return a
}

func (w *NixWorker) diagnostic(ctx context.Context, l store.ParityCILease, b NixPlanBinding, id, state, outcome string, condition bool) error {
	out, err := w.Publisher.Diagnostic(b, l.RunID, id, outcome, condition)
	if err != nil {
		return err
	}
	ok, err := w.Ledger.FinishNixJob(ctx, l, id, state, out)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNixObservationLease
	}
	w.Wake()
	return nil
}

func (w *NixWorker) gates(ctx context.Context, v nixprovider.Validator, run, job string) (map[string]NixPrerequisite, error) {
	edges, err := w.Ledger.NixGates(ctx, run, job)
	if err != nil {
		return nil, err
	}
	result := map[string]NixPrerequisite{}
	for _, edge := range edges {
		if strings.HasPrefix(edge.Name, "workflow:") {
			result[edge.Name] = NixPrerequisite{Outcome: edge.WorkflowConclusion}
			continue
		}
		if edge.Evidence == "" {
			continue
		}
		if strings.HasPrefix(edge.Evidence, "uncertain:") {
			result[edge.Name] = NixPrerequisite{Outcome: "timed_out"}
			continue
		}
		proof, err := w.Ledger.NixProof(ctx, edge.Evidence)
		if err != nil {
			return nil, err
		}
		var ev, allocation nostr.Event
		if err := json.Unmarshal(proof.Raw, &ev); err != nil {
			return nil, err
		}
		gate := NixPrerequisite{EventKind: ev.Kind, ObservedRelay: proof.Relay, Provider: ev.PubKey.Hex(), Outcome: tagValue(ev, "conclusion"), ConditionSkip: tagValue(ev, "skip-reason") == "condition"}
		if len(proof.Allocation) > 0 {
			if err := json.Unmarshal(proof.Allocation, &allocation); err != nil {
				return nil, err
			}
			a := nixprovider.SignedAllocation{ID: allocation.ID, Raw: proof.Allocation, Advertisement: proof.Advertisement}
			obs, err := v.Validate(ctx, a, ev, proof.Relay, ev.CreatedAt, nil)
			if err != nil {
				return nil, err
			}
			gate.Observation = &obs
			if edge.Step != "" {
				step := obs.Steps[edge.Step]
				gate.StepReady = step.Ready
				if step.Outcome != "" {
					gate.Outcome = step.Outcome
				}
			}
		}
		result[edge.Name] = gate
	}
	return result, nil
}

func authorizedNixEnvelope(a NixAuthorization, raw []byte) bool {
	var ev nostr.Event
	if !a.Allowed || json.Unmarshal(raw, &ev) != nil || ev.Kind != wire.Allocation {
		return false
	}
	return (ev.Content == "" && tagValue(ev, "secret") == "" || a.Secrets) && (tagValue(ev, "cache-write") != "shared" || a.CacheWrite)
}

func (w *NixWorker) authorizeAllocation(ctx context.Context, b NixPlanBinding, job *workflow.Job, row store.CINixAllocation) (bool, error) {
	auth, err := w.Authorize(ctx, b)
	if err != nil || job == nil || !authorizedNixEnvelope(auth, row.Raw) {
		return false, err
	}
	id, err := nostr.IDFromHex(row.AdvertisementID)
	if err != nil {
		return false, err
	}
	now := nostr.Now()
	if len(job.Secrets) == 0 {
		return w.Catalog.Current(id, now), nil
	}
	// A recovered owner may have a stricter secret-provider list. Check
	// that list before resending even an immutable allocation.
	eligible := w.Catalog.Candidates(now, nixprovider.Selection{System: job.System, Environment: job.Environment, Requirements: job.Requirements, Secrets: true}, nil)
	return slices.ContainsFunc(eligible, func(c nixprovider.Candidate) bool { return c.ID == id }), nil
}

func (w *NixWorker) checkSecretLease(ctx context.Context, lease store.ParityCILease, keys *RunSecretKeys) (bool, error) {
	current, state, _, ok, err := w.Ledger.RefreshLease(ctx, lease)
	if err != nil || !ok || state != "active" || current != lease {
		keys.Close()
		if err == nil && !ok {
			err = ErrNixObservationLease
		}
		return false, err
	}
	return true, nil
}

func (w *NixWorker) reserve(ctx context.Context, l store.ParityCILease, b NixPlanBinding, row store.CINixJob, job *workflow.Job, inputs nostr.Tags, keys *RunSecretKeys, history []store.CINixAllocation) (bool, error) {
	excluded := map[nostr.ID]bool{}
	for _, a := range history {
		if id, err := nostr.IDFromHex(a.AdvertisementID); err == nil {
			excluded[id] = true
		}
	}
	now := nostr.Now()
	if job.Concurrency != nil && job.Concurrency.CancelInProgress {
		allowed, err := w.Authorize(ctx, b)
		if err != nil || !allowed.Allowed {
			return false, err
		}
		changed, err := w.Ledger.RequestNixGroupCancellation(ctx, l, job.Concurrency.Group)
		if err != nil {
			return false, err
		}
		if changed {
			w.Wake()
		}
	}
	capacity, err := w.Ledger.NixCapacitySnapshot(ctx)
	if errors.Is(err, store.ErrCINixCapacityBusy) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	candidates := w.Catalog.Candidates(now, nixprovider.Selection{System: job.System, Environment: job.Environment, Requirements: job.Requirements, Secrets: len(job.Secrets) > 0, Excluded: excluded}, func(provider, offering string) uint64 { return capacity[[2]string{provider, offering}] })
	if len(candidates) == 0 {
		return false, nil
	}
	auth, err := w.Authorize(ctx, b)
	if err != nil || !auth.Allowed {
		return false, err
	}
	var values map[string][]byte
	if len(job.Secrets) > 0 {
		if b.PRBound || !auth.Secrets || w.Secrets == nil {
			return true, w.diagnostic(ctx, l, b, row.ID, "failed", "startup_failure", false)
		}
		if ok, err := w.checkSecretLease(ctx, l, keys); !ok {
			return err == nil, err
		}
		values, err = w.Secrets(ctx, b, keys, job.Secrets)
		defer func() {
			for _, value := range values {
				clear(value)
			}
		}()
		if ok, leaseErr := w.checkSecretLease(ctx, l, keys); !ok {
			return leaseErr == nil, leaseErr
		}
		if err != nil {
			return false, ErrSecretStartupFailure
		}
		// A bunker round trip may have outlasted the authorization decision.
		auth, err = w.Authorize(ctx, b)
		if err != nil {
			return false, err
		}
		if !auth.Allowed || !auth.Secrets {
			return true, w.diagnostic(ctx, l, b, row.ID, "failed", "startup_failure", false)
		}
	}
	for _, candidate := range candidates {
		a, err := nixprovider.BuildAllocation(now, candidate, nixprovider.AllocationRequest{Coordinator: w.Publisher.Key, Run: l.RunID, JobID: row.ID, Job: job, Common: b.Common, Inputs: inputs, Clones: b.Clones, ResultRelays: b.ResultRelays, LatestStart: nostr.Timestamp(row.WaitUntil.Unix()), Timeout: 3600, PRBound: b.PRBound, AllowSharedCache: auth.CacheWrite, Secrets: values}, w.Publisher.Sign)
		if err != nil {
			return false, err
		}
		timeout := time.Hour
		if job.Timeout > 0 && job.Timeout < 3600 {
			timeout = time.Duration(job.Timeout) * time.Second
		}
		completion := a.LatestStart.Time().Add(timeout + 5*time.Minute)
		group := ""
		if job.Concurrency != nil {
			group = job.Concurrency.Group
		}
		ok, err := w.Catalog.ReserveCurrent(candidate.ID, nostr.Now(), func() (bool, error) {
			if len(job.Secrets) != 0 {
				revision := keys.revisions[b.Trigger.Coordinate.String()]
				if revision == "" {
					return false, ErrSecretStartupFailure
				}
				return w.Ledger.ReserveNixSecretAllocation(ctx, l, a.Raw, a.Advertisement, completion, completion.Add(2*time.Minute), group, auth.Request, revision)
			}
			return w.Ledger.ReserveNixGroupAllocation(ctx, l, a.Raw, a.Advertisement, completion, completion.Add(2*time.Minute), group, auth.Request)
		})
		if errors.Is(err, store.ErrCINixGroupBusy) {
			if job.Concurrency != nil && job.Concurrency.CancelInProgress {
				changed, err := w.Ledger.RequestNixGroupCancellation(ctx, l, group)
				if err != nil {
					return false, err
				}
				if changed {
					w.Wake()
				}
			}
			return false, nil
		}
		if errors.Is(err, store.ErrCINixCapacityBusy) {
			continue
		}
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return ok, err
	}
	return false, nil
}
