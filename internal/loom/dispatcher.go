package loom

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"

	"github.com/sharegap/grasp-gitea/internal/cashu"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/relaydial"
	"github.com/sharegap/grasp-gitea/internal/store"
	"github.com/sharegap/grasp-gitea/internal/telemetry"

	"go.opentelemetry.io/otel/attribute"
)

const defaultDispatchRetry = 5 * time.Second

// A trigger that finds no free worker is tried again every workerWaitRetry
// and given up after workerWaitLimit.
const (
	workerWaitRetry = 15 * time.Second
	workerWaitLimit = 2 * time.Hour
)

// waitingStore is the part of the store that holds triggers waiting for a worker.
type waitingStore interface {
	SaveWaitingLoomDispatch(context.Context, store.WaitingLoomDispatch, time.Time) error
	SupersedeWaitingLoomDispatches(ctx context.Context, owner, repoName, workflowPath, branch, commitSHA string) error
	ListDueWaitingLoomDispatches(context.Context, time.Time, int) ([]store.WaitingLoomDispatch, error)
	DeferWaitingLoomDispatch(context.Context, string, time.Time) error
	DeleteWaitingLoomDispatch(context.Context, string) error
	WaitingLoomDispatchExists(context.Context, string) (bool, error)
}

var errNoLoomWorker = errors.New("no eligible Loom worker")

// DispatchRequest is an already-authorized workflow trigger from the shared
// Hive-CI detector. TriggeredBy is the Nostr signer authorized by Resolver.
type DispatchRequest struct {
	SourceEventID string
	OwnerPubkey   string
	Owner         string
	RepoName      string
	RepoID        string
	CloneURL      string
	CommitSHA     string
	WorkflowPath  string
	Branch        string
	Trigger       string
	TriggeredBy   string
	// Tree, WorkflowDigest and ReleaseMark let a release be traced from the
	// run event alone: the tree the commit holds, the SHA-256 of the workflow
	// file at that commit, and the branch-state event that started the run.
	Tree           string
	WorkflowDigest string
	ReleaseMark    string
}

// DispatchSigner signs as the bridge and performs NIP-44 as that same author.
// The worker derives the conversation key from the kind-5100 event author.
type DispatchSigner interface {
	PublicKey() string
	SignEvent(context.Context, *nostr.Event) error
	NIP44Encrypt(context.Context, nostr.PubKey, string) (string, error)
}

type DispatchStore interface {
	GetLoomJobByDispatchKey(context.Context, string) (store.LoomJob, error)
	ClaimLoomOutbound(context.Context, store.LoomJob, store.LoomStatusUpdate, time.Time, time.Duration, int) (store.LoomJob, bool, error)
	ListDueLoomDispatches(context.Context, time.Time, int) ([]store.LoomJob, error)
	MarkLoomDispatchPublished(context.Context, string, time.Time) error
	MarkLoomDispatchRetry(context.Context, string, time.Time, string) error
	ReserveLoomCashuSpend(context.Context, store.LoomCashuSpend, time.Time) (store.LoomCashuSpend, bool, error)
	CompleteLoomCashuSpend(context.Context, string, string, string, time.Time) (store.LoomCashuSpend, error)
	GetLoomCashuSpend(context.Context, string) (store.LoomCashuSpend, error)
	AttachLoomCashuSpend(context.Context, string, string, time.Time) error
	ListSupersededLoomJobs(context.Context, store.LoomJob, int) ([]store.LoomJob, error)
	ClaimLoomCancellation(context.Context, string, string, string, string, time.Time) (store.LoomJob, bool, error)
	ListDueLoomCancellations(context.Context, time.Time, int) ([]store.LoomJob, error)
	MarkLoomCancellationPublished(context.Context, string, time.Time) error
	MarkLoomCancellationRetry(context.Context, string, time.Time, string) error
}

type DispatcherConfig struct {
	SharedClaims       *store.CIClaims
	Enabled            bool
	MaxDuration        time.Duration
	CommandTemplate    string
	StaticPaymentToken string
	PaymentMode        string
	MintURL            string
	MaxPayment         uint64
	ContextPrefix      string
	RelayURLs          []string
	JobTTL             time.Duration
	MaxJobs            int
	CloneCredentials   CloneCredentialResolver
	// WaitForWorker keeps a trigger that finds no free worker and dispatches
	// it when one is free. Set it where nothing else would run the workflow
	// (remote-only dispatch); otherwise such a trigger is reported unhandled.
	WaitForWorker bool
}

type Dispatcher struct {
	waiting          waitingStore
	selectMu         sync.Mutex
	sharedClaims     *store.CIClaims
	enabled          bool
	maxDuration      time.Duration
	commandTemplate  string
	paymentToken     string
	paymentMode      string
	mintURL          string
	maxPayment       uint64
	wallet           cashu.Wallet
	contextPrefix    string
	relayURLs        []string
	ttl              time.Duration
	maxJobs          int
	cloneCredentials CloneCredentialResolver
	pool             *WorkerPool
	store            DispatchStore
	signer           DispatchSigner
	logger           *slog.Logger
	publish          func(context.Context, *nostr.Event) error
	wake             chan struct{}
}

func NewDispatcher(cfg DispatcherConfig, pool *WorkerPool, st DispatchStore, signer DispatchSigner, logger *slog.Logger, wallets ...cashu.Wallet) *Dispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.MaxDuration <= 0 {
		cfg.MaxDuration = 15 * time.Minute
	}
	if cfg.JobTTL <= 0 {
		cfg.JobTTL = store.DefaultLoomJobTTL
	}
	if cfg.MaxJobs <= 0 {
		cfg.MaxJobs = store.DefaultLoomJobCap
	}
	if strings.TrimSpace(cfg.ContextPrefix) == "" {
		cfg.ContextPrefix = DefaultContextPrefix
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.PaymentMode))
	if mode == "" {
		mode = "trusted"
	}
	var wallet cashu.Wallet
	if len(wallets) > 0 {
		wallet = wallets[0]
	}
	d := &Dispatcher{
		sharedClaims: cfg.SharedClaims,
		enabled:      cfg.Enabled && pool != nil && st != nil && signer != nil && len(cfg.RelayURLs) > 0,
		maxDuration:  cfg.MaxDuration, commandTemplate: strings.TrimSpace(cfg.CommandTemplate),
		paymentToken: strings.TrimSpace(cfg.StaticPaymentToken), contextPrefix: cfg.ContextPrefix,
		paymentMode: mode, mintURL: strings.TrimSpace(cfg.MintURL), maxPayment: cfg.MaxPayment, wallet: wallet,
		relayURLs: append([]string(nil), cfg.RelayURLs...), ttl: cfg.JobTTL, maxJobs: cfg.MaxJobs,
		cloneCredentials: cfg.CloneCredentials,
		pool:             pool, store: st, signer: signer, logger: logger, wake: make(chan struct{}, 1),
	}
	d.publish = d.publishToRelays
	if queue, ok := st.(waitingStore); ok && cfg.WaitForWorker {
		d.waiting = queue
	}
	if d.paymentMode == "cashu" && (d.wallet == nil || d.mintURL == "" || d.maxPayment == 0) {
		d.enabled = false
	}
	return d
}

func (d *Dispatcher) Enabled() bool { return d != nil && d.enabled }

// Dispatch persists a single immutable attempt before publishing. The bool says
// whether remote execution owns the workflow; once persisted it remains true
// even if relay delivery needs retry, preventing local double execution.
func (d *Dispatcher) Dispatch(ctx context.Context, req DispatchRequest) (handled bool, retErr error) {
	handled, retErr = d.dispatch(ctx, req)
	if !d.Enabled() || d.waiting == nil {
		return handled, retErr
	}
	if handled {
		// A new trigger replaces older commits still waiting on this branch.
		// Only a new trigger does: a retried waiting one may itself be the
		// older commit and must not discard what was pushed after it.
		if err := d.waiting.SupersedeWaitingLoomDispatches(ctx, req.Owner, req.RepoName, req.WorkflowPath, req.Branch, req.CommitSHA); err != nil {
			d.logger.Warn("Loom waiting-trigger cleanup failed", "error", err)
		}
		return handled, retErr
	}
	if retErr != nil {
		return handled, retErr
	}
	// No free worker. Keep the trigger: a dropped one is never asked for again.
	key, err := dispatchKey(req)
	if err != nil {
		return false, err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return false, err
	}
	if err := d.waiting.SaveWaitingLoomDispatch(ctx, store.WaitingLoomDispatch{
		DispatchKey: key, Request: string(raw), Owner: req.Owner, RepoName: req.RepoName,
		WorkflowPath: req.WorkflowPath, Branch: req.Branch, CommitSHA: req.CommitSHA,
	}, time.Now().UTC()); err != nil {
		return false, fmt.Errorf("keep Loom trigger waiting for a worker: %w", err)
	}
	d.logger.Info("Loom workflow waits for a free worker", "repo", req.RepoID, "branch", req.Branch,
		"commit", req.CommitSHA, "workflow", req.WorkflowPath)
	return true, nil
}

// dispatchWaiting tries the triggers that are waiting for a worker.
func (d *Dispatcher) dispatchWaiting(ctx context.Context) {
	if d.waiting == nil {
		return
	}
	now := time.Now().UTC()
	due, err := d.waiting.ListDueWaitingLoomDispatches(ctx, now, 25)
	if err != nil {
		d.logger.Warn("Loom waiting-trigger query failed", "error", err)
		return
	}
	for _, w := range due {
		if ctx.Err() != nil {
			return
		}
		var req DispatchRequest
		if err := json.Unmarshal([]byte(w.Request), &req); err != nil || now.Sub(w.CreatedAt) > workerWaitLimit {
			d.logger.Warn("Loom workflow gave up waiting for a worker", "repo", w.RepoName, "branch", w.Branch,
				"commit", w.CommitSHA, "workflow", w.WorkflowPath, "waited", now.Sub(w.CreatedAt).Round(time.Second).String(), "error", err)
			if err := d.waiting.DeleteWaitingLoomDispatch(ctx, w.DispatchKey); err != nil {
				d.logger.Warn("Loom waiting-trigger delete failed", "error", err)
			}
			continue
		}
		// A newer push may have replaced this trigger since the list was read.
		if still, err := d.waiting.WaitingLoomDispatchExists(ctx, w.DispatchKey); err != nil || !still {
			continue
		}
		handled, err := d.dispatch(ctx, req)
		if handled {
			if err != nil {
				d.logger.Warn("durable Loom dispatch awaits retry", "repo", req.RepoID, "workflow", req.WorkflowPath, "error", err)
			}
			if err := d.waiting.DeleteWaitingLoomDispatch(ctx, w.DispatchKey); err != nil {
				d.logger.Warn("Loom waiting-trigger delete failed", "error", err)
			}
			continue
		}
		if err != nil {
			d.logger.Warn("Loom waiting trigger failed; will retry", "repo", req.RepoID, "workflow", req.WorkflowPath, "error", err)
		}
		if err := d.waiting.DeferWaitingLoomDispatch(ctx, w.DispatchKey, now.Add(workerWaitRetry)); err != nil {
			d.logger.Warn("Loom waiting-trigger update failed", "error", err)
		}
	}
}

// dispatch makes one attempt. handled is false with a nil error when no
// worker is free.
func (d *Dispatcher) dispatch(ctx context.Context, req DispatchRequest) (handled bool, retErr error) {
	started := time.Now()
	ctx, span := telemetry.Start(ctx, "grasp.hiveci.trigger", attribute.String("repo.id", req.RepoID), attribute.String("git.commit", req.CommitSHA))
	defer func() { telemetry.RecordTrigger(ctx, started, retErr); telemetry.End(span, retErr) }()
	if !d.Enabled() {
		return false, nil
	}
	key, err := dispatchKey(req)
	if err != nil {
		return false, err
	}
	if existing, err := d.store.GetLoomJobByDispatchKey(ctx, key); err == nil {
		d.ensureSupersededCancellations(ctx, existing)
		if existing.DispatchState == "published" {
			return true, nil
		}
		return true, d.publishAttempt(ctx, existing)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}

	now := time.Now().UTC()
	claim := func() error {
		if d.sharedClaims == nil {
			return nil
		}
		coordinate := req.OwnerPubkey + ":" + req.RepoID
		won, err := d.sharedClaims.Claim(ctx, store.CIClaim{
			RunID: key, Key: store.LegacyCIKey(coordinate, req.SourceEventID, req.CommitSHA, req.WorkflowPath, req.Trigger),
			Coordinate: coordinate, TriggerID: req.SourceEventID, Commit: req.CommitSHA, Workflow: req.WorkflowPath,
			Backend: "legacy-loom", Document: `{"schema_version":1}`,
		})
		if err != nil {
			return err
		}
		if !won {
			return errLoomClaimOwned
		}
		return nil
	}
	// Choosing a worker and counting the job against it is one step: the feed
	// and the waiting-trigger loop must not both take a worker's last slot.
	d.selectMu.Lock()
	locked := true
	defer func() {
		if locked {
			d.selectMu.Unlock()
		}
	}()
	workerPub, paymentToken, err := d.preparePayment(ctx, key, now, claim)
	if errors.Is(err, errLoomClaimOwned) {
		return true, nil
	}
	if errors.Is(err, errNoLoomWorker) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	job, err := d.buildAttempt(ctx, req, key, workerPub, paymentToken, now)
	if err != nil {
		return false, err
	}
	update := store.LoomStatusUpdate{
		State: store.LoomStatusPending, Description: "hive-ci: remote workflow queued",
		Context: Context(d.contextPrefix, req.WorkflowPath), Source: store.LoomSourceLocal,
		ProtocolEventID: job.WorkflowRunID + ":pending", AvailableAt: now,
	}
	stored, _, err := d.store.ClaimLoomOutbound(ctx, job, update, now, d.ttl, d.maxJobs)
	if err != nil {
		return false, err
	}
	d.pool.NoteDispatch(workerPub)
	d.selectMu.Unlock()
	locked = false
	if d.paymentMode == "cashu" {
		if err := d.store.AttachLoomCashuSpend(ctx, key, stored.WorkflowRunID, now); err != nil {
			return true, err
		}
	}
	d.ensureSupersededCancellations(ctx, stored)
	select {
	case d.wake <- struct{}{}:
	default:
	}
	return true, d.publishAttempt(ctx, stored)
}

var errLoomClaimOwned = errors.New("legacy workflow already has an execution owner")

func (d *Dispatcher) preparePayment(ctx context.Context, key string, now time.Time, claim func() error) (string, string, error) {
	if d.paymentMode != "cashu" {
		worker, ok := d.pool.Select(now, d.maxDuration, d.paymentToken != "")
		if !ok {
			return "", "", errNoLoomWorker
		}
		if err := claim(); err != nil {
			return "", "", err
		}
		return worker.Event.PubKey.Hex(), d.paymentToken, nil
	}

	if spend, err := d.store.GetLoomCashuSpend(ctx, key); err == nil {
		if spend.State != "ready" || spend.Token == "" {
			return "", "", fmt.Errorf("Cashu spend %s is reserved without a durable token; refusing a second payment", key)
		}
		if err := claim(); err != nil {
			return "", "", err
		}
		return spend.WorkerPub, spend.Token, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}

	worker, ok := d.pool.SelectForMint(now, d.maxDuration, d.mintURL)
	if !ok {
		return "", "", errNoLoomWorker
	}
	price := worker.Prices[mustNormalizeMint(d.mintURL)]
	amount, err := cashu.PaymentAmount(price, d.maxDuration)
	if err != nil {
		return "", "", err
	}
	if amount > d.maxPayment {
		return "", "", fmt.Errorf("Cashu payment %d exceeds configured per-job maximum %d", amount, d.maxPayment)
	}
	if err := claim(); err != nil {
		return "", "", err
	}
	spend, claimed, err := d.store.ReserveLoomCashuSpend(ctx, store.LoomCashuSpend{
		DispatchKey: key, WorkerPub: worker.Event.PubKey.Hex(), WorkerAdID: worker.Event.ID.Hex(), MintURL: mustNormalizeMint(d.mintURL),
		Amount: amount, PricePerSecond: price, DurationSeconds: int64(d.maxDuration / time.Second),
	}, now)
	if err != nil {
		return "", "", err
	}
	if !claimed {
		if spend.State == "ready" && spend.Token != "" {
			return spend.WorkerPub, spend.Token, nil
		}
		return "", "", fmt.Errorf("Cashu spend %s is already reserved without a durable token; refusing a second payment", key)
	}
	payment, err := d.wallet.CreatePayment(ctx, cashu.PaymentRequest{
		Amount: amount, MintURL: spend.MintURL, WorkerPubkey: spend.WorkerPub,
	})
	if err != nil {
		return "", "", err
	}
	if payment.Amount != amount {
		return "", "", fmt.Errorf("Cashu wallet returned amount %d, want %d", payment.Amount, amount)
	}
	ready, err := d.store.CompleteLoomCashuSpend(ctx, key, payment.QuoteID, payment.Token, time.Now().UTC())
	if err != nil {
		return "", "", err
	}
	return ready.WorkerPub, ready.Token, nil
}

func mustNormalizeMint(raw string) string {
	value, _ := cashu.NormalizeMintURL(raw)
	return value
}

func (d *Dispatcher) buildAttempt(ctx context.Context, req DispatchRequest, key, workerPub, paymentToken string, now time.Time) (store.LoomJob, error) {
	bridgePub, err := nostr.PubKeyFromHex(strings.TrimSpace(d.signer.PublicKey()))
	if err != nil {
		return store.LoomJob{}, fmt.Errorf("invalid Loom operator pubkey: %w", err)
	}
	worker, err := nostr.PubKeyFromHex(workerPub)
	if err != nil {
		return store.LoomJob{}, fmt.Errorf("invalid selected worker pubkey: %w", err)
	}
	ephemeral := nostr.Generate()
	nsec := nip19.EncodeNsec(ephemeral)
	encrypted, err := d.signer.NIP44Encrypt(ctx, worker, nsec)
	if err != nil {
		return store.LoomJob{}, fmt.Errorf("NIP-44 encrypt HIVE_CI_NSEC: %w", err)
	}
	traceparent, tracestate := telemetry.TraceTags(ctx)
	runTags := nostr.Tags{
		{"a", fmt.Sprintf("%d:%s:%s", nostr.KindRepositoryAnnouncement, req.OwnerPubkey, req.RepoID)},
		{"commit", req.CommitSHA}, {"branch", req.Branch}, {"trigger", req.Trigger},
		{"triggered-by", req.TriggeredBy}, {"workflow", req.WorkflowPath},
		{"publisher", ephemeral.Public().Hex()}, {"t", "hive-ci"},
	}
	for _, lineage := range []nostr.Tag{
		{"tree", req.Tree}, {"workflow-digest", req.WorkflowDigest}, {"release-mark", req.ReleaseMark},
	} {
		if lineage[1] != "" {
			runTags = append(runTags, lineage)
		}
	}
	// TODO: use cascadia-go generated trace tag constants after its otelnostr release.
	if traceparent != "" {
		runTags = append(runTags, nostr.Tag{"traceparent", traceparent})
	}
	if tracestate != "" {
		runTags = append(runTags, nostr.Tag{"tracestate", tracestate})
	}
	run := &nostr.Event{
		PubKey: bridgePub, CreatedAt: nostr.Timestamp(now.Unix()), Kind: relay.KindHiveWorkflowRun,
		Tags:    runTags,
		Content: "",
	}
	if err := d.signer.SignEvent(ctx, run); err != nil {
		return store.LoomJob{}, fmt.Errorf("sign Hive workflow run: %w", err)
	}
	if err := nostrverify.ValidateEventIDAndSignature(run); err != nil {
		return store.LoomJob{}, fmt.Errorf("operator returned invalid workflow signature: %w", err)
	}
	cmd, args, err := buildWorkerCommand(d.commandTemplate, req)
	if err != nil {
		return store.LoomJob{}, err
	}
	tags := nostr.Tags{
		{"p", workerPub}, {"cmd", cmd}, append(nostr.Tag{"args"}, args...),
		{"e", run.ID.Hex()}, {"secret", "HIVE_CI_NSEC", encrypted},
	}
	if d.cloneCredentials != nil {
		if cmd != "loom-ci" {
			return store.LoomJob{}, errors.New("Loom clone credentials require the trusted loom-ci command profile")
		}
		credentials, resolveErr := d.cloneCredentials.Resolve(ctx, req)
		if resolveErr != nil {
			return store.LoomJob{}, fmt.Errorf("resolve Loom clone credentials: %w", resolveErr)
		}
		username, encryptErr := d.signer.NIP44Encrypt(ctx, worker, credentials.Username)
		if encryptErr != nil {
			return store.LoomJob{}, fmt.Errorf("NIP-44 encrypt HIVE_CI_GIT_USERNAME: %w", encryptErr)
		}
		password, encryptErr := d.signer.NIP44Encrypt(ctx, worker, credentials.Password)
		if encryptErr != nil {
			return store.LoomJob{}, fmt.Errorf("NIP-44 encrypt HIVE_CI_GIT_PASSWORD: %w", encryptErr)
		}
		tags = append(tags,
			nostr.Tag{"secret", "HIVE_CI_GIT_USERNAME", username},
			nostr.Tag{"secret", "HIVE_CI_GIT_PASSWORD", password},
		)
	}
	if paymentToken != "" {
		tags = append(tags, nostr.Tag{"payment", paymentToken})
	}
	if d.paymentMode == "cashu" && d.wallet.ReceivePubkey() != "" {
		tags = append(tags, nostr.Tag{"cashu_pubkey", d.wallet.ReceivePubkey()})
	}
	// TODO: use cascadia-go generated trace tag constants after its otelnostr release.
	// loom-worker extracts its parent span context from this kind-5100 request, so it
	// must carry the same trace context stamped on the kind-5401 workflow run above.
	if traceparent != "" {
		tags = append(tags, nostr.Tag{"traceparent", traceparent})
	}
	if tracestate != "" {
		tags = append(tags, nostr.Tag{"tracestate", tracestate})
	}
	request := &nostr.Event{
		PubKey: bridgePub, CreatedAt: nostr.Timestamp(now.Unix()), Kind: relay.KindLoomJobRequest,
		Tags: tags, Content: "",
	}
	if err := d.signer.SignEvent(ctx, request); err != nil {
		return store.LoomJob{}, fmt.Errorf("sign Loom job request: %w", err)
	}
	if err := nostrverify.ValidateEventIDAndSignature(request); err != nil {
		return store.LoomJob{}, fmt.Errorf("operator returned invalid job signature: %w", err)
	}
	runBytes, err := json.Marshal(run)
	if err != nil {
		return store.LoomJob{}, err
	}
	requestBytes, err := json.Marshal(request)
	if err != nil {
		return store.LoomJob{}, err
	}
	return store.LoomJob{
		DispatchKey: key, WorkflowRunID: run.ID.Hex(), JobRequestID: request.ID.Hex(),
		PublisherPub: ephemeral.Public().Hex(), WorkerPub: workerPub,
		Owner: req.Owner, RepoName: req.RepoName, RepoID: req.RepoID,
		CommitSHA: req.CommitSHA, WorkflowPath: req.WorkflowPath,
		Branch:           req.Branch,
		WorkflowRunEvent: string(runBytes), JobRequestEvent: string(requestBytes),
		CreatedAt: now,
	}, nil
}

func (d *Dispatcher) publishAttempt(ctx context.Context, job store.LoomJob) error {
	var run, request nostr.Event
	if err := json.Unmarshal([]byte(job.WorkflowRunEvent), &run); err != nil {
		return fmt.Errorf("decode persisted workflow event: %w", err)
	}
	if err := json.Unmarshal([]byte(job.JobRequestEvent), &request); err != nil {
		return fmt.Errorf("decode persisted job event: %w", err)
	}
	if run.ID.Hex() != job.WorkflowRunID || request.ID.Hex() != job.JobRequestID {
		return fmt.Errorf("persisted Loom event IDs do not match dispatch record")
	}
	if err := nostrverify.ValidateEventIDAndSignature(&run); err != nil {
		return fmt.Errorf("persisted workflow event is invalid: %w", err)
	}
	if err := nostrverify.ValidateEventIDAndSignature(&request); err != nil {
		return fmt.Errorf("persisted job event is invalid: %w", err)
	}
	errRun := d.publish(ctx, &run)
	errRequest := d.publish(ctx, &request)
	if errRun == nil && errRequest == nil {
		if err := d.store.MarkLoomDispatchPublished(ctx, job.WorkflowRunID, time.Now().UTC()); err != nil {
			return fmt.Errorf("mark Loom dispatch published: %w", err)
		}
		return nil
	}
	publishErr := errors.Join(errRun, errRequest)
	next := time.Now().UTC().Add(StatusRetryBackoff(job.DispatchAttempts))
	if err := d.store.MarkLoomDispatchRetry(ctx, job.WorkflowRunID, next, publishErr.Error()); err != nil {
		return errors.Join(publishErr, err)
	}
	return publishErr
}

func (d *Dispatcher) ensureSupersededCancellations(ctx context.Context, newer store.LoomJob) {
	jobs, err := d.store.ListSupersededLoomJobs(ctx, newer, 100)
	if err != nil {
		d.logger.Warn("Loom supersession query failed", "workflow_run", newer.WorkflowRunID, "error", err)
		return
	}
	for _, old := range jobs {
		if old.CancelState != "" {
			continue
		}
		now := time.Now().UTC()
		pub, err := nostr.PubKeyFromHex(strings.TrimSpace(d.signer.PublicKey()))
		if err != nil {
			d.logger.Warn("Loom cancellation signer is invalid", "error", err)
			return
		}
		var original nostr.Event
		if err := json.Unmarshal([]byte(old.JobRequestEvent), &original); err != nil || original.PubKey != pub {
			d.logger.Warn("Loom cancellation signer no longer matches original requester", "job", old.JobRequestID)
			continue
		}
		ev := &nostr.Event{PubKey: pub, CreatedAt: nostr.Timestamp(now.Unix()), Kind: relay.KindLoomJobCancel,
			Tags: nostr.Tags{{"e", old.JobRequestID}, {"p", old.WorkerPub}}, Content: ""}
		if err := d.signer.SignEvent(ctx, ev); err != nil {
			d.logger.Warn("sign Loom cancellation failed", "job", old.JobRequestID, "error", err)
			continue
		}
		if err := nostrverify.ValidateEventIDAndSignature(ev); err != nil {
			d.logger.Warn("invalid signed Loom cancellation", "job", old.JobRequestID, "error", err)
			continue
		}
		encoded, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		persisted, claimed, claimErr := d.store.ClaimLoomCancellation(ctx, old.WorkflowRunID,
			newer.WorkflowRunID, ev.ID.Hex(), string(encoded), now)
		if claimErr != nil {
			d.logger.Warn("persist Loom cancellation failed", "job", old.JobRequestID, "error", claimErr)
			continue
		}
		if claimed {
			if err := d.publishCancellation(ctx, persisted); err != nil {
				d.logger.Warn("publish Loom cancellation failed", "job", old.JobRequestID, "error", err)
			}
		}
	}
}

func (d *Dispatcher) publishCancellation(ctx context.Context, job store.LoomJob) error {
	var ev nostr.Event
	if err := json.Unmarshal([]byte(job.CancelEvent), &ev); err != nil {
		return fmt.Errorf("decode persisted cancellation: %w", err)
	}
	var original nostr.Event
	if err := json.Unmarshal([]byte(job.JobRequestEvent), &original); err != nil {
		return fmt.Errorf("decode original persisted job request: %w", err)
	}
	if err := nostrverify.ValidateEventIDAndSignature(&original); err != nil || original.ID.Hex() != job.JobRequestID {
		return fmt.Errorf("original persisted job request is invalid")
	}
	if ev.Kind != relay.KindLoomJobCancel || ev.ID.Hex() != job.CancelEventID || ev.PubKey != original.PubKey ||
		tagValue(ev.Tags, "e") != job.JobRequestID || tagValue(ev.Tags, "p") != job.WorkerPub {
		return fmt.Errorf("persisted Loom cancellation does not match dispatch")
	}
	if err := nostrverify.ValidateEventIDAndSignature(&ev); err != nil {
		return fmt.Errorf("persisted Loom cancellation is invalid: %w", err)
	}
	if err := d.publish(ctx, &ev); err != nil {
		next := time.Now().UTC().Add(StatusRetryBackoff(job.CancelAttempts))
		if markErr := d.store.MarkLoomCancellationRetry(ctx, job.WorkflowRunID, next, err.Error()); markErr != nil {
			return errors.Join(err, markErr)
		}
		return err
	}
	return d.store.MarkLoomCancellationPublished(ctx, job.WorkflowRunID, time.Now().UTC())
}

// Run republishes exact persisted events after process or relay failures.
func (d *Dispatcher) Run(ctx context.Context) {
	if !d.Enabled() {
		return
	}
	ticker := time.NewTicker(defaultDispatchRetry)
	defer ticker.Stop()
	for {
		d.dispatchWaiting(ctx)
		d.publishDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-d.wake:
		}
	}
}

func (d *Dispatcher) publishDue(ctx context.Context) {
	jobs, err := d.store.ListDueLoomDispatches(ctx, time.Now().UTC(), 25)
	if err != nil {
		d.logger.Warn("Loom dispatch outbox query failed", "error", err)
		return
	}
	for _, job := range jobs {
		if ctx.Err() != nil {
			return
		}
		if err := d.publishAttempt(ctx, job); err != nil {
			d.logger.Warn("Loom dispatch publish failed", "workflow_run", job.WorkflowRunID, "error", err)
		}
	}
	cancellations, err := d.store.ListDueLoomCancellations(ctx, time.Now().UTC(), 25)
	if err != nil {
		d.logger.Warn("Loom cancellation outbox query failed", "error", err)
		return
	}
	for _, job := range cancellations {
		if ctx.Err() != nil {
			return
		}
		if err := d.publishCancellation(ctx, job); err != nil {
			d.logger.Warn("Loom cancellation publish failed", "workflow_run", job.WorkflowRunID, "error", err)
		}
	}
}

func (d *Dispatcher) publishToRelays(ctx context.Context, ev *nostr.Event) error {
	var accepted int
	for _, url := range d.relayURLs {
		pubCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		conn, err := relaydial.Connect(pubCtx, url, nostr.RelayOptions{})
		if err == nil {
			err = conn.Publish(pubCtx, *ev)
			conn.Close()
		}
		cancel()
		if err != nil {
			d.logger.Warn("Loom relay publish failed", "relay", url, "event", ev.ID.Hex(), "error", err)
			continue
		}
		accepted++
	}
	if accepted == 0 {
		return fmt.Errorf("event %s rejected by all %d Loom relays", ev.ID.Hex(), len(d.relayURLs))
	}
	return nil
}

func dispatchKey(req DispatchRequest) (string, error) {
	if strings.TrimSpace(req.CloneURL) == "" {
		return "", fmt.Errorf("Loom dispatch clone URL is required")
	}
	fields := []string{req.SourceEventID, req.OwnerPubkey, req.Owner, req.RepoName, req.RepoID,
		req.CommitSHA, req.WorkflowPath, req.Branch, req.Trigger, req.TriggeredBy}
	for _, field := range fields {
		if strings.TrimSpace(field) == "" {
			return "", fmt.Errorf("complete Loom dispatch request is required")
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(fields, "\x00")))
	return "loom:" + hex.EncodeToString(sum[:]), nil
}

// loomCICommand is the Hive-CI profile that loom-workers advertise as
// kind-10100 `S` software. Selecting it through loom-protocol's cmd/args
// contract keeps the job spec-shaped while reusing the worker's hardened
// clone/act script (credential handling, network policy, cleanup).
const loomCICommand = "loom-ci"

func buildWorkerCommand(template string, req DispatchRequest) (string, []string, error) {
	if strings.TrimSpace(template) == "" {
		args := []string{"run", "--repo", req.CloneURL, "--ref", req.CommitSHA, "--workflow", req.WorkflowPath}
		if trigger := strings.TrimSpace(req.Trigger); trigger != "" {
			args = append(args, "--event", trigger)
		}
		if actor := strings.TrimSpace(req.TriggeredBy); actor != "" {
			args = append(args, "--actor", actor)
		}
		// --run is omitted: loom-ci defaults it to the job's e tag, which
		// already references the kind-5401 workflow run.
		return loomCICommand, args, nil
	}
	var words []string
	if strings.HasPrefix(strings.TrimSpace(template), "[") {
		if err := json.Unmarshal([]byte(template), &words); err != nil {
			return "", nil, fmt.Errorf("decode LOOM_JOB_CMD_TEMPLATE JSON: %w", err)
		}
	} else {
		words = strings.Fields(template)
	}
	if len(words) == 0 {
		return "", nil, fmt.Errorf("LOOM_JOB_CMD_TEMPLATE is empty")
	}
	replacements := map[string]string{
		"{clone_url}": req.CloneURL, "{commit}": req.CommitSHA, "{trigger}": req.Trigger,
		"{workflow}": req.WorkflowPath, "{branch}": req.Branch,
		"{repository}": req.Owner + "/" + req.RepoName, "{repo_id}": req.RepoID,
	}
	for i := range words {
		for old, replacement := range replacements {
			words[i] = strings.ReplaceAll(words[i], old, replacement)
		}
	}
	if strings.TrimSpace(words[0]) == "" {
		return "", nil, fmt.Errorf("LOOM_JOB_CMD_TEMPLATE has empty executable")
	}
	return words[0], words[1:], nil
}
