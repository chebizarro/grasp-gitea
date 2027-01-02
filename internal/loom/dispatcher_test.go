package loom

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"fiatjaf.com/nostr/nip44"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/sharegap/grasp-gitea/internal/cashu"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type testDispatchSigner struct{ key nostr.SecretKey }

func (s testDispatchSigner) PublicKey() string { return s.key.Public().Hex() }
func (s testDispatchSigner) SignEvent(_ context.Context, ev *nostr.Event) error {
	return ev.Sign(s.key)
}

type testCloneCredentialResolver struct {
	credentials CloneCredentials
	err         error
	calls       int
}

func (r *testCloneCredentialResolver) Resolve(_ context.Context, _ DispatchRequest) (CloneCredentials, error) {
	r.calls++
	return r.credentials, r.err
}
func (s testDispatchSigner) NIP44Encrypt(_ context.Context, target nostr.PubKey, plaintext string) (string, error) {
	key, err := nip44.GenerateConversationKey(target, s.key)
	if err != nil {
		return "", err
	}
	return nip44.Encrypt(plaintext, key)
}

func signedWorkerAd(t *testing.T, worker nostr.SecretKey, created time.Time, software string, price string) *nostr.Event {
	t.Helper()
	ev := &nostr.Event{
		Kind: relay.KindLoomWorkerAd, CreatedAt: nostr.Timestamp(created.Unix()),
		Tags: nostr.Tags{
			{"S", software, "1.0", "/usr/bin/" + software},
			{"A", "linux/amd64"}, {"price", "https://mint.invalid", price, "sat"},
			{"metric", "second"}, {"min_duration", "0"}, {"max_duration", "3600"},
		},
		Content: "{}",
	}
	if err := ev.Sign(worker); err != nil {
		t.Fatal(err)
	}
	return ev
}

func signedCurrentWorkerAd(t *testing.T, worker nostr.SecretKey, created time.Time, trustedUnpaid bool) *nostr.Event {
	t.Helper()
	content := `{"capabilities":{"features":[]}}`
	if trustedUnpaid {
		content = `{"capabilities":{"features":["trusted_unpaid_internal_jobs"]}}`
	}
	ev := &nostr.Event{
		Kind: relay.KindLoomWorkerAd, CreatedAt: nostr.Timestamp(created.Unix()),
		Tags: nostr.Tags{
			{"S", "act", "0.2.89", "/usr/local/bin/act"},
			{"price", "cashu", "0.1", "sat", "https://mint.sharegap.net"},
			{"metric", "second"}, {"min_duration", "10"}, {"max_duration", "3600"},
		},
		Content: content,
	}
	if err := ev.Sign(worker); err != nil {
		t.Fatal(err)
	}
	return ev
}

func signedCurrentWorkerAdWithQueue(t *testing.T, worker nostr.SecretKey, created time.Time, depth, max int) *nostr.Event {
	t.Helper()
	ev := signedCurrentWorkerAd(t, worker, created, true)
	ev.Content = fmt.Sprintf(`{"max_concurrent_jobs":%d,"current_queue_depth":%d,"capabilities":{"features":["trusted_unpaid_internal_jobs"]}}`, max, depth)
	if err := ev.Sign(worker); err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestWorkerPoolAllowlistCanonicalLatestAndPaymentGate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	worker := nostr.Generate()
	outsider := nostr.Generate()
	pool := NewWorkerPool(WorkerPoolConfig{
		Allowlist: []string{worker.Public().Hex()}, RequiredSoftware: []string{"act"},
		AdTTL: time.Hour, FutureSkew: time.Minute,
	})
	if err := pool.HandleEvent(signedWorkerAd(t, outsider, now, "act", "0"), now); err != nil {
		t.Fatal(err)
	}
	if _, ok := pool.Select(now, 15*time.Minute, false); ok {
		t.Fatal("non-allowlisted worker was selected")
	}
	first := signedWorkerAd(t, worker, now, "act", "0")
	second := signedWorkerAd(t, worker, now, "act", "0")
	second.Content = `{"revision":2}`
	if err := second.Sign(worker); err != nil {
		t.Fatal(err)
	}
	winner, loser := first, second
	if !canonicalNewer(*winner, *loser) {
		winner, loser = loser, winner
	}
	if err := pool.HandleEvent(winner, now); err != nil {
		t.Fatal(err)
	}
	if err := pool.HandleEvent(loser, now); err != nil {
		t.Fatal(err)
	}
	selected, ok := pool.Select(now, 15*time.Minute, false)
	if !ok || selected.Event.ID != winner.ID {
		t.Fatalf("selected %s, want canonical %s", selected.Event.ID.Hex(), winner.ID.Hex())
	}

	priced := signedWorkerAd(t, worker, now.Add(time.Second), "act", "2")
	if err := pool.HandleEvent(priced, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, ok := pool.Select(now.Add(time.Second), 15*time.Minute, false); ok {
		t.Fatal("priced worker selected without static payment")
	}
	if _, ok := pool.Select(now.Add(time.Second), 15*time.Minute, true); !ok {
		t.Fatal("priced worker rejected with static payment configured")
	}
	trustedPriced := signedCurrentWorkerAd(t, worker, now.Add(2*time.Second), true)
	if err := pool.HandleEvent(trustedPriced, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, ok := pool.Select(now.Add(2*time.Second), 30*time.Minute, false); !ok {
		t.Fatal("trusted unpaid worker rejected in trusted-fleet mode")
	}
	future := signedWorkerAd(t, worker, now.Add(2*time.Minute), "act", "0")
	if err := pool.HandleEvent(future, now); err == nil {
		t.Fatal("future-skewed worker advertisement accepted")
	}
}

func TestWorkerPoolRejectsPricedCurrentAdWithoutTrustedUnpaidFeature(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	worker := nostr.Generate()
	pool := NewWorkerPool(WorkerPoolConfig{
		Allowlist: []string{worker.Public().Hex()}, RequiredSoftware: []string{"act"},
		AdTTL: time.Hour, FutureSkew: time.Minute,
	})
	if err := pool.HandleEvent(signedCurrentWorkerAd(t, worker, now, false), now); err != nil {
		t.Fatal(err)
	}
	if _, ok := pool.Select(now, 30*time.Minute, false); ok {
		t.Fatal("priced current-format worker selected without payment or trusted unpaid feature")
	}
	if selected, ok := pool.SelectForMint(now, 30*time.Minute, "https://mint.sharegap.net"); !ok || selected.Prices["https://mint.sharegap.net"] != 1 {
		t.Fatalf("current-format Cashu price not selectable in paid mode: %#v %v", selected.Prices, ok)
	}
}

func TestWorkerPoolSkipsFullWorkerAndAcceptsNewerCapacity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	worker := nostr.Generate()
	pool := NewWorkerPool(WorkerPoolConfig{
		Allowlist: []string{worker.Public().Hex()}, RequiredSoftware: []string{"act"},
		AdTTL: time.Hour, FutureSkew: time.Minute,
	})
	if err := pool.HandleEvent(signedCurrentWorkerAdWithQueue(t, worker, now, 4, 4), now); err != nil {
		t.Fatal(err)
	}
	if _, ok := pool.Select(now, 30*time.Minute, false); ok {
		t.Fatal("worker advertising a full queue was selected")
	}
	if err := pool.HandleEvent(signedCurrentWorkerAdWithQueue(t, worker, now.Add(time.Second), 3, 4), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	selected, ok := pool.Select(now.Add(time.Second), 30*time.Minute, false)
	if !ok {
		t.Fatal("worker with available queue capacity was rejected")
	}
	if selected.QueueDepth != 3 || selected.MaxJobs != 4 {
		t.Fatalf("queue telemetry = depth %d max %d, want 3/4", selected.QueueDepth, selected.MaxJobs)
	}
}

func TestDispatcherPublishesExactlyOne5401AndOne5100(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "loom.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	worker := nostr.Generate()
	operator := nostr.Generate()
	pool := NewWorkerPool(WorkerPoolConfig{Allowlist: []string{worker.Public().Hex()}, AdTTL: time.Hour})
	if err := pool.HandleEvent(signedWorkerAd(t, worker, now, "act", "0"), now); err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(DispatcherConfig{
		Enabled: true, MaxDuration: 15 * time.Minute, RelayURLs: []string{"wss://relay.invalid"},
		JobTTL: time.Hour, MaxJobs: 20,
	}, pool, st, testDispatchSigner{operator}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var published []nostr.Event
	d.publish = func(_ context.Context, ev *nostr.Event) error {
		// The attempt and both exact signed payloads must already exist.
		if _, err := st.GetLoomJobByWorkflowRunID(ctx, ev.ID.Hex()); err != nil && ev.Kind == relay.KindHiveWorkflowRun {
			t.Fatalf("workflow was published before persistence: %v", err)
		}
		published = append(published, *ev)
		return nil
	}
	req := testDispatchRequest(operator.Public().Hex())
	handled, err := d.Dispatch(ctx, req)
	if err != nil || !handled {
		t.Fatalf("Dispatch = %v, %v", handled, err)
	}
	if len(published) != 2 || published[0].Kind != relay.KindHiveWorkflowRun || published[1].Kind != relay.KindLoomJobRequest {
		t.Fatalf("published kinds = %#v", published)
	}
	run, request := published[0], published[1]
	if tagValue(run.Tags, "a") != "30617:"+req.OwnerPubkey+":"+req.RepoID ||
		tagValue(run.Tags, "commit") != req.CommitSHA || tagValue(run.Tags, "branch") != req.Branch ||
		tagValue(run.Tags, "trigger") != req.Trigger || tagValue(run.Tags, "triggered-by") != req.TriggeredBy ||
		tagValue(run.Tags, "workflow") != req.WorkflowPath || tagValue(run.Tags, "publisher") == "" ||
		tagValue(run.Tags, "t") != "hive-ci" || tagValue(run.Tags, "tree") != req.Tree ||
		tagValue(run.Tags, "workflow-digest") != req.WorkflowDigest || tagValue(run.Tags, "release-mark") != req.ReleaseMark {
		t.Fatalf("invalid kind-5401 tags: %#v", run.Tags)
	}
	secretTag := request.Tags.Find("secret")
	argsTag := request.Tags.Find("args")
	if tagValue(request.Tags, "p") != worker.Public().Hex() || tagValue(request.Tags, "cmd") == "" ||
		argsTag == nil || len(argsTag) < 2 || tagValue(request.Tags, "e") != run.ID.Hex() ||
		secretTag == nil || len(secretTag) != 3 || secretTag[1] != "HIVE_CI_NSEC" ||
		request.Tags.Find("payment") != nil {
		t.Fatalf("invalid kind-5100 tags: %#v", request.Tags)
	}
	key, _ := dispatchKey(req)
	job, err := st.GetLoomJobByDispatchKey(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if job.WorkflowRunEvent == "" || job.JobRequestEvent == "" || job.DispatchState != "published" {
		t.Fatalf("durable dispatch = %#v", job)
	}
	secret := tagValue(published[1].Tags, "secret")
	if tag := published[1].Tags.Find("secret"); tag != nil && len(tag) >= 3 {
		secret = tag[2]
	}
	conversation, err := nip44.GenerateConversationKey(operator.Public(), worker)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := nip44.Decrypt(secret, conversation)
	if err != nil {
		t.Fatal(err)
	}
	prefix, decoded, err := nip19.Decode(plaintext)
	if err != nil || prefix != "nsec" {
		t.Fatalf("decrypted HIVE_CI_NSEC = %q, %v", plaintext, err)
	}
	ephemeral, ok := decoded.(nostr.SecretKey)
	if !ok || ephemeral.Public().Hex() != job.PublisherPub {
		t.Fatal("decrypted HIVE_CI_NSEC does not match stored publisher")
	}
	if handled, err := d.Dispatch(ctx, req); err != nil || !handled {
		t.Fatalf("duplicate Dispatch = %v, %v", handled, err)
	}
	if len(published) != 2 {
		t.Fatal("already-published logical dispatch was published again")
	}
}

func TestDispatcherRetryReusesExactEventIDs(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "retry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	worker, operator := nostr.Generate(), nostr.Generate()
	pool := NewWorkerPool(WorkerPoolConfig{Allowlist: []string{worker.Public().Hex()}, AdTTL: time.Hour})
	if err := pool.HandleEvent(signedWorkerAd(t, worker, now, "act", "0"), now); err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(DispatcherConfig{Enabled: true, MaxDuration: 15 * time.Minute,
		RelayURLs: []string{"wss://relay.invalid"}}, pool, st, testDispatchSigner{operator}, nil)
	var firstIDs []nostr.ID
	d.publish = func(_ context.Context, ev *nostr.Event) error {
		firstIDs = append(firstIDs, ev.ID)
		return errors.New("relay unavailable")
	}
	req := testDispatchRequest(operator.Public().Hex())
	handled, err := d.Dispatch(ctx, req)
	if !handled || err == nil {
		t.Fatalf("first dispatch = %v, %v", handled, err)
	}
	if len(firstIDs) != 2 {
		t.Fatalf("first publish count = %d", len(firstIDs))
	}
	var retryIDs []nostr.ID
	d.publish = func(_ context.Context, ev *nostr.Event) error {
		retryIDs = append(retryIDs, ev.ID)
		return nil
	}
	handled, err = d.Dispatch(ctx, req)
	if err != nil || !handled {
		t.Fatalf("retry dispatch = %v, %v", handled, err)
	}
	if len(retryIDs) != 2 || retryIDs[0] != firstIDs[0] || retryIDs[1] != firstIDs[1] {
		t.Fatalf("retry IDs = %v, want %v", retryIDs, firstIDs)
	}
}

func TestDispatcherEncryptsCloneCredentialsOnceAndPersistsOnlyCiphertext(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "clone-credential.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	worker, operator := nostr.Generate(), nostr.Generate()
	pool := NewWorkerPool(WorkerPoolConfig{Allowlist: []string{worker.Public().Hex()}, AdTTL: time.Hour})
	if err := pool.HandleEvent(signedWorkerAd(t, worker, now, "act", "0"), now); err != nil {
		t.Fatal(err)
	}
	resolver := &testCloneCredentialResolver{credentials: CloneCredentials{
		Username: "ci-reader-sensitive", Password: "clone-password-sensitive",
	}}
	d := NewDispatcher(DispatcherConfig{
		Enabled: true, MaxDuration: 15 * time.Minute, RelayURLs: []string{"wss://relay.invalid"},
		CommandTemplate:  `["loom-ci","{clone_url}","{commit}","{trigger}","{workflow}","{branch}"]`,
		CloneCredentials: resolver,
	}, pool, st, testDispatchSigner{operator}, nil)
	var published []nostr.Event
	d.publish = func(_ context.Context, ev *nostr.Event) error {
		published = append(published, *ev)
		return errors.New("relay unavailable")
	}
	req := testDispatchRequest(operator.Public().Hex())
	if handled, err := d.Dispatch(ctx, req); !handled || err == nil {
		t.Fatalf("dispatch = %v, %v", handled, err)
	}
	if resolver.calls != 1 || len(published) != 2 {
		t.Fatalf("resolver calls=%d publications=%d", resolver.calls, len(published))
	}
	request := published[1]
	conversation, err := nip44.GenerateConversationKey(operator.Public(), worker)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, tag := range request.Tags {
		if len(tag) != 3 || tag[0] != "secret" {
			continue
		}
		plain, err := nip44.Decrypt(tag[2], conversation)
		if err != nil {
			t.Fatal(err)
		}
		got[tag[1]] = plain
	}
	if got["HIVE_CI_GIT_USERNAME"] != resolver.credentials.Username || got["HIVE_CI_GIT_PASSWORD"] != resolver.credentials.Password {
		t.Fatalf("decrypted clone credential tags = %#v", got)
	}
	key, _ := dispatchKey(req)
	job, err := st.GetLoomJobByDispatchKey(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{resolver.credentials.Username, resolver.credentials.Password} {
		if strings.Contains(job.JobRequestEvent, secret) || strings.Contains(job.WorkflowRunEvent, secret) {
			t.Fatal("plaintext clone credential persisted")
		}
	}

	// Relay retries replay the exact signed ciphertext and never reopen the
	// credential source, preventing rotation from mutating an attempt.
	d.publish = func(_ context.Context, _ *nostr.Event) error { return nil }
	if handled, err := d.Dispatch(ctx, req); err != nil || !handled {
		t.Fatalf("retry = %v, %v", handled, err)
	}
	if resolver.calls != 1 {
		t.Fatalf("credential resolver called %d times across retry", resolver.calls)
	}
}

func TestDispatcherCloneCredentialsRequireTrustedProfileAndFailBeforePublish(t *testing.T) {
	now := time.Now().UTC()
	worker, operator := nostr.Generate(), nostr.Generate()
	pool := NewWorkerPool(WorkerPoolConfig{Allowlist: []string{worker.Public().Hex()}, AdTTL: time.Hour})
	if err := pool.HandleEvent(signedWorkerAd(t, worker, now, "act", "0"), now); err != nil {
		t.Fatal(err)
	}
	resolver := &testCloneCredentialResolver{credentials: CloneCredentials{Username: "user", Password: "password"}}
	// The default command is the trusted loom-ci profile; an operator template
	// that selects any other executable must not receive clone credentials.
	d := NewDispatcher(DispatcherConfig{Enabled: true, RelayURLs: []string{"wss://relay.invalid"}, CloneCredentials: resolver,
		CommandTemplate: `["sh","-c","git clone {clone_url}"]`},
		pool, nil, testDispatchSigner{operator}, nil)
	if _, err := d.buildAttempt(context.Background(), testDispatchRequest(operator.Public().Hex()), "key", worker.Public().Hex(), "", now); err == nil || !strings.Contains(err.Error(), "trusted loom-ci") {
		t.Fatalf("legacy command accepted clone credentials: %v", err)
	}
	if resolver.calls != 0 {
		t.Fatal("credential resolved before trusted-profile check")
	}

	d.commandTemplate = `["loom-ci","{clone_url}","{commit}","{trigger}","{workflow}","{branch}"]`
	resolver.err = errors.New("credential source unavailable")
	if _, err := d.buildAttempt(context.Background(), testDispatchRequest(operator.Public().Hex()), "key", worker.Public().Hex(), "", now); err == nil {
		t.Fatal("credential resolution failure was accepted")
	}
}

type countingCashuWallet struct {
	createCalls int
	redeemCalls int
	last        cashu.PaymentRequest
}

func (w *countingCashuWallet) CreatePayment(_ context.Context, req cashu.PaymentRequest) (cashu.Payment, error) {
	w.createCalls++
	w.last = req
	return cashu.Payment{Token: fmt.Sprintf("cashu-token-%d", w.createCalls), QuoteID: "quote-1", Amount: req.Amount}, nil
}
func (w *countingCashuWallet) RedeemChange(context.Context, string) (uint64, error) {
	w.redeemCalls++
	return 1, nil
}
func (w *countingCashuWallet) ReceivePubkey() string { return "02" + stringsOf('c', 64) }
func (w *countingCashuWallet) Close() error          { return nil }

func TestDispatcherCashuSpendIsExactAndNeverRepeated(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "cashu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	worker, operator := nostr.Generate(), nostr.Generate()
	pool := NewWorkerPool(WorkerPoolConfig{Allowlist: []string{worker.Public().Hex()}, AdTTL: time.Hour})
	if err := pool.HandleEvent(signedWorkerAd(t, worker, now, "act", "2"), now); err != nil {
		t.Fatal(err)
	}
	wallet := &countingCashuWallet{}
	d := NewDispatcher(DispatcherConfig{Enabled: true, PaymentMode: "cashu", MintURL: "https://mint.invalid",
		MaxDuration: 15 * time.Minute, MaxPayment: 2000, RelayURLs: []string{"wss://relay.invalid"}},
		pool, st, testDispatchSigner{operator}, nil, wallet)
	var firstIDs []nostr.ID
	d.publish = func(_ context.Context, ev *nostr.Event) error {
		firstIDs = append(firstIDs, ev.ID)
		return errors.New("relay unavailable")
	}
	req := testDispatchRequest(operator.Public().Hex())
	if handled, err := d.Dispatch(ctx, req); !handled || err == nil {
		t.Fatalf("first paid dispatch = %v, %v", handled, err)
	}
	if wallet.createCalls != 1 || wallet.last.Amount != 1800 || wallet.last.WorkerPubkey != worker.Public().Hex() {
		t.Fatalf("wallet calls=%d request=%+v", wallet.createCalls, wallet.last)
	}
	key, _ := dispatchKey(req)
	spend, err := st.GetLoomCashuSpend(ctx, key)
	if err != nil || spend.State != "ready" || spend.Token != "cashu-token-1" || spend.Amount != 1800 {
		t.Fatalf("durable spend = %+v, %v", spend, err)
	}
	var retryIDs []nostr.ID
	d.publish = func(_ context.Context, ev *nostr.Event) error {
		retryIDs = append(retryIDs, ev.ID)
		if ev.Kind == relay.KindLoomJobRequest && tagValue(ev.Tags, "payment") != "cashu-token-1" {
			t.Fatalf("retry changed token: %#v", ev.Tags)
		}
		return nil
	}
	if handled, err := d.Dispatch(ctx, req); err != nil || !handled {
		t.Fatalf("paid retry = %v, %v", handled, err)
	}
	if wallet.createCalls != 1 || len(retryIDs) != 2 || retryIDs[0] != firstIDs[0] || retryIDs[1] != firstIDs[1] {
		t.Fatalf("retry double-paid or changed events: calls=%d first=%v retry=%v", wallet.createCalls, firstIDs, retryIDs)
	}
	d.maxPayment = 1000
	over := req
	over.SourceEventID = stringsOf('f', 64)
	over.CommitSHA = stringsOf('f', 40)
	if handled, err := d.Dispatch(ctx, over); handled || err == nil {
		t.Fatalf("over-budget dispatch = %v, %v", handled, err)
	}
	if wallet.createCalls != 1 {
		t.Fatal("over-budget worker reached the wallet")
	}
}

func TestDispatcherCancelsSupersededSameRef(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "cancel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	worker, operator := nostr.Generate(), nostr.Generate()
	pool := NewWorkerPool(WorkerPoolConfig{Allowlist: []string{worker.Public().Hex()}, AdTTL: time.Hour})
	if err := pool.HandleEvent(signedWorkerAd(t, worker, now, "act", "0"), now); err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(DispatcherConfig{Enabled: true, MaxDuration: 15 * time.Minute,
		RelayURLs: []string{"wss://relay.invalid"}}, pool, st, testDispatchSigner{operator}, nil)
	var published []nostr.Event
	d.publish = func(_ context.Context, ev *nostr.Event) error { published = append(published, *ev); return nil }
	first := testDispatchRequest(operator.Public().Hex())
	if handled, err := d.Dispatch(ctx, first); err != nil || !handled {
		t.Fatal(handled, err)
	}
	firstKey, _ := dispatchKey(first)
	old, err := st.GetLoomJobByDispatchKey(ctx, firstKey)
	if err != nil {
		t.Fatal(err)
	}
	second := first
	second.SourceEventID = stringsOf('d', 64)
	second.CommitSHA = stringsOf('e', 40)
	if handled, err := d.Dispatch(ctx, second); err != nil || !handled {
		t.Fatal(handled, err)
	}
	var cancel *nostr.Event
	for i := range published {
		if published[i].Kind == relay.KindLoomJobCancel {
			cancel = &published[i]
		}
	}
	if cancel == nil || tagValue(cancel.Tags, "e") != old.JobRequestID || tagValue(cancel.Tags, "p") != old.WorkerPub {
		t.Fatalf("missing/malformed supersession cancellation: %#v", cancel)
	}
	old, err = st.GetLoomJobByWorkflowRunID(ctx, old.WorkflowRunID)
	if err != nil || old.CancelState != "published" {
		t.Fatalf("cancellation outbox = %+v, %v", old, err)
	}
}

func TestDispatcherAmbiguousCashuReservationFailsClosed(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "ambiguous.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	worker, operator := nostr.Generate(), nostr.Generate()
	req := testDispatchRequest(operator.Public().Hex())
	key, _ := dispatchKey(req)
	if _, claimed, err := st.ReserveLoomCashuSpend(ctx, store.LoomCashuSpend{
		DispatchKey: key, WorkerPub: worker.Public().Hex(), WorkerAdID: stringsOf('a', 64), MintURL: "https://mint.invalid",
		Amount: 1800, PricePerSecond: 2, DurationSeconds: 900,
	}, time.Now().UTC()); err != nil || !claimed {
		t.Fatalf("reserve crash window = %v, %v", claimed, err)
	}
	pool := NewWorkerPool(WorkerPoolConfig{Allowlist: []string{worker.Public().Hex()}})
	wallet := &countingCashuWallet{}
	d := NewDispatcher(DispatcherConfig{Enabled: true, PaymentMode: "cashu", MintURL: "https://mint.invalid",
		MaxDuration: 15 * time.Minute, MaxPayment: 2000, RelayURLs: []string{"wss://relay.invalid"}},
		pool, st, testDispatchSigner{operator}, nil, wallet)
	if handled, err := d.Dispatch(ctx, req); handled || err == nil || !strings.Contains(err.Error(), "refusing a second payment") {
		t.Fatalf("ambiguous dispatch = %v, %v", handled, err)
	}
	if wallet.createCalls != 0 {
		t.Fatal("ambiguous reserved spend invoked wallet again")
	}
}

func TestEphemeralPublisherIsolatedAcrossWorkers(t *testing.T) {
	operator, firstWorker, secondWorker := nostr.Generate(), nostr.Generate(), nostr.Generate()
	d := &Dispatcher{signer: testDispatchSigner{operator}}
	req := testDispatchRequest(operator.Public().Hex())
	first, err := d.buildAttempt(context.Background(), req, "first", firstWorker.Public().Hex(), "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.buildAttempt(context.Background(), req, "second", secondWorker.Public().Hex(), "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if first.PublisherPub == second.PublisherPub {
		t.Fatal("ephemeral HIVE_CI_NSEC publisher reused across workers")
	}
}

func testDispatchRequest(owner string) DispatchRequest {
	return DispatchRequest{
		SourceEventID: stringsOf('a', 64), OwnerPubkey: owner,
		Owner: "alice", RepoName: "repo", RepoID: "repo",
		CloneURL:  "https://git.example/alice/repo.git",
		CommitSHA: stringsOf('b', 40), WorkflowPath: ".github/workflows/ci.yml",
		Branch: "main", Trigger: "push", TriggeredBy: owner,
		Tree: stringsOf('c', 40), WorkflowDigest: stringsOf('d', 64), ReleaseMark: stringsOf('e', 64),
	}
}

func stringsOf(ch byte, n int) string {
	out := make([]byte, n)
	for i := range out {
		out[i] = ch
	}
	return string(out)
}

func TestDispatcherCreatesTriggerSpanAndStampsTraceparent(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	old := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() { otel.SetTracerProvider(old); _ = tp.Shutdown(context.Background()) })

	ctx, parent := otel.Tracer("test").Start(context.Background(), "push")
	defer parent.End()
	st, err := store.Open(filepath.Join(t.TempDir(), "trace.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	worker, operator := nostr.Generate(), nostr.Generate()
	pool := NewWorkerPool(WorkerPoolConfig{Allowlist: []string{worker.Public().Hex()}, AdTTL: time.Hour})
	if err := pool.HandleEvent(signedWorkerAd(t, worker, time.Now(), "act", "0"), time.Now()); err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(DispatcherConfig{Enabled: true, RelayURLs: []string{"wss://relay.invalid"}}, pool, st, testDispatchSigner{operator}, nil)
	var run, request *nostr.Event
	d.publish = func(_ context.Context, ev *nostr.Event) error {
		copy := *ev
		switch ev.Kind {
		case relay.KindHiveWorkflowRun:
			run = &copy
		case relay.KindLoomJobRequest:
			request = &copy
		}
		return nil
	}
	if handled, err := d.Dispatch(ctx, testDispatchRequest(operator.Public().Hex())); err != nil || !handled {
		t.Fatalf("Dispatch = %v, %v", handled, err)
	}
	if run == nil || tagValue(run.Tags, "traceparent") == "" {
		t.Fatalf("5401 traceparent tags = %#v", run)
	}
	// loom-worker reads its parent span context off the kind-5100 job request, so the
	// 5100 must carry the same trace context as the 5401 or the trace breaks at loom.
	if request == nil {
		t.Fatal("no kind-5100 Loom job request published")
	}
	if got := tagValue(request.Tags, "traceparent"); got == "" {
		t.Fatalf("5100 traceparent missing: tags = %#v", request.Tags)
	} else if want := tagValue(run.Tags, "traceparent"); got != want {
		t.Fatalf("5100 traceparent = %q, want %q (same as 5401)", got, want)
	}
	if got, want := tagValue(request.Tags, "tracestate"), tagValue(run.Tags, "tracestate"); got != want {
		t.Fatalf("5100 tracestate = %q, want %q (same as 5401)", got, want)
	}
	var triggerSpan sdktrace.ReadOnlySpan
	for _, span := range recorder.Ended() {
		if span.Name() == "grasp.hiveci.trigger" {
			triggerSpan = span
		}
	}
	if triggerSpan == nil {
		t.Fatalf("trigger span not recorded: %#v", recorder.Ended())
	}
	if triggerSpan.Parent().SpanID() != parent.SpanContext().SpanID() || triggerSpan.SpanContext().TraceID() != parent.SpanContext().TraceID() {
		t.Fatalf("trigger span parent/trace = %s/%s, want %s/%s", triggerSpan.Parent().SpanID(), triggerSpan.SpanContext().TraceID(), parent.SpanContext().SpanID(), parent.SpanContext().TraceID())
	}
}

func TestDispatchersShareExecutionClaim(t *testing.T) {
	ctx := context.Background()
	open := func() *store.SQLiteStore {
		st, err := store.Open(filepath.Join(t.TempDir(), "loom.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		return st
	}
	ledger := open()
	worker, operator := nostr.Generate(), nostr.Generate()
	now := time.Now().UTC()
	pool := NewWorkerPool(WorkerPoolConfig{Allowlist: []string{worker.Public().Hex()}, AdTTL: time.Hour})
	if err := pool.HandleEvent(signedWorkerAd(t, worker, now, "act", "0"), now); err != nil {
		t.Fatal(err)
	}
	publications := make(chan nostr.Kind, 8)
	makeDispatcher := func() *Dispatcher {
		d := NewDispatcher(DispatcherConfig{Enabled: true, RelayURLs: []string{"wss://relay.invalid"}, SharedClaims: ledger.CIClaims()}, pool, open(), testDispatchSigner{operator}, nil)
		d.publish = func(_ context.Context, ev *nostr.Event) error { publications <- ev.Kind; return nil }
		return d
	}
	a, b := makeDispatcher(), makeDispatcher()
	start := make(chan struct{})
	type result struct {
		handled bool
		err     error
	}
	results := make(chan result, 2)
	req := testDispatchRequest(operator.Public().Hex())
	for _, d := range []*Dispatcher{a, b} {
		go func() { <-start; handled, err := d.Dispatch(ctx, req); results <- result{handled, err} }()
	}
	close(start)
	for range 2 {
		r := <-results
		if !r.handled || r.err != nil {
			t.Errorf("dispatch = %+v", r)
		}
	}
	if len(publications) != 2 {
		t.Fatalf("expected one signed event pair, got %d publications", len(publications))
	}
	if first, second := <-publications, <-publications; first != relay.KindHiveWorkflowRun || second != relay.KindLoomJobRequest {
		t.Fatalf("publication kinds = %d, %d", first, second)
	}
}

func TestWorkerPoolCountsJobsSentSinceTheAd(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	worker := nostr.Generate()
	pool := NewWorkerPool(WorkerPoolConfig{
		Allowlist: []string{worker.Public().Hex()}, RequiredSoftware: []string{"act"}, AdTTL: time.Hour, FutureSkew: time.Minute,
	})
	if err := pool.HandleEvent(signedCurrentWorkerAdWithQueue(t, worker, now, 1, 3), now); err != nil {
		t.Fatal(err)
	}
	for sent := 0; sent < 2; sent++ {
		if _, ok := pool.Select(now, 30*time.Minute, false); !ok {
			t.Fatalf("worker with a free slot was refused after %d jobs", sent)
		}
		pool.NoteDispatch(worker.Public().Hex())
	}
	if _, ok := pool.Select(now, 30*time.Minute, false); ok {
		t.Fatal("a third job was offered to a worker with three slots, one already in use when it advertised")
	}
	// The worker's next ad carries its own count; the bridge's is dropped.
	if err := pool.HandleEvent(signedCurrentWorkerAdWithQueue(t, worker, now.Add(time.Second), 2, 3), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, ok := pool.Select(now.Add(time.Second), 30*time.Minute, false); !ok {
		t.Fatal("worker advertising a free slot was refused")
	}
}

func TestDispatcherKeepsATriggerUntilAWorkerIsFree(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	worker, operator := nostr.Generate(), nostr.Generate()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	newDispatcher := func(wait bool, ads ...*nostr.Event) (*Dispatcher, *store.SQLiteStore, *WorkerPool, *[]nostr.Event) {
		t.Helper()
		st, err := store.Open(filepath.Join(t.TempDir(), "loom.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		pool := NewWorkerPool(WorkerPoolConfig{
			Allowlist: []string{worker.Public().Hex()}, RequiredSoftware: []string{"act"}, AdTTL: time.Hour, FutureSkew: time.Minute,
		})
		for _, ad := range ads {
			if err := pool.HandleEvent(ad, now); err != nil {
				t.Fatal(err)
			}
		}
		d := NewDispatcher(DispatcherConfig{
			Enabled: true, MaxDuration: 15 * time.Minute, RelayURLs: []string{"wss://relay.invalid"},
			JobTTL: time.Hour, MaxJobs: 20, WaitForWorker: wait,
		}, pool, st, testDispatchSigner{operator}, quiet)
		published := &[]nostr.Event{}
		d.publish = func(_ context.Context, ev *nostr.Event) error { *published = append(*published, *ev); return nil }
		return d, st, pool, published
	}
	full := signedCurrentWorkerAdWithQueue(t, worker, now, 4, 4)
	req := testDispatchRequest(operator.Public().Hex())

	// Without waiting, a trigger that finds no free worker is unhandled, as before.
	d, st, _, published := newDispatcher(false, full)
	if handled, err := d.Dispatch(ctx, req); handled || err != nil {
		t.Fatalf("Dispatch without waiting = %v, %v", handled, err)
	}
	if waiting, _ := st.ListDueWaitingLoomDispatches(ctx, now.Add(time.Hour), 0); len(waiting) != 0 || len(*published) != 0 {
		t.Fatalf("trigger kept without WaitForWorker: %+v", waiting)
	}

	// With waiting, the trigger is kept, a newer commit of the branch replaces
	// it, and it is dispatched once a worker advertises a free slot.
	d, st, pool, published := newDispatcher(true, full)
	if handled, err := d.Dispatch(ctx, req); !handled || err != nil {
		t.Fatalf("Dispatch with waiting = %v, %v", handled, err)
	}
	newer := req
	newer.CommitSHA, newer.SourceEventID = stringsOf('c', 40), stringsOf('d', 64)
	if handled, err := d.Dispatch(ctx, newer); !handled || err != nil {
		t.Fatalf("Dispatch of the newer commit = %v, %v", handled, err)
	}
	waiting, err := st.ListDueWaitingLoomDispatches(ctx, now.Add(time.Hour), 0)
	if err != nil || len(waiting) != 1 || waiting[0].CommitSHA != newer.CommitSHA || len(*published) != 0 {
		t.Fatalf("waiting = %+v, %v; published %d", waiting, err, len(*published))
	}
	d.dispatchWaiting(ctx) // still no free worker
	if len(*published) != 0 {
		t.Fatal("a waiting trigger was dispatched to a full worker")
	}
	if err := pool.HandleEvent(signedCurrentWorkerAdWithQueue(t, worker, now.Add(time.Second), 3, 4), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ListDueWaitingLoomDispatches(ctx, now, 0); err != nil {
		t.Fatal(err)
	}
	if err := st.DeferWaitingLoomDispatch(ctx, waiting[0].DispatchKey, now.Add(-time.Second)); err != nil { // make it due now
		t.Fatal(err)
	}
	d.dispatchWaiting(ctx)
	if len(*published) != 2 || (*published)[0].Kind != relay.KindHiveWorkflowRun || (*published)[1].Kind != relay.KindLoomJobRequest {
		t.Fatalf("published after a slot came free = %d events", len(*published))
	}
	if left, _ := st.ListDueWaitingLoomDispatches(ctx, now.Add(time.Hour), 0); len(left) != 0 {
		t.Fatalf("dispatched trigger still waiting: %+v", left)
	}
	d.dispatchWaiting(ctx)
	if len(*published) != 2 {
		t.Fatal("a trigger was dispatched twice")
	}

	// A retry of an older commit, read before a newer push replaced it, takes
	// the free slot. The newer commit must stay waiting, not be discarded.
	d, st, pool, published = newDispatcher(true, full)
	for _, r := range []DispatchRequest{req, newer} {
		if handled, err := d.Dispatch(ctx, r); !handled || err != nil {
			t.Fatalf("Dispatch with waiting = %v, %v", handled, err)
		}
	}
	if err := pool.HandleEvent(signedCurrentWorkerAdWithQueue(t, worker, now.Add(time.Second), 3, 4), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if handled, err := d.dispatch(ctx, req); !handled || err != nil || len(*published) != 2 {
		t.Fatalf("stale retry = %v, %v; published %d", handled, err, len(*published))
	}
	left, err := st.ListDueWaitingLoomDispatches(ctx, now.Add(time.Hour), 0)
	if err != nil || len(left) != 1 || left[0].CommitSHA != newer.CommitSHA {
		t.Fatalf("after a stale retry, waiting = %+v, %v", left, err)
	}
	d.dispatchWaiting(ctx) // the stale retry took the worker's last slot
	if len(*published) != 2 {
		t.Fatal("a job was sent past the worker's advertised capacity")
	}
}
