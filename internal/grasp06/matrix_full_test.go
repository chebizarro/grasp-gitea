//go:build full

package grasp06

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"iter"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/hiveci"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/proactivesync"
	"github.com/sharegap/grasp-gitea/internal/provisioner"
	"github.com/sharegap/grasp-gitea/internal/reflector"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type interruptedBackend struct {
	*lmdb.LMDBBackend
	fail bool
}

func (b *interruptedBackend) SaveEvent(ev nostr.Event) error {
	if b.fail {
		return errors.New("interrupted before LMDB write")
	}
	return b.LMDBBackend.SaveEvent(ev)
}

func assertRawWantDenied(t *testing.T, client *http.Client, endpoint, oid string) {
	t.Helper()
	var body strings.Builder
	_ = uploadPkt(&body, "want "+oid+" side-band-64k\n")
	body.WriteString("0000")
	_ = uploadPkt(&body, "done\n")
	r, err := client.Post(endpoint+"/git-upload-pack", "application/x-git-upload-pack-request", strings.NewReader(body.String()))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	data, err := io.ReadAll(r.Body)
	if err != nil || strings.Contains(string(data), "PACK") || !strings.Contains(string(data), "ERR submission Git upload refused") {
		t.Fatalf("raw unadvertised want returned %d: %q %v", r.StatusCode, data, err)
	}
}

func verifyHostedConsumers(t *testing.T, admission *repoadmission.Service, db *store.SQLiteStore, root string, log *slog.Logger, hostedPR, issue nostr.Event) {
	t.Helper()
	ctx := t.Context()
	if accepted, err := admission.Submit(ctx, repoadmission.Input{Event: issue, Origin: repoadmission.Client}); !accepted || err != nil {
		t.Fatalf("hosted issue not accepted: %v %v", accepted, err)
	}
	forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/issues") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"id": 9, "number": 1})
	}))
	defer forge.Close()
	r := reflector.New(db, gitea.NewClient(forge.URL, "fixture"), root, log)
	h := hiveci.New(hiveci.Config{Enabled: true, TriggerRepos: []string{"not-allowed"}}, db, root, log)
	if !h.Enabled() {
		t.Fatal("Hive-CI fixture disabled")
	}
	for _, tc := range []struct {
		name   string
		stop   nostr.ID
		handle func(context.Context, repoadmission.FeedItem) error
	}{
		{"reflector", issue.ID, func(ctx context.Context, item repoadmission.FeedItem) error {
			// The hosted PR is covered by the actual mirror consumer above;
			// exercise reflection here with a hosted issue following the PRs.
			if item.Event.ID == hostedPR.ID {
				return nil
			}
			return r.HandleAcceptedEvent(ctx, &item.Event, item.SourceRelay, item.Coordinate)
		}},
		{"hive-ci", hostedPR.ID, func(ctx context.Context, item repoadmission.FeedItem) error {
			return h.HandleAcceptedEvent(ctx, &item.Event, item.Coordinate)
		}},
	} {
		workerCtx, cancel := context.WithCancel(ctx)
		done, stopped := make(chan struct{}, 1), make(chan struct{})
		go func() {
			defer close(stopped)
			admission.RunConsumer(workerCtx, "matrix-"+tc.name, log, admission.HostedContributorConsumer(func(ctx context.Context, item repoadmission.FeedItem) error {
				err := tc.handle(ctx, item)
				if err == nil && item.Event.ID == tc.stop {
					done <- struct{}{}
				}
				return err
			}))
		}()
		select {
		case <-done:
			cancel()
			<-stopped
		case <-time.After(5 * time.Second):
			cancel()
			<-stopped
			t.Fatalf("%s never reached hosted work past unhosted contribution", tc.name)
		}
	}
}

func TestGRASP06SubmissionMatrix(t *testing.T) {
	dir := t.TempDir()
	ctx := t.Context()
	server := httptest.NewUnstartedServer(nil)
	origin := "http://" + server.Listener.Addr().String()
	var route atomic.Pointer[Service]
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { route.Load().ServeHTTP(w, r) })
	server.Start()
	defer server.Close()
	root := filepath.Join(dir, "prs")
	var clock atomic.Int64
	clock.Store(time.Now().UnixMilli())
	now := func() time.Time { return time.UnixMilli(clock.Load()) }
	var db *store.SQLiteStore
	var raw *lmdb.LMDBBackend
	var s *Service
	var admission *repoadmission.Service
	var backend *interruptedBackend
	hosted := filepath.Join(dir, "gitea")
	var provision *provisioner.Service
	placement := func(c nostrauthz.RepositoryCoordinate, fn func() error) error {
		pk, err := nostr.PubKeyFromHex(c.OwnerPubkey)
		if err != nil {
			return err
		}
		return provision.WithRepositoryPlacement(pk, c.RepoID, fn)
	}
	open := func() {
		t.Helper()
		var err error
		db, err = store.Open(filepath.Join(dir, "sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		raw = &lmdb.LMDBBackend{Path: filepath.Join(dir, "lmdb")}
		if err = raw.Init(); err != nil {
			t.Fatal(err)
		}
		s, err = New(root, origin, 1<<20, 16<<20, 2, db, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.now = now
		provision = provisioner.New(config.Config{}, db, db, nil, nil, nil, nil, s.logger)
		rules := repoadmission.Rules{Listed: func(nostr.Event) bool { return true }, CoordinateOf: func(ctx context.Context, e nostr.Event) (string, bool, error) { return admission.Visible(ctx, e) }, Config: config.ParityConfig{GRASP02Enabled: true, GRASP06Enabled: true, GRASPRepoBlacklist: []string{"blacklisted"}}, Contributor: s.Policy(), Ledger: db, RepositoriesDir: hosted, Query: func(ctx context.Context, f nostr.Filter, n int) iter.Seq[nostr.Event] {
			return admission.Query(ctx, f, n)
		}}
		backend = &interruptedBackend{LMDBBackend: raw}
		admission = repoadmission.New(db, backend, rules.Evaluate, placement, repoadmission.WithClock(now), repoadmission.WithHydration(true))
		if err = admission.Recover(ctx); err != nil {
			t.Fatal(err)
		}
		s.BindAdmission(admission)
		if err = s.Recover(ctx); err != nil {
			t.Fatal(err)
		}
		route.Store(s)
	}
	open()
	defer func() { server.Close(); raw.Close(); db.Close() }()
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0700); err != nil {
		t.Fatal(err)
	}
	run := func(ok bool, cwd string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = cwd
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0")
		out, err := cmd.CombinedOutput()
		if (err == nil) != ok {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run(true, work, "init", "-q", "--object-format=sha1")
	run(true, work, "-c", "user.name=W6", "-c", "user.email=w6@example.test", "commit", "--allow-empty", "-m", "one")
	tip := run(true, work, "rev-parse", "HEAD")
	run(true, work, "-c", "user.name=W6", "-c", "user.email=w6@example.test", "commit", "--allow-empty", "-m", "two")
	otherTip := run(true, work, "rev-parse", "HEAD")
	sign := func(key byte, kind nostr.Kind, tags ...nostr.Tag) nostr.Event {
		t.Helper()
		ev := nostr.Event{Kind: kind, CreatedAt: nostr.Timestamp(now().Unix()), Tags: nostr.Tags(tags)}
		if err := ev.Sign([32]byte{31: key}); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	pub := func(key byte) nostr.PubKey { return sign(key, 1).PubKey }
	clone := func(key byte, id string) string {
		return origin + "/prs/" + nip19.EncodeNpub(pub(key)) + "/" + url.PathEscape(id) + ".git"
	}
	coord := func(id string) nostrauthz.RepositoryCoordinate {
		return nostrauthz.RepositoryCoordinate{OwnerPubkey: pub(2).Hex(), RepoID: id}
	}
	event := func(author byte, kind nostr.Kind, id, source, commit string) nostr.Event {
		return sign(author, kind, nostr.Tag{"a", coord(id).String()}, nostr.Tag{"clone", source}, nostr.Tag{"c", commit})
	}
	push := func(ok bool, where, oid, ref string) { t.Helper(); run(ok, work, "push", where, oid+":"+ref) }
	submit := func(ev nostr.Event, want bool, wantErr bool) {
		t.Helper()
		got, err := admission.Submit(ctx, repoadmission.Input{Event: ev, Origin: repoadmission.Client})
		if got != want || (err != nil) != wantErr {
			t.Fatalf("submit %s: accepted=%v err=%v", ev.ID, got, err)
		}
	}
	visible := func(ev nostr.Event, want bool) {
		t.Helper()
		_, got, err := admission.Visible(ctx, ev)
		if got != want || err != nil {
			t.Fatalf("visible %s: %v %v", ev.ID, got, err)
		}
	}
	ls := func(where string) string { return run(true, work, "ls-remote", where) }
	expectRefs := func(where, want string) {
		t.Helper()
		if got := ls(where); got != want {
			t.Fatalf("ls-remote %s = %q, want %q", where, got, want)
		}
	}
	expectNoStage := func(id string) {
		t.Helper()
		rows, err := db.SubmissionCandidates(ctx, "", "")
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.ID == id {
				t.Fatalf("unexpected stage: %s", row.Key)
			}
		}
	}
	legacy := event(1, 1618, "legacy hold", clone(1, "legacy hold"), tip)
	wire, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	a := store.AdmissionRecord{ID: legacy.ID.Hex(), Coordinate: coord("legacy hold").String(), Kind: int(legacy.Kind), Created: int64(legacy.CreatedAt), Raw: wire, Phase: "held", Received: now().UnixMilli(), Parents: "[]", Origin: "client"}
	if err = db.WriteAdmission(ctx, a, &store.PurgatoryEvent{Pubkey: legacy.PubKey.Hex(), AcceptedAt: now()}, nil); err != nil {
		t.Fatal(err)
	}
	if err = s.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if marked, err := db.IsContributorAdmission(ctx, a.ID); err != nil || !marked {
		t.Fatalf("legacy hold provenance: %v %v", marked, err)
	}
	rows, err := db.HydrationRecords(ctx, a.Coordinate)
	if err != nil || len(rows) != 0 {
		t.Fatalf("legacy hold leaked into hydration: %v %v", rows, err)
	}
	never := clone(1, "never pushed")
	expectRefs(never, "")
	if _, err := os.Lstat(filepath.Join(root, pub(1).Hex())); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty advertisement created storage: %v", err)
	}
	push(false, never, tip, "refs/heads/no")
	push(false, never, tip, "refs/tags/no")
	expectRefs(never, "")

	preempt := event(1, 1618, "preempt", clone(1, "preempt"), tip)
	preemptRef := refPrefix + preempt.ID.Hex()
	push(true, clone(3, "preempt"), otherTip, preemptRef)
	push(true, clone(1, "preempt"), otherTip, preemptRef)
	push(true, clone(1, "preempt"), tip, preemptRef)
	submit(preempt, true, false)
	expectRefs(clone(1, "preempt"), tip+"\t"+preemptRef)
	expectRefs(clone(3, "preempt"), "")

	gitFirst := event(1, 1618, "git first", clone(1, "git first"), tip)
	firstURL := clone(1, "git first")
	firstRef := refPrefix + gitFirst.ID.Hex()
	push(true, firstURL, tip, firstRef)
	expectRefs(firstURL, "")
	visible(gitFirst, false)
	isolated := filepath.Join(dir, "client")
	if err := os.Mkdir(isolated, 0700); err != nil {
		t.Fatal(err)
	}
	run(true, isolated, "init", "--bare")
	run(false, isolated, "fetch", firstURL, tip) // staged objects must not be fetchable by OID
	assertRawWantDenied(t, server.Client(), firstURL, tip)
	submit(gitFirst, true, false)
	visible(gitFirst, true)
	orphanReply := sign(1, nostr.Kind(1111), nostr.Tag{"e", gitFirst.ID.Hex()})
	submit(orphanReply, false, true)
	h := proactivesync.NewHydrator(proactivesync.New(hosted, nil, nil), admission, db, time.Hour)
	if err := h.Accept(ctx, repoadmission.FeedItem{Event: gitFirst, Coordinate: coord("git first"), Visible: true, Contributor: true}); err != nil {
		t.Fatal(err)
	}
	rows, err = db.HydrationRecords(ctx, coord("git first").String())
	if err != nil || len(rows) != 0 {
		t.Fatalf("contributor entered canonical hydration: %v %v", rows, err)
	}
	if err := db.SeedHydrationHolds(ctx); err != nil {
		t.Fatal(err)
	}
	queued, err := db.HydrationQueue(ctx, 100)
	if err != nil || len(queued) != 0 {
		t.Fatalf("contributor scheduled canonical hydration: %v %v", queued, err)
	}
	expectRefs(firstURL, tip+"\t"+firstRef)
	run(true, isolated, "fetch", firstURL, firstRef)
	push(true, firstURL, tip, firstRef) // exact replay
	push(false, firstURL, otherTip, firstRef)
	submit(gitFirst, false, false)

	eventFirst := event(1, 1619, "second", clone(1, "second"), tip)
	secondURL := clone(1, "second")
	secondRef := refPrefix + eventFirst.ID.Hex()
	submit(eventFirst, false, false)
	visible(eventFirst, false)
	if err := db.SeedHydrationHolds(ctx); err != nil {
		t.Fatal(err)
	}
	if queued, err := db.HydrationQueue(ctx, 100); err != nil || len(queued) != 0 {
		t.Fatalf("contributor hold entered seed: %v %v", queued, err)
	}
	push(false, secondURL, otherTip, secondRef)
	expectNoStage(eventFirst.ID.Hex())
	push(true, secondURL, tip, secondRef)
	// No sweep or worker ran: the exact signed event is visible by the time
	// receive-pack returns success, and staged Git-first events remain hidden.
	visible(eventFirst, true)
	expectRefs(secondURL, tip+"\t"+secondRef)
	// Restart and replay a durably completed receipt.
	raw.Close()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	open()
	if err := s.sweep(ctx, admission.PromoteContributor); err != nil {
		t.Fatal(err)
	}
	visible(eventFirst, true)
	expectRefs(secondURL, tip+"\t"+secondRef)
	expectRefs(firstURL, tip+"\t"+firstRef)

	interrupted := event(1, 1618, "interrupted", clone(1, "interrupted"), tip)
	interruptedRef := refPrefix + interrupted.ID.Hex()
	push(true, clone(1, "interrupted"), tip, interruptedRef)
	backend.fail = true
	submit(interrupted, false, true)
	row, err := db.Submission(ctx, interrupted.ID.Hex())
	if err != nil || row.Phase != "promoting" {
		t.Fatalf("missing promotion intent: %+v %v", row, err)
	}
	visible(interrupted, false)
	expectRefs(clone(1, "interrupted"), "")
	raw.Close()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	open()
	visible(interrupted, true)
	expectRefs(clone(1, "interrupted"), tip+"\t"+interruptedRef)

	blacklisted := event(1, 1618, "blacklisted", clone(1, "blacklisted"), tip)
	submit(blacklisted, false, true)
	visible(blacklisted, false)

	for _, bad := range []struct {
		name           string
		key            byte
		source, commit string
	}{
		{"wrong author", 3, clone(3, "bad"), tip},
		{"wrong clone", 1, "http://other.invalid/prs/" + nip19.EncodeNpub(pub(1)) + "/bad.git", tip},
		{"wrong commit", 1, clone(1, "bad"), otherTip},
	} {
		t.Run(bad.name, func(t *testing.T) {
			ev := event(bad.key, 1618, "bad", bad.source, bad.commit)
			where := clone(1, "bad")
			push(true, where, tip, refPrefix+ev.ID.Hex())
			submit(ev, false, bad.name == "wrong clone")
			visible(ev, false)
			expectRefs(where, "")
			clock.Add((StagingLifetime + time.Second).Milliseconds())
			if err := s.sweep(ctx, admission.PromoteContributor); err != nil {
				t.Fatal(err)
			}
			expectNoStage(ev.ID.Hex())
			if _, err := os.Lstat(s.stage(candidate(scope{pub(1).Hex(), "bad"}, ev.ID.Hex(), tip).Key)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expired stage left behind: %v", err)
			}
		})
	}
	badReq := httptest.NewRecorder()
	s.ServeHTTP(badReq, httptest.NewRequest("GET", clone(1, "bad")+"/objects/HEAD", nil))
	if badReq.Code != 404 {
		t.Fatal(badReq.Code)
	}
	badReq = httptest.NewRecorder()
	s.ServeHTTP(badReq, httptest.NewRequest("GET", clone(1, "bad/other")+"/info/refs?service=git-upload-pack", nil))
	if badReq.Code != 404 {
		t.Fatal(badReq.Code)
	}
	big := httptest.NewRequest("POST", never+"/git-receive-pack", strings.NewReader("a"))
	big.ContentLength = s.maxPush + 1
	big.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	resp := httptest.NewRecorder()
	s.ServeHTTP(resp, big)
	if resp.Code != 413 {
		t.Fatal(resp.Code)
	}
	for i := byte(1); i <= 3; i++ {
		ev := sign(i, 1)
		push(i <= 2, never, tip, refPrefix+ev.ID.Hex())
	}
	expectRefs(never, "")
	// Reproduce a legacy candidate whose identifier folds onto an active
	// directory on APFS. Candidate expiry must not resolve the served path.
	alias := candidate(scope{pub(1).Hex(), "Git First"}, strings.Repeat("e", 64), otherTip)
	alias.Expires = now().Add(-time.Second)
	if err := os.Mkdir(s.stage(alias.Key), 0700); err != nil {
		t.Fatal(err)
	}
	if err := db.StageCandidates(ctx, []store.SubmissionCandidate{alias}); err != nil {
		t.Fatal(err)
	}
	zero := filepath.Join(root, pub(1).Hex(), "orphan.git")
	if err := os.Mkdir(zero, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.init(ctx, zero); err != nil {
		t.Fatal(err)
	}
	clock.Add((StagingLifetime + time.Second).Milliseconds())
	if err := s.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(zero); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("zero-ref repo survived: %v", err)
	}

	expectNoStage(alias.ID)
	expectRefs(firstURL, tip+"\t"+firstRef)
	scratchRetry := sign(1, 1, nostr.Tag{"t", "after cleanup"})
	push(true, never, tip, refPrefix+scratchRetry.ID.Hex())

	path := filepath.Join(hosted, "org", "repo.git")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.init(ctx, path); err != nil {
		t.Fatal(err)
	}
	c := coord("hosted")
	m := store.Mapping{Npub: nip19.EncodeNpub(pub(2)), Pubkey: c.OwnerPubkey, RepoID: c.RepoID, Owner: "org", RepoName: "Repo", GiteaRepoID: 1, HookInstalled: true}
	if err := db.UpsertMapping(ctx, m); err != nil {
		t.Fatal(err)
	}
	mirrored := event(1, 1618, "hosted", clone(1, "hosted"), tip)
	mirroredRef := refPrefix + mirrored.ID.Hex()
	push(true, clone(1, "hosted"), tip, mirroredRef)
	submit(mirrored, true, false)
	item := repoadmission.FeedItem{Event: mirrored, Coordinate: c, Visible: true, Contributor: true}
	if err := s.Mirror(ctx, item, hosted, placement, admission); err != nil {
		t.Fatal(err)
	}
	expectRefs(path, "") // a retained mapping alone cannot authorize a mirror
	ann := sign(2, nostr.KindRepositoryAnnouncement, nostr.Tag{"d", "hosted"}, nostr.Tag{"expiration", strconv.FormatInt(now().Add(time.Minute).Unix(), 10)})
	submit(ann, true, false)
	// Run the same durable consumer path and placement fence as production.
	done := make(chan struct{}, 1)
	consumerCtx, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		admission.RunConsumer(consumerCtx, "matrix-mirror", s.logger, func(ctx context.Context, item repoadmission.FeedItem) error {
			err := s.Mirror(ctx, item, hosted, placement, admission)
			if err == nil && item.Event.ID == mirrored.ID {
				done <- struct{}{}
			}
			return err
		})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		cancel()
		<-stopped
		t.Fatal("mirror feed stalled")
	}
	cancel()
	<-stopped
	for range 2 {
		if err := s.Mirror(ctx, item, hosted, placement, admission); err != nil {
			t.Fatal(err)
		}
	}
	expectRefs(path, tip+"\t"+mirroredRef)
	tracked, err := db.ListPendingNostrRefsOlderThan(ctx, now().Add(time.Second))
	if err != nil || len(tracked) != 1 || tracked[0].EventID != mirrored.ID.Hex() {
		t.Fatalf("mirror tracking: %+v %v", tracked, err)
	}
	verifyHostedConsumers(t, admission, db, hosted, s.logger, mirrored, sign(2, 1621, nostr.Tag{"a", c.String()}))
	run(true, path, "update-ref", refPrefix+eventFirst.ID.Hex(), tip)
	expectRefs(clone(1, "hosted"), tip+"\t"+mirroredRef) // no standard-to-PRS mirroring

	expiringURL := clone(1, "expiring")
	expiring := sign(1, 1618, nostr.Tag{"a", coord("expiring").String()}, nostr.Tag{"clone", expiringURL}, nostr.Tag{"c", otherTip}, nostr.Tag{"expiration", strconv.FormatInt(now().Add(time.Minute).Unix(), 10)})
	expiringRef := refPrefix + expiring.ID.Hex()
	stable := event(1, 1619, "expiring", expiringURL, tip)
	stableRef := refPrefix + stable.ID.Hex()
	push(true, expiringURL, tip, stableRef)
	submit(stable, true, false)
	push(true, expiringURL, otherTip, expiringRef)
	assertRawWantDenied(t, server.Client(), expiringURL, otherTip)
	submit(expiring, true, false)
	clock.Add(time.Minute.Milliseconds())
	visible(expiring, false)
	assertRawWantDenied(t, server.Client(), expiringURL, otherTip)
	var negotiation strings.Builder
	_ = uploadPkt(&negotiation, "want "+tip+" multi_ack_detailed side-band-64k\n")
	negotiation.WriteString("0000")
	_ = uploadPkt(&negotiation, "have "+otherTip+"\n")
	_ = uploadPkt(&negotiation, "done\n")
	neg, err := server.Client().Post(expiringURL+"/git-upload-pack", "application/x-git-upload-pack-request", strings.NewReader(negotiation.String()))
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(neg.Body)
	neg.Body.Close()
	if err != nil || neg.StatusCode != 200 || !strings.Contains(string(data), "PACK") || strings.Contains(string(data), "ACK "+otherTip) {
		t.Fatalf("invalid negotiation %d: %x %v", neg.StatusCode, data, err)
	}
	if err := s.sweep(ctx, admission.PromoteContributor); err != nil {
		t.Fatal(err)
	}
	activePath, e := s.repo(scope{pub(1).Hex(), "expiring"}, false)
	if e != nil {
		t.Fatal(e)
	}
	expectRefs(activePath, tip+"\t"+stableRef)
	run(false, activePath, "cat-file", "-t", otherTip)
	if _, err := db.Submission(ctx, expiring.ID.Hex()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expired binding still uses quota: %v", err)
	}
	if proven, err := db.IsContributorAdmission(ctx, expiring.ID.Hex()); !proven || err != nil {
		t.Fatalf("lost contributor provenance: %v %v", proven, err)
	}
	replacement := event(1, 1618, "expiring", expiringURL, tip)
	push(true, expiringURL, tip, refPrefix+replacement.ID.Hex())
	stale := event(1, 1619, "hosted", clone(1, "hosted"), tip)
	push(true, clone(1, "hosted"), tip, refPrefix+stale.ID.Hex())
	submit(stale, true, false)
	if err := s.Mirror(ctx, repoadmission.FeedItem{Event: stale, Coordinate: c, Visible: true}, hosted, placement, admission); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ls(path), stale.ID.Hex()) {
		t.Fatal("mirror accepted mapping with expired announcement")
	}
	// Simulate out-of-band ref corruption while the signed binding survives.
	run(true, activePath, "fetch", "--no-write-fetch-head", work, "HEAD")
	run(true, activePath, "update-ref", stableRef, otherTip, tip)
	expectRefs(expiringURL, "")
	if err := s.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(activePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mismatched physical ref survived recovery: %v", err)
	}
}
