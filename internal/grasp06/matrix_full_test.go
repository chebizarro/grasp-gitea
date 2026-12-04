//go:build full

package grasp06

import (
	"context"
	"database/sql"
	"errors"
	"iter"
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
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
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
	placement := func(_ nostrauthz.RepositoryCoordinate, fn func() error) error { return fn() }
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
		rules := repoadmission.Rules{Config: config.ParityConfig{GRASP02Enabled: true, GRASP06Enabled: true, GRASPRepoBlacklist: []string{"blacklisted"}}, Contributor: s.Policy(), Ledger: db, RepositoriesDir: hosted, Query: func(ctx context.Context, f nostr.Filter, n int) iter.Seq[nostr.Event] {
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
		if _, err := db.Submission(ctx, id); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("unexpected stage: %v", err)
		}
	}
	never := clone(1, "never pushed")
	expectRefs(never, "")
	if _, err := os.Lstat(filepath.Join(root, pub(1).Hex())); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty advertisement created storage: %v", err)
	}
	push(false, never, tip, "refs/heads/no")
	push(false, never, tip, "refs/tags/no")
	expectRefs(never, "")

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
	submit(gitFirst, true, false)
	visible(gitFirst, true)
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
	push(false, secondURL, otherTip, secondRef)
	expectNoStage(eventFirst.ID.Hex())
	push(true, secondURL, tip, secondRef)
	expectRefs(secondURL, "")
	// Restart with a durable event hold and stage, but without relay admission.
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
			submit(ev, false, true)
			visible(ev, false)
			expectRefs(where, "")
			clock.Add((StagingLifetime + time.Second).Milliseconds())
			if err := s.sweep(ctx, admission.PromoteContributor); err != nil {
				t.Fatal(err)
			}
			expectNoStage(ev.ID.Hex())
			if _, err := os.Lstat(s.stage(ev.ID.Hex())); !errors.Is(err, os.ErrNotExist) {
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

	path := filepath.Join(hosted, "org", "repo.git")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.init(ctx, path); err != nil {
		t.Fatal(err)
	}
	c := coord("hosted")
	m := store.Mapping{Npub: nip19.EncodeNpub(pub(2)), Pubkey: c.OwnerPubkey, RepoID: c.RepoID, Owner: "org", RepoName: "repo", GiteaRepoID: 1, HookInstalled: true}
	if err := db.UpsertMapping(ctx, m); err != nil {
		t.Fatal(err)
	}
	mirrored := event(1, 1618, "hosted", clone(1, "hosted"), tip)
	mirroredRef := refPrefix + mirrored.ID.Hex()
	push(true, clone(1, "hosted"), tip, mirroredRef)
	submit(mirrored, true, false)
	item := repoadmission.FeedItem{Event: mirrored, Coordinate: c, Visible: true}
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
	run(true, path, "update-ref", refPrefix+eventFirst.ID.Hex(), tip)
	expectRefs(clone(1, "hosted"), tip+"\t"+mirroredRef) // no standard-to-PRS mirroring

	expiringURL := clone(1, "expiring")
	expiring := sign(1, 1618, nostr.Tag{"a", coord("expiring").String()}, nostr.Tag{"clone", expiringURL}, nostr.Tag{"c", tip}, nostr.Tag{"expiration", strconv.FormatInt(now().Add(time.Minute).Unix(), 10)})
	expiringRef := refPrefix + expiring.ID.Hex()
	push(true, expiringURL, tip, expiringRef)
	submit(expiring, true, false)
	expectRefs(expiringURL, tip+"\t"+expiringRef)
	clock.Add(time.Minute.Milliseconds())
	visible(expiring, false)
	expectRefs(expiringURL, "")
}
