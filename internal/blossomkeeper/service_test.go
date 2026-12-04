package blossomkeeper

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/slicestore"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/safefetch"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type fakeBlossom struct {
	mu               sync.Mutex
	server           *httptest.Server
	sources, owned   map[string]string
	uploads, deletes map[string]int
	failDeletes      map[string]bool
	loseUploadAck    map[string]bool
	onUpload         func(string)
}

func hash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func fakeKeeper(t *testing.T) (*fakeBlossom, *Client) {
	t.Helper()
	k := nostr.SecretKey{31: 7}
	f := &fakeBlossom{sources: map[string]string{}, owned: map[string]string{}, uploads: map[string]int{}, deletes: map[string]int{}, failDeletes: map[string]bool{}, loseUploadAck: map[string]bool{}}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		d := strings.TrimPrefix(r.URL.Path, "/")
		op := ""
		switch {
		case r.URL.Path == "/upload" && r.Method == "PUT":
			op = "upload"
			d = r.Header.Get("X-SHA-256")
		case r.Method == "DELETE":
			op = "delete"
		case r.URL.Path == "/list/"+k.Public().Hex() && r.Method == "GET":
			op = "list"
			d = ""
		}
		if op != "" {
			raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(r.Header.Get("Authorization"), "Nostr "))
			var ev nostr.Event
			if err != nil || json.Unmarshal(raw, &ev) != nil || ev.Kind != 24242 || ev.PubKey != k.Public() || !ev.CheckID() || !ev.VerifySignature() || !credentialScope(ev, op, d) {
				t.Errorf("bad keeper credential for %s: %v", op, err)
				w.WriteHeader(403)
				return
			}
		} else if r.Header.Get("Authorization") != "" {
			t.Error("credential leaked to read/source")
			w.WriteHeader(403)
			return
		}
		switch op {
		case "upload":
			if f.onUpload != nil {
				f.onUpload(d)
			}
			body, err := io.ReadAll(r.Body)
			if err != nil || hash(string(body)) != d {
				t.Error("upload was not byte-verified")
				w.WriteHeader(400)
				return
			}
			f.owned[d] = string(body)
			f.uploads[d]++
			if f.loseUploadAck[d] {
				w.WriteHeader(500)
				return
			}
			_ = json.NewEncoder(w).Encode(descriptor{Digest: d, Size: int64(len(body)), Uploaded: 100})
		case "delete":
			if f.failDeletes[d] {
				w.WriteHeader(500)
				return
			}
			delete(f.owned, d)
			f.deletes[d]++
			w.WriteHeader(204)
		case "list":
			blobs := []descriptor{}
			for sha, body := range f.owned {
				blobs = append(blobs, descriptor{Digest: sha, Size: int64(len(body)), Uploaded: 100})
			}
			_ = json.NewEncoder(w).Encode(blobs)
		default:
			body, exists := f.owned[d]
			if strings.HasPrefix(d, "source/") {
				body, exists = f.sources[strings.TrimPrefix(d, "source/")]
			}
			if !exists {
				w.WriteHeader(404)
				return
			}
			if strings.HasPrefix(d, "source/") {
				w.(http.Flusher).Flush()
			} // exercise streaming without Content-Length
			if r.Method != "HEAD" {
				_, _ = io.WriteString(w, body)
			}
		}
	}))
	t.Cleanup(f.server.Close)
	// The wire-protocol fixture exercises a disposable loopback server.
	// TestBlossomRejectsLoopbackBeforeConnect tests the untouched production guard.
	client, err := NewClient(f.server.URL, k)
	must(t, err)
	client.http, client.source = f.server.Client(), f.server.Client()
	return f, client
}

func credentialScope(ev nostr.Event, op, digest string) bool {
	got := map[string]string{}
	for _, tag := range ev.Tags {
		if len(tag) != 2 || got[tag[0]] != "" {
			return false
		}
		got[tag[0]] = tag[1]
	}
	expiry, err := strconv.ParseInt(got["expiration"], 10, 64)
	length := 3
	if digest != "" {
		length++
	}
	return len(got) == length && got["t"] == op && got["x"] == digest && got["server"] == "127.0.0.1" && err == nil && expiry == int64(ev.CreatedAt)+300
}

func (f *fakeBlossom) source(digest, data string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sources[digest] = data
	return f.server.URL + "/source/" + digest
}
func (f *fakeBlossom) expect(t *testing.T, digest string, owned bool, uploads, deletes int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.owned[digest]; ok != owned || f.uploads[digest] != uploads || f.deletes[digest] != deletes {
		t.Fatalf("%s ownership %v (want %v), uploads %d (want %d), deletes %d (want %d)", digest, ok, owned, f.uploads[digest], uploads, f.deletes[digest], deletes)
	}
}
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestBlossomKeeperRetention(t *testing.T) {
	f, client := fakeKeeper(t)
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "keeper.sqlite")
	f.onUpload = func(digest string) {
		disk, err := openJournal(dbPath+".claims", client.base, client.key.Public().Hex())
		if err != nil {
			t.Errorf("upload without readable ownership journal: %v", err)
			return
		}
		if _, ok := disk.Claims[digest]; !ok {
			t.Errorf("upload began without durable intent for %s", digest)
		}
	}
	db, err := store.Open(dbPath)
	must(t, err)
	defer func() { db.Close() }()
	raw := &slicestore.SliceStore{}
	must(t, raw.Init())
	defer raw.Close()
	owner := nostr.SecretKey{31: 1}
	outsider := nostr.SecretKey{31: 2}
	coord := func(repo string) nostrauthz.RepositoryCoordinate {
		return nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Public().Hex(), RepoID: repo}
	}
	clock := time.Unix(1_800_000_000, 0)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	var admission *repoadmission.Service
	var svc *Service
	reopen := func() {
		lifecycle, err := repolifecycle.New("wss://relay.example/", false, func() time.Time { return clock })
		must(t, err)
		admission = repoadmission.New(db, raw, func(_ context.Context, in repoadmission.Input) (repoadmission.Decision, error) {
			for _, tag := range in.Event.Tags {
				if len(tag) > 1 && tag[0] == "d" {
					return repoadmission.Decision{Coordinate: coord(tag[1])}, nil
				}
			}
			return repoadmission.Decision{Coordinate: coord("one")}, nil
		}, nil, repoadmission.WithClock(func() time.Time { return clock }), repoadmission.WithLifecycle(lifecycle, 90*24*time.Hour),
			repoadmission.WithLifecycleArchive(func(context.Context, store.LifecycleHeldRecord) error { return nil }))
		svc, err = New(db, admission, nil, client, store.BlossomQuotas{Member: 6, NonMember: 6}, logger, dbPath+".claims")
		must(t, err)
		svc.now = func() time.Time { return clock }
		svc.maxBytes = 8
	}
	reopen()
	sequence := 0
	signed := func(key nostr.SecretKey, kind nostr.Kind, repo string, tags ...nostr.Tag) nostr.Event {
		sequence++
		ev := nostr.Event{Kind: kind, CreatedAt: nostr.Timestamp(clock.Unix() - 1000 + int64(sequence)), Content: "fixture-" + strconv.Itoa(sequence), Tags: append(nostr.Tags{{"d", repo}}, tags...)}
		must(t, ev.Sign(key))
		return ev
	}
	submit := func(ev nostr.Event) {
		ok, err := admission.Submit(ctx, repoadmission.Input{Event: ev})
		if err != nil || !ok {
			t.Fatalf("accept %d: %v, %v", ev.Kind, ok, err)
		}
	}
	drain := func() {
		stop := signed(owner, 1, "unhosted")
		submit(stop)
		c, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		seen := false
		admission.RunConsumer(c, Consumer, logger, func(ctx context.Context, i repoadmission.FeedItem) error {
			if i.EventID == stop.ID.Hex() {
				seen = true
				cancel()
				return nil
			}
			return svc.Handle(ctx, i)
		})
		if !seen {
			t.Fatal("keeper feed did not reach next item")
		}
		row, err := db.NextAdmissionFeed(ctx, Consumer)
		must(t, err)
		if row.EventID != stop.ID.Hex() {
			t.Fatalf("unacknowledged item is not the test marker: %s", row.EventID)
		}
		must(t, db.AckAdmissionFeed(ctx, Consumer, row.Seq))
	}
	work := func() {
		for range 100 {
			worked, err := svc.step(ctx)
			must(t, err)
			if !worked {
				return
			}
		}
		t.Fatal("keeper work did not quiesce")
	}
	media := func(key nostr.SecretKey, repo, data string) nostr.Event {
		d := hash(data)
		return signed(key, 1, repo, nostr.Tag{"imeta", "x " + d, "url " + f.source(d, data)})
	}
	place := func(repo string, hooked bool) {
		must(t, db.UpsertMapping(ctx, store.Mapping{Npub: owner.Public().Hex(), Pubkey: owner.Public().Hex(), RepoID: repo, Owner: "fixture", RepoName: repo, GiteaRepoID: 1, HookInstalled: hooked}))
	}
	place("one", true)
	place("two", true)
	submit(signed(owner, 30617, "one"))
	submit(signed(owner, 30617, "two"))
	a := media(owner, "one", "abc")
	b := media(outsider, "two", "abc")
	submit(a)
	submit(b)
	drain()
	work()
	d := hash("abc")
	f.expect(t, d, true, 1, 0)
	refs, err := db.BlossomRefs(ctx, d)
	must(t, err)
	pools := map[string]string{}
	for _, r := range refs {
		pools[r.Coordinate] = r.Pool
	}
	if pools[coord("one").String()] != "member" || pools[coord("two").String()] != "nonmember" {
		t.Fatalf("wrong shared refs: %+v", refs)
	}
	// Trigger durable suppression and restoration records. The same feed
	// callback is used regardless of which admission policy parked the item.
	stageSuppression := func(ev nostr.Event, repo string) store.AdmissionRecord {
		mutation := signed(owner, 1, repo)
		payload, err := json.Marshal(mutation)
		must(t, err)
		row := store.AdmissionRecord{ID: mutation.ID.Hex(), Coordinate: coord(repo).String(), Kind: 1, Phase: "intent", Created: int64(mutation.CreatedAt), Raw: payload, Received: clock.UnixMilli()}
		must(t, db.WriteAdmission(ctx, row, nil, []string{ev.ID.Hex()}))
		return row
	}
	suppress := func(ev nostr.Event, repo string) store.AdmissionRecord {
		row := stageSuppression(ev, repo)
		drain()
		work()
		return row
	}
	first := suppress(a, "one")
	f.expect(t, d, true, 1, 0)
	second := suppress(b, "two")
	f.expect(t, d, false, 1, 1)
	must(t, db.AbortAdmission(ctx, first.ID, []string{a.ID.Hex()}))
	drain()
	work()
	f.expect(t, d, true, 2, 1)
	must(t, db.AbortAdmission(ctx, second.ID, []string{b.ID.Hex()}))
	drain()
	work()
	f.expect(t, d, true, 2, 1)
	// Advance time deterministically so oldest-eligible ordering is testable.
	clock = clock.Add(time.Minute)
	old := media(owner, "one", "def")
	submit(old)
	drain()
	work()
	clock = clock.Add(time.Minute)
	fresh := media(owner, "two", "ghi")
	submit(fresh)
	drain()
	work()
	f.expect(t, d, true, 2, 1) // shared, hence not eligible
	f.expect(t, hash("def"), true, 1, 0)
	f.expect(t, hash("ghi"), false, 0, 0)
	bad := hash("jkl")
	big := hash("oversized-data")
	overquota := hash("1234567")
	failedEvents := map[string]nostr.Event{}
	for _, p := range []struct{ digest, data string }{{bad, "tamper"}, {big, "oversized-data"}, {overquota, "1234567"}} {
		event := signed(owner, 1063, "one", nostr.Tag{"x", p.digest}, nostr.Tag{"url", f.source(p.digest, p.data)})
		submit(event)
		failedEvents[p.digest] = event
	}
	drain()
	work()
	for _, sha := range []string{bad, big, overquota} {
		f.expect(t, sha, false, 0, 0)
	}
	index, err := db.BlossomIndex(ctx)
	must(t, err)
	for _, blob := range index {
		if blob.Digest == bad || blob.Digest == big || blob.Digest == overquota {
			if blob.Size != 0 || blob.Attempts != 1 {
				t.Fatalf("rejected blob charged or not retried: %+v", blob)
			}
		}
	}
	clock = clock.Add(time.Minute)
	work()
	index, err = db.BlossomIndex(ctx)
	must(t, err)
	for _, blob := range index {
		if (blob.Digest == bad || blob.Digest == big) && blob.Attempts != 1 {
			t.Fatalf("permanent refusal retried: %+v", blob)
		}
	}
	suppress(failedEvents[bad], "one")
	f.expect(t, bad, false, 0, 0) // an unverified digest never acquires DELETE authority
	// Restart with a due acquisition and reconcile a missing claim and an
	// unknown keeper-owned claim against the durable database.
	restart := media(outsider, "two", "mno")
	submit(restart)
	drain()
	must(t, db.Close())
	db, err = store.Open(dbPath)
	must(t, err)
	reopen()
	f.mu.Lock()
	delete(f.owned, d)
	unknown := hash("unowned")
	f.owned[unknown] = "unowned"
	f.mu.Unlock()
	must(t, svc.reconcile(ctx))
	work()
	f.expect(t, d, true, 3, 1)
	f.expect(t, unknown, true, 0, 0)
	svc.quotas.Member = 64 // make an unguarded adoption fit
	unownedRef := media(owner, "one", "unowned")
	submit(unownedRef)
	drain()
	work()
	suppress(unownedRef, "one")
	f.expect(t, unknown, true, 0, 0)
	svc.quotas.Member = 6
	f.expect(t, hash("mno"), true, 1, 0)
	// A contributor submission with no hosted mapping must acknowledge and
	// leave the following event free to reach the consumer.
	sha := hash("zzz")
	tip := strings.Repeat("b", 40)
	target := coord("unhosted").String()
	contributor := nostr.SecretKey{31: 6}
	skipped := signed(contributor, 1618, "unhosted", nostr.Tag{"a", target}, nostr.Tag{"c", tip}, nostr.Tag{"imeta", "x " + sha, "url " + f.source(sha, "zzz")})
	// Install the finalized GRASP-06 journal fixture without starting a Git
	// HTTP service. RunConsumer reads the real contributor marker itself.
	must(t, db.PrepareSubmission(ctx, store.SubmissionCandidate{ID: skipped.ID.Hex(), Submitter: contributor.Public().Hex(), Identifier: "unhosted", Commit: tip, Expires: clock.Add(time.Hour)}, target, clock))
	prPayload, err := json.Marshal(skipped)
	must(t, err)
	pr := store.AdmissionRecord{ID: skipped.ID.Hex(), Coordinate: target, Kind: 1618, Phase: "intent", Raw: prPayload, Created: int64(skipped.CreatedAt), Received: clock.UnixMilli()}
	must(t, db.WriteSubmissionAdmission(ctx, pr, nil))
	must(t, raw.SaveEvent(skipped))
	must(t, db.FinishAdmission(ctx, pr, false))
	drain()
	work()
	f.expect(t, hash("zzz"), false, 0, 0)

	// A live policy reload changes the visibility predicate without emitting
	// per-event feed rows in this baseline. Reconcile both directions.
	blacklisted := true
	db.ConfigureArchiveAccess(func(c string) bool { return blacklisted && c == coord("two").String() }, false)
	must(t, svc.reconcile(ctx))
	work()
	f.expect(t, d, true, 3, 1)
	f.expect(t, hash("mno"), false, 1, 1)
	blacklisted = false
	must(t, svc.reconcile(ctx))
	work()
	f.expect(t, hash("mno"), true, 2, 1)

	// Exercise the actual lifecycle removal feed for kind 5 and kind 62.
	f.mu.Lock()
	f.failDeletes[hash("def")] = true
	f.mu.Unlock()
	submit(signed(owner, 5, "one", nostr.Tag{"e", old.ID.Hex()}))
	drain()
	work()
	f.expect(t, hash("def"), true, 1, 0)
	if svc.journal.fits(hash("new"), claim{Size: 3, Pool: "member"}, svc.quotas) {
		t.Fatal("failed DELETE freed quota")
	}
	f.mu.Lock()
	delete(f.failDeletes, hash("def"))
	f.mu.Unlock()
	clock = clock.Add(5 * time.Second)
	work()
	f.expect(t, hash("def"), false, 1, 1)
	submit(signed(outsider, 62, "two", nostr.Tag{"relay", "ALL_RELAYS"}))
	drain()
	work()
	f.expect(t, hash("mno"), false, 2, 2)
	f.expect(t, d, true, 3, 1)

	svc.quotas.Member = 32
	hold := media(owner, "one", "hold")
	submit(hold)
	drain()
	work()
	f.expect(t, hash("hold"), true, 1, 0)
	request := signed(owner, 5, "one", nostr.Tag{"e", hold.ID.Hex()})
	payload, err := json.Marshal(request)
	must(t, err)
	must(t, db.WriteLifecycleIntent(ctx, store.AdmissionRecord{
		ID: request.ID.Hex(), Kind: 5, Raw: payload, Created: int64(request.CreatedAt), Received: clock.UnixMilli(),
	}, owner.Public().Hex(), store.LifecycleRequestWindows{ServedUntil: clock.Add(time.Hour).UnixMilli(), RetainUntil: clock.Add(2 * time.Hour).UnixMilli()}, nil, store.LifecycleEffects{
		Hold: []string{hold.ID.Hex()}, HoldingUntil: clock.Add(time.Hour).UnixMilli(),
	}))
	drain()
	work()
	f.expect(t, hash("hold"), false, 1, 1)

	// Acceptance of B precedes the release decision, but its feed item is
	// deliberately left behind A's dropped edge.
	lagA, lagB := media(owner, "one", "lag"), media(owner, "two", "lag")
	submit(lagA)
	drain()
	work()
	stageSuppression(lagA, "one")
	submit(lagB)
	must(t, svc.Handle(ctx, repoadmission.FeedItem{EventID: lagA.ID.Hex(), Coordinate: coord("one"), Visible: false}))
	work()
	f.expect(t, hash("lag"), true, 1, 0)
	drain()
	clock = clock.Add(time.Second)
	work()
	f.expect(t, hash("lag"), true, 1, 0)

	// Ordinary accepted media cannot bypass placement, and loss of a
	// provisioned mapping removes a previously acquired claim.
	plain := media(owner, "no-placement", "plain")
	submit(plain)
	drain()
	work()
	f.expect(t, hash("plain"), false, 0, 0)
	place("no-placement", true)
	must(t, svc.reconcile(ctx))
	work()
	f.expect(t, hash("plain"), true, 1, 0)
	place("no-placement", false)
	must(t, svc.reconcile(ctx))
	work()
	f.expect(t, hash("plain"), false, 1, 1)

	// One-way invitees never charge member space. A confirmed writer shares
	// one member charge with the invitee, then reclassifies on revocation.
	invite, confirmed := nostr.SecretKey{31: 9}, nostr.SecretKey{31: 10}
	svc.quotas.NonMember = 32
	place("roles", true)
	submit(signed(owner, 30617, "roles", nostr.Tag{"maintainers", invite.Public().Hex(), confirmed.Public().Hex()}))
	submit(signed(confirmed, 30617, "roles", nostr.Tag{"maintainers", owner.Public().Hex()}))
	submit(media(invite, "roles", "role"))
	drain()
	work()
	role := hash("role")
	if svc.journal.Claims[role].Pool != "nonmember" {
		t.Fatal("one-way invitee was charged as member")
	}
	submit(media(confirmed, "roles", "role"))
	drain()
	work()
	if svc.journal.Claims[role].Pool != "member" {
		t.Fatal("mixed digest did not move into the member pool")
	}
	if !svc.journal.fits(hash("other"), claim{Size: 32, Pool: "nonmember"}, svc.quotas) {
		t.Fatal("mixed digest still charged against nonmember pool")
	}
	submit(signed(owner, 30617, "roles"))
	drain()
	work()
	if svc.journal.Claims[role].Pool != "nonmember" {
		t.Fatal("revoked author kept the member charge")
	}
	f.expect(t, role, true, 1, 0)

	// A response lost after storage is not authorization to DELETE. Listing
	// proves the bytes are present, not which operation established the claim.
	uncertain := media(owner, "one", "unclear")
	unclear := hash("unclear")
	f.mu.Lock()
	f.loseUploadAck[unclear] = true
	f.mu.Unlock()
	submit(uncertain)
	drain()
	work()
	if svc.journal.Claims[unclear].Confirmed {
		t.Fatal("failed upload response was treated as a receipt")
	}
	suppress(uncertain, "one")
	must(t, svc.reconcile(ctx))
	work()
	f.expect(t, unclear, true, 1, 0)
}

func TestPendingReferenceCaps(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "pending.sqlite"))
	must(t, err)
	defer db.Close()
	now := time.Unix(1800000000, 0)
	add := func(i, repo int) error {
		id := strconv.Itoa(i)
		ref := store.BlossomRef{EventID: hash("event" + id), Coordinate: strconv.Itoa(repo), Pool: "nonmember"}
		return db.BlossomTrack(ctx, hash("blob"+id), ref, now.UnixMilli(), now, false)
	}
	for i := 0; i < store.MaxBlossomPendingPerCoordinate; i++ {
		must(t, add(i, 0))
	}
	if err := add(-1, 0); !errors.Is(err, store.ErrBlossomPending) {
		t.Fatalf("coordinate limit: %v", err)
	}
	for i := store.MaxBlossomPendingPerCoordinate; i < store.MaxBlossomPendingGlobal; i++ {
		must(t, add(i, i/store.MaxBlossomPendingPerCoordinate))
	}
	if err := add(-2, -1); !errors.Is(err, store.ErrBlossomPending) {
		t.Fatalf("global limit: %v", err)
	}
	// A verified journaled digest doesn't create distinct unverified work.
	// These edges still have to protect it, even at the pending limit.
	must(t, db.BlossomTrack(ctx, hash("blob0"), store.BlossomRef{EventID: hash("new event"), Coordinate: "0", Pool: "nonmember"}, now.UnixMilli(), now, true))
}

func TestSupersededFailureDoesNotStopNewSource(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1800000000, 0)
	db, err := store.Open(filepath.Join(t.TempDir(), "work.sqlite"))
	must(t, err)
	defer db.Close()
	digest := hash("blob")
	must(t, db.BlossomTrack(ctx, digest, store.BlossomRef{EventID: "old", Coordinate: "repo", Pool: "nonmember"}, now.UnixMilli(), now, false))
	attempt, ok, err := db.BlossomNext(ctx, now)
	must(t, err)
	if !ok {
		t.Fatal("missing attempt")
	}
	must(t, db.BlossomTrack(ctx, digest, store.BlossomRef{EventID: "new", Coordinate: "repo", Pool: "nonmember"}, now.UnixMilli(), now, false))
	must(t, db.BlossomStop(ctx, digest, attempt.Revision))
	next, ok, err := db.BlossomNext(ctx, now)
	must(t, err)
	if !ok || next.Revision == attempt.Revision {
		t.Fatal("stale failure suppressed newer work")
	}
}

func TestBlossomRejectsLoopbackBeforeConnect(t *testing.T) {
	var connections atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := newClient(server.URL, nostr.SecretKey{31: 7}, roots)
	must(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodHead, server.URL, nil)
	must(t, err)
	resp, err := client.http.Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if !errors.Is(err, safefetch.ErrPolicy) || connections.Load() != 0 {
		t.Fatalf("wanted policy rejection before connect, got %v, connections=%d", err, connections.Load())
	}
	if _, err := client.fetch(t.Context(), server.URL, hash("a"), 8, false); !errors.Is(err, errPermanent) || connections.Load() != 0 {
		t.Fatalf("source guard did not reject before connect: %v", err)
	}
	// Prove the endpoint itself is reachable and has a trusted fixture cert.
	resp, err = server.Client().Do(req)
	must(t, err)
	resp.Body.Close()
	if connections.Load() == 0 {
		t.Fatal("positive control did not connect")
	}
}

func TestRejectedStructuredDeclarationsCannotFallBack(t *testing.T) {
	a, b := hash("a"), hash("b")
	source := "https://media.example/" + a
	for _, ev := range []nostr.Event{
		{Kind: 1, Tags: nostr.Tags{{"imeta", "x " + a, "x " + b, "url " + source}}},
		{Kind: 1063, Tags: nostr.Tags{{"x", a}, {"x", b}, {"url", source}}},
		{Kind: 1, Tags: nostr.Tags{{"imeta", "x " + a, "x " + a, "url " + source}}},
		{Kind: 1063, Tags: nostr.Tags{{"x", b}, {"url", source}}},
		{Kind: 9842, Content: source, Tags: nostr.Tags{{"logs", source}}},
	} {
		if got := references(ev); len(got) != 0 {
			t.Errorf("kind %d leaked rejected reference: %v", ev.Kind, got)
		}
	}
}

func TestReferenceFormats(t *testing.T) {
	digest := hash("blob")
	source := "https://example.net/" + digest
	for _, e := range []nostr.Event{
		{Kind: 1063, Tags: nostr.Tags{{"x", digest}, {"url", source}}},
		{Kind: 30063, Tags: nostr.Tags{{"url", source + ".zip"}}},
		{Content: fmt.Sprintf("![file](%s.jpg).", source)},
		{Content: "blossom:" + digest + ".png?xs=example.net"},
		{Kind: 9841, Tags: nostr.Tags{{"logs", source}}},
		{Kind: 39846, Tags: nostr.Tags{{"artifacts", source}}},
	} {
		if got := references(e); len(got) != 1 || len(got[digest]) != 1 {
			t.Errorf("missing reference: %+v: %v", e, got)
		}
	}
	if got := references(nostr.Event{Kind: 9841, Content: source}); len(got) != 0 {
		t.Fatalf("CI log tail became a reference: %v", got)
	}
}
