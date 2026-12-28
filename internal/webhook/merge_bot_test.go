package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"git.sharegap.net/cascadia/cascadia-go/board"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestMergeGate(t *testing.T) {
	bridge := &gitea.User{ID: 70, Login: "bridge"}
	external := &gitea.User{ID: 71, Login: "External-CI"}
	worker := &gitea.User{ID: 72, Login: "worker"}
	for _, tt := range []struct {
		name     string
		statuses []gitea.CommitStatus
		required []string
		want     string
	}{
		{"no statuses", nil, nil, "pending"},
		{"missing context", []gitea.CommitStatus{{Context: "lint", State: "success", Creator: bridge}}, []string{"test"}, "pending"},
		{"pending", []gitea.CommitStatus{{Context: "test", State: "pending", Creator: bridge}}, nil, "pending"},
		{"failure beats pending", []gitea.CommitStatus{{Context: "test", State: "pending", Creator: bridge}, {Context: "lint", State: "failure", Creator: bridge}}, nil, "failure"},
		{"newest revision", []gitea.CommitStatus{{Context: "test", State: "success", Creator: bridge}, {Context: "test", State: "failure", Creator: bridge}}, nil, "success"},
		{"explicit contexts", []gitea.CommitStatus{{Context: "test", State: "success", Creator: bridge}, {Context: "lint", State: "error", Creator: bridge}}, []string{"test"}, "success"},
		{"ignore own status", []gitea.CommitStatus{{Context: mergeContext, State: "failure", Creator: bridge}}, nil, "pending"},
		{"warning", []gitea.CommitStatus{{Context: "test", State: "warning", Creator: bridge}}, nil, "failure"},
		{"missing creator", []gitea.CommitStatus{{Context: "test", State: "success"}}, []string{"test"}, "pending"},
		{"untrusted success", []gitea.CommitStatus{{Context: "test", State: "success", Creator: worker}}, []string{"test"}, "pending"},
		{"untrusted contexts absent by default", []gitea.CommitStatus{{Context: "extra", State: "failure", Creator: worker}, {Context: "test", State: "success", Creator: bridge}}, nil, "success"},
		{"newer untrusted failure", []gitea.CommitStatus{{Context: "test", State: "failure", Creator: worker}, {Context: "test", State: "success", Creator: external}}, []string{"test"}, "success"},
		{"untrusted success over trusted pending", []gitea.CommitStatus{{Context: "test", State: "success", Creator: worker}, {Context: "test", State: "pending", Creator: external}}, nil, "pending"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, _ := mergeGate(tt.statuses, tt.required, bridge.ID, []string{"external-ci"}); got != tt.want {
				t.Fatalf("got %s; want %s", got, tt.want)
			}
		})
	}
}

func TestMergeBotChecksSetting(t *testing.T) {
	owner, grant, bot := nostr.Generate(), nostr.Generate(), nostr.Generate()
	for _, tt := range []struct{ name, gate, want string }{
		{"unknown value", "checks: sometimes", "invalid checks setting"},
		{"none with required contexts", "checks: none\n    required_contexts: [test]", "cannot be combined"},
		{"none with status creators", "checks: none\n    status_creators: [ci]", "cannot be combined"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "bot.yaml")
			body := fmt.Sprintf("board_relay: ws://127.0.0.1:1\nboard_owner: %q\ngrant_author: %q\nrepositories:\n  fleet/example:\n    protected_branch: main\n    %s\n",
				owner.Public().Hex(), grant.Public().Hex(), tt.gate)
			if err := os.WriteFile(file, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := NewMergeBot(context.Background(), file, t.TempDir(), nil, nil, gitea.NewClient("http://127.0.0.1:1", ""), mergeTestSigner{bot}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v; want an error containing %q", err, tt.want)
			}
		})
	}
}

func TestMergeTaskRefusal(t *testing.T) {
	open := board.TaskView{Status: nostr.KindStatusOpen, Holder: "holder", Expires: 2}
	for _, tt := range []struct {
		name, actor, reason string
		edit                func(*board.TaskView) *board.TaskView
	}{
		{"missing task", "holder", "No unambiguous task", func(*board.TaskView) *board.TaskView { return nil }},
		{"unlinked", "", "no linked", nil},
		{"nonholder", "other", "live board grant", nil},
		{"expired", "holder", "live board grant", func(v *board.TaskView) *board.TaskView { v.Expires = 1; return v }},
		{"closed", "holder", "not open", func(v *board.TaskView) *board.TaskView { v.Status = nostr.KindStatusClosed; return v }},
		{"needs human", "holder", "Protected task", func(v *board.TaskView) *board.TaskView { v.Labels = []string{"needs-human"}; return v }},
		{"protected class", "holder", "Protected task", func(v *board.TaskView) *board.TaskView { v.Labels = []string{"protected-class"}; return v }},
		{"holder", "holder", "", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			copy := open
			view := &copy
			if tt.edit != nil {
				view = tt.edit(view)
			}
			if got := mergeTaskRefusal(view, tt.actor, 1); (tt.reason == "" && got != "") || !strings.Contains(got, tt.reason) {
				t.Fatalf("got %q; want %q", got, tt.reason)
			}
		})
	}
}

type mergeTestSigner struct{ key nostr.SecretKey }

func (s mergeTestSigner) PublicKey() string                                 { return s.key.Public().Hex() }
func (s mergeTestSigner) SignEvent(_ context.Context, e *nostr.Event) error { return e.Sign(s.key) }

// closeDenyingSigner is a signer whose policy lacks the board close kind.
type closeDenyingSigner struct{ mergeTestSigner }

func (s closeDenyingSigner) SignEvent(ctx context.Context, e *nostr.Event) error {
	if e.Kind == nostr.KindStatusClosed {
		return errors.New("response error: policy.default_deny")
	}
	return s.mergeTestSigner.SignEvent(ctx, e)
}

func TestMergeBotBoardRelay(t *testing.T) {
	binary := os.Getenv("BOARD_RELAY_BINARY")
	if binary == "" {
		t.Skip("set BOARD_RELAY_BINARY to run the real board scenario")
	}
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	owner, holder, other, bot, grant := nostr.Generate(), nostr.Generate(), nostr.Generate(), nostr.Generate(), nostr.Generate()
	write := func(name, body string) string {
		t.Helper()
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	metadata := write("metadata.json", `{"name":"local board merge test"}`)
	policy := write("policy.json", fmt.Sprintf(`{"relay_metadata":%q,"metrics_listen":"","config_relays":[],
		"max_query_limit":1000,"max_event_content_size":100000,"max_event_indexable_tags":200,
		"event_rate_limit_per_minute":100,"event_rate_limit_burst":100,
		"query_rate_limit_tokens":100,"query_rate_limit_interval_seconds":1,"query_rate_limit_burst":100,
		"connection_rate_limit_per_minute":100,"connection_rate_limit_burst":100,
		"config_service_id":"cascadia-relay","config_scope":"fleet","config_policy_name":"rate-limits",
		"config_schema":"cascadia.config.rate-limits.v1","effective_config_version":1}`, metadata))
	keyPath := write("grant.key", grant.Hex())
	var addr string
	for {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = l.Addr().String()
		l.Close()
		if !strings.HasSuffix(addr, ":10547") {
			break
		}
	}
	_, port, _ := net.SplitHostPort(addr)
	relayURL := "ws://" + addr
	cmd := exec.CommandContext(ctx, binary)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "PORT=" + port, "DB_PATH=" + filepath.Join(dir, "relay-db"),
		"RELAY_POLICY_PATH=" + policy, "BOARD_ENABLED=true", "BOARD_OWNER_PUBKEY=" + owner.Public().Hex(),
		"BOARD_GRANT_SECRET_FILE=" + keyPath, "BOARD_GRANT_TTL=2m"}
	logFile, err := os.OpenFile(filepath.Join(dir, "relay.log"), os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait(); close(exited) }()
	defer func() { _ = cmd.Process.Kill(); <-exited }()
	client := http.Client{Timeout: time.Second}
	ready := time.NewTicker(20 * time.Millisecond)
	defer ready.Stop()
	for {
		res, err := client.Get("http://" + addr + "/health")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				break
			}
		}
		select {
		case err := <-exited:
			t.Fatalf("local board relay exited during startup: %v", err)
		case <-ctx.Done():
			t.Fatal("local board relay did not become healthy")
		case <-ready.C:
		}
	}
	r, err := nostr.RelayConnect(ctx, relayURL, nostr.RelayOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	publish := func(k nostr.SecretKey, e nostr.Event) {
		t.Helper()
		if err := e.Sign(k); err != nil {
			t.Fatal(err)
		}
		if err := r.Publish(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	publish(owner, nostr.Event{Kind: board.ListKind, CreatedAt: nostr.Now() - 1, Tags: nostr.Tags{
		{"d", board.RoleListID("worker")}, {"p", holder.Public().Hex()}, {"p", other.Public().Hex()},
	}})
	publish(owner, nostr.Event{Kind: board.ListKind, CreatedAt: nostr.Now() - 1, Tags: nostr.Tags{
		{"d", board.RoleListID("clerk")}, {"p", bot.Public().Hex()},
	}})
	st, err := store.Open(filepath.Join(dir, "bridge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for i, k := range []nostr.SecretKey{holder, other} {
		key := k.Public().Hex()
		if err := st.UpsertIdentityLink(ctx, store.NostrIdentityLink{Pubkey: key, Npub: key, GiteaUserID: int64(i + 1), GiteaUser: fmt.Sprintf("user%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		id, status, reason                                               string
		actor                                                            int64
		statusCreator, trustedLogin, checks                              string
		pusherIsBridge, signerDeniesClose                                bool
		stale, protected, needsHuman, wait, wrongRepo, unclaimed, closed bool
	}{
		{id: "holder", status: "success", actor: 1},
		{id: "nonholder", status: "success", actor: 2, reason: "live board grant"},
		{id: "unlinked", status: "success", actor: 999, reason: "no linked"},
		{id: "different-repo", status: "success", actor: 1, wrongRepo: true, reason: "No unambiguous task"},
		{id: "unclaimed", status: "success", actor: 1, unclaimed: true, reason: "live board grant"},
		{id: "closed", status: "success", actor: 1, closed: true, reason: "not open"},
		{id: "stale", status: "success", actor: 1, stale: true, reason: "rebase"},
		{id: "ci-failed", status: "failure", actor: 1, reason: "did not succeed"},
		{id: "close-not-signable", status: "success", actor: 1, signerDeniesClose: true},
		{id: "no-checks-ci-failed", status: "failure", actor: 1, checks: "none"},
		{id: "no-checks-ci-pending", status: "pending", actor: 1, checks: "none"},
		{id: "no-checks-nonholder", status: "success", actor: 2, checks: "none", reason: "live board grant"},
		{id: "no-checks-protected", status: "success", actor: 1, checks: "none", protected: true, reason: "Protected path"},
		{id: "protected", status: "success", actor: 1, protected: true, reason: "Protected path"},
		{id: "needs-human", status: "success", actor: 1, needsHuman: true, reason: "Protected task"},
		{id: "wait", status: "pending", actor: 1, wait: true},
		{id: "untrusted-success", status: "success", actor: 1, statusCreator: "worker", wait: true},
		{id: "untrusted-failure", status: "success", actor: 1, statusCreator: "external-ci", trustedLogin: "external-ci"},
		{id: "trusted-pusher", status: "success", actor: 1, trustedLogin: "user1", reason: "status writers may not land"},
		{id: "bridge-pusher", status: "success", actor: 1, pusherIsBridge: true, reason: "status writers may not land"},
	} {
		t.Run(tt.id, func(t *testing.T) {
			repoName := "fleet/" + tt.id
			label := "repo:" + repoName
			if tt.wrongRepo {
				label = "repo:fleet/elsewhere"
			}
			labels := []string{label}
			if tt.needsHuman {
				labels = append(labels, "needs-human")
			}
			task, err := board.NewTask(nostr.Now()-1, tt.id, "test task", labels, nil)
			if err != nil {
				t.Fatal(err)
			}
			publish(owner, task)
			ref := "30900:" + owner.Public().Hex() + ":" + tt.id
			if !tt.unclaimed {
				claim, err := board.NewClaim(nostr.Now(), ref)
				if err != nil {
					t.Fatal(err)
				}
				publish(holder, claim)
			}
			if tt.closed {
				closeEvent, err := board.NewStatus(nostr.Now(), nostr.KindStatusClosed, ref, "closed before push")
				if err != nil {
					t.Fatal(err)
				}
				publish(owner, closeEvent)
			}

			bare := filepath.Join(dir, repoName+".git")
			git := func(args ...string) string {
				t.Helper()
				out, err := exec.CommandContext(ctx, "git", args...).CombinedOutput()
				if err != nil {
					t.Fatalf("git %v: %v: %s", args, err, out)
				}
				return strings.TrimSpace(string(out))
			}
			git("init", "--bare", bare)
			git("--git-dir", bare, "config", "grasp.mergeBotProtectedRef", "refs/heads/main")
			work := filepath.Join(dir, tt.id)
			git("init", "-b", "main", work)
			git("-C", work, "config", "user.email", "test@example.invalid")
			git("-C", work, "config", "user.name", "Local Fixture")
			git("-C", work, "commit", "--allow-empty", "-m", "base")
			old := git("-C", work, "rev-parse", "HEAD")
			branch := "refs/heads/task/" + tt.id
			name := "ordinary"
			if tt.protected {
				name = "protected.txt"
			}
			if err := os.WriteFile(filepath.Join(work, name), []byte("candidate"), 0600); err != nil {
				t.Fatal(err)
			}
			git("-C", work, "add", name)
			git("-C", work, "commit", "-m", "candidate")
			sha := git("-C", work, "rev-parse", "HEAD")
			git("-C", work, "push", bare, "HEAD:"+branch)
			git("-C", work, "reset", "--hard", old)
			if tt.stale {
				git("-C", work, "commit", "--allow-empty", "-m", "advanced main")
				old = git("-C", work, "rev-parse", "HEAD")
			}
			git("-C", work, "push", bare, "HEAD:refs/heads/main")

			bridge := &gitea.User{ID: 70, Login: "bridge"}
			if tt.pusherIsBridge {
				bridge.ID = tt.actor
			}
			worker := &gitea.User{ID: 1, Login: "user1"}
			creator := bridge
			switch tt.statusCreator {
			case "worker":
				creator = worker
			case "external-ci":
				creator = &gitea.User{ID: 71, Login: "External-CI"}
			}
			statuses := []gitea.CommitStatus{{Context: "test", State: tt.status, Creator: creator}}
			if tt.id == "untrusted-failure" {
				statuses = append([]gitea.CommitStatus{{Context: "test", State: "failure", Creator: worker}}, statuses...)
			}
			writes := make(chan gitea.CommitStatus, 10)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch {
				case req.Method == http.MethodGet && req.URL.Path == "/api/v1/user":
					_ = json.NewEncoder(w).Encode(bridge)
				case req.Method == http.MethodGet && req.URL.Path == "/api/v1/repos/"+repoName+"/commits/"+sha+"/statuses":
					if req.URL.Query().Get("page") != "1" {
						_ = json.NewEncoder(w).Encode([]gitea.CommitStatus{})
						return
					}
					_ = json.NewEncoder(w).Encode(statuses)
				case req.Method == http.MethodPost && req.URL.Path == "/api/v1/repos/"+repoName+"/statuses/"+sha:
					var status gitea.CommitStatus
					if json.NewDecoder(req.Body).Decode(&status) != nil {
						w.WriteHeader(400)
						return
					}
					writes <- status
					w.WriteHeader(201)
				default:
					http.NotFound(w, req)
				}
			}))
			defer api.Close()
			gate := fmt.Sprintf("required_contexts: [test]\n    status_creators: [%q]", tt.trustedLogin)
			if tt.checks != "" {
				gate = "checks: " + tt.checks
			}
			cfg := write(tt.id+".yaml", fmt.Sprintf("board_relay: %q\nboard_owner: %q\ngrant_author: %q\nrepositories:\n  %s:\n    protected_branch: main\n    %s\n    protected_paths: ['protected.*']\n", relayURL, owner.Public().Hex(), grant.Public().Hex(), repoName, gate))
			b, err := NewMergeBot(ctx, cfg, dir, st, st, gitea.NewClient(api.URL, ""), mergeTestSigner{bot}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatal(err)
			}
			p := PushPayload{Ref: branch, After: sha, Pusher: User{ID: tt.actor, Login: fmt.Sprintf("user%d", tt.actor)}}
			raw, _ := json.Marshal(p)
			at := time.Now()
			if tt.signerDeniesClose {
				// The refusal must be visible on the commit, land nothing, and
				// be returned so the delivery is retried.
				b.signer = closeDenyingSigner{mergeTestSigner{bot}}
				err := b.push(ctx, store.Mapping{Owner: "fleet", RepoName: tt.id}, p, raw, at)
				if err == nil || !strings.Contains(err.Error(), "policy.default_deny") {
					t.Fatalf("got %v; want the signer's refusal", err)
				}
				select {
				case status := <-writes:
					if status.Context != mergeContext || status.State != "error" || !strings.Contains(status.Description, "refused to sign") {
						t.Fatalf("unexpected status %+v", status)
					}
				default:
					t.Fatal("a refused close signature left no commit status")
				}
				if got := git("--git-dir", bare, "rev-parse", "main"); got != old {
					t.Fatal("candidate landed without a signed close")
				}
				// Once the signer allows the kind, the retried delivery lands.
				b.signer = mergeTestSigner{bot}
				if err := b.push(ctx, store.Mapping{Owner: "fleet", RepoName: tt.id}, p, raw, at); err != nil {
					t.Fatal(err)
				}
				if got := git("--git-dir", bare, "rev-parse", "main"); got != sha {
					t.Fatalf("retry after the signer was fixed did not land: %s", got)
				}
				return
			}
			push := func() {
				t.Helper()
				if err := b.push(ctx, store.Mapping{Owner: "fleet", RepoName: tt.id}, p, raw, at); err != nil {
					t.Fatal(err)
				}
			}
			push()
			push() // replay of the persisted delivery
			checkStatus := func(state, reason string) {
				t.Helper()
				select {
				case status := <-writes:
					if status.Context != mergeContext || status.State != state || !strings.Contains(status.Description, reason) {
						t.Fatalf("unexpected status %+v", status)
					}
				default:
					t.Fatal("missing commit status")
				}
			}
			if tt.wait {
				checkStatus("pending", "Waiting")
				if got := git("--git-dir", bare, "rev-parse", "main"); got != old {
					t.Fatal("pending candidate landed")
				}
				// Reopen through the same store before the success notification.
				b, err = NewMergeBot(ctx, cfg, dir, st, st, gitea.NewClient(api.URL, ""), mergeTestSigner{bot}, slog.Default())
				if err != nil {
					t.Fatal(err)
				}
				statuses = []gitea.CommitStatus{{Context: "test", State: "success", Creator: bridge}}
				if err = b.StatusArrived(ctx, repoName, sha); err != nil {
					t.Fatal(err)
				}
			}
			head := git("--git-dir", bare, "rev-parse", "main")
			if tt.reason != "" {
				checkStatus("failure", tt.reason)
				if head != old {
					t.Fatalf("refusal changed protected head")
				}
				{
					comments, err := boardRead(ctx, r, nostr.Filter{Kinds: []nostr.Kind{nostr.KindComment}, Tags: nostr.TagMap{"a": {ref}}}, mergeTestSigner{bot}.SignEvent)
					if err != nil || len(comments) != 1 || !strings.Contains(comments[0].Content, tt.reason) {
						t.Fatalf("want one refusal comment, got %d, err %v", len(comments), err)
					}
				}
			} else {
				checkStatus("success", "closed")
				if head != sha {
					t.Fatalf("merge landed %s, want %s", head, sha)
				}
				events, err := boardRead(ctx, r, nostr.Filter{Kinds: []nostr.Kind{nostr.KindStatusClosed}, Tags: nostr.TagMap{"a": {ref}}}, mergeTestSigner{bot}.SignEvent)
				if err != nil || len(events) != 1 || board.TagValue(events[0], "t") != "commit:"+sha || events[0].PubKey != bot.Public() {
					t.Fatalf("missing exact merge close: %d events, err %v", len(events), err)
				}
			}
			if len(writes) != 0 {
				t.Fatal("duplicate status delivery")
			}
		})
	}
}
