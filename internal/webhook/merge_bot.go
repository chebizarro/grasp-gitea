package webhook

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"git.sharegap.net/cascadia/cascadia-go/board"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/publisher"
	"github.com/sharegap/grasp-gitea/internal/store"
	"gopkg.in/yaml.v3"
)

const mergeContext = "grasp/merge-bot"

// checksNone lands a branch on the grant and task rules alone, without
// reading commit statuses. The pusher is expected to have run the tests.
const checksNone = "none"

type mergeRepo struct {
	ProtectedBranch  string   `yaml:"protected_branch"`
	RequiredContexts []string `yaml:"required_contexts"`
	StatusCreators   []string `yaml:"status_creators"`
	ProtectedPaths   []string `yaml:"protected_paths"`
	Checks           string   `yaml:"checks"`
}

type mergeConfig struct {
	BoardRelay   string               `yaml:"board_relay"`
	BoardOwner   string               `yaml:"board_owner"`
	GrantAuthor  string               `yaml:"grant_author"`
	Repositories map[string]mergeRepo `yaml:"repositories"`
}

type mergeForge interface {
	ListCommitStatuses(context.Context, string, string, string) ([]gitea.CommitStatus, error)
	CreateCommitStatus(context.Context, string, string, string, gitea.CommitStatus) error
}

// MergeBot uses the bridge's authenticated webhook and CI status delivery paths.
type MergeBot struct {
	mu                      sync.Mutex
	cfg                     mergeConfig
	owner, grantAuthor, key nostr.PubKey
	st                      *store.SQLiteStore
	identities              ActorIdentityLookup
	forge                   mergeForge
	statusAccountID         int64
	signer                  publisher.ServerSigner
	dir                     string
	logger                  *slog.Logger
	republish               func(context.Context, int64) error
}

var mergeRepoName = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
var mergeSHA = regexp.MustCompile(`^([a-f0-9]{40}|[a-f0-9]{64})$`)

func NewMergeBot(ctx context.Context, configPath, dir string, st *store.SQLiteStore, identities ActorIdentityLookup, forge *gitea.Client, signer publisher.ServerSigner, logger *slog.Logger) (*MergeBot, error) {
	raw, err := os.Open(configPath)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	b := &MergeBot{st: st, identities: identities, forge: forge, signer: signer, dir: dir, logger: logger}
	dec := yaml.NewDecoder(raw)
	dec.KnownFields(true)
	if err := dec.Decode(&b.cfg); err != nil {
		return nil, err
	}
	if signer == nil || b.cfg.BoardRelay == "" || len(b.cfg.Repositories) == 0 {
		return nil, errors.New("merge bot requires a server signer, board relay, and repositories")
	}
	if b.owner, err = nostr.PubKeyFromHex(b.cfg.BoardOwner); err != nil {
		return nil, err
	}
	if b.grantAuthor, err = nostr.PubKeyFromHex(b.cfg.GrantAuthor); err != nil {
		return nil, err
	}
	if b.key, err = nostr.PubKeyFromHex(signer.PublicKey()); err != nil {
		return nil, err
	}
	for name, cfg := range b.cfg.Repositories {
		owner, repo, _ := strings.Cut(name, "/")
		if !mergeRepoName.MatchString(name) || owner == "." || owner == ".." || repo == "." || repo == ".." ||
			strings.HasPrefix(cfg.ProtectedBranch, "task/") ||
			exec.CommandContext(ctx, "git", "check-ref-format", "refs/heads/"+cfg.ProtectedBranch).Run() != nil {
			return nil, fmt.Errorf("invalid merge bot repository or protected branch: %s", name)
		}
		for _, pattern := range cfg.ProtectedPaths {
			if _, err := path.Match(pattern, ""); pattern == "" || err != nil {
				return nil, fmt.Errorf("invalid protected path glob for %s", name)
			}
		}
		for _, required := range cfg.RequiredContexts {
			if required == "" || required == mergeContext {
				return nil, fmt.Errorf("invalid required status context for %s", name)
			}
		}
		switch cfg.Checks {
		case "", "statuses":
		case checksNone:
			if len(cfg.RequiredContexts) != 0 || len(cfg.StatusCreators) != 0 {
				return nil, fmt.Errorf("checks: none cannot be combined with required_contexts or status_creators for %s", name)
			}
		default:
			return nil, fmt.Errorf("invalid checks setting for %s: use statuses or none", name)
		}
	}
	account, err := forge.CurrentUser(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolve merge bot Gitea API account: %w", err)
	}
	if account.ID <= 0 || strings.TrimSpace(account.Login) == "" {
		return nil, errors.New("could not resolve merge bot Gitea API account: missing user ID or login")
	}
	b.statusAccountID = account.ID
	return b, st.InitMergeAttempts(ctx)
}

func (h *Handler) SetMergeBot(b *MergeBot) { h.mergeBot = b }

// SetStatePublisher attaches the bridge's normal signed repository-state publication.
func (b *MergeBot) SetStatePublisher(republish func(context.Context, int64) error) {
	b.republish = republish
}

func (b *MergeBot) push(ctx context.Context, m store.Mapping, p PushPayload, raw []byte, at time.Time) error {
	repo := m.Owner + "/" + m.RepoName
	if _, ok := b.cfg.Repositories[repo]; !ok || !strings.HasPrefix(p.Ref, "refs/heads/task/") ||
		!mergeSHA.MatchString(p.After) || strings.Trim(p.After, "0") == "" || exec.CommandContext(ctx, "git", "check-ref-format", p.Ref).Run() != nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rows, err := b.st.MergeAttempts(ctx, repo, p.After)
	if err != nil {
		return err
	}
	for _, a := range rows {
		if a.Ref == p.Ref && a.At == at.UnixNano() {
			if a.State == "done" || a.State == "waiting" {
				return nil
			}
			return b.evaluate(ctx, a, p)
		}
	}
	a := store.MergeAttempt{Repo: repo, Ref: p.Ref, SHA: p.After, Push: raw, At: at.UnixNano()}
	return b.evaluate(ctx, a, p)
}

// CreateCommitStatus wakes waiting submissions only after the existing CI sink
// has persisted a status at Gitea. The bot's own statuses use the bare client.
func (b *MergeBot) CreateCommitStatus(ctx context.Context, owner, repo, sha string, status gitea.CommitStatus) error {
	if err := b.forge.CreateCommitStatus(ctx, owner, repo, sha, status); err != nil {
		return err
	}
	return b.StatusArrived(ctx, owner+"/"+repo, sha)
}

func (b *MergeBot) StatusArrived(ctx context.Context, repo, sha string) error {
	if _, ok := b.cfg.Repositories[repo]; !ok {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rows, err := b.st.MergeAttempts(ctx, repo, sha)
	if err != nil {
		return err
	}
	for _, a := range rows {
		if a.State == "done" {
			continue
		}
		var p PushPayload
		if err := json.Unmarshal(a.Push, &p); err != nil {
			return err
		}
		if err := b.evaluate(ctx, a, p); err != nil {
			return err
		}
	}
	return nil
}

func (b *MergeBot) evaluate(ctx context.Context, a store.MergeAttempt, p PushPayload) error {
	cfg := b.cfg.Repositories[a.Repo]
	owner, repo, _ := strings.Cut(a.Repo, "/")
	git := func(args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, "git", append([]string{"--git-dir", filepath.Join(b.dir, a.Repo+".git")}, args...)...).Output()
		return strings.TrimSpace(string(out)), err
	}
	ref := "refs/heads/" + cfg.ProtectedBranch
	stamp := nostr.Timestamp(time.Unix(0, a.At).Unix())
	boardRef := ""
	var relay *nostr.Relay
	record := func(state, reason string) error {
		b.logger.Info("merge bot decision", "repo", a.Repo, "ref", a.Ref, "commit", a.SHA, "state", state, "reason", reason)
		if a.State == "waiting" && state == "pending" {
			return nil
		}
		statusErr := b.forge.CreateCommitStatus(ctx, owner, repo, a.SHA, gitea.CommitStatus{Context: mergeContext, State: state, Description: reason})
		var commentErr error
		if boardRef != "" && relay != nil {
			event, err := board.NewComment(stamp, boardRef, "Merge bot ("+a.SHA+"): "+reason)
			if err == nil {
				err = b.publish(ctx, relay, event)
			}
			commentErr = err
		}
		if err := errors.Join(statusErr, commentErr); err != nil {
			return err
		}
		a.State = "done"
		if state == "pending" {
			a.State = "waiting"
		}
		return b.st.PutMergeAttempt(ctx, a)
	}
	refuse := func(reason string) error { return record("failure", reason) }
	boardError := func(err error) error {
		b.logger.Warn("merge bot board unavailable", "repo", a.Repo, "commit", a.SHA)
		return errors.Join(err, b.forge.CreateCommitStatus(ctx, owner, repo, a.SHA, gitea.CommitStatus{Context: mergeContext, State: "error", Description: "Board read or close unavailable"}))
	}

	if a.State == "prepared" || a.State == "landed" {
		head, err := git("show-ref", "--verify", "--hash", ref)
		if err != nil {
			return err
		}
		if a.State == "landed" || head == a.SHA {
			if a.State != "landed" {
				a.State = "landed"
				if err := b.st.PutMergeAttempt(ctx, a); err != nil {
					return err
				}
			}
			relay, err = b.connect(ctx)
			if err != nil {
				return boardError(err)
			}
			defer relay.Close()
			return b.closeAttempt(ctx, a, relay)
		}
	}

	relay, err := b.connect(ctx)
	if err != nil {
		return boardError(err)
	}
	defer relay.Close()
	boardRef, view, members, err := b.readTask(ctx, relay, strings.TrimPrefix(a.Ref, "refs/heads/task/"), a.Repo)
	if err != nil {
		return boardError(err)
	}
	if trustedStatusCreator(p.Pusher.ID, p.Pusher.Login, b.statusAccountID, cfg.StatusCreators) {
		return refuse("Trusted Gitea status writers may not land their own pushes")
	}
	actor := ""
	if view != nil && p.Pusher.ID != 0 {
		link, err := b.identities.GetIdentityLinkByGiteaUserID(ctx, p.Pusher.ID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		actor = link.Pubkey
	}
	if reason := mergeTaskRefusal(view, actor, nostr.Now()); reason != "" {
		return refuse(reason)
	}
	if b.key != b.owner && len(members[b.key]) == 0 {
		return refuse("Bridge signer needs a board role to close tasks")
	}
	marker, err := git("config", "--local", "--get", "grasp.mergeBotProtectedRef")
	if err != nil || marker != ref {
		return refuse("Protected branch hook is not configured for the bot")
	}
	if tip, err := git("show-ref", "--verify", "--hash", a.Ref); err != nil || tip != a.SHA {
		return refuse("Task branch no longer points at this commit")
	}
	old, err := git("show-ref", "--verify", "--hash", ref)
	if err != nil {
		return refuse("Protected branch head is unavailable")
	}
	if old == a.SHA {
		return refuse("Candidate already matches the protected branch")
	}
	if kind, err := git("cat-file", "-t", a.SHA); err != nil || kind != "commit" {
		return refuse("Candidate is not a commit")
	}
	if _, err := git("merge-base", "--is-ancestor", old, a.SHA); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return refuse("Stale parent: rebase onto the protected branch and push again")
		}
		return err
	}
	if len(cfg.ProtectedPaths) != 0 {
		// Inspect every newly reachable commit, not just the final tree:
		// changing a protected file then reverting it still lands that history.
		// A NUL delimiter and disabled rename detection preserve both paths.
		out, err := exec.CommandContext(ctx, "git", "--git-dir", filepath.Join(b.dir, a.Repo+".git"),
			"log", "--format=", "--diff-merges=first-parent", "--name-only", "--no-renames", "-z", old+".."+a.SHA, "--").Output()
		if err != nil {
			return err
		}
		for _, file := range strings.Split(string(out), "\x00") {
			if file == "" {
				continue
			}
			for _, pattern := range cfg.ProtectedPaths {
				if matched, _ := path.Match(pattern, file); matched {
					return refuse("Protected path requires a reviewer or the operator")
				}
			}
		}
	}
	if cfg.Checks != checksNone {
		statuses, err := b.forge.ListCommitStatuses(ctx, owner, repo, a.SHA)
		if err != nil {
			return err
		}
		state, reason := mergeGate(statuses, cfg.RequiredContexts, b.statusAccountID, cfg.StatusCreators)
		if state != "success" {
			return record(state, reason)
		}
	}
	if view.Expires <= nostr.Timestamp(time.Now().Unix()) {
		return refuse("Board grant expired before landing")
	}

	event, err := board.NewStatus(nostr.Timestamp(time.Now().Unix()), nostr.KindStatusClosed, boardRef,
		"Merged by the bridge", nostr.Tag{"t", "commit:" + a.SHA})
	if err != nil {
		return err
	}
	if err = b.signer.SignEvent(ctx, &event); err != nil {
		// Every check has passed and nothing has landed. Without this the
		// only trace is the webhook queue retrying: no decision line, no
		// status, no stored attempt. A signer whose policy lacks the close
		// kind ends here.
		b.logger.Warn("merge bot could not sign the task close; nothing landed", "repo", a.Repo, "ref", a.Ref, "commit", a.SHA, "error", err)
		return errors.Join(fmt.Errorf("sign the board close for %s: %w", a.SHA, err),
			b.forge.CreateCommitStatus(ctx, owner, repo, a.SHA, gitea.CommitStatus{Context: mergeContext, State: "error", Description: "Bridge signer refused to sign the task close"}))
	}
	a.Close, err = json.Marshal(event)
	if err != nil {
		return err
	}
	a.State = "prepared"
	if err = b.st.PutMergeAttempt(ctx, a); err != nil {
		return err
	}

	if view.Expires <= nostr.Now() {
		return refuse("Board grant expired before landing")
	}

	// Verify the submission ref and compare-and-update the protected ref in
	// one Git transaction. Neither an intervening push nor a stale head wins.
	cmd := exec.CommandContext(ctx, "git", "--git-dir", filepath.Join(b.dir, a.Repo+".git"), "update-ref", "--no-deref", "--stdin")
	cmd.Stdin = strings.NewReader("verify " + a.Ref + " " + a.SHA + "\nupdate " + ref + " " + a.SHA + " " + old + "\n")
	if err = cmd.Run(); err != nil {
		head, headErr := git("show-ref", "--verify", "--hash", ref)
		tip, tipErr := git("show-ref", "--verify", "--hash", a.Ref)
		if headErr == nil && head != old {
			return refuse("Protected branch changed: rebase and push again")
		}
		if tipErr != nil || tip != a.SHA {
			return refuse("Task branch changed before landing")
		}
		return err
	}
	head, err := git("show-ref", "--verify", "--hash", ref)
	if err != nil || head != a.SHA {
		return errors.New("could not verify protected branch after update")
	}
	a.State = "landed"
	if err := b.st.PutMergeAttempt(ctx, a); err != nil {
		return err
	}
	return b.closeAttempt(ctx, a, relay)
}

func (b *MergeBot) closeAttempt(ctx context.Context, a store.MergeAttempt, r *nostr.Relay) error {
	var event nostr.Event
	if err := json.Unmarshal(a.Close, &event); err != nil {
		return err
	}
	if err := r.Publish(ctx, event); err != nil {
		return err
	}
	owner, repo, _ := strings.Cut(a.Repo, "/")
	if err := b.forge.CreateCommitStatus(ctx, owner, repo, a.SHA, gitea.CommitStatus{Context: mergeContext, State: "success", Description: "Merged and task closed"}); err != nil {
		return err
	}
	if b.republish != nil {
		var p PushPayload
		if err := json.Unmarshal(a.Push, &p); err != nil {
			return err
		}
		if err := b.republish(ctx, p.Repository.ID); err != nil {
			return err
		}
	}
	b.logger.Info("merge bot decision", "repo", a.Repo, "ref", a.Ref, "commit", a.SHA, "state", "merged")
	a.State = "done"
	return b.st.PutMergeAttempt(ctx, a)
}

func mergeTaskRefusal(view *board.TaskView, actor string, now nostr.Timestamp) string {
	switch {
	case view == nil:
		return "No unambiguous task for this repository"
	case actor == "":
		return "Pusher has no linked Nostr identity"
	case view.Status != nostr.KindStatusOpen:
		return "Task is not open"
	case view.Holder != actor || view.Expires <= now:
		return "Pusher does not hold the live board grant"
	case slices.Contains(view.Labels, "needs-human") || slices.Contains(view.Labels, "protected-class"):
		return "Protected task requires a reviewer or the operator"
	default:
		return ""
	}
}

func trustedStatusCreator(id int64, login string, bridgeID int64, logins []string) bool {
	return id > 0 && (id == bridgeID || login != "" && slices.ContainsFunc(logins, func(trusted string) bool {
		return strings.EqualFold(trusted, login)
	}))
}

func mergeGate(statuses []gitea.CommitStatus, required []string, bridgeID int64, logins []string) (string, string) {
	latest := make(map[string]string)
	for _, s := range statuses {
		if s.Context == mergeContext || s.Creator == nil || !trustedStatusCreator(s.Creator.ID, s.Creator.Login, bridgeID, logins) {
			continue
		}
		if _, ok := latest[s.Context]; !ok {
			latest[s.Context] = s.State
		}
	}
	if len(required) == 0 {
		for name := range latest {
			required = append(required, name)
		}
	}
	wait := len(required) == 0
	for _, name := range required {
		switch latest[name] {
		case "success":
		case "", "pending":
			wait = true
		default:
			return "failure", "A required commit status did not succeed"
		}
	}
	if wait {
		return "pending", "Waiting for required commit statuses"
	}
	return "success", "Required commit statuses succeeded"
}
