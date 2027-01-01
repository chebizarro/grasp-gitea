package webhook

import (
	"context"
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
	"strconv"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/refsnostr"
	"github.com/sharegap/grasp-gitea/internal/store"
	"gopkg.in/yaml.v3"
)

const mergeContext = "grasp/merge-bot"

// The pull request is the merge unit. Anyone with a Nostr key may submit one;
// the bot decides from the signed event, the code floors below and, when the
// repository switches it on, a model's judgment of the change. A board task,
// a forge account and a CI result are not inputs.
type mergeRepo struct {
	ProtectedBranch string   `yaml:"protected_branch"`
	ProtectedPaths  []string `yaml:"protected_paths"`
	// Judgment is "on" or "off" (default). On, a change the models flag, or
	// that they cannot be asked about, is escalated instead of merged.
	Judgment string `yaml:"judgment"`
	// Roadmap is a file on the protected branch given to the models as the
	// roadmap. Default ROADMAP.md; a repository without the file has none.
	Roadmap string `yaml:"roadmap"`
	// Clones are the repository's other git servers that cannot follow the
	// signed state on their own, such as a GitHub copy. After a merge the
	// bot pushes the protected branch to each. Grasp servers need no entry.
	Clones []string `yaml:"clones"`
}

type mergeConfig struct {
	// DeciderURL is the base URL of the decision service, needed by any
	// repository with judgment on. ReviewerURL named a second model that
	// is no longer asked; the key is still read so that a configuration
	// file written for the earlier build starts this one.
	DeciderURL   string               `yaml:"decider_url"`
	ReviewerURL  string               `yaml:"reviewer_url"`
	Repositories map[string]mergeRepo `yaml:"repositories"`
	// CloneCredentials is a git credential-store file (one
	// https://user:token@host line per host) used only for pushes to Clones.
	CloneCredentials string `yaml:"clone_credentials"`
}

type mergeForge interface {
	CreateCommitStatus(context.Context, string, string, string, gitea.CommitStatus) error
}

// MaintainerCheck reports whether a key is the repository's owner or one of
// its maintainers, from the signed repository announcements.
type MaintainerCheck func(ctx context.Context, m store.Mapping, pubkey string) (bool, error)

// MergeBot is the one writer of each enrolled repository's protected branch.
type MergeBot struct {
	mu         sync.Mutex
	cfg        mergeConfig
	st         *store.SQLiteStore
	forge      mergeForge
	events     refsnostr.EventFetcher
	maintainer MaintainerCheck
	judge      changeJudge
	dir        string
	logger     *slog.Logger
	republish  func(context.Context, int64) error
	announce   func(context.Context, *nostr.Event) error
	identity   string
	owners     OwnerAnnouncement
	admitted   chan admittedPR
	queued     map[string]bool
	queueMu    sync.Mutex
}

// admittedPR is a pull request the bridge has admitted: its signed event is
// accepted and its tip is in the repository under refs/nostr/<event-id>.
type admittedPR struct {
	m      store.Mapping
	event  nostr.Event
	tip    string
	tries  int
	judged int
}

// errJudgmentUnavailable marks a decision that waits for the models. It is
// retried every judgmentRetryStep, judgmentRetries times (a day), and again
// by the sweep at the next start.
var errJudgmentUnavailable = errors.New("judgment unavailable")

// errUndecided marks a pull request the bot could not decide because
// something it depends on was missing, such as the repository's maintainers.
// Its status says the bot will retry, so it is retried on the same schedule.
var errUndecided = errors.New("merge bot could not decide")

var judgmentRetryStep = 5 * time.Minute

const judgmentRetries = 288

// A pull request's event and its tip arrive separately and in either order.
// The bot waits this long for the tip to be under refs/nostr/<event-id>.
var tipWaitStep = 5 * time.Second

const tipWaitTries = 120

var mergeRepoName = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
var mergeSHA = regexp.MustCompile(`^([a-f0-9]{40}|[a-f0-9]{64})$`)

func NewMergeBot(ctx context.Context, configPath, dir string, st *store.SQLiteStore, forge mergeForge, events refsnostr.EventFetcher, maintainer MaintainerCheck, logger *slog.Logger) (*MergeBot, error) {
	raw, err := os.Open(configPath)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	b := &MergeBot{st: st, forge: forge, events: events, maintainer: maintainer, dir: dir, logger: logger,
		admitted: make(chan admittedPR, 256), queued: map[string]bool{}}
	dec := yaml.NewDecoder(raw)
	// A v1 file names board and status settings this bot does not have.
	// Refusing it keeps old configuration from running under new rules.
	dec.KnownFields(true)
	if err := dec.Decode(&b.cfg); err != nil {
		return nil, err
	}
	if forge == nil || events == nil || maintainer == nil || len(b.cfg.Repositories) == 0 {
		return nil, errors.New("merge bot requires a forge client, an event source, a maintainer check, and repositories")
	}
	judged := false
	for name, cfg := range b.cfg.Repositories {
		owner, repo, _ := strings.Cut(name, "/")
		if !mergeRepoName.MatchString(name) || owner == "." || owner == ".." || repo == "." || repo == ".." ||
			exec.CommandContext(ctx, "git", "check-ref-format", "refs/heads/"+cfg.ProtectedBranch).Run() != nil {
			return nil, fmt.Errorf("invalid merge bot repository or protected branch: %s", name)
		}
		for _, pattern := range cfg.ProtectedPaths {
			if _, err := path.Match(pattern, ""); pattern == "" || err != nil {
				return nil, fmt.Errorf("invalid protected path glob for %s", name)
			}
		}
		switch cfg.Judgment {
		case "", "off":
		case "on":
			judged = true
		default:
			return nil, fmt.Errorf("invalid judgment setting for %s: use on or off", name)
		}
		for _, clone := range cfg.Clones {
			if !strings.HasPrefix(clone, "https://") && !filepath.IsAbs(clone) {
				return nil, fmt.Errorf("invalid clone for %s: use an https URL", name)
			}
		}
		if cfg.Roadmap != "" && (path.IsAbs(cfg.Roadmap) || path.Clean(cfg.Roadmap) != cfg.Roadmap || strings.HasPrefix(cfg.Roadmap, "..")) {
			return nil, fmt.Errorf("invalid roadmap path for %s", name)
		}
	}
	if judged {
		if b.judge, err = newModelJudge(b.cfg.DeciderURL); err != nil {
			return nil, err
		}
	}
	if err := st.InitMergeAttempts(ctx); err != nil {
		return nil, err
	}
	go b.run(ctx)
	return b, nil
}

// PullRequestSeen is how the bot hears of a pull request: the bridge calls
// it when it has verified the signed event for a mapped repository. Gitea
// sends no webhook for a push to refs/nostr, so the webhook cannot be the
// way in. The call never blocks; the bot's worker waits for the tip to be
// in the repository under refs/nostr/<event-id> and then decides. A
// repeated call for the same event is harmless.
func (b *MergeBot) PullRequestSeen(m store.Mapping, event nostr.Event, tip string) {
	if b == nil {
		return
	}
	if _, ok := b.cfg.Repositories[m.Owner+"/"+m.RepoName]; !ok {
		return
	}
	b.enqueue(admittedPR{m: m, event: event, tip: tip}, false)
}

func (b *MergeBot) enqueue(pr admittedPR, again bool) {
	id := pr.event.ID.Hex()
	b.queueMu.Lock()
	defer b.queueMu.Unlock()
	if b.queued[id] && !again {
		return
	}
	select {
	case b.admitted <- pr:
		b.queued[id] = true
	default:
		delete(b.queued, id)
		b.logger.Error("merge bot: queue full, pull request not decided now", "repo", pr.m.Owner+"/"+pr.m.RepoName, "event", id)
	}
}

func (b *MergeBot) run(ctx context.Context) {
	b.sweep(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case pr := <-b.admitted:
			id := pr.event.ID.Hex()
			repo := pr.m.Owner + "/" + pr.m.RepoName
			at, _ := exec.CommandContext(ctx, "git", "--git-dir", filepath.Join(b.dir, repo+".git"),
				"rev-parse", "--verify", "--quiet", "refs/nostr/"+id).Output()
			if strings.TrimSpace(string(at)) != pr.tip && pr.tries < tipWaitTries {
				pr.tries++
				time.AfterFunc(tipWaitStep, func() { b.enqueue(pr, true) })
				continue
			}
			// Past the wait the decision is made anyway: a tip that never
			// came is refused in the open instead of dropped in silence.
			err := b.admit(ctx, pr.m, &pr.event, id, pr.tip, time.Now())
			if (errors.Is(err, errJudgmentUnavailable) || errors.Is(err, errUndecided)) && pr.judged < judgmentRetries {
				pr.judged++
				b.logger.Warn("merge bot: pull request not decided, it will be decided again", "repo", repo, "event", id, "attempt", pr.judged, "error", err)
				// What was missing is usually stored with the repository,
				// so the next attempt reads it again.
				if fresh, loadErr := b.st.GetMappingByGiteaRepoID(ctx, pr.m.GiteaRepoID); loadErr == nil {
					pr.m = fresh
				}
				time.AfterFunc(judgmentRetryStep, func() { b.enqueue(pr, true) })
				continue
			}
			if err != nil && ctx.Err() == nil {
				b.logger.Error("merge bot: pull request not decided", "repo", repo, "event", id, "error", err)
			}
			b.queueMu.Lock()
			delete(b.queued, id)
			b.queueMu.Unlock()
		}
	}
}

// sweep decides, at start, every pull request already under refs/nostr that
// has no decision: what was submitted while the bot was down or before it
// could hear of it. Refs that are not pull requests are left alone.
func (b *MergeBot) sweep(ctx context.Context) {
	for repo := range b.cfg.Repositories {
		var m store.Mapping
		all, err := b.st.ListMappings(ctx)
		for _, c := range all {
			if c.Owner+"/"+c.RepoName == repo {
				m = c
			}
		}
		if err != nil || m.RepoName == "" {
			b.logger.Warn("merge bot: sweep skipped, repository not mapped", "repo", repo, "error", err)
			continue
		}
		b.acceptMaintainership(ctx, repo, m)
		out, err := exec.CommandContext(ctx, "git", "--git-dir", filepath.Join(b.dir, repo+".git"),
			"for-each-ref", "--format=%(objectname) %(refname)", "refs/nostr/").Output()
		if err != nil {
			b.logger.Warn("merge bot: sweep could not list pull request refs", "repo", repo, "error", err)
			continue
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			tip, ref, ok := strings.Cut(line, " ")
			id := strings.TrimPrefix(ref, "refs/nostr/")
			if !ok || len(id) != 64 {
				continue
			}
			rows, err := b.st.MergeAttempts(ctx, repo, tip)
			if err != nil {
				continue
			}
			if at := slices.IndexFunc(rows, func(a store.MergeAttempt) bool { return a.Ref == ref && a.State == "done" }); at >= 0 {
				b.announceDecided(ctx, m, rows[at], tip)
				continue
			}
			event, err := b.events.FetchEvent(ctx, id)
			if err != nil || event == nil || (event.Kind != nostr.KindGitPullRequest && event.Kind != nostr.KindGitPullRequestUpdate) {
				continue
			}
			b.logger.Info("merge bot: sweep found an undecided pull request", "repo", repo, "event", id, "commit", tip)
			b.enqueue(admittedPR{m: m, event: *event, tip: tip}, false)
		}
	}
}

func (h *Handler) SetMergeBot(b *MergeBot) { h.mergeBot = b }

// SetStatePublisher attaches the bridge's normal signed repository-state publication.
func (b *MergeBot) SetStatePublisher(republish func(context.Context, int64) error) {
	b.republish = republish
}

// SetStatusPublisher attaches the bridge's signed publication of NIP-34
// status events. Without it a merge is still a merge; it is only not said.
func (b *MergeBot) SetStatusPublisher(publish func(context.Context, *nostr.Event) error) {
	b.announce = publish
}

// SetIdentity tells the bot which public key the bridge signs with, so it can
// accept the maintainer role a repository's owner gives that key.
func (b *MergeBot) SetIdentity(pubkey string) { b.identity = pubkey }

// OwnerAnnouncement gives the owner's current announcement of a repository.
type OwnerAnnouncement func(ctx context.Context, m store.Mapping) (*nostr.Event, error)

// SetOwnerAnnouncements sets where the owner's current announcement comes
// from. The copy stored when the repository was provisioned is not refreshed
// when the owner later changes the roster, so without this a repository whose
// maintainers were listed afterwards never gets its acceptance.
func (b *MergeBot) SetOwnerAnnouncements(current OwnerAnnouncement) { b.owners = current }

// storedAnnouncement is the owner's announcement as stored at provisioning.
func storedAnnouncement(_ context.Context, m store.Mapping) (*nostr.Event, error) {
	if m.AnnouncementEventJSON == "" {
		return nil, nil
	}
	var owner nostr.Event
	if err := json.Unmarshal([]byte(m.AnnouncementEventJSON), &owner); err != nil {
		return nil, err
	}
	return &owner, nil
}

// maintainerAcceptance is the bridge's own announcement of a repository whose
// lead lists it as a maintainer. Listing is an invitation: until the invitee
// announces the repository itself, naming the lead, clients treat what it
// signs (a merged status, for one) as a suggestion. It returns nil when the
// owner's announcement does not invite this key, or names another key lead.
//
// It carries what ngit's `repo accept` writes: the repository as the lead
// describes it, the invitee and the lead as maintainers, the lead's other
// role entries deferred to the lead, and the two roles (the owner as lead
// only when the owner says so). Its time follows the
// lead's announcement, so it is one event per roster, whenever it is built.
func maintainerAcceptance(owner nostr.Event, me string) *nostr.Event {
	lead := owner.PubKey.Hex()
	if me == "" || me == lead {
		return nil
	}
	var invited, leads, otherLead bool
	var described, deferred nostr.Tags
	for _, tag := range owner.Tags {
		if len(tag) < 2 {
			continue
		}
		switch tag[0] {
		case "d", "r", "name", "description", "clone", "web", "relays", "alt":
			described = append(described, tag)
		case "maintainers":
			invited = invited || slices.Contains(tag[1:], me)
		case "M", "m", "o":
			switch {
			case tag[0] == "M" && tag[1] == lead:
				leads = true
			case tag[0] == "M":
				otherLead = true
			case tag[1] == me:
				invited = invited || tag[0] == "m"
			case tag[1] != lead:
				entry := slices.Clone(tag)
				if len(entry)%2 == 0 {
					entry = append(entry, "0")
				}
				deferred = append(deferred, append(entry, "defer"))
			}
		}
	}
	if !invited || otherLead {
		return nil
	}
	// An owner who names no lead is reciprocated as a maintainer, not
	// promoted to lead: the acceptance assigns nothing the owner did not.
	ownerRole := "m"
	if leads {
		ownerRole = "M"
	}
	at := owner.CreatedAt + 1
	stamp := strconv.FormatInt(int64(at), 10)
	tags := append(described, nostr.Tag{"maintainers", me, lead})
	tags = append(tags, deferred...)
	tags = append(tags, nostr.Tag{"m", me, stamp}, nostr.Tag{ownerRole, lead, stamp})
	return &nostr.Event{Kind: nostr.KindRepositoryAnnouncement, CreatedAt: at, Tags: tags}
}

// acceptMaintainership announces the bridge's acceptance for one repository.
// It is offered at every start and is the same event each time, so a relay
// that has it takes it again and one that missed it gets it.
func (b *MergeBot) acceptMaintainership(ctx context.Context, repo string, m store.Mapping) {
	if b.announce == nil || b.identity == "" {
		return
	}
	current := b.owners
	if current == nil {
		current = storedAnnouncement
	}
	owner, err := current(ctx, m)
	if err != nil {
		b.logger.Warn("merge bot: maintainer role not accepted, the owner's announcement is unavailable", "repo", repo, "error", err)
		return
	}
	if owner == nil {
		return
	}
	acceptance := maintainerAcceptance(*owner, b.identity)
	if acceptance == nil {
		b.logger.Warn("merge bot: the owner's announcement does not invite the bridge as maintainer; its statuses are only suggestions",
			"repo", repo, "owner_announcement", owner.ID.Hex(), "owner_announcement_at", int64(owner.CreatedAt))
		return
	}
	if err := b.announce(ctx, acceptance); err != nil {
		b.logger.Warn("merge bot: maintainer role not accepted on every relay, the next start offers it again", "repo", repo, "error", err)
		return
	}
	b.logger.Info("merge bot: maintainer role accepted", "repo", repo, "announcement", acceptance.ID.Hex())
}

// mergedStatus is the NIP-34 status (kind 1631) that says a pull request is
// in the protected branch. A client shows a pull request open until a
// maintainer says otherwise, and the commit status on the forge is not
// something a Nostr client reads. The status names the pull request itself,
// which for an update (kind 1619) is the one its E tag points to. Its time is
// the decision's, so saying it again is the same event and not a second one.
func mergedStatus(m store.Mapping, event nostr.Event, tip string, at time.Time) *nostr.Event {
	root, author := event.ID.Hex(), event.PubKey.Hex()
	if event.Kind == nostr.KindGitPullRequestUpdate {
		for _, tag := range event.Tags {
			if len(tag) >= 2 && tag[0] == "E" {
				root = tag[1]
			}
		}
	}
	tags := nostr.Tags{{"e", root, "", "root"}, {"a", repoAddr(m)}, {"p", m.Pubkey}}
	if author != m.Pubkey {
		tags = append(tags, nostr.Tag{"p", author})
	}
	tags = append(tags, nostr.Tag{"merge-commit", tip}, nostr.Tag{"r", tip})
	return &nostr.Event{Kind: nostr.KindStatusApplied, CreatedAt: nostr.Timestamp(at.Unix()), Tags: tags}
}

// announceMerged publishes the merged status for a decided attempt and keeps
// the signed event with it, which is how the bot knows it has been said:
// said means every relay took it. The merge does not wait on a relay: a
// status some relay did not take is logged and offered again, the same
// event, by the sweep at the next start.
func (b *MergeBot) announceMerged(ctx context.Context, m store.Mapping, a *store.MergeAttempt, tip string) {
	if b.announce == nil || len(a.Close) != 0 {
		return
	}
	var event nostr.Event
	if err := json.Unmarshal(a.Push, &event); err != nil {
		b.logger.Warn("merge bot: merged status not published, stored pull request unreadable", "repo", a.Repo, "ref", a.Ref, "error", err)
		return
	}
	status := mergedStatus(m, event, tip, time.Unix(0, a.At))
	if err := b.announce(ctx, status); err != nil {
		b.logger.Warn("merge bot: merged status not published, the next start publishes it", "repo", a.Repo, "ref", a.Ref, "commit", tip, "error", err)
		return
	}
	a.Close, _ = json.Marshal(status)
	b.logger.Info("merge bot: merged status published", "repo", a.Repo, "event", event.ID.Hex(), "status", status.ID.Hex(), "commit", tip)
}

// decision is what the bot concluded about one pull request revision.
// Code is stable and safe to match on; Detail is for people.
type decision struct {
	Outcome string // merged, refused, escalated or contained
	Code    string
	Detail  string
}

func (d decision) status() gitea.CommitStatus {
	state := map[string]string{"merged": "success", "contained": "success", "refused": "failure", "escalated": "pending"}[d.Outcome]
	text := d.Outcome + ": " + d.Code
	if d.Detail != "" {
		text += " (" + d.Detail + ")"
	}
	if len(text) > 140 {
		text = text[:140]
	}
	return gitea.CommitStatus{Context: mergeContext, State: state, Description: text}
}

// pullRequest decides a push to refs/nostr/<event-id>: the ref a signed pull
// request (kind 1618) or its update (kind 1619) puts its tip under.
func (b *MergeBot) pullRequest(ctx context.Context, m store.Mapping, p PushPayload, at time.Time) error {
	id, isPR := strings.CutPrefix(p.Ref, "refs/nostr/")
	if !isPR {
		return nil
	}
	return b.admit(ctx, m, nil, id, p.After, at)
}

// admit decides one pull request revision once. event is nil when only the
// ref is known, and is then fetched.
func (b *MergeBot) admit(ctx context.Context, m store.Mapping, event *nostr.Event, id, tip string, at time.Time) error {
	repo := m.Owner + "/" + m.RepoName
	cfg, ok := b.cfg.Repositories[repo]
	if !ok || len(id) != 64 || !mergeSHA.MatchString(tip) || strings.Trim(tip, "0") == "" {
		return nil
	}
	ref := "refs/nostr/" + id
	b.mu.Lock()
	defer b.mu.Unlock()
	rows, err := b.st.MergeAttempts(ctx, repo, tip)
	if err != nil {
		return err
	}
	for _, a := range rows {
		if a.Ref == ref && a.State == "done" {
			return nil
		}
	}
	a := store.MergeAttempt{Repo: repo, Ref: ref, SHA: tip, At: at.UnixNano()}

	if event == nil {
		event, err = b.events.FetchEvent(ctx, id)
		if err != nil || event == nil {
			// The push can arrive before the event reaches the relays. The
			// delivery is retried; nothing is decided on a guess.
			b.logger.Warn("merge bot: pull request event not available yet", "repo", repo, "event", id)
			return errors.Join(fmt.Errorf("pull request event %s not available", id), err)
		}
	}
	a.Push, _ = json.Marshal(event)

	d, err := b.decide(ctx, m, cfg, repo, *event, id, tip)
	if err != nil {
		owner, name, _ := strings.Cut(repo, "/")
		return errors.Join(errUndecided, err, b.forge.CreateCommitStatus(ctx, owner, name, tip,
			gitea.CommitStatus{Context: mergeContext, State: "error", Description: "Merge bot could not decide; it will retry"}))
	}
	b.logger.Info("merge bot decision", "repo", repo, "event", id, "author", event.PubKey.Hex(), "commit", tip,
		"outcome", d.Outcome, "code", d.Code, "detail", d.Detail)
	owner, name, _ := strings.Cut(repo, "/")
	if err := b.forge.CreateCommitStatus(ctx, owner, name, tip, d.status()); err != nil {
		// A landed merge is not repeated: the next delivery finds the tip
		// contained and writes the status then.
		return err
	}
	if d.Code == "judgment_unavailable" {
		// The models being down says nothing about the change. The status
		// shows the wait; the decision is not final and is made again.
		return errJudgmentUnavailable
	}
	if d.Code == "change_too_large" {
		// How much the judge reads belongs to this build, not to the change.
		// The status says it is escalated and it is not tried again by this
		// process; nothing is recorded, so a later build's first sweep
		// decides it afresh.
		return nil
	}
	a.State = "done"
	if d.Outcome == "merged" || d.Outcome == "contained" {
		b.announceMerged(ctx, m, &a, tip)
	}
	if err := b.st.PutMergeAttempt(ctx, a); err != nil {
		return err
	}
	if d.Outcome != "merged" {
		return nil
	}
	b.pushClones(ctx, repo, cfg, tip)
	if b.republish != nil {
		return b.republish(ctx, m.GiteaRepoID)
	}
	return nil
}

// cloneTimeout bounds one push to another git server.
const cloneTimeout = 2 * time.Minute

// pushClones brings the repository's other git servers up to the merged tip.
// The merge has landed and does not depend on them: a server that refuses or
// is away is logged, and the next merge pushes it everything it missed. The
// push is never forced, so a server that has moved on its own is left alone.
func (b *MergeBot) pushClones(ctx context.Context, repo string, cfg mergeRepo, tip string) {
	for _, clone := range cfg.Clones {
		pushCtx, cancel := context.WithTimeout(ctx, cloneTimeout)
		args := []string{"--git-dir", filepath.Join(b.dir, repo+".git"), "-c", "credential.helper="}
		if b.cfg.CloneCredentials != "" {
			args = append(args, "-c", "credential.helper=store --file="+b.cfg.CloneCredentials)
		}
		cmd := exec.CommandContext(pushCtx, "git", append(args, "push", "--quiet", clone, tip+":refs/heads/"+cfg.ProtectedBranch)...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			b.logger.Error("merge bot: clone not updated", "repo", repo, "clone", clone, "commit", tip, "error", err, "output", strings.TrimSpace(string(out)))
			continue
		}
		b.logger.Info("merge bot: clone updated", "repo", repo, "clone", clone, "commit", tip)
	}
}

// announceDecided says, for a pull request decided earlier, that it is merged
// when its tip is in the protected branch and that was never said: a merge
// from before the bot published statuses, or one whose status no relay took.
func (b *MergeBot) announceDecided(ctx context.Context, m store.Mapping, a store.MergeAttempt, tip string) {
	if b.announce == nil || len(a.Close) != 0 {
		return
	}
	err := exec.CommandContext(ctx, "git", "--git-dir", filepath.Join(b.dir, a.Repo+".git"),
		"merge-base", "--is-ancestor", tip, "refs/heads/"+b.cfg.Repositories[a.Repo].ProtectedBranch).Run()
	if err != nil {
		return
	}
	b.announceMerged(ctx, m, &a, tip)
	if len(a.Close) == 0 {
		return
	}
	if err := b.st.PutMergeAttempt(ctx, a); err != nil {
		b.logger.Warn("merge bot: merged status published but not recorded", "repo", a.Repo, "ref", a.Ref, "error", err)
	}
}

func (b *MergeBot) decide(ctx context.Context, m store.Mapping, cfg mergeRepo, repo string, event nostr.Event, id, tip string) (decision, error) {
	git := func(args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, "git", append([]string{"--git-dir", filepath.Join(b.dir, repo+".git")}, args...)...).Output()
		return strings.TrimSpace(string(out)), err
	}
	missing := func(err error) bool {
		var exit *exec.ExitError
		return errors.As(err, &exit) && exit.ExitCode() == 1
	}

	// 1. The submission is what it claims to be.
	if reason := invalidSubmission(event, id, repoAddr(m), tip); reason != "" {
		return decision{"refused", "invalid_submission", reason}, nil
	}
	if kind, err := git("cat-file", "-t", tip); err != nil || kind != "commit" {
		return decision{"refused", "invalid_submission", "tip is not a commit in this repository"}, nil
	}

	// 2. Nothing to do, or not based on the protected branch as it is now.
	ref := "refs/heads/" + cfg.ProtectedBranch
	old, err := git("show-ref", "--verify", "--hash", ref)
	if err != nil {
		return decision{}, fmt.Errorf("protected branch head unavailable: %w", err)
	}
	if _, err := git("merge-base", "--is-ancestor", tip, old); err == nil {
		return decision{"contained", "already_contained", ""}, nil
	} else if !missing(err) {
		return decision{}, err
	}
	if _, err := git("merge-base", "--is-ancestor", old, tip); err != nil {
		if missing(err) {
			return decision{"refused", "stale_base", "rebase onto " + cfg.ProtectedBranch + " and update the pull request"}, nil
		}
		return decision{}, err
	}

	// 3. Code floors over everything the pull request adds.
	diff, err := exec.CommandContext(ctx, "git", "--git-dir", filepath.Join(b.dir, repo+".git"),
		"log", "--format=", "--diff-merges=first-parent", "--no-renames", "--no-color", "-p", "--unified=3", old+".."+tip, "--").Output()
	if err != nil {
		return decision{}, err
	}
	if file := secretIn(string(diff)); file != "" {
		return decision{"refused", "secret_found", file}, nil
	}
	// Every newly reachable commit counts, not the final tree: a protected
	// file changed and then reverted still lands that history.
	names, err := exec.CommandContext(ctx, "git", "--git-dir", filepath.Join(b.dir, repo+".git"),
		"log", "--format=", "--diff-merges=first-parent", "--name-only", "--no-renames", "-z", old+".."+tip, "--").Output()
	if err != nil {
		return decision{}, err
	}
	for _, file := range strings.Split(string(names), "\x00") {
		for _, pattern := range cfg.ProtectedPaths {
			if matched, _ := path.Match(pattern, file); file != "" && matched {
				return decision{"escalated", "protected_path", file}, nil
			}
		}
	}

	// 4. Who signed. Submitting is open; merging without a second look is
	// for the repository's own maintainers, service accounts included.
	trusted, err := b.maintainer(ctx, m, event.PubKey.Hex())
	if err != nil {
		return decision{}, fmt.Errorf("maintainers unavailable: %w", err)
	}
	if !trusted {
		return decision{"escalated", "not_maintainer", ""}, nil
	}

	// 5. Judgment, when switched on. It can stop a merge; it cannot undo a
	// refusal above, and silence from a model is not a pass.
	if cfg.Judgment == "on" {
		roadmapFile := cfg.Roadmap
		if roadmapFile == "" {
			roadmapFile = "ROADMAP.md"
		}
		roadmap, _ := git("show", old+":"+roadmapFile)
		verdict, err := b.judge.Review(ctx, change{Title: prTitle(event), Body: event.Content, Diff: string(diff), Roadmap: roadmap})
		b.logger.Info("merge bot judgment", "repo", repo, "event", id, "commit", tip, "answers", verdict.Record, "error", err)
		if errors.Is(err, errChangeTooLarge) {
			// The same change is as large in five minutes. Calling this
			// "unavailable" had one 51 KB pull request decided again every
			// five minutes for a day, asking the relays each time. It is an
			// answer: the change needs a person, or to be split.
			return decision{"escalated", "change_too_large", strings.TrimPrefix(err.Error(), errChangeTooLarge.Error()+": ")}, nil
		}
		if err != nil {
			return decision{"escalated", "judgment_unavailable", ""}, nil
		}
		if verdict.Hold != "" {
			return decision{"escalated", "judgment_hold", verdict.Hold}, nil
		}
	}

	// 6. Land. The pre-receive hook must be fencing this branch, or the
	// bot would not be its only writer.
	if marker, err := git("config", "--local", "--get", "grasp.mergeBotProtectedRef"); err != nil || marker != ref {
		return decision{}, errors.New("protected branch hook is not configured for the bot")
	}
	// Verify the pull request ref and compare-and-update the
	// protected ref in one Git transaction, so neither a moved tip nor a
	// moved head wins.
	cmd := exec.CommandContext(ctx, "git", "--git-dir", filepath.Join(b.dir, repo+".git"), "update-ref", "--no-deref", "--stdin")
	cmd.Stdin = strings.NewReader("verify refs/nostr/" + id + " " + tip + "\nupdate " + ref + " " + tip + " " + old + "\n")
	if err := cmd.Run(); err != nil {
		if head, headErr := git("show-ref", "--verify", "--hash", ref); headErr == nil && head != old {
			return decision{"refused", "stale_base", "the protected branch moved; update the pull request"}, nil
		}
		if now, tipErr := git("show-ref", "--verify", "--hash", "refs/nostr/"+id); tipErr != nil || now != tip {
			return decision{"refused", "superseded", "the pull request changed before landing"}, nil
		}
		return decision{}, err
	}
	if head, err := git("show-ref", "--verify", "--hash", ref); err != nil || head != tip {
		return decision{}, errors.New("could not verify the protected branch after update")
	}
	return decision{"merged", "merged", cfg.ProtectedBranch}, nil
}

// invalidSubmission checks the signed event against the push it arrived with.
func invalidSubmission(event nostr.Event, id, repoAddress, tip string) string {
	switch {
	case event.ID.Hex() != id || !event.CheckID() || !event.VerifySignature():
		return "event id or signature does not verify"
	case event.Kind != nostr.KindGitPullRequest && event.Kind != nostr.KindGitPullRequestUpdate:
		return "not a pull request or pull request update"
	}
	var tips, repos int
	for _, tag := range event.Tags {
		if len(tag) < 2 {
			continue
		}
		switch tag[0] {
		case "c":
			tips++
			if tag[1] != tip {
				return "the event names a different tip"
			}
		case "a":
			if tag[1] == repoAddress {
				repos++
			}
		}
	}
	if tips != 1 || repos != 1 {
		return "the event must name one tip and this repository"
	}
	return ""
}

func prTitle(event nostr.Event) string {
	for _, tag := range event.Tags {
		if len(tag) >= 2 && tag[0] == "subject" {
			return tag[1]
		}
	}
	return ""
}

// secretPatterns are credentials that must never enter history. This is a
// floor, not a scanner: it catches the forms this fleet has leaked before.
var secretPatterns = regexp.MustCompile(`nsec1[02-9ac-hj-np-z]{58}|bunker://[0-9a-f]{64}\?|-----BEGIN [A-Z ]*PRIVATE KEY-----|grasp_v1_[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}`)

// secretIn returns the file whose added lines carry a credential, or "".
func secretIn(diff string) string {
	file := ""
	for _, line := range strings.Split(diff, "\n") {
		if rest, ok := strings.CutPrefix(line, "+++ b/"); ok {
			file = rest
		} else if strings.HasPrefix(line, "+") && secretPatterns.MatchString(line) {
			return file
		}
	}
	return ""
}
