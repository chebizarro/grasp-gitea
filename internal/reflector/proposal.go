// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package reflector

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/echofp"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/refsnostr"
	"github.com/sharegap/grasp-gitea/internal/store"
)

const maxProposalContent = 8 << 20

var coverSubject = regexp.MustCompile(`(?im)^Subject: \[PATCH[^\]\r\n]*\s0/[1-9][0-9]*\]`)

type proposalEchoStore interface {
	ArmProposalOpen(context.Context, store.ReflectedEvent) error
	ConfirmProposalOpen(context.Context, store.ReflectedEvent) error
}

type ProposalResult struct {
	Status   string `json:"status"`
	PRNumber int64  `json:"pr_number,omitempty"`
	HeadSHA  string `json:"head_sha,omitempty"`
}

func (r *Reflector) SetProposalStore(st store.ProposalStore) { r.proposals = st }

func (r *Reflector) managesProposal(ev *nostr.Event) bool {
	return ev.Kind == nostr.KindPatch && r.proposals != nil && r.proposalEcho != nil && r.repositoriesDir != ""
}

// NIP-34 names the previous patch using NIP-10 reply, not root. A lone
// marked root is also a direct reply under NIP-10.
func proposalHasTopic(tags nostr.Tags, topic string) bool {
	for _, t := range tags {
		if len(t) >= 2 && t[0] == "t" && t[1] == topic {
			return true
		}
	}
	return false
}

func proposalParent(ev *nostr.Event) (string, error) {
	var reply, root string
	for _, tag := range ev.Tags {
		if len(tag) < 4 || tag[0] != "e" {
			continue
		}
		var dst *string
		switch tag[3] {
		case "reply":
			dst = &reply
		case "root":
			dst = &root
		default:
			continue
		}
		if !validEventID.MatchString(tag[1]) || (*dst != "" && *dst != strings.ToLower(tag[1])) {
			return "", errors.New("invalid or ambiguous patch dependency")
		}
		*dst = strings.ToLower(tag[1])
	}
	revision := proposalHasTopic(ev.Tags, "root-revision")
	if revision && reply == "" {
		return "", errors.New("revision is missing its reply to the original root")
	}
	if !revision && proposalHasTopic(ev.Tags, "root") {
		if reply != "" || root != "" {
			return "", errors.New("patch root also names a predecessor")
		}
		return "", nil
	}
	if reply != "" {
		return reply, nil
	}
	return root, nil
}

func (r *Reflector) handleProposal(ctx context.Context, ev *nostr.Event, coord *nostrauthz.RepositoryCoordinate) (result ProposalResult, retErr error) {
	result.Status = "pending"
	if err := nostrverify.ValidateEventIDAndSignature(ev); err != nil {
		return result, err
	}
	parent, err := proposalParent(ev)
	if err != nil || len(ev.Content) > maxProposalContent {
		r.logger.Warn("reflector: rejected invalid patch envelope", "event", ev.ID.Hex(), "error", err)
		result.Status = "discarded"
		return result, nil
	}
	var m store.Mapping
	if coord != nil {
		m, err = r.store.GetProvisionedMappingByRepoAddr(ctx, coord.OwnerPubkey, coord.RepoID)
	} else {
		var ok bool
		m, ok, err = r.mappingForEvent(ctx, ev)
		if err == nil && !ok {
			return result, nil
		}
	}
	if err != nil {
		return result, err
	}

	addr := nostrauthz.RepositoryCoordinate{OwnerPubkey: m.Pubkey, RepoID: m.RepoID}.String()
	raw, err := json.Marshal(ev)
	if err != nil {
		return result, err
	}
	retErr = r.proposals.WithProposalLock(ctx, addr, func(ctx context.Context) error {
		id := ev.ID.Hex()
		if err := r.proposals.PutProposalPatch(ctx, addr, store.ProposalPatch{ID: id, ParentID: parent, EventJSON: string(raw)}); err != nil {
			return err
		}
		if err := r.drainProposal(ctx, m, addr, id); err != nil {
			return err
		}
		patch, err := r.proposals.GetProposalPatch(ctx, addr, id)
		if err != nil {
			return err
		}
		if patch.RootID == "" {
			return nil
		}
		if patch.RootID == "-" {
			result.Status = "discarded"
			return nil
		}
		state, err := r.proposals.GetProposal(ctx, addr, patch.RootID)
		if err != nil {
			return err
		}
		result = ProposalResult{Status: "applied", PRNumber: state.PRNumber, HeadSHA: state.HeadSHA}
		return nil
	})
	return
}

func (r *Reflector) drainProposal(ctx context.Context, m store.Mapping, addr, id string) error {
	queue := []string{id}
	visited := map[string]bool{}
	var applyErr error
	for len(queue) > 0 {
		id = queue[0]
		queue = queue[1:]
		if visited[id] {
			continue
		}
		visited[id] = true
		ready, err := r.applyProposalEvent(ctx, m, addr, id)
		if err != nil {
			applyErr = errors.Join(applyErr, fmt.Errorf("reflect patch %s: %w", id, err))
			continue
		}
		if !ready {
			continue
		}
		children, err := r.proposals.PendingProposalReplies(ctx, addr, id)
		if err != nil {
			return errors.Join(applyErr, err)
		}
		queue = append(queue, children...)
		// An acknowledged ancestor can be replayed after a deeper reply fails.
		// Jump to the current tip as well; do not scan historical events.
		patch, err := r.proposals.GetProposalPatch(ctx, addr, id)
		if err != nil {
			return errors.Join(applyErr, err)
		}
		if patch.RootID != "-" {
			p, err := r.proposals.GetProposal(ctx, addr, patch.RootID)
			if err != nil {
				return errors.Join(applyErr, err)
			}
			if p.LatestID != "" {
				queue = append(queue, p.LatestID)
			}
			if p.PendingID != "" {
				queue = append(queue, p.PendingID)
			}
		}
	}
	return applyErr
}

func (r *Reflector) applyProposalEvent(ctx context.Context, m store.Mapping, addr, id string) (bool, error) {
	patch, err := r.proposals.GetProposalPatch(ctx, addr, id)
	if err != nil {
		return false, err
	}
	if patch.RootID != "" {
		return true, nil
	}
	var ev nostr.Event
	if err := json.Unmarshal([]byte(patch.EventJSON), &ev); err != nil {
		return false, err
	}
	rootID := id
	revision := proposalHasTopic(ev.Tags, "root-revision")
	discard := func(reason string) (bool, error) {
		r.logger.Warn("reflector: discarded patch", "event", id, "repo", addr, "reason", reason)
		return true, r.proposals.DiscardProposalPatch(ctx, addr, id)
	}
	if patch.ParentID != "" {
		parent, err := r.proposals.GetProposalPatch(ctx, addr, patch.ParentID)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && parent.RootID == "") {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if parent.RootID == "-" {
			return discard("predecessor was discarded")
		}
		rootID = parent.RootID
		if revision && patch.ParentID != rootID {
			return discard("revision must reply to the original root")
		}
	}
	p, err := r.proposals.GetProposal(ctx, addr, rootID)
	if errors.Is(err, sql.ErrNoRows) && rootID == id {
		p = store.ProposalState{}
	} else if err != nil {
		return false, err
	}
	if p.RootID != "" {
		if p.Submitter != ev.PubKey.Hex() {
			return discard("signer is not the original submitter")
		}
		if p.RepoID != m.GiteaRepoID {
			return false, errors.New("proposal placement no longer matches")
		}
		if p.PendingID != "" && p.PendingID != id {
			return false, fmt.Errorf("proposal must finish pending patch %s first", p.PendingID)
		}
		if revision {
			if int64(ev.CreatedAt) < p.RevisionAt || (int64(ev.CreatedAt) == p.RevisionAt && p.RevisionID != rootID && id >= p.RevisionID) {
				return discard("superseded revision")
			}
		} else if id != rootID && patch.ParentID != p.LatestID {
			return discard("patch does not extend the active series")
		}
	}

	owner, name := m.Owner, m.RepoName
	if r.parityGitGate != nil {
		owner, name = m.PhysicalRepositoryNames()
	}
	path := filepath.Join(r.repositoriesDir, owner, name+".git")
	apply := func(recheck func() error) error {
		return r.materializeProposal(ctx, m, addr, path, rootID, patch.ParentID, &ev, p, revision, recheck)
	}
	if r.parityGitGate != nil {
		return r.parityGitGate(ctx, ev, m, apply)
	}
	if err := apply(func() error { return nil }); err != nil {
		return false, err
	}
	done, err := r.proposals.GetProposalPatch(ctx, addr, id)
	return err == nil && done.RootID != "", err
}

func (r *Reflector) materializeProposal(ctx context.Context, m store.Mapping, addr, path, rootID, parent string, ev *nostr.Event, p store.ProposalState, revision bool, recheck func() error) (retErr error) {
	id := ev.ID.Hex()
	tip := tagValue(ev.Tags, "c")
	// Preserve the standalone c-tip extension. Series replies with a diff
	// apply it to the bridge's actual predecessor, not an author-local SHA.
	format := looksLikeFormatPatch(ev.Content) && (!validSHA.MatchString(tip) || (parent != "" && !revision))
	cover := !format && !validSHA.MatchString(tip) && (id == rootID || revision) && strings.HasPrefix(ev.Content, "From ") && coverSubject.MatchString(ev.Content)
	if p.RootID == "" {
		base, err := resolveBaseBranch(ctx, path)
		if err != nil {
			return err
		}
		nonce := make([]byte, 24)
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		branch := nostrstate.ReflectedBranchPrefix + id
		if r.parityGitGate == nil {
			branch = patchBranchNameForRepo(ctx, path, ev)
			reserved, err := r.proposals.ProposalBranchReserved(ctx, addr, branch)
			if err != nil {
				return err
			}
			if reserved || branch == patchFallbackBranchName(ev) || strings.HasPrefix(branch, "nostr-pr-") || strings.HasPrefix(branch, nostrstate.ReflectedBranchPrefix) || branch == base {
				branch = "nostr-pr-" + id
			}
		}
		p = store.ProposalState{RootID: id, Submitter: ev.PubKey.Hex(), Branch: branch, Base: base, Nonce: hex.EncodeToString(nonce), RepoID: m.GiteaRepoID, RevisionID: id, RevisionAt: int64(ev.CreatedAt)}
		// Adopt a pre-upgrade PR on signed root replay, without creating another PR.
		old, err := r.store.GetReflectedEvent(ctx, id)
		if err == nil && old.GiteaRepoID == m.GiteaRepoID && old.GiteaIndex > 0 && old.HeadBranch != "" && old.Kind == int(nostr.KindGitPullRequest) {
			sha, err := bareOutput(ctx, path, "rev-parse", "--verify", "refs/heads/"+old.HeadBranch+"^{commit}")
			if err != nil {
				return err
			}
			p.Branch, p.PRNumber, p.LatestID, p.SeriesSHA, p.HeadSHA = old.HeadBranch, old.GiteaIndex, id, sha, sha
			return r.proposals.CompleteProposalPatch(ctx, addr, id, p)
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := r.proposals.SaveProposal(ctx, addr, p); err != nil {
			return err
		}
	}

	baseSHA := p.SeriesSHA
	if id == rootID || revision {
		var err error
		baseSHA, err = bareOutput(ctx, path, "rev-parse", "--verify", "refs/heads/"+p.Base+"^{commit}")
		if err != nil {
			return err
		}
	}
	if revision {
		p.RevisionID, p.RevisionAt = id, int64(ev.CreatedAt)
	}
	if cover {
		p.LatestID, p.SeriesSHA = id, baseSHA
		return r.proposals.CompleteProposalPatch(ctx, addr, id, p)
	}
	if !format && !validSHA.MatchString(tip) {
		if id == rootID {
			if _, err := r.recordPatchRejection(ctx, m, ev, tip, "patch content is not a git format-patch and no usable c tip was provided"); err != nil {
				return err
			}
		}
		return r.proposals.DiscardProposalPatch(ctx, addr, id)
	}

	stage := "refs/grasp/proposals/" + id
	// A staging ref is private scratch space. Keep the commit reachable from
	// the native branch after success, not from a second permanent staging ref.
	// Fetchable c-tips retain the existing legacy refs/nostr contract.
	if err := recheck(); err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := bareRun(cleanup, path, "update-ref", "-d", stage); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("clean patch staging ref: %w", err))
		}
	}()
	sha := p.PendingSHA
	if sha == "" || !bareRefExists(ctx, path, sha) {
		if format {
			if hint := tagValue(ev.Tags, "parent-commit"); hint != "" && hint != baseSHA {
				r.logger.Info("reflector: applying patch despite parent hint drift", "event", id, "declared_parent", hint, "actual_base", baseSHA)
			}
			if err := applyPatchContentRef(ctx, path, baseSHA, stage, ev.Content); err != nil {
				// Keep the pre-existing legacy single-patch rejection behavior, but
				// leave the event pending for replay/operator recovery.
				if parent == "" && !proposalHasTopic(ev.Tags, "root") && r.parityGitGate == nil {
					if _, lookupErr := r.store.GetReflectedEvent(ctx, id); errors.Is(lookupErr, sql.ErrNoRows) {
						_, pubErr := r.recordPatchRejection(ctx, m, ev, "", "apply patch content failed: "+err.Error())
						return pubErr
					}
				}
				return err
			}
			var err error
			sha, err = bareOutput(ctx, path, "rev-parse", "--verify", stage+"^{commit}")
			if err != nil {
				return err
			}
			if declared := tagValue(ev.Tags, "commit"); declared != "" && declared != sha {
				r.logger.Info("reflector: using reapplied patch SHA", "event", id, "declared_commit", declared, "applied_commit", sha)
			}
		} else {
			if err := r.stageProposalTip(ctx, path, stage, tip, ev); err != nil {
				return err
			}
			sha = tip
			if parent != "" && !revision {
				if err := bareRun(ctx, path, "merge-base", "--is-ancestor", baseSHA, sha); err != nil {
					return fmt.Errorf("tip does not extend applied patch series: %w", err)
				}
			}
		}
		// Save the old series position AND the next SHA. If the process dies
		// after writing refs or after the POST, replay uses the exact same SHA.
		reserved := p
		if revision {
			old, err := r.proposals.GetProposal(ctx, addr, rootID)
			if err != nil {
				return err
			}
			reserved = old
		}
		reserved.PendingID, reserved.PendingSHA = id, sha
		if err := r.proposals.SaveProposal(ctx, addr, reserved); err != nil {
			return err
		}
	}

	if err := recheck(); err != nil {
		return err
	}
	branchRef := "refs/heads/" + p.Branch
	if p.PRNumber == 0 {
		root := ev
		if id != rootID {
			row, err := r.proposals.GetProposalPatch(ctx, addr, rootID)
			if err != nil {
				return err
			}
			var original nostr.Event
			if err := json.Unmarshal([]byte(row.EventJSON), &original); err != nil {
				return err
			}
			root = &original
		}
		createdBranch := false
		if !bareRefExists(ctx, path, branchRef) {
			if err := bareRun(ctx, path, "update-ref", branchRef, sha, ""); err != nil {
				return err
			}
			createdBranch = true
		} else if actual, err := bareOutput(ctx, path, "rev-parse", "--verify", branchRef); err != nil || actual != sha {
			return fmt.Errorf("proposal branch %s is occupied", p.Branch)
		}
		if err := r.openProposalPR(ctx, m, root, &p, recheck); err != nil {
			if !createdBranch {
				return err
			}
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			return errors.Join(err, bareRun(cleanup, path, "update-ref", "-d", branchRef, sha))
		}
	} else {
		if _, err := r.store.RecordReflectedEvent(ctx, store.ReflectedEvent{NostrEventID: id, GiteaRepoID: m.GiteaRepoID, GiteaIndex: p.PRNumber, HeadBranch: p.Branch, Kind: int(nostr.KindGitPullRequestUpdate), EchoFingerprint: echofp.PRUpdate(sha)}); err != nil {
			return err
		}
		// Direct bare ref writes do not run Gitea's push hooks. Advance the
		// native pull head used by Gitea's compare/UI in the same Git transaction.
		pullRef := fmt.Sprintf("refs/pull/%d/head", p.PRNumber)
		cmd := exec.CommandContext(ctx, "git", "--git-dir", path, "update-ref", "--stdin")
		expected := p.HeadSHA
		current, err := bareOutput(ctx, path, "rev-parse", "--verify", branchRef)
		if err != nil {
			return err
		}
		if current == sha {
			expected = sha
		} // exact replay after a ref move
		if !validSHA.MatchString(expected) {
			return errors.New("no recorded proposal head")
		}
		cmd.Stdin = strings.NewReader(fmt.Sprintf("update %s %s %s\nupdate %s %s\n", branchRef, sha, expected, pullRef, sha))
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("move proposal head: %w: %s", err, out)
		}
	}
	if !format {
		if err := bareRun(ctx, path, "update-ref", refsnostr.RefPrefix+id, sha); err != nil {
			return err
		}
		if r.parityGitGate == nil {
			if err := r.store.RecordPendingNostrRef(ctx, store.PendingNostrRef{EventID: id, TipSHA: sha, GiteaRepoID: m.GiteaRepoID, Owner: m.Owner, RepoName: m.RepoName, FirstSeenAt: time.Now().UTC()}); err != nil {
				return err
			}
		}
	}
	p.LatestID, p.SeriesSHA, p.HeadSHA, p.PendingID, p.PendingSHA = id, sha, sha, "", ""
	if err := r.proposals.CompleteProposalPatch(ctx, addr, id, p); err != nil {
		return err
	}
	return nil
}

func (r *Reflector) stageProposalTip(ctx context.Context, path, stage, tip string, ev *nostr.Event) error {
	if r.parityGitGate != nil {
		if !bareRefExists(ctx, path, tip) {
			return errLocalPRCommit
		}
		// Do not fetch from relay-supplied clone URLs on the parity path.
		return nil
	}
	var combined error
	for _, url := range tagValues(ev.Tags, "clone") {
		if err := r.validateGitCloneURL(ctx, url); err != nil {
			combined = errors.Join(combined, err)
			continue
		}
		if err := bareRun(ctx, path, "fetch", url, "+"+tip+":"+stage); err != nil {
			combined = errors.Join(combined, err)
			continue
		}
		return bareRun(ctx, path, "cat-file", "-e", tip+"^{commit}")
	}
	return fmt.Errorf("cannot fetch proposal tip: %w", errors.Join(errors.New("no usable clone"), combined))
}

func (r *Reflector) openProposalPR(ctx context.Context, m store.Mapping, root *nostr.Event, p *store.ProposalState, recheck func() error) error {
	if r.parityGitGate != nil {
		if err := r.gitea.ReconcilePullRepository(ctx, m.Owner, m.RepoName, m.GiteaRepoID, recheck); err != nil {
			return err
		}
	}
	if err := recheck(); err != nil {
		return err
	}
	title := patchTitle(root)
	body := patchBody(root) + "\n\n<!-- grasp-proposal:" + p.Nonce + " -->"
	ref := store.ReflectedEvent{NostrEventID: p.RootID, GiteaRepoID: m.GiteaRepoID, HeadBranch: p.Branch, Kind: int(nostr.KindGitPullRequest), EchoFingerprint: echofp.PROpen(title, body)}
	if err := r.proposalEcho.ArmProposalOpen(ctx, ref); err != nil {
		return err
	}
	pr, err := r.gitea.CreatePullRequest(ctx, m.Owner, m.RepoName, p.Branch, p.Base, title, body)
	var conflict *gitea.HTTPError
	if errors.As(err, &conflict) && conflict.StatusCode == http.StatusConflict {
		pr, err = r.gitea.RecoverNativePull(ctx, m.Owner, m.RepoName, m.GiteaRepoID, p.Branch, p.Base, conflict)
		if err == nil && pr.Body != body {
			return errors.New("existing pull does not match the proposal creation intent")
		}
	}
	if err != nil {
		return err
	}
	ref.GiteaIndex = pr.Index
	if ref.GiteaIndex == 0 {
		ref.GiteaIndex = pr.Number
	}
	if ref.GiteaIndex <= 0 {
		return errors.New("Gitea returned no proposal pull number")
	}
	if err := r.proposalEcho.ConfirmProposalOpen(ctx, ref); err != nil {
		return err
	}
	if err := r.store.UpsertThreadRoot(ctx, store.ThreadRoot{ObjectType: "pr", GiteaRepoID: m.GiteaRepoID, GiteaIndex: ref.GiteaIndex, NostrEventID: p.RootID, Pubkey: p.Submitter, Kind: int(nostr.KindGitPullRequest)}); err != nil {
		return err
	}
	p.PRNumber = ref.GiteaIndex
	return nil
}

// RetryProposal re-enters the ordinary signed-event path. Proposal progress,
// rather than the old generic processed marker, determines what can be retried.
func (r *Reflector) RetryProposal(ctx context.Context, ev *nostr.Event, actor string, coord *nostrauthz.RepositoryCoordinate) (ProposalResult, error) {
	if ev == nil || !r.managesProposal(ev) {
		return ProposalResult{}, errors.New("kind 1617 proposal materialization is unavailable")
	}
	result, err := r.handleProposal(ctx, ev, coord)
	r.logger.Info("reflector: operator proposal retry", "operator", actor, "event", ev.ID.Hex(), "status", result.Status, "pr_number", result.PRNumber, "error", err)
	return result, err
}

// Kind 1619 keeps its existing path, but cannot be used to bypass the
// submitter binding on a kind-1617 proposal.
func (r *Reflector) reflectBoundPRUpdate(ctx context.Context, m store.Mapping, ev *nostr.Event) (bool, error) {
	if r.proposals == nil {
		return r.reflectPRUpdate(ctx, m, ev)
	}
	addr := nostrauthz.RepositoryCoordinate{OwnerPubkey: m.Pubkey, RepoID: m.RepoID}.String()
	var applied bool
	err := r.proposals.WithProposalLock(ctx, addr, func(ctx context.Context) error {
		root := rootEventID(ev.Tags)
		patch, err := r.proposals.GetProposalPatch(ctx, addr, root)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if patch.RootID != "" && patch.RootID != "-" {
			p, err := r.proposals.GetProposal(ctx, addr, patch.RootID)
			if err != nil {
				return err
			}
			if p.Submitter != ev.PubKey.Hex() {
				return nil
			}
			if p.PendingID != "" {
				return fmt.Errorf("proposal has pending patch %s", p.PendingID)
			}
		} else if st, ok := r.store.(interface {
			ProcessedEventKind(context.Context, string) (int, error)
		}); ok {
			kind, err := st.ProcessedEventKind(ctx, root)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if kind == int(nostr.KindPatch) {
				thread, err := r.store.GetThreadRootByEventID(ctx, root)
				if errors.Is(err, sql.ErrNoRows) {
					return nil
				}
				if err != nil {
					return err
				}
				if thread.Pubkey != ev.PubKey.Hex() {
					return nil
				}
			}
		}
		applied, err = r.reflectPRUpdate(ctx, m, ev)
		return err
	})
	return applied, err
}
