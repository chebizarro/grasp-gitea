// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package storetest

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"

	"github.com/sharegap/grasp-gitea/internal/store"
)

// RunProposals exercises the same SQL and durable transitions on both backends.
func RunProposals(t *testing.T, s store.ProposalStore) {
	t.Helper()
	ctx := context.Background()
	const repo = "30617:owner:repo"
	root := store.ProposalPatch{ID: "root", EventJSON: "signed root"}
	child := store.ProposalPatch{ID: "child", ParentID: root.ID, EventJSON: "signed reply"}
	if err := s.WithProposalLock(ctx, repo, func(ctx context.Context) error {
		for _, p := range []store.ProposalPatch{child, root, child} {
			if err := s.PutProposalPatch(ctx, repo, p); err != nil {
				return err
			}
		}
		children, err := s.PendingProposalReplies(ctx, repo, root.ID)
		if err != nil || !reflect.DeepEqual(children, []string{child.ID}) {
			t.Fatalf("pending children=%v: %v", children, err)
		}
		if _, err := s.GetProposalPatch(ctx, "other repo", child.ID); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("cross-repo lookup: %v", err)
		}
		p := store.ProposalState{RootID: root.ID, Branch: "head", Base: "main", Submitter: "actor", RepoID: 42, Nonce: "secret", PendingID: root.ID, PendingSHA: "planned"}
		if err := s.SaveProposal(ctx, repo, p); err != nil {
			return err
		}
		got, err := s.GetProposal(ctx, repo, root.ID)
		if err != nil || got != p {
			t.Fatalf("journal=%+v: %v", got, err)
		}
		if found, err := s.ProposalBranchReserved(ctx, repo, "head"); err != nil || !found {
			t.Fatalf("branch reservation=%v: %v", found, err)
		}
		p.LatestID, p.PendingID, p.PendingSHA, p.PRNumber = root.ID, "", "", 19
		p.SeriesSHA, p.HeadSHA = "applied", "applied"
		if err := s.CompleteProposalPatch(ctx, repo, root.ID, p); err != nil {
			return err
		}
		p.LatestID = child.ID
		if err := s.CompleteProposalPatch(ctx, repo, child.ID, p); err != nil {
			return err
		}
		if err := s.PutProposalPatch(ctx, repo, child); err != nil {
			return err
		}
		children, err = s.PendingProposalReplies(ctx, repo, root.ID)
		if err != nil || len(children) != 0 {
			t.Fatalf("completed child requeued: %v: %v", children, err)
		}
		savedRoot, err := s.GetProposalPatch(ctx, repo, root.ID)
		if err != nil || savedRoot.RootID != root.ID || savedRoot.EventJSON != root.EventJSON {
			t.Fatalf("root=%+v: %v", savedRoot, err)
		}
		savedChild, err := s.GetProposalPatch(ctx, repo, child.ID)
		if err != nil || savedChild.RootID != root.ID || savedChild.EventJSON != "" {
			t.Fatalf("child=%+v: %v", savedChild, err)
		}
		bad := store.ProposalPatch{ID: "bad", ParentID: root.ID, EventJSON: "wrong signer"}
		if err := s.PutProposalPatch(ctx, repo, bad); err != nil {
			return err
		}
		if err := s.DiscardProposalPatch(ctx, repo, bad.ID); err != nil {
			return err
		}
		savedBad, err := s.GetProposalPatch(ctx, repo, bad.ID)
		if err != nil || savedBad.RootID != "-" {
			t.Fatalf("discarded=%+v: %v", savedBad, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
