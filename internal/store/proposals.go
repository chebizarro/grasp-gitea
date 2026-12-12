// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"hash/fnv"
	"time"
)

// ProposalState binds a patch thread to a native PR. SeriesSHA is the applied
// commit (or base commit for a cover letter). PendingSHA journals a planned
// ref move before Git or Gitea is modified.
type ProposalState struct {
	RootID, Submitter, Branch, Base, Nonce                          string
	LatestID, SeriesSHA, HeadSHA, RevisionID, PendingID, PendingSHA string
	RevisionAt, RepoID, PRNumber                                    int64
}

type ProposalPatch struct {
	ID, ParentID, RootID, EventJSON string // RootID: empty=pending, "-"=discarded.
}

type ProposalStore interface {
	WithProposalLock(context.Context, string, func(context.Context) error) error
	PutProposalPatch(context.Context, string, ProposalPatch) error
	GetProposalPatch(context.Context, string, string) (ProposalPatch, error)
	PendingProposalReplies(context.Context, string, string) ([]string, error)
	GetProposal(context.Context, string, string) (ProposalState, error)
	ProposalBranchReserved(context.Context, string, string) (bool, error)
	SaveProposal(context.Context, string, ProposalState) error
	CompleteProposalPatch(context.Context, string, string, ProposalState) error
	DiscardProposalPatch(context.Context, string, string) error
}

var _ ProposalStore = (*SQLiteStore)(nil)
var _ ProposalStore = (*PostgresStore)(nil)

var proposalSchema = []string{
	`CREATE TABLE IF NOT EXISTS patch_proposals (
  repo TEXT NOT NULL, root_id TEXT NOT NULL, submitter TEXT NOT NULL,
  branch TEXT NOT NULL, base TEXT NOT NULL, nonce TEXT NOT NULL,
  latest_id TEXT NOT NULL, series_sha TEXT NOT NULL, head_sha TEXT NOT NULL, revision_id TEXT NOT NULL,
  pending_id TEXT NOT NULL, pending_sha TEXT NOT NULL, revision_at BIGINT NOT NULL,
  repo_id BIGINT NOT NULL, pr_number BIGINT NOT NULL, PRIMARY KEY(repo, root_id), UNIQUE(repo,branch)
 )`,
	`CREATE TABLE IF NOT EXISTS patch_proposal_events (
  repo TEXT NOT NULL, event_id TEXT NOT NULL, parent_id TEXT NOT NULL,
  root_id TEXT NOT NULL DEFAULT '', event_json TEXT NOT NULL,
  PRIMARY KEY(repo, event_id)
 )`,
	`CREATE INDEX IF NOT EXISTS idx_patch_proposal_replies ON patch_proposal_events(repo, parent_id, root_id, event_id)`,
}

type proposalDB struct{ db *sql.DB }

// The repository lock protects both legacy branch allocation and the
// save-waiter/drain-parent boundary.
func (s *SQLiteStore) WithProposalLock(ctx context.Context, repo string, fn func(context.Context) error) error {
	h := fnv.New64a()
	_, _ = h.Write([]byte(repo))
	lock := &s.proposalLocks[h.Sum64()%uint64(len(s.proposalLocks))]
	lock.Lock()
	defer lock.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(ctx)
}

func (s *PostgresStore) WithProposalLock(ctx context.Context, repo string, fn func(context.Context) error) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	const key = `hashtextextended('patch_proposals:' || $1, 0)`
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(`+key+`)`, repo); err != nil {
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := conn.ExecContext(cleanup, `SELECT pg_advisory_unlock(`+key+`)`, repo); err != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	return fn(ctx)
}

func (s proposalDB) PutProposalPatch(ctx context.Context, repo string, p ProposalPatch) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO patch_proposal_events(repo,event_id,parent_id,event_json) VALUES($1,$2,$3,$4) ON CONFLICT(repo,event_id) DO NOTHING`, repo, p.ID, p.ParentID, p.EventJSON)
	return err
}

func (s proposalDB) GetProposalPatch(ctx context.Context, repo, id string) (p ProposalPatch, err error) {
	p.ID = id
	err = s.db.QueryRowContext(ctx, `SELECT parent_id,root_id,event_json FROM patch_proposal_events WHERE repo=$1 AND event_id=$2`, repo, id).Scan(&p.ParentID, &p.RootID, &p.EventJSON)
	return
}

func (s proposalDB) PendingProposalReplies(ctx context.Context, repo, parent string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT event_id FROM patch_proposal_events WHERE repo=$1 AND parent_id=$2 AND root_id='' ORDER BY event_id`, repo, parent)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s proposalDB) GetProposal(ctx context.Context, repo, root string) (p ProposalState, err error) {
	p.RootID = root
	err = s.db.QueryRowContext(ctx, `SELECT submitter,branch,base,nonce,latest_id,series_sha,head_sha,revision_id,pending_id,pending_sha,revision_at,repo_id,pr_number FROM patch_proposals WHERE repo=$1 AND root_id=$2`, repo, root).Scan(&p.Submitter, &p.Branch, &p.Base, &p.Nonce, &p.LatestID, &p.SeriesSHA, &p.HeadSHA, &p.RevisionID, &p.PendingID, &p.PendingSHA, &p.RevisionAt, &p.RepoID, &p.PRNumber)
	return
}

type proposalExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func saveProposal(ctx context.Context, db proposalExecer, repo string, p ProposalState) error {
	_, err := db.ExecContext(ctx, `INSERT INTO patch_proposals(repo,root_id,submitter,branch,base,nonce,latest_id,series_sha,head_sha,revision_id,pending_id,pending_sha,revision_at,repo_id,pr_number)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
 ON CONFLICT(repo,root_id) DO UPDATE SET latest_id=excluded.latest_id,series_sha=excluded.series_sha,head_sha=excluded.head_sha,revision_id=excluded.revision_id,pending_id=excluded.pending_id,pending_sha=excluded.pending_sha,revision_at=excluded.revision_at,pr_number=excluded.pr_number`,
		repo, p.RootID, p.Submitter, p.Branch, p.Base, p.Nonce, p.LatestID, p.SeriesSHA, p.HeadSHA, p.RevisionID, p.PendingID, p.PendingSHA, p.RevisionAt, p.RepoID, p.PRNumber)
	return err
}

func (s proposalDB) SaveProposal(ctx context.Context, repo string, p ProposalState) error {
	return saveProposal(ctx, s.db, repo, p)
}

func (s proposalDB) CompleteProposalPatch(ctx context.Context, repo, id string, p ProposalState) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := saveProposal(ctx, tx, repo, p); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE patch_proposal_events SET root_id=$1, event_json=CASE WHEN event_id=$1 THEN event_json ELSE '' END WHERE repo=$2 AND event_id=$3 AND root_id=''`, p.RootID, repo, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s proposalDB) DiscardProposalPatch(ctx context.Context, repo, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE patch_proposal_events SET root_id='-', event_json='' WHERE repo=$1 AND event_id=$2 AND root_id=''`, repo, id)
	return err
}

func (s proposalDB) ProposalBranchReserved(ctx context.Context, repo, branch string) (bool, error) {
	var found bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM patch_proposals WHERE repo=$1 AND branch=$2)`, repo, branch).Scan(&found)
	return found, err
}

// ProcessedEventKind identifies pre-materializer kind-1617 roots, whose
// reflected object kind is 1618 for webhook matching.
func (s *SQLiteStore) ProcessedEventKind(ctx context.Context, id string) (int, error) {
	var kind int
	err := s.db.QueryRowContext(ctx, `SELECT kind FROM processed_events WHERE event_id=?`, id).Scan(&kind)
	return kind, err
}
