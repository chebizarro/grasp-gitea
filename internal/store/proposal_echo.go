// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package store

import (
	"context"
	"time"
)

// ArmProposalOpen protects the webhook even if it arrives before Gitea has
// returned the new pull number. The fingerprint includes a private intent
// nonce until the bridge POSTs the body to Gitea.
func (s *SQLiteStore) ArmProposalOpen(ctx context.Context, ref ReflectedEvent) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx, `
  INSERT INTO reflected_events(nostr_event_id,gitea_repo_id,gitea_index,gitea_head_branch,kind,created_at,echo_pending,echo_armed_at,echo_fingerprint)
  VALUES(?,?,0,?,?,?,1,?,?)
  ON CONFLICT(nostr_event_id) DO UPDATE SET gitea_head_branch=excluded.gitea_head_branch,
   kind=excluded.kind,echo_pending=1,echo_armed_at=excluded.echo_armed_at,echo_fingerprint=excluded.echo_fingerprint
  WHERE reflected_events.gitea_repo_id=excluded.gitea_repo_id AND reflected_events.gitea_index=0
 `, ref.NostrEventID, ref.GiteaRepoID, ref.HeadBranch, ref.Kind, now, now, ref.EchoFingerprint)
	return err
}

func (s *SQLiteStore) ConfirmProposalOpen(ctx context.Context, ref ReflectedEvent) error {
	_, err := s.db.ExecContext(ctx, `UPDATE reflected_events SET gitea_index=? WHERE nostr_event_id=? AND gitea_repo_id=? AND gitea_index=0 AND echo_fingerprint=?`, ref.GiteaIndex, ref.NostrEventID, ref.GiteaRepoID, ref.EchoFingerprint)
	return err
}

// CheckProposalOpenEcho spans the transition from intent to confirmed PR.
// The indexed echo check may have raced confirmation after observing no row.
func (s *SQLiteStore) CheckProposalOpenEcho(ctx context.Context, repoID, index int64, kind int, head, fingerprint string, cutoff time.Time) (bool, error) {
	if head == "" || fingerprint == "" {
		return false, nil
	}
	var found bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM reflected_events WHERE gitea_repo_id=? AND (gitea_index=0 OR gitea_index=?) AND kind=? AND gitea_head_branch=? AND echo_pending=1 AND echo_armed_at>=? AND echo_fingerprint=?)`, repoID, index, kind, head, cutoff.UTC().Format(time.RFC3339), fingerprint).Scan(&found)
	return found, err
}
