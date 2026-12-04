package store

import (
	"context"
	"errors"
	"strings"
)

// PhysicalRepositoryNames returns Gitea's on-disk names, which may differ
// from the display names returned by its API. It does not canonicalize IDs.
func (m Mapping) PhysicalRepositoryNames() (string, string) {
	name := m.RepoName
	if name == "" {
		name = m.RepoID
	}
	return strings.ToLower(m.Owner), strings.ToLower(name)
}

// trackedSignedContributorTip scopes a hosted receipt to the exact event
// and signed commit, not a native observation with merely the same ref name.
// Callers supply a=repo_admission and r=pending_nostr_refs.
const trackedSignedContributorTip = `EXISTS(SELECT 1 FROM json_each(CAST(a.raw_event AS TEXT),'$.tags') t
 WHERE json_extract(t.value,'$[0]')='c' AND json_extract(t.value,'$[1]')=r.tip_sha)`

// LifecycleMirrorRefs finds mirror intents at the current physical placement,
// including expired scratch bindings whose hosted refs are not yet reaped.
func (s *SQLiteStore) LifecycleMirrorRefs(ctx context.Context, coordinate string, repoID int64) ([]AdmissionRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+admissionFields+` FROM repo_admission a WHERE a.coordinate=? AND EXISTS (
	 SELECT 1 FROM pending_nostr_refs r JOIN grasp06_admissions g ON g.event_id=r.event_id
	 WHERE r.event_id=a.event_id AND r.gitea_repo_id=? AND `+trackedSignedContributorTip+`
	)`, coordinate, repoID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanLifecycleRecords(rows)
}

// HasContributorMirror is checked under the placement fence. A contributor
// binding by itself confers no right to mutate hosted storage.
func (s *SQLiteStore) HasContributorMirror(ctx context.Context, id string, repoID int64) (bool, error) {
	var found bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pending_nostr_refs r JOIN repo_admission a ON a.event_id=r.event_id
	 WHERE r.event_id=? AND r.gitea_repo_id=? AND `+trackedSignedContributorTip+`)`, id, repoID).Scan(&found)
	return found, err
}

// KeepContributorMirrorReceipt keeps provenance after a parked mirror's ref
// is detached, including across a crash during explicit PR retirement.
func (s *SQLiteStore) KeepContributorMirrorReceipt(ctx context.Context, id string) (bool, error) {
	var keep bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM grasp06_admissions g WHERE g.event_id=? AND (
	EXISTS(SELECT 1 FROM grasp06_submissions s WHERE s.event_id=g.event_id AND s.phase='active') OR
	EXISTS(SELECT 1 FROM repo_holding h JOIN repo_admission d ON h.reason='lifecycle:'||d.event_id WHERE h.event_id=g.event_id AND d.phase='intent')
	))`, id).Scan(&keep)
	return keep, err
}

// ExpireLifecycleSubmission only unpins a Git binding after its exact signed
// admission has moved to holding. A promotion intent cannot be expired here.
func (s *SQLiteStore) ExpireLifecycleSubmission(ctx context.Context, row Submission) error {
	result, err := s.db.ExecContext(ctx, `UPDATE grasp06_submissions SET phase='expired' WHERE event_id=? AND submitter=?
	 AND EXISTS (SELECT 1 FROM repo_admission WHERE event_id=? AND phase='holding')`, row.ID, row.Submitter, row.ID)
	if err != nil {
		return retryableAdmissionStorage(err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.New("lifecycle submission is no longer held")
	}
	return nil
}
