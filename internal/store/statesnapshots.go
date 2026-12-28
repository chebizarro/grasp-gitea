package store

import (
	"context"
	"time"
)

// bridgeStateSnapshotsKept bounds the remembered snapshots of one repository.
const bridgeStateSnapshotsKept = 500

func (s *SQLiteStore) ensureBridgeStateSnapshots(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS bridge_state_snapshots (
		coordinate TEXT NOT NULL,
		digest TEXT NOT NULL,
		recorded_at INTEGER NOT NULL,
		PRIMARY KEY (coordinate, digest)
	)`)
	return err
}

// RecordBridgeStateSnapshot remembers that the bridge read this exact set of
// refs from the repository's own Git directory and is about to publish it as
// repository state. Such a state describes what the Git server already had;
// see IsBridgeStateSnapshot.
func (s *SQLiteStore) RecordBridgeStateSnapshot(ctx context.Context, coordinate, digest string, at time.Time) error {
	if err := s.ensureBridgeStateSnapshots(ctx); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO bridge_state_snapshots(coordinate, digest, recorded_at) VALUES (?,?,?)
		ON CONFLICT(coordinate, digest) DO UPDATE SET recorded_at = excluded.recorded_at`,
		coordinate, digest, at.UnixMilli()); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM bridge_state_snapshots WHERE coordinate = ? AND digest NOT IN (
		SELECT digest FROM bridge_state_snapshots WHERE coordinate = ? ORDER BY recorded_at DESC, digest LIMIT ?)`,
		coordinate, coordinate, bridgeStateSnapshotsKept)
	return err
}

// IsBridgeStateSnapshot reports whether a repository state with this digest
// was built by the bridge from the repository's own refs.
func (s *SQLiteStore) IsBridgeStateSnapshot(ctx context.Context, coordinate, digest string) (bool, error) {
	if err := s.ensureBridgeStateSnapshots(ctx); err != nil {
		return false, err
	}
	var known bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM bridge_state_snapshots WHERE coordinate = ? AND digest = ?)`,
		coordinate, digest).Scan(&known)
	return known, err
}

// ForgetBridgeStateSnapshot makes a state with this digest apply again. A
// state proposed on purpose may equal one the repository had before.
func (s *SQLiteStore) ForgetBridgeStateSnapshot(ctx context.Context, coordinate, digest string) error {
	if err := s.ensureBridgeStateSnapshots(ctx); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM bridge_state_snapshots WHERE coordinate = ? AND digest = ?`, coordinate, digest)
	return err
}
