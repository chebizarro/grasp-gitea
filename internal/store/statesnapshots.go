package store

import (
	"context"
	"time"
)

func (s *SQLiteStore) ensureBridgeStateSnapshotEvents(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS bridge_state_snapshot_events (
		event_id TEXT PRIMARY KEY,
		recorded_at INTEGER NOT NULL
	)`)
	return err
}

// RecordBridgeStateSnapshotEvent remembers that the bridge built this signed
// repository-state event from the repository's own refs. It is called before
// the event is first published, so the event cannot come back through
// admission unrecognised. Rows are kept: one per push, and an event must stay
// recognisable for as long as it can be the repository's current state.
func (s *SQLiteStore) RecordBridgeStateSnapshotEvent(ctx context.Context, eventID string, at time.Time) error {
	if err := s.ensureBridgeStateSnapshotEvents(ctx); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO bridge_state_snapshot_events(event_id, recorded_at) VALUES (?,?)
		ON CONFLICT(event_id) DO NOTHING`, eventID, at.UnixMilli())
	return err
}

// IsBridgeStateSnapshotEvent reports whether the bridge built this event from
// a repository's own refs.
func (s *SQLiteStore) IsBridgeStateSnapshotEvent(ctx context.Context, eventID string) (bool, error) {
	if err := s.ensureBridgeStateSnapshotEvents(ctx); err != nil {
		return false, err
	}
	var known bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM bridge_state_snapshot_events WHERE event_id = ?)`, eventID).Scan(&known)
	return known, err
}
