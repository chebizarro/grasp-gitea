package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

func (s *SQLiteStore) LoadRelayFrontier(ctx context.Context, endpoint, key string) (f relay.Frontier, err error) {
	var until sql.NullInt64
	var ids []byte
	err = s.db.QueryRowContext(ctx, `SELECT since_ts,until_ts,boundary_ids,history_complete FROM relay_sync_frontiers WHERE relay_url=? AND filter_hash=?`, endpoint, key).Scan(&f.Since, &until, &ids, &f.HistoryComplete)
	if errors.Is(err, sql.ErrNoRows) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	if until.Valid {
		value := nostr.Timestamp(until.Int64)
		f.Until = &value
	}
	err = json.Unmarshal(ids, &f.BoundaryIDs)
	return
}

func (s *SQLiteStore) SaveRelayFrontier(ctx context.Context, endpoint, key string, f relay.Frontier) error {
	ids, err := json.Marshal(f.BoundaryIDs)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO relay_sync_frontiers(relay_url,filter_hash,since_ts,until_ts,boundary_ids,history_complete,updated_at) VALUES(?,?,?,?,?,?,?)
 ON CONFLICT(relay_url,filter_hash) DO UPDATE SET since_ts=excluded.since_ts,until_ts=excluded.until_ts,boundary_ids=excluded.boundary_ids,history_complete=excluded.history_complete,updated_at=excluded.updated_at`, endpoint, key, f.Since, f.Until, string(ids), f.HistoryComplete, time.Now().UnixMilli())
	return err
}

func (s *SQLiteStore) AdmissionFeedHead(ctx context.Context) (seq int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(accepted_seq),0) FROM repo_feed`).Scan(&seq)
	return
}
