package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// BindRepositoryTrustProfile runs before repository recovery or ingress. A
// pre-marker installation is public; only private boot requires empty storage.
func (s *SQLiteStore) BindRepositoryTrustProfile(ctx context.Context, private bool) error {
	tx, err := s.db.BeginTx(ctx, nil) // store DSN reserves the writer immediately
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return bindRepositoryTrustProfile(ctx, tx, private, `SELECT '"' || replace(name,'"','""') || '"' FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite\_%' ESCAPE '\' AND name!='repository_trust_profile'`, "?")
}

// Protect the optional shared store too: the CI ledger can contain signed
// private results even when the local relay database is not reused.
func (s *PostgresStore) BindRepositoryTrustProfile(ctx context.Context, private bool) error {
	// Acquire a fresh snapshot after waiting for the competing initializer.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || '.repository_trust_profile',0))`); err != nil {
		return err
	}
	return bindRepositoryTrustProfile(ctx, tx, private, `SELECT quote_ident(table_schema) || '.' || quote_ident(table_name) FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE' AND table_name!='repository_trust_profile'`, "$1")
}

func bindRepositoryTrustProfile(ctx context.Context, tx *sql.Tx, private bool, tableQuery, placeholder string) error {
	want := "public"
	if private {
		want = "private"
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS repository_trust_profile (singleton INTEGER PRIMARY KEY CHECK(singleton=1), profile TEXT NOT NULL CHECK(profile IN ('public','private')))`); err != nil {
		return err
	}
	var have string
	err := tx.QueryRowContext(ctx, `SELECT profile FROM repository_trust_profile WHERE singleton=1`).Scan(&have)
	if err == nil {
		if have != want {
			return fmt.Errorf("repository storage is marked %s, not %s; start a private service on fresh storage; never serve private storage publicly", have, want)
		}
		return tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if private {
		rows, err := tx.QueryContext(ctx, tableQuery)
		if err != nil {
			return err
		}
		var tables []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				rows.Close()
				return err
			}
			tables = append(tables, name)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, name := range tables {
			var exists bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM `+name+` LIMIT 1)`).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return errors.New("unmarked repository storage contains data; start a private service on fresh storage")
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO repository_trust_profile VALUES (1,`+placeholder+`)`, want); err != nil {
		return err
	}
	return tx.Commit()
}
