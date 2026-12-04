package store

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"strings"
)

//go:embed parity_repository.sql
var parityRepositoryDDL string

// CI ledgers use identical database uniqueness rules on both backends.
// Future write transactions must bind ready-step rows to their evidence event
// atomically, without changing legacy SQLite connection settings.
//
//go:embed parity_ci.sql
var parityCISchema string

// Each file contains only simple DDL statements. Execute separately for pgx,
// which does not accept multiple statements in a prepared query.
func applyParityDDL(ctx context.Context, tx *sql.Tx, ddl string) error {
	for _, stmt := range strings.Split(ddl, ";") {
		if stmt = strings.TrimSpace(stmt); stmt == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("parity DDL (%s): %w", strings.SplitN(stmt, "\n", 2)[0], err)
		}
	}
	return nil
}

func migrateSQLiteParity(db *sql.DB) error {
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := applyParityDDL(ctx, tx, parityRepositoryDDL+parityCISchema); err != nil {
		return err
	}
	if err := migrateAdmissionColumns(ctx, tx); err != nil {
		return err
	}
	if err := ensureSQLiteColumn(tx, "repo_lifecycle", "revival_cutoff", "BIGINT"); err != nil {
		return fmt.Errorf("ensure lifecycle revival cutoff: %w", err)
	}
	return tx.Commit()
}
