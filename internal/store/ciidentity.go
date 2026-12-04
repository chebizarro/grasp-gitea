package store

import (
	"context"
	"errors"
	"fmt"

	"fiatjaf.com/nostr"
)

// CIIdentity is the D9 actor set. Optional, unconfigured roles are persisted
// as empty strings and are compared just like configured public keys.
type CIIdentity struct {
	Coordinator, ActPublisher, Service nostr.PubKey
}

func (s *SQLiteStore) BindCIIdentity(ctx context.Context, identity CIIdentity) error {
	return bindCIIdentity(ctx, s.CIClaims(), identity)
}

func (s *PostgresStore) BindCIIdentity(ctx context.Context, identity CIIdentity) error {
	return bindCIIdentity(ctx, s.CIClaims(), identity)
}

func bindCIIdentity(ctx context.Context, claims *CIClaims, identity CIIdentity) error {
	if identity.Coordinator == (nostr.PubKey{}) {
		return errors.New("CI ledger requires a coordinator public key")
	}
	hex := func(key nostr.PubKey) string {
		if key == (nostr.PubKey{}) {
			return ""
		}
		return key.Hex()
	}
	want := [3]string{hex(identity.Coordinator), hex(identity.ActPublisher), hex(identity.Service)}
	// Do not put the subsequent SELECT in the INSERT statement's snapshot:
	// after waiting for a concurrent first writer, that snapshot can be stale
	// on Postgres. Separate autocommitted statements see the winning row.
	if _, err := claims.db.ExecContext(ctx, claims.query(`INSERT INTO ci_ledger_identity
	 (singleton,coordinator_pubkey,act_publisher_pubkey,service_pubkey) VALUES (1,$1,$2,$3)
	 ON CONFLICT (singleton) DO NOTHING`), want[0], want[1], want[2]); err != nil {
		return fmt.Errorf("bind CI ledger identity: %w", err)
	}
	var got [3]string
	if err := claims.db.QueryRowContext(ctx, `SELECT coordinator_pubkey,act_publisher_pubkey,service_pubkey FROM ci_ledger_identity WHERE singleton=1`).Scan(&got[0], &got[1], &got[2]); err != nil {
		return fmt.Errorf("read CI ledger identity: %w", err)
	}
	for i, key := range []string{"coordinator (GRASP_CI_COORDINATOR_SIGNER_FILE)", "act publisher (GRASP_CI_ACT_SIGNER_FILE)", "service (GRASP_SERVICE_SIGNER_FILE)"} {
		if want[i] != got[i] {
			return fmt.Errorf("CI ledger %s public key differs; to rotate, drain runs and outboxes, stop all bridge instances using the ledger, then explicitly clear ci_ledger_identity", key)
		}
	}
	return nil
}
