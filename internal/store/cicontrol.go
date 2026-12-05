// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
)

var errNotStandingControl = errors.New("not a standing CI control")

// ParityCIControl stores immutable signed history; authorization is evaluated
// by the coordinator against a current snapshot, not cached in this record.
type ParityCIControl struct {
	EventID, Coordinate, Author, SourceRelay string
	Kind                                     int
	CreatedAt                                int64 // UTC milliseconds
	RawEvent                                 []byte
}

// AppendStandingControl is restricted to request and stop. Cancellations
// require a distinct atomic ledger transition, not this append operation.
func (s *ParityCILedger) AppendStandingControl(ctx context.Context, c ParityCIControl) (bool, error) {
	if c.Kind != int(wire.ServiceRequest) && c.Kind != int(wire.ServiceStop) {
		return false, errNotStandingControl
	}
	return s.appendControl(ctx, s.claims.db, c)
}

// AppendManualControl retains one-shot signed intent. Inserting it does not
// authorize a run; Git binding and replay eligibility are checked separately.
func (s *ParityCILedger) AppendManualControl(ctx context.Context, c ParityCIControl) (bool, error) {
	if c.Kind != int(wire.ManualTrigger) {
		return false, errors.New("not a manual CI trigger")
	}
	return s.appendControl(ctx, s.claims.db, c)
}

type ciControlWriter interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (s *ParityCILedger) appendControl(ctx context.Context, writer ciControlWriter, c ParityCIControl) (bool, error) {
	return ciChanged(writer.ExecContext(ctx, s.claims.query(`INSERT INTO ci_control
	 (event_id,coordinator_pubkey,coordinate,kind,author,created_at,raw_event,source_relay)
	 VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (event_id) DO NOTHING`), c.EventID, s.coordinator, c.Coordinate, c.Kind, c.Author, c.CreatedAt, c.RawEvent, c.SourceRelay))
}

// CancelRun records a validated exact-run cancellation and prevents new
// execution in the same transaction. A finished run wins a later control.
// The caller must supply the current revision and verified maintainer authority.
func (s *ParityCILedger) CancelRun(ctx context.Context, runID string, revision int64, control ParityCIControl) (bool, error) {
	if control.Kind != int(wire.WorkflowCancel) && control.Kind != int(wire.WorkflowForce) {
		return false, errors.New("not a workflow cancellation")
	}
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	added, err := s.appendControl(ctx, tx, control)
	if err != nil || !added {
		return false, err
	}
	var binding string
	err = tx.QueryRowContext(ctx, c.query(`SELECT binding_doc FROM ci_runs WHERE run_id=$1 AND coordinator_pubkey=$2 AND coordinate=$3 AND revision=$4 AND state IN ('queued','active','cancelling','interrupted')`), runID, s.coordinator, control.Coordinate, revision).Scan(&binding)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal([]byte(binding), &document); err != nil || document == nil {
		return false, errors.New("invalid CI run binding document")
	}
	var old int
	if raw := document["cancel_kind"]; raw != nil {
		if json.Unmarshal(raw, &old) != nil || (old != int(wire.WorkflowCancel) && old != int(wire.WorkflowForce)) {
			return false, errors.New("invalid CI cancellation mode")
		}
	}
	if old == int(wire.WorkflowForce) || old == control.Kind {
		return false, nil
	}
	document["cancel_kind"], _ = json.Marshal(control.Kind)
	encoded, err := json.Marshal(document)
	if err != nil {
		return false, err
	}
	changed, err := ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_runs SET state='cancelling',revision=revision+1,binding_doc=$1
	 WHERE run_id=$2 AND coordinator_pubkey=$3 AND coordinate=$4 AND revision=$5 AND state IN ('queued','active','cancelling','interrupted')`), string(encoded), runID, s.coordinator, control.Coordinate, revision))
	if err != nil || !changed {
		return false, err
	}
	if err := s.notifyNix(ctx, tx); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// StandingControls visits newest-first history from a single database query.
// Stop iteration after the first surviving request; do not load the entire
// history into memory.
func (s *ParityCILedger) StandingControls(ctx context.Context, coordinate string, visit func(ParityCIControl) bool) error {
	rows, err := s.claims.db.QueryContext(ctx, s.claims.query(`SELECT event_id,kind,author,created_at,raw_event,source_relay FROM ci_control
	 WHERE coordinator_pubkey=$1 AND coordinate=$2 AND kind IN (9843,9844) ORDER BY created_at DESC,event_id ASC`), s.coordinator, coordinate)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		c := ParityCIControl{Coordinate: coordinate}
		if err := rows.Scan(&c.EventID, &c.Kind, &c.Author, &c.CreatedAt, &c.RawEvent, &c.SourceRelay); err != nil {
			return err
		}
		if !visit(c) {
			return rows.Err()
		}
	}
	return rows.Err()
}
