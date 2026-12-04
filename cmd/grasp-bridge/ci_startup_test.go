package main

import (
	"context"
	"testing"

	"github.com/sharegap/grasp-gitea/internal/config"
)

func TestCIIdentityDisabledDoesNotAccessLedger(t *testing.T) {
	cfg := config.ParityConfig{GRASPCIStateMode: "shared"}
	if err := bindCIStartup(context.Background(), cfg, nil, nil); err != nil {
		t.Fatal(err)
	}
	cfg.GRASPCIEnabled = true
	if err := bindCIStartup(context.Background(), cfg, nil, nil); err == nil {
		t.Fatal("shared CI implicitly accepted a missing Postgres ledger")
	}
}

func TestCIDisabledDoesNotStartIntake(t *testing.T) {
	intake, ledger, err := openCIIntake(config.Config{}, nil, nil, nil, nil)
	if err != nil || intake != nil || ledger != nil {
		t.Fatalf("disabled parity CI allocated an intake or worker ledger: %v", err)
	}
}
