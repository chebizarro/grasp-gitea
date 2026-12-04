package main

import (
	"context"
	"errors"

	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func bindCIStartup(ctx context.Context, cfg config.ParityConfig, sqlite *store.SQLiteStore, postgres *store.PostgresStore) error {
	if !cfg.GRASPCIEnabled {
		return nil
	}
	coordinator, actPublisher, service := cfg.CIActorKeys()
	identity := store.CIIdentity{Coordinator: coordinator, ActPublisher: actPublisher, Service: service}
	switch cfg.GRASPCIStateMode {
	case "single":
		if sqlite == nil {
			return errors.New("single CI ledger requires SQLite")
		}
		return sqlite.BindCIIdentity(ctx, identity)
	case "shared":
		if postgres == nil {
			return errors.New("shared CI ledger requires Postgres")
		}
		return postgres.BindCIIdentity(ctx, identity)
	default:
		return errors.New("unknown CI ledger mode")
	}
}
