// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package store_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/sharegap/grasp-gitea/internal/store"
	"github.com/sharegap/grasp-gitea/internal/store/storetest"
)

func TestSQLiteProposalConformance(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	storetest.RunProposals(t, s)
}

func TestPostgresProposalConformance(t *testing.T) {
	dsn := os.Getenv("GRASP_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GRASP_TEST_POSTGRES_DSN not set")
	}
	schema := fmt.Sprintf("proposal_conf_%d_%d", os.Getpid(), pgSchemaCounter.Add(1))
	s, err := store.OpenPostgresInSchema(dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	defer s.DropSchema(context.Background(), schema)
	storetest.RunProposals(t, s)
}
