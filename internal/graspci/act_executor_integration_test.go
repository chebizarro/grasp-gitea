package graspci

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
)

// Opt-in acceptance against a dedicated engine; never uses Docker's default
// context. The test manifest and pinned image are operator/test-harness inputs.
func TestActProductionLauncher(t *testing.T) {
	path := os.Getenv("W11_TEST_EXECUTOR_FILE")
	if path == "" {
		t.Skip("dedicated production-launcher runtime not configured: set W11_TEST_EXECUTOR_FILE")
	}
	manifest, err := config.LoadActExecutorManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	var selectors []string
	for selector := range manifest.Lanes {
		selectors = append(selectors, selector)
	}
	sort.Strings(selectors)
	if len(selectors) != 1 || selectors[0] != "act:lab" {
		t.Fatal("expected one disposable act:lab lane")
	}
	lane := manifest.Lanes[selectors[0]]
	if lane.Isolation == "hardware-vm" {
		t.Log("operator declares hardware isolation; a successful probe verifies runtime invocation, not the underlying VM boundary")
	}
	x, err := NewActExecutor()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := x.Close(); err != nil {
			t.Error(err)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if err := x.Ready(ctx, lane); err != nil {
		t.Fatal(err)
	}
	t.Setenv("W11_HOST_CANARY", "do-not-inherit")
	var buf bytes.Buffer
	if err := tar.NewWriter(&buf).Close(); err != nil {
		t.Fatal(err)
	}
	plan, err := workflow.ParseAct([]byte(`on: push
jobs:
  matrix-job:
    runs-on: lab
    continue-on-error: true
    strategy:
      fail-fast: false
      matrix:
        cell: [bad, good]
    steps:
      - env:
          TEST_ONLY_SECRET: ${{ secrets.CANARY }}
        run: |
          test "$TEST_ONLY_SECRET" = isolated-canary
          test -z "$W11_HOST_CANARY"
          test ! -S /var/run/docker.sock
          test "${{ matrix.cell }}" = good
  condition-skip:
    runs-on: lab
    if: false
    steps:
      - run: exit 99
`))
	if err != nil {
		t.Fatal(err)
	}
	guarded := 0
	values := map[string][]byte{"CANARY": []byte("isolated-canary")}
	results, out, err := ExecuteActPlan(ctx, plan, func(ctx context.Context, id string, cell workflow.ActCell) (ActInvocationEvidence, error) {
		return x.RunGuardedUnit(ctx, lane, id, "push", cell, buf.Bytes(), values, func(_ context.Context, start func() error) error { guarded++; return start() })
	})
	if err != nil || guarded != 2 || out != "success" || len(results) != 2 || len(results[0].Cells) != 2 || results[0].Cells[0].Conclusion != "failure" || results[0].Cells[1].Conclusion != "success" || results[1].Conclusion != "skipped" {
		t.Fatalf("production execution: %v %s %+v", err, out, results)
	}
	buf.Reset()
	archive := tar.NewWriter(&buf)
	data := []byte("--dryrun\n")
	if err := archive.WriteHeader(&tar.Header{Name: ".actrc", Mode: 0644, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.RunGuardedUnit(ctx, lane, "matrix-job", "push", plan.Jobs[0].Cells[1], buf.Bytes(), values, nil); err == nil {
		t.Fatal("repository .actrc was allowed to influence invocation")
	}
}
