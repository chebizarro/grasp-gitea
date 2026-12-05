package graspci

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
)

// This exercises the planner and evidence decoder against a real CLI. The
// harness is not a production executor and does not publish to relays.
func TestActNIPC1JobEvidence(t *testing.T) {
	binary := os.Getenv("W11_TEST_LINUX_ACT")
	if binary == "" {
		t.Skip("real act probes require W11_TEST_LINUX_ACT pointing to a compatible Linux act v0.2.99 binary")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("expected an absolute binary path")
	}
	endpoint := os.Getenv("W11_TEST_ACT_DOCKER_HOST")
	if endpoint == "" {
		t.Skip("dedicated Docker runtime not configured: set W11_TEST_ACT_DOCKER_HOST to its Unix endpoint")
	}
	if err := checkActSocket(endpoint); err != nil {
		t.Fatalf("W11_TEST_ACT_DOCKER_HOST: %v", err)
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skipf("Docker CLI unavailable for W11_TEST_ACT_DOCKER_HOST: %v", err)
	}
	const image = "debian:trixie-slim"
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	probe := func(args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "docker", append([]string{"--host", endpoint}, args...)...)
	}
	if out, err := probe("image", "inspect", image).CombinedOutput(); err != nil {
		t.Fatalf("W11_TEST_ACT_DOCKER_HOST requires a reachable disposable engine with preloaded %s: %s", image, out)
	}
	root := t.TempDir()
	t.Setenv("W11_UNINHERITED_CANARY", "not-a-secret")
	const raw = `on: push
jobs:
  skipped:
    runs-on: lab
    if: false
    steps:
      - run: exit 99
  matrix-check:
    runs-on: lab
    continue-on-error: true
    strategy:
      fail-fast: false
      matrix:
        cell: [bad, good]
    steps:
      - run: |
          test -z "$W11_UNINHERITED_CANARY"
          test ! -S /var/run/docker.sock
          test "${{ matrix.cell }}" = good
  after:
    needs: matrix-check
    runs-on: lab
    steps:
      - run: exit 0
`
	p, err := workflow.ParseAct([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	base := []string{"run", "--rm", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=65534:65534", "--cpus=1", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,nosuid,nodev,exec,size=32m,mode=1777", "--mount", "type=bind,src=" + binary + ",dst=/act,readonly", "--entrypoint=/bin/sh"}
	out, err := probe(append(append([]string(nil), base...), image, "-c", "/act --version")...).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "act version 0.2.99" {
		t.Fatalf("pinned act version failed: %v: %s", err, out)
	}
	unitArgs := func(name, path, id string) []string {
		args := append(append([]string(nil), base...), "--name", name, "--log-driver=none", "--mount", "type=bind,src="+path+",dst=/workflow.yml,readonly", image, "-c", `cd /tmp && mkdir home && exec env -i HOME=/tmp/home PATH=/usr/bin:/bin timeout -k 2 30 /act push -W /workflow.yml -P lab=-self-hosted --container-daemon-socket=- --no-cache-server --json -v --rm -j "$1"`, "act-probe", id)
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			out, err := exec.CommandContext(cleanup, "docker", "--host", endpoint, "rm", "-f", "-v", name).CombinedOutput()
			if err != nil && !strings.Contains(string(out), "No such container") {
				t.Errorf("cleanup %s: %v: %s", name, err, out)
			}
		})
		return args
	}
	var invocations int
	results, total, err := ExecuteActPlan(ctx, p, func(_ context.Context, id string, cell workflow.ActCell) (ActInvocationEvidence, error) {
		invocations++
		manifest, err := cell.Manifest(id, "push")
		if err != nil {
			return ActInvocationEvidence{}, err
		}
		path := filepath.Join(root, fmt.Sprintf("unit-%d.yml", invocations))
		if err := os.WriteFile(path, manifest, 0644); err != nil {
			return ActInvocationEvidence{}, err
		}
		args := unitArgs("w11-evidence-"+strings.ToLower(rand.Text()), path, id)
		out, err := probe(args...).CombinedOutput()
		exit := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exit = ee.ExitCode()
		} else if err != nil {
			return ActInvocationEvidence{}, err
		}
		e, err := ParseActInvocationEvidence(out, exit, id, cell.Matrix)
		if err != nil {
			t.Logf("probe %s/%v exit %d: %s", id, cell.Matrix, exit, out)
		}
		return e, err
	})
	if err != nil || total != "success" || invocations != 3 || len(results) != 3 || results[0].Conclusion != "skipped" || results[1].Conclusion != "failure" || len(results[1].Cells) != 2 || results[1].Cells[0].Conclusion != "failure" || results[1].Cells[1].Conclusion != "success" || results[2].Conclusion != "success" {
		t.Fatalf("invocations=%d aggregate=%q results=%+v error=%v", invocations, total, results, err)
	}
	if _, err := workflow.ParseAct([]byte(strings.Replace(raw, "needs: matrix-check", "services: {redis: {image: redis}}", 1))); !errors.Is(err, workflow.ErrUnsupportedAct) {
		t.Fatalf("services not explicitly refused: %v", err)
	}
	// Cancellation is qualified by the production worker, not synthesized here.
	coordinator, act := nostr.Generate(), nostr.Generate()
	const relayURL = "wss://ci.example.org"
	runID := fmt.Sprintf("%x", sha256.Sum256([]byte("fixture-run")))
	common := nostr.Tags{{"a", "30617:" + coordinator.Public().Hex() + ":repo"}, {"c", strings.Repeat("a", 40)}, {"w", ".grasp/act/workflows/test.yml", fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))}, {"o", "push"}, {"r", "refs/heads/main"}}
	for _, r := range results {
		if r.Conclusion == "skipped" {
			e, err := SignActSkippedJob(common, coordinator.Public(), runID, relayURL, r, nostr.Now(), func(e *nostr.Event) error { return e.Sign(coordinator) })
			if err != nil || e.PubKey != coordinator.Public() || !e.VerifySignature() || !slices.ContainsFunc(e.Tags, func(tag nostr.Tag) bool { return slices.Equal(tag, nostr.Tag{"skip-reason", "condition"}) }) {
				t.Fatalf("invalid coordinator skip diagnostic: %v", err)
			}
			continue
		}
		e, err := SignActJobResult(common, coordinator.Public(), act.Public(), runID, relayURL, r, nostr.Now(), func(e *nostr.Event) error { return e.Sign(act) })
		if err != nil {
			t.Fatal(err)
		}
		b, err := wire.ParseJobBinding(&e, nil, nostr.Now())
		if err != nil || b.Job != r.Job || b.RunID != runID || b.AllocID != "" || b.Workflow != common[2][1] || b.WorkflowSHA256 != common[2][2] || e.PubKey != act.Public() || !e.VerifySignature() {
			t.Fatalf("invalid job result %v: %+v", err, b)
		}
	}
}
