package graspci

import (
	"context"
	"strings"
	"testing"

	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
)

func TestActContributorLaneRejectsMatrixSelection(t *testing.T) {
	plan, err := workflow.ParseAct([]byte(`on: pull_request
jobs:
  test:
    runs-on: ${{ matrix.lane }}
    strategy:
      matrix:
        lane: [contributor, private]
    steps:
      - run: true
`))
	if err == nil {
		t.Fatal("YAML boolean run unexpectedly accepted")
	}
	plan, err = workflow.ParseAct([]byte(`on: pull_request
jobs:
  test:
    runs-on: ${{ matrix.lane }}
    strategy:
      matrix:
        lane: [contributor, private]
    steps:
      - run: 'true'
`))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	w := ActWorker{ContributorLane: "act:contributor", Lane: func(selector string) (config.ActExecutorLane, bool) {
		calls++
		return config.ActExecutorLane{RuntimeEndpoint: selector, Isolation: "hardware-vm"}, true
	}}
	for i, c := range plan.Jobs[0].Cells {
		lane, ok := w.cellLane(c.Label, true, false)
		if i == 0 && (!ok || lane.RuntimeEndpoint != "act:contributor") || i == 1 && ok {
			t.Fatalf("bad contributor admission: %v %v", lane, ok)
		}
	}
	if calls != 1 {
		t.Fatalf("workflow caused %d lane lookups", calls)
	}
	w.ContributorLane = ""
	if _, ok := w.cellLane("contributor", true, false); ok {
		t.Fatal("unconfigured contributor lane admitted")
	}
}

func TestActIntakeRejectsPermanentlyUnauthorizedSources(t *testing.T) {
	for _, tc := range []struct {
		kind                      string
		trusted, pr, manual, want bool
	}{
		{kind: workflow.Issues}, {kind: workflow.Push}, {kind: workflow.PullRequest, pr: true, want: true},
		{kind: workflow.PullRequest, pr: true, manual: true}, {kind: workflow.Issues, trusted: true, want: true},
	} {
		var trigger Trigger
		if tc.manual {
			trigger.Manual = &wire.Control{}
		}
		if got := actSourceAuthorized(trigger, NixSource{Trusted: tc.trusted, PRBound: tc.pr, Trigger: workflow.Trigger{Kind: tc.kind}}); got != tc.want {
			t.Errorf("%+v: got %v", tc, got)
		}
	}
}

func TestActRejectsNegativeFiltersWithoutChangingNixGrammar(t *testing.T) {
	raw := []byte(`on:
  push:
    branches: ['release/**', '!release/private']
jobs:
  build:
    runs-on: lab
    steps:
      - run: exit 0
`)
	if _, err := workflow.ParseAct(raw); err == nil || !strings.Contains(err.Error(), "negated") {
		t.Fatalf("negative filter not refused explicitly: %v", err)
	}
}

func TestActNonFailFastContinuesAfterTimeout(t *testing.T) {
	plan, err := workflow.ParseAct([]byte(`on: push
jobs:
  build:
    runs-on: lab
    strategy:
      fail-fast: false
      matrix:
        case: [first, second, third]
    steps:
      - run: exit 0
`))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	jobs, out, err := ExecuteActPlan(t.Context(), plan, func(_ context.Context, id string, cell workflow.ActCell) (ActInvocationEvidence, error) {
		n++
		result := "success"
		if n == 1 {
			result = "timed_out"
		}
		if n == 2 {
			result = "failure"
		}
		return ActInvocationEvidence{Job: id, Matrix: cell.Matrix, Conclusion: result}, nil
	})
	if err != nil || out != "timed_out" || n != 3 || len(jobs) != 1 || len(jobs[0].Cells) != 3 {
		t.Fatalf("timed-out cell swallowed later evidence: %s %+v %d %v", out, jobs, n, err)
	}
}

func TestActEngineInventoryRejectsServerContainers(t *testing.T) {
	for _, names := range []string{"lab-runner\ncompose-Gitea-1\n", "grasp-bridge\n"} {
		if validateActEngineInventory(names) == nil {
			t.Fatalf("shared inventory allowed: %q", names)
		}
	}
	if err := validateActEngineInventory("grasp-act-sandbox\n"); err != nil {
		t.Fatal(err)
	}
}

func TestActHandoffMarkerIsOnlyAcceptedAsTrustedPrefix(t *testing.T) {
	for _, tc := range []struct {
		parts []string
		want  bool
	}{
		{[]string{"GRASP_ACT_INPUT_", "ACCEPTED\n"}, true},
		{[]string{"untrusted ", actHandoffMarker}, false},
	} {
		var output strings.Builder
		w := actHandoffOutput{next: &output, accepted: make(chan struct{})}
		for _, p := range tc.parts {
			if _, err := w.Write([]byte(p)); err != nil {
				t.Fatal(err)
			}
		}
		got := false
		select {
		case <-w.accepted:
			got = true
		default:
		}
		if got != tc.want {
			t.Fatalf("accepted=%v for %q", got, tc.parts)
		}
	}
}

func TestActForgedEvidenceCannotChangeObservedExit(t *testing.T) {
	raw := []byte(`{"raw_output":true,"msg":"{\"jobResult\":\"success\"}"}
{"jobID":"test","jobResult":"failure","matrix":{},"dryrun":false,"level":"info"}
`)
	got, err := ParseActInvocationEvidence(raw, 1, "test", nil)
	if err != nil || got.Conclusion != "failure" {
		t.Fatalf("raw workflow log modified conclusion: %v %v", got, err)
	}
	if _, err := ParseActInvocationEvidence(raw, 0, "test", nil); err == nil {
		t.Fatal("structured evidence was accepted against a mismatched exit")
	}
}
