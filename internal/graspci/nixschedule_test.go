package graspci

import (
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/nixprovider"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
)

func TestNixGateKeepsConditionsSeparateFromInputs(t *testing.T) {
	parsed, err := workflow.Parse([]byte(`version: 1
system: x86_64-linux
on: manual
jobs:
  producer: {run: producer, public-outputs: {status: status.txt}}
  handler:
    needs: [producer]
    if: {result: producer, in: [failure]}
    inputs: {producer: {allow-failure: true, outputs: {status: required}}}
  downstream: {needs: [handler]}
`))
	if err != nil {
		t.Fatal(err)
	}
	job := parsed.Jobs["handler"]
	provider := nostr.Generate().Public().Hex()
	id, _ := nostr.IDFromHex(strings.Repeat("a", 64))
	allocation := strings.Repeat("b", 64)
	accepted := nixprovider.Observation{Binding: wire.JobBinding{AllocID: allocation}, EventID: id, Outputs: map[string]string{"status": "partial"}}
	gates := map[string]NixPrerequisite{"producer": {Outcome: "failure", Observation: &accepted, EventKind: wire.JobResult, ObservedRelay: "wss://provider.example/", Provider: provider}}
	if got := EvaluateNixGates(job, gates); !got.Ready || len(got.Inputs) != 1 || got.Inputs[0][1] != id.Hex() {
		t.Fatalf("failure-conditioned input not bound: %+v", got)
	}
	delete(accepted.Outputs, "status")
	if got := EvaluateNixGates(job, gates); got.Ready || got.Waiting || got.Diagnostic == "" {
		t.Fatalf("missing required output released a job: %+v", got)
	}
	gates["producer"] = NixPrerequisite{Outcome: "failure", EventKind: wire.JobResult}
	if got := EvaluateNixGates(job, gates); got.Ready || got.Waiting || got.Diagnostic == "" {
		t.Fatalf("coordinator diagnostic authorized materialization: %+v", got)
	}
	selected, err := NixRestartJobs(parsed.Jobs, "handler")
	if err != nil || strings.Join(selected, ",") != "downstream,handler" {
		t.Fatalf("incorrect restart closure: %v %v", selected, err)
	}
}

func TestNixRetryRequiresExecutionSafety(t *testing.T) {
	now := time.Now()
	effect := &workflow.Job{Run: "publish"}
	pure := &workflow.Job{Build: "packages.x86_64-linux.demo"}
	if NixMayRetry(effect, nil, 1, now.Add(time.Minute), now, false) {
		t.Fatal("missing result authorized another effect")
	}
	if !NixMayRetry(pure, nil, 2, now.Add(time.Minute), now, false) || NixMayRetry(pure, nil, 3, now.Add(time.Minute), now, false) {
		t.Fatal("pure retry limit not enforced")
	}
	refusal := &nixprovider.Observation{Binding: wire.JobBinding{Conclusion: "startup_failure"}, NotStarted: true}
	if !NixMayRetry(effect, refusal, 1, now.Add(time.Minute), now, false) || NixMayRetry(effect, refusal, 1, now, now, false) || NixMayRetry(effect, refusal, 1, now.Add(time.Minute), now, true) {
		t.Fatal("startup refusal ignored wait deadline or cancellation")
	}
}
