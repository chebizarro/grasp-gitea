package graspci

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
)

func TestActPlanAndEvidence(t *testing.T) {
	raw := `on: push
jobs:
  dependent:
    runs-on: lab
    needs: matrix
    steps:
      - run: exit 0
  condition-skip:
    runs-on: lab
    if: ${{ false }}
    steps:
      - run: exit 99
  matrix:
    runs-on: lab
    continue-on-error: true
    strategy:
      fail-fast: false
      matrix:
        cell: [bad, good]
    steps:
      - run: test "${{ matrix.cell }}" = good
`
	p, err := workflow.ParseAct([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	results, total, err := ExecuteActPlan(t.Context(), p, func(_ context.Context, id string, cell workflow.ActCell) (ActInvocationEvidence, error) {
		calls = append(calls, id+"/"+cell.Matrix["cell"])
		b, err := cell.Manifest(id, "push")
		if err != nil {
			return ActInvocationEvidence{}, err
		}
		for _, token := range []string{"continue-on-error:", "needs:", "condition-skip:"} {
			if strings.Contains(string(b), token) {
				t.Errorf("generated manifest contains %q:\n%s", token, b)
			}
		}
		return parseActEvidenceForTest(t, id, cell.Matrix)
	})
	if err != nil || total != "success" || !reflect.DeepEqual(calls, []string{"matrix/bad", "matrix/good", "dependent/"}) {
		t.Fatalf("calls %v total %q: %v", calls, total, err)
	}
	if len(results) != 3 || results[0].Job != "condition-skip" || results[0].Conclusion != "skipped" || results[1].Conclusion != "failure" || results[1].Cells[1].Conclusion != "success" || results[2].Conclusion != "success" {
		t.Fatalf("evidence: %+v", results)
	}
	for _, unsupported := range []string{"needs: dependent", "outputs: {out: value}", "uses: ./workflow.yml", "services: {redis: {image: redis}}"} {
		if _, err := workflow.ParseAct([]byte(strings.Replace(raw, "needs: matrix", unsupported, 1))); !errors.Is(err, workflow.ErrUnsupportedAct) {
			t.Errorf("expected refusal for %s: %v", unsupported, err)
		}
	}
}

func parseActEvidenceForTest(t *testing.T, id string, matrix map[string]string) (ActInvocationEvidence, error) {
	t.Helper()
	if id == "dependent" {
		return ParseActInvocationEvidence([]byte(`{"jobID":"dependent","matrix":{},"level":"info","dryrun":false,"jobResult":"success"}`), 0, id, matrix)
	}
	cell := matrix["cell"]
	conclusion, exit := "success", 0
	if cell == "bad" {
		conclusion, exit = "failure", 1
	}
	raw := `{"jobID":"matrix","matrix":{"cell":"` + cell + `"},"level":"info","dryrun":false,"jobResult":"` + conclusion + `"}`
	for _, invalid := range []struct {
		output string
		exit   int
	}{
		{"", 0}, {raw + "\n" + raw, exit}, {raw, 3}, {strings.Replace(raw, cell, "other", 1), exit}, {strings.Replace(raw, `"dryrun":false`, `"dryrun":true`, 1), exit},
	} {
		if _, err := ParseActInvocationEvidence([]byte(invalid.output), invalid.exit, id, matrix); err == nil {
			t.Errorf("accepted invalid act evidence: %+v", invalid)
		}
	}
	return ParseActInvocationEvidence([]byte(raw), exit, id, matrix)
}
