package graspci

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"maps"
)

const maxActEvidenceBytes = 4 << 20

// ActInvocationEvidence is verified for one generated manifest. It never
// establishes cancellation; that requires the executor's teardown receipt.
type ActInvocationEvidence struct {
	Job        string
	Matrix     map[string]string
	Conclusion string
}

func ParseActInvocationEvidence(output []byte, exit int, job string, matrix map[string]string) (ActInvocationEvidence, error) {
	if len(output) > maxActEvidenceBytes {
		return ActInvocationEvidence{}, errors.New("act evidence exceeds output limit")
	}
	scan := bufio.NewScanner(bytes.NewReader(output))
	scan.Buffer(make([]byte, 4096), 256<<10)
	var conclusion string
	for scan.Scan() {
		line := bytes.TrimSpace(scan.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		} // CLI stderr includes plain text diagnostics
		var row struct {
			Job        string            `json:"jobID"`
			Matrix     map[string]string `json:"matrix"`
			Conclusion string            `json:"jobResult"`
			DryRun     *bool             `json:"dryrun"`
			Raw        bool              `json:"raw_output"`
			Stage      string            `json:"stage"`
			Level      string            `json:"level"`
		}
		// Check for the terminal field first: unrelated records may include
		// non-string matrix values (e.g. evaluator diagnostics).
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(line, &fields); err != nil {
			return ActInvocationEvidence{}, errors.New("invalid framed act JSON")
		}
		if _, ok := fields["jobResult"]; !ok {
			continue
		}
		if err := json.Unmarshal(line, &row); err != nil || row.Raw || row.Stage != "" || row.DryRun == nil || *row.DryRun || row.Job != job || row.Matrix == nil || !maps.Equal(row.Matrix, matrix) || conclusion != "" {
			return ActInvocationEvidence{}, errors.New("ambiguous or mismatched act terminal evidence")
		}
		if !((row.Conclusion == "success" && row.Level == "info" && exit == 0) || (row.Conclusion == "failure" && row.Level == "info" && exit == 1)) {
			return ActInvocationEvidence{}, errors.New("act terminal evidence disagrees with single-job invocation")
		}
		conclusion = row.Conclusion
	}
	if err := scan.Err(); err != nil {
		return ActInvocationEvidence{}, errors.New("incomplete act evidence")
	}
	if conclusion == "" {
		return ActInvocationEvidence{}, errors.New("missing act terminal evidence")
	}
	return ActInvocationEvidence{Job: job, Matrix: maps.Clone(matrix), Conclusion: conclusion}, nil
}
