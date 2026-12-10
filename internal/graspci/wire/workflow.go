// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package wire

import (
	"fmt"
	"strconv"
	"strings"

	"fiatjaf.com/nostr"
)

type Workflow struct {
	RunID, Status, Conclusion, Reason string
	Repositories, Commits             []string
	Path, SHA256                      string
	ManualRequestID, ServiceRequestID string
	Jobs                              []JobQuote
}

type JobQuote struct {
	EventID, Relay, Publisher, Job, Conclusion string
}

func conclusion(v string) bool {
	return enum(v, "success", "failure", "neutral", "cancelled", "skipped", "timed_out", "startup_failure")
}

// ParseWorkflow validates Workflow Progress and Workflow Result envelopes.
// The caller supplies expected authorization provenance from the run binding;
// signatures alone do not authorize a coordinator for a repository.
func ParseWorkflow(ev *nostr.Event, now nostr.Timestamp) (Workflow, error) {
	var out Workflow
	f, err := envelope(ev)
	if err != nil {
		return out, err
	}
	if ev.Content != "" || ev.CreatedAt > now {
		return out, fmt.Errorf("invalid workflow envelope")
	}
	for i, t := range f["a"] {
		if i > 0 && strings.HasPrefix(Field(t, 1), "30063:") {
			continue
		}
		if !repo(Field(t, 1)) {
			return out, fmt.Errorf("invalid workflow repository")
		}
		out.Repositories = append(out.Repositories, t[1])
	}
	for _, t := range f["c"] {
		if !lowerHex(Field(t, 1), 20) && !lowerHex(Field(t, 1), 32) {
			return out, fmt.Errorf("invalid workflow commit")
		}
		out.Commits = append(out.Commits, t[1])
	}
	w, e1 := f.one("w", 3)
	o, e2 := f.one("o", 2)
	if len(out.Repositories) == 0 || len(out.Commits) == 0 || e1 != nil || e2 != nil || !relative(Field(w, 1)) || !lowerHex(Field(w, 2), 32) || !enum(Field(o, 1), "push", "pull_request", "manual", "issues", "release", "schedule") {
		return out, fmt.Errorf("invalid common workflow binding")
	}
	out.Path, out.SHA256, out.Reason = w[1], w[2], o[1]
	var ref string
	for _, t := range f["r"] {
		v := Field(t, 1)
		switch {
		case lowerHex(v, 32) && ev.Kind == WorkflowResult && out.RunID == "":
			out.RunID = v
		case gitRef(v) && ref == "":
			ref = v
		default:
			return out, fmt.Errorf("invalid or duplicate workflow r tag")
		}
	}
	if (out.Reason == "push" && ref == "") || (out.Reason == "pull_request" && ref != "") {
		return out, fmt.Errorf("invalid trigger ref")
	}
	contextFields := make(fields, len(f))
	for name, tags := range f {
		contextFields[name] = tags
	}
	contextFields["r"] = nil
	if ref != "" {
		contextFields["r"] = []nostr.Tag{{"r", ref}}
	}
	if err := validateIssueRelease(contextFields, out.Reason); err != nil {
		return out, err
	}
	if out.Reason == "pull_request" || out.Reason == "manual" && len(f["E"]) != 0 {
		if err := validatePR(f); err != nil {
			return out, err
		}
	}
	switch ev.Kind {
	case WorkflowProgress:
		d, e1 := f.one("d", 2)
		s, e2 := f.one("status", 2)
		if e1 != nil || e2 != nil || !lowerHex(Field(d, 1), 32) || !enum(Field(s, 1), "queued", "in_progress", "concluded") {
			return out, fmt.Errorf("invalid workflow progress identity or status")
		}
		out.RunID, out.Status = d[1], s[1]
		if _, err := expiration(ev, f, now, 1800); err != nil {
			return out, err
		}
	case WorkflowResult:
		if err := f.forbid("d", "expiration", "status", "queue", "in-progress", "blocked"); err != nil {
			return out, err
		}
		if out.RunID == "" {
			return out, fmt.Errorf("missing workflow result run ID")
		}
		out.Status = "concluded"
	default:
		return out, fmt.Errorf("not a workflow outcome or progress event")
	}
	if out.Status == "concluded" {
		c, err := f.one("conclusion", 2)
		if err != nil || !conclusion(Field(c, 1)) {
			return out, fmt.Errorf("invalid workflow conclusion")
		}
		out.Conclusion = c[1]
	} else if err := f.forbid("conclusion"); err != nil {
		return out, err
	}
	seenJobs := make(map[string]bool)
	for _, q := range f["q"] {
		if len(q) < 2 {
			return out, fmt.Errorf("malformed workflow quote")
		}
		switch marker := Field(q, 4); marker {
		case "manual-trigger", "service-request":
			if !lowerHex(q[1], 32) || !relayURL(Field(q, 2)) || !pubkey(Field(q, 3)) {
				return out, fmt.Errorf("invalid workflow request provenance")
			}
			if marker == "manual-trigger" {
				if out.ManualRequestID != "" || out.Reason != "manual" {
					return out, fmt.Errorf("unexpected manual request quote")
				}
				out.ManualRequestID = q[1]
			} else {
				if out.ServiceRequestID != "" || out.Reason == "manual" || out.Status == "queued" {
					return out, fmt.Errorf("unexpected standing service request quote")
				}
				out.ServiceRequestID = q[1]
			}
		default:
			if marker == "" {
				continue
			}
			if strings.HasPrefix(q[1], strconv.Itoa(int(JobProgress))+":") {
				if out.Status != "in_progress" || !relayURL(Field(q, 2)) || !pubkey(Field(q, 3)) || !strings.HasPrefix(q[1], strconv.Itoa(int(JobProgress))+":"+q[3]+":") || !lowerHex(strings.TrimPrefix(q[1], strconv.Itoa(int(JobProgress))+":"+q[3]+":"), 32) || seenJobs[marker] {
					return out, fmt.Errorf("invalid job progress quote")
				}
			} else {
				if !lowerHex(q[1], 32) || !relayURL(Field(q, 2)) || !pubkey(Field(q, 3)) || !conclusion(Field(q, 5)) || seenJobs[marker] {
					return out, fmt.Errorf("invalid job result quote")
				}
				out.Jobs = append(out.Jobs, JobQuote{EventID: q[1], Relay: q[2], Publisher: q[3], Job: marker, Conclusion: q[5]})
			}
			seenJobs[marker] = true
		}
	}
	if out.Reason == "manual" && out.ManualRequestID == "" {
		return out, fmt.Errorf("manual workflow lacks request provenance")
	}
	return out, nil
}

// VerifyJobQuote ensures the summary does not rewrite the job's signed
// outcome. Run/attempt and backend authorization checks are separate.
func VerifyJobQuote(quote JobQuote, job *nostr.Event) error {
	f, err := envelope(job)
	if err != nil {
		return err
	}
	name, e1 := f.one("job", 2)
	result, e2 := f.one("conclusion", 2)
	if e1 != nil || e2 != nil || job.Kind != JobResult || job.ID.Hex() != quote.EventID || job.PubKey.Hex() != quote.Publisher || Field(name, 1) != quote.Job || Field(result, 1) != quote.Conclusion || !conclusion(quote.Conclusion) {
		return fmt.Errorf("workflow quote does not match signed job outcome")
	}
	return nil
}
