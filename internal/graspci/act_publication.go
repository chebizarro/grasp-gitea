package graspci

import (
	"errors"
	"slices"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
)

// SignActJobResult signs observed local execution with the dedicated actor.
// A not-started skip needs the coordinator's diagnostic publisher instead.
// No log excerpt or optional execution facts are inferred from CLI output.
func SignActJobResult(common nostr.Tags, coordinator, act nostr.PubKey, runID, progressRelay string, observed ActJobEvidence, now nostr.Timestamp, sign func(*nostr.Event) error) (nostr.Event, error) {
	invalid := func() (nostr.Event, error) { return nostr.Event{}, errors.New("incomplete act execution binding") }
	if len(observed.Cells) == 0 || sign == nil || act == (nostr.PubKey{}) || act == coordinator || coordinator == (nostr.PubKey{}) || !slices.Contains([]string{"success", "failure", "cancelled", "timed_out"}, observed.Conclusion) {
		return invalid()
	}
	var failed bool
	for i, cell := range observed.Cells {
		if cell.Job != observed.Job {
			return invalid()
		}
		switch cell.Conclusion {
		case "success":
		case "failure":
			failed = true
		case "cancelled", "timed_out":
			if i != len(observed.Cells)-1 || observed.Conclusion != cell.Conclusion {
				return invalid()
			}
		default:
			return invalid()
		}
	}
	last := observed.Cells[len(observed.Cells)-1].Conclusion
	if (last == "success" || last == "failure") && ((observed.Conclusion == "failure") != failed || (observed.Conclusion != "success" && observed.Conclusion != "failure")) {
		return invalid()
	}
	return signActResult(common, coordinator, act, runID, progressRelay, observed, now, sign)
}

// SignActSkippedJob records an adapter decision, not a process outcome. Use
// the coordinator identity for a job for which no invocation was launched.
func SignActSkippedJob(common nostr.Tags, coordinator nostr.PubKey, runID, progressRelay string, observed ActJobEvidence, now nostr.Timestamp, sign func(*nostr.Event) error) (nostr.Event, error) {
	if coordinator == (nostr.PubKey{}) || sign == nil || len(observed.Cells) != 0 || observed.Conclusion != "skipped" || (observed.SkipReason != "" && observed.SkipReason != "condition") {
		return nostr.Event{}, errors.New("invalid not-started act skip")
	}
	return signActResult(common, coordinator, coordinator, runID, progressRelay, observed, now, sign)
}

func SignActRestartRefusal(common nostr.Tags, coordinator nostr.PubKey, runID, progressRelay, job string, now nostr.Timestamp, sign func(*nostr.Event) error) (nostr.Event, error) {
	if coordinator == (nostr.PubKey{}) || job == "" || sign == nil {
		return nostr.Event{}, errors.New("invalid act restart refusal")
	}
	return signActResult(common, coordinator, coordinator, runID, progressRelay, ActJobEvidence{Job: job, Conclusion: "startup_failure"}, now, sign)
}

func signActResult(common nostr.Tags, coordinator, signer nostr.PubKey, runID, progressRelay string, observed ActJobEvidence, now nostr.Timestamp, sign func(*nostr.Event) error) (nostr.Event, error) {
	invalid := func() (nostr.Event, error) { return nostr.Event{}, errors.New("incomplete act execution binding") }
	for _, tag := range common {
		if len(tag) == 0 || !slices.Contains([]string{"a", "c", "w", "o", "r", "E", "K", "P", "e", "k", "p", "issue", "release", "release-asset"}, tag[0]) {
			return invalid()
		}
	}
	tags := append(slices.Clone(common), nostr.Tag{"q", "39842:" + coordinator.Hex() + ":" + runID, progressRelay}, nostr.Tag{"job", observed.Job}, nostr.Tag{"conclusion", observed.Conclusion})
	if observed.Conclusion == "skipped" && observed.SkipReason == "condition" {
		tags = append(tags, nostr.Tag{"skip-reason", "condition"})
	}
	var content string
	if observed.Conclusion == "startup_failure" {
		tags = append(tags, nostr.Tag{"exec-termination", "not_started"})
		content = "act restart refused: the adapter does not preserve frozen job evidence; no job was started"
	}
	e := nostr.Event{Kind: wire.JobResult, CreatedAt: now, Tags: tags, Content: content}
	if err := sign(&e); err != nil {
		return nostr.Event{}, err
	}
	if e.PubKey != signer || !e.CheckID() || !e.VerifySignature() {
		return invalid()
	}
	binding, err := wire.ParseJobBinding(&e, nil, now)
	if err != nil {
		return nostr.Event{}, err
	}
	if binding.Coordinator != coordinator.Hex() || binding.RunID != runID || binding.AllocID != "" || binding.Job != observed.Job {
		return invalid()
	}
	return e, nil
}
