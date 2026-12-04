package nixprovider

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/safefetch"
)

type StepEvidence struct {
	Outcome, Offset, Duration, Publication string
	Ready                                  bool
}

type Observation struct {
	Binding              wire.JobBinding
	EventID              nostr.ID
	CreatedAt, StartedAt nostr.Timestamp
	HasStarted           bool
	Steps                map[string]StepEvidence
	Outputs              map[string]string
	Artifacts            map[ArtifactKey]string
	// A not-started result permits another attempt even for effectful jobs. A
	// relay OK, elapsed deadline, or arbitrary diagnostic string never does.
	NotStarted bool
}

type ArtifactKey struct{ Step, Name, File string }

type Validator struct{ http *http.Client }

func NewValidator() Validator { return Validator{http: safefetch.NewClient()} }

func (v Validator) Validate(ctx context.Context, a SignedAllocation, ev nostr.Event, observed string, now nostr.Timestamp, previous *Observation) (Observation, error) {
	var out Observation
	if len(ev.Tags) > 2048 || len(ev.Content) > 64<<10 {
		return out, fmt.Errorf("oversized provider evidence")
	}
	var allocation, ad nostr.Event
	if json.Unmarshal(a.Raw, &allocation) != nil || json.Unmarshal(a.Advertisement, &ad) != nil || allocation.ID != a.ID {
		return out, fmt.Errorf("invalid retained allocation proof")
	}
	b, err := wire.ParseAllocationBinding(&allocation, &ad, allocation.CreatedAt)
	if err != nil {
		return out, err
	}
	job, err := wire.ParseJobBinding(&ev, &allocation, now)
	if err != nil {
		return out, err
	}
	if ev.PubKey != ad.PubKey || job.AllocID != allocation.ID.Hex() {
		return out, fmt.Errorf("invalid allocated provider identity")
	}
	endpoint, err := relay.NormalizeEndpoint(observed)
	if err != nil || !containsRelay(b.ResultRelays, endpoint) {
		return out, fmt.Errorf("unexpected observation relay")
	}
	var runRelay, inbox string
	byName := map[string][]nostr.Tag{}
	for _, t := range ev.Tags {
		if len(t) == 0 {
			continue
		}
		byName[t[0]] = append(byName[t[0]], t)
		if at(t, 0) == "q" {
			if at(t, 4) == "job-allocation" {
				inbox = at(t, 2)
			} else if at(t, 1) == b.Workflow {
				runRelay = at(t, 2)
			}
		}
	}
	var pinnedRunRelay string
	for _, t := range allocation.Tags {
		if at(t, 0) == "q" && at(t, 1) == b.Workflow {
			pinnedRunRelay = at(t, 2)
		}
	}
	if len(byName["q"]) != 2 || !containsRelay(b.InboxRelays, inbox) || !containsRelay([]string{pinnedRunRelay}, runRelay) {
		return out, fmt.Errorf("provider quotes an unpinned relay")
	}
	var pinnedEnvironment nostr.Tag
	steps := map[string]bool{}
	outputPaths := map[string]bool{}
	artifactPaths := map[[2]string]string{}
	for _, t := range allocation.Tags {
		switch at(t, 0) {
		case "x":
			pinnedEnvironment = t
		case "build-step", "run-step":
			steps[at(t, 1)] = true
		case "output-path":
			outputPaths[at(t, 1)] = true
		case "artifact-path":
			artifactPaths[[2]string{at(t, 5), at(t, 1)}] = at(t, 4)
		}
	}
	environment := byName["x"]
	// The pinned Rust JobProgress signer omits x even when the allocation had
	// one. A terminal result must repeat it; a present progress x must match.
	executed := len(byName["started_at"]) > 0
	if ev.Kind == wire.JobResult && pinnedEnvironment != nil && !executed && (len(byName["exit_code"]) > 0 || slices.Contains([]string{"success", "failure", "neutral", "timed_out"}, job.Conclusion)) {
		return out, fmt.Errorf("environment-bound execution omitted started_at")
	}
	requireEnvironment := ev.Kind == wire.JobResult && pinnedEnvironment != nil && executed
	if ev.Kind == wire.JobResult && !executed && len(environment) != 0 {
		return out, fmt.Errorf("not-started result cannot claim an executed environment")
	}
	if len(environment) > 1 || len(environment) == 0 && requireEnvironment || len(environment) == 1 && (pinnedEnvironment == nil || at(environment[0], 1) != at(pinnedEnvironment, 1) || at(environment[0], 2) != at(pinnedEnvironment, 2)) {
		return out, fmt.Errorf("provider environment differs from allocation")
	}
	if _, err := resourceValues(ev.Tags); err != nil {
		return out, err
	}
	out = Observation{Binding: job, EventID: ev.ID, CreatedAt: ev.CreatedAt, Steps: map[string]StepEvidence{}, Outputs: map[string]string{}, Artifacts: map[ArtifactKey]string{}}
	if start := byName["started_at"]; len(start) > 0 {
		n, ok := decimal(at(start[0], 1))
		if !ok || n > uint64(b.Expires) {
			return Observation{}, fmt.Errorf("execution began after latest start")
		}
		out.StartedAt = nostr.Timestamp(n)
		out.HasStarted = true
	}
	if q := byName["queued_at"]; len(q) > 0 {
		n, ok := decimal(at(q[0], 1))
		if len(q) != 1 || !ok || n > uint64(ev.CreatedAt) || out.HasStarted && n > uint64(out.StartedAt) {
			return Observation{}, fmt.Errorf("invalid provider queued timestamp")
		}
	}
	if previous != nil {
		if previous.Binding.AllocID != job.AllocID || ev.Kind == wire.JobProgress && ev.CreatedAt <= previous.CreatedAt || previous.HasStarted && (!out.HasStarted || previous.StartedAt != out.StartedAt) {
			return Observation{}, fmt.Errorf("nonmonotonic provider revision")
		}
	}
	if err := validateExecutionDetails(byName, ev.Kind); err != nil {
		return Observation{}, err
	}
	for _, t := range byName["step"] {
		id, status, pub := at(t, 1), at(t, 5), at(t, 6)
		if len(t) < 6 || id == "" || len(id) > 256 || len(steps) > 0 && !steps[id] || !slices.Contains([]string{"pending", "running", "success", "failure", "neutral", "cancelled", "skipped", "timed_out", "startup_failure", "cached", "unknown"}, status) {
			return Observation{}, fmt.Errorf("invalid provider step")
		}
		if _, exists := out.Steps[id]; exists {
			return Observation{}, fmt.Errorf("duplicate provider step")
		}
		offset, duration := t[3], t[4]
		_, offsetOK := decimal(offset)
		_, durationOK := decimal(duration)
		active := status == "pending" || status == "running"
		if offset != "" && !offsetOK || duration != "" && !durationOK || status == "pending" && (offset != "" || duration != "") || status == "running" && (offset == "" || duration != "" || !out.HasStarted) || active && (ev.Kind != wire.JobProgress || pub != "") || offset != "" && !out.HasStarted {
			return Observation{}, fmt.Errorf("invalid provider step timing")
		}
		if pub != "" && (!slices.Contains([]string{"artifacts-ready", "artifacts-failed", "artifacts-uploading"}, pub) || ev.Kind == wire.JobResult && pub == "artifacts-uploading") {
			return Observation{}, fmt.Errorf("invalid provider step publication state")
		}
		if previous != nil {
			if old, exists := previous.Steps[id]; exists && (old.Offset != "" && offset != old.Offset || old.Outcome == "running" && status == "pending" || old.Outcome != "running" && old.Outcome != "pending" && active) {
				return Observation{}, fmt.Errorf("provider step regressed")
			}
		}
		out.Steps[id] = StepEvidence{Outcome: status, Offset: offset, Duration: duration, Publication: pub}
	}
	if previous != nil {
		for id, old := range previous.Steps {
			if old.Ready && out.Steps[id].Outcome != old.Outcome {
				return Observation{}, fmt.Errorf("provider omitted established step success")
			}
		}
	}
	for _, t := range byName["artifact"] {
		if len(t) < 4 || blobDigest(t[1]) == "" {
			return Observation{}, fmt.Errorf("invalid artifact URL or fields")
		}
		if err := addArtifact(out.Artifacts, artifactPaths, ArtifactKey{at(t, 4), t[3], t[2]}, t[1], ""); err != nil {
			return Observation{}, err
		}
	}
	if len(byName["artifacts"]) > 32 {
		return Observation{}, fmt.Errorf("too many artifact manifests")
	}
	for _, t := range byName["artifacts"] {
		if err := v.expandManifest(ctx, t, out.Artifacts, artifactPaths); err != nil {
			return Observation{}, err
		}
	}
	seenArtifacts := map[[2]string]bool{}
	for key, id := range out.Artifacts {
		seenArtifacts[[2]string{key.Step, key.Name}] = true
		if previous != nil {
			if old := previous.Artifacts[key]; old != "" && old != id {
				return Observation{}, fmt.Errorf("provider replaced published artifact")
			}
		}
	}
	for id, s := range out.Steps {
		ready, declared := true, false
		for key := range artifactPaths {
			if key[0] == id {
				declared = true
				ready = ready && seenArtifacts[key]
			}
		}
		if s.Publication == "artifacts-ready" && (!declared || !ready) {
			return Observation{}, fmt.Errorf("step ready lacks declared artifacts")
		}
		s.Ready = (s.Outcome == "success" || s.Outcome == "cached") && (!declared || ready && s.Publication == "artifacts-ready")
		if previous != nil && previous.Steps[id].Ready && !s.Ready {
			return Observation{}, fmt.Errorf("published step readiness regressed")
		}
		out.Steps[id] = s
	}
	if previous != nil {
		for key := range previous.Artifacts {
			if previous.Steps[key.Step].Ready && out.Artifacts[key] == "" {
				return Observation{}, fmt.Errorf("published ready artifact omitted")
			}
		}
	}
	if job.Conclusion == "success" || job.Conclusion == "neutral" {
		for key := range artifactPaths {
			if !seenArtifacts[key] {
				return Observation{}, fmt.Errorf("successful result omitted a declared artifact")
			}
		}
	}
	seenOutputs := map[string]bool{}
	totalOutput := 0
	for _, kind := range []string{"output", "output-omitted"} {
		for _, t := range byName[kind] {
			name := at(t, 1)
			if len(t) < 3 || !outputPaths[name] || seenOutputs[name] {
				return Observation{}, fmt.Errorf("undeclared or duplicate public output")
			}
			seenOutputs[name] = true
			if kind == "output" {
				totalOutput += len(t[2])
				if len(t[2]) > 8192 || totalOutput > 64<<10 {
					return Observation{}, fmt.Errorf("oversized public output")
				}
				out.Outputs[name] = t[2]
			} else if !slices.Contains([]string{"missing", "oversized", "unresolved"}, t[2]) {
				return Observation{}, fmt.Errorf("invalid public output omission")
			}
		}
	}
	out.NotStarted = job.Conclusion == "startup_failure" && !out.HasStarted && len(out.Steps) == 0 && len(out.Artifacts) == 0 && len(out.Outputs) == 0 && (previous == nil || !previous.HasStarted)
	if ev.Kind == wire.JobResult && len(seenOutputs) != len(outputPaths) {
		return Observation{}, fmt.Errorf("result did not account for all declared outputs")
	}
	return out, nil
}

func containsRelay(relays []string, value string) bool {
	n, err := relay.NormalizeEndpoint(value)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(relays, func(r string) bool { endpoint, err := relay.NormalizeEndpoint(r); return err == nil && endpoint == n })
}
func at(t nostr.Tag, i int) string {
	if i >= len(t) {
		return ""
	}
	return t[i]
}
func decimal(s string) (uint64, bool) {
	if s == "" || strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}
func digest(s string) bool {
	d, err := hex.DecodeString(s)
	return err == nil && len(d) == 32 && strings.ToLower(s) == s
}
func blobDigest(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	hash, _, _ := strings.Cut(path.Base(u.Path), ".")
	if !digest(hash) {
		return ""
	}
	return hash
}
func normalizedPath(s string) bool {
	return s != "" && s != "." && s != ".." && path.Clean(s) == s && !strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "../") && !strings.ContainsAny(s, "\\\x00\r\n")
}
func addArtifact(got map[ArtifactKey]string, allowed map[[2]string]string, key ArtifactKey, evidence, packageName string) error {
	expected, ok := allowed[[2]string{key.Step, key.Name}]
	if !ok || !normalizedPath(key.File) || got[key] != "" || packageName != "" && expected != packageName || len(got) >= 4096 {
		return fmt.Errorf("undeclared, duplicate, or invalid artifact reference")
	}
	got[key] = evidence
	return nil
}

func (v Validator) expandManifest(ctx context.Context, t nostr.Tag, got map[ArtifactKey]string, allowed map[[2]string]string) error {
	hash := blobDigest(at(t, 1))
	archive := at(t, 2)
	if hash == "" || archive != "" && blobDigest(archive) == "" || v.http == nil {
		return fmt.Errorf("invalid artifact manifest locator")
	}
	c := Catalog{http: v.http}
	data, err := c.loadManifest(ctx, t[1], hash)
	if err != nil {
		return err
	}
	object := data.(map[string]any)
	entries, ok := object["files"].([]any)
	if !ok || object["version"] != json.Number("1") || len(object) != 2 || len(entries) == 0 || len(entries) > 4096 {
		return fmt.Errorf("invalid artifact manifest")
	}
	if count := at(t, 3); count != "" && count != strconv.Itoa(len(entries)) {
		return fmt.Errorf("artifact manifest count mismatch")
	}
	for _, entry := range entries {
		values, ok := entry.([]any)
		if !ok || len(values) != 3 {
			return fmt.Errorf("invalid artifact manifest entry")
		}
		value, vOK := values[0].(string)
		filename, fOK := values[1].(string)
		name, nOK := values[2].(string)
		if !vOK || !fOK || !nOK || archive == "" && blobDigest(value) == "" || archive != "" && !digest(value) {
			return fmt.Errorf("invalid artifact manifest entry")
		}
		evidence := value
		if archive != "" {
			evidence = archive + "#" + value
		}
		if err := addArtifact(got, allowed, ArtifactKey{at(t, 5), name, filename}, evidence, at(t, 4)); err != nil {
			return err
		}
	}
	return nil
}

func validateExecutionDetails(tags map[string][]nostr.Tag, kind nostr.Kind) error {
	known := map[string][]string{"exec-termination": {"not_started", "grace_expired", "forced", "timed_out"}, "exec-cancellation": {"ordinary", "forced"}, "exec-stop": {"checkpoint", "stopped", "rolled_back"}, "exec-logs": {"partial", "unavailable"}, "exec-artifacts": {"partial", "unavailable"}}
	for key, entries := range tags {
		if !strings.HasPrefix(key, "exec-") {
			continue
		}
		if kind == wire.JobProgress {
			return fmt.Errorf("progress contains terminal execution details")
		}
		if enums, ok := known[key]; ok && (len(entries) != 1 || !slices.Contains(enums, at(entries[0], 1))) {
			return fmt.Errorf("invalid execution detail %q", key)
		}
	}
	get := func(name string) string {
		if len(tags[name]) != 1 {
			return ""
		}
		return at(tags[name][0], 1)
	}
	end, cancel := get("exec-termination"), get("exec-cancellation")
	if end == "forced" && cancel != "forced" || (end == "grace_expired" || get("exec-stop") != "") && cancel == "" {
		return fmt.Errorf("inconsistent execution termination")
	}
	return nil
}
