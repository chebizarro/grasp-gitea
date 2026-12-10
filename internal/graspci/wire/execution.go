// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package wire

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"fiatjaf.com/nostr"
)

type AllocationBinding struct {
	Provider, OfferingID, Workflow, Job, System string
	InboxRelays, ResultRelays                   []string
	Expires                                     nostr.Timestamp
}

type JobBinding struct {
	Coordinator, RunID, Job, AllocID, Conclusion string
	Repository, Commit, Workflow, WorkflowSHA256 string
}

// JobRoutes extracts only syntactically valid hand-off keys. It neither
// validates the signature nor authorizes a job observation.
func JobRoutes(ev nostr.Event) (coordinators []string, allocations []nostr.ID) {
	if ev.Kind != JobResult && ev.Kind != JobProgress {
		return nil, nil
	}
	for _, q := range ev.Tags {
		if Field(q, 0) != "q" {
			continue
		}
		if coordinator, _, ok := workflowAddress(q); ok {
			coordinators = append(coordinators, coordinator)
		}
		if Field(q, 4) == "job-allocation" && lowerHex(Field(q, 1), 32) {
			id, err := nostr.IDFromHex(q[1])
			if err == nil {
				allocations = append(allocations, id)
			}
		}
	}
	return coordinators, allocations
}

func workflowAddress(q nostr.Tag) (string, string, bool) {
	address := Field(q, 1)
	if !strings.HasPrefix(address, strconv.Itoa(int(WorkflowProgress))+":") || !relayURL(Field(q, 2)) {
		return "", "", false
	}
	coordinator, run, ok := strings.Cut(strings.TrimPrefix(address, strconv.Itoa(int(WorkflowProgress))+":"), ":")
	return coordinator, run, ok && pubkey(coordinator) && lowerHex(run, 32)
}

func cloneURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && enum(u.Scheme, "http", "https") && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(raw, "?#")
}

// ParseAllocationBinding validates the envelope and immutable offering
// reference of an allocation. Selection, job definitions, input evidence and
// secret grants must be validated additionally before starting execution.
func ParseAllocationBinding(ev, ad *nostr.Event, now nostr.Timestamp) (AllocationBinding, error) {
	var b AllocationBinding
	f, err := envelope(ev)
	if err != nil {
		return b, err
	}
	if ev.Kind != Allocation || ev.CreatedAt > now || ad == nil || ad.Kind != ProviderOffering || ad.CreatedAt > ev.CreatedAt {
		return b, fmt.Errorf("missing valid allocation and current offering")
	}
	a, err := ParseAdvertisement(ad, ev.CreatedAt)
	if err != nil {
		return b, err
	}
	digest, manifest, err := environment(f)
	if err != nil || digest != a.EnvironmentDigest || manifest != a.EnvironmentURL {
		return b, fmt.Errorf("allocation environment differs from the signed offering")
	}
	if err := validateExecutionCommon(f); err != nil {
		return b, err
	}
	if err := f.forbid("d"); err != nil {
		return b, err
	}
	b.Expires, err = expiration(ev, f, now, 1800)
	if err != nil || b.Expires > a.Expires {
		return b, fmt.Errorf("allocation deadline exceeds offering or is invalid")
	}
	b.Provider = ad.PubKey.Hex()
	providers := 0
	for _, p := range f["p"] {
		if Field(p, 3) != "job-provider" {
			continue
		}
		providers++
		if Field(p, 1) != b.Provider {
			return b, fmt.Errorf("incorrect marked allocation provider")
		}
	}
	if providers != 1 {
		return b, fmt.Errorf("allocation requires one marked provider")
	}
	offerings, runs := 0, 0
	for _, q := range f["q"] {
		if Field(q, 4) == "allocation-key" {
			offerings++
			if Field(q, 1) != strconv.Itoa(int(ProviderOffering))+":"+b.Provider+":"+a.Offering || !relayURL(Field(q, 2)) || Field(q, 3) != "" || Field(q, 5) != ad.ID.Hex() {
				return b, fmt.Errorf("incorrect exact offering quote")
			}
			b.OfferingID = q[5]
		} else if strings.HasPrefix(Field(q, 1), strconv.Itoa(int(WorkflowProgress))+":") {
			runs++
			coordinator, _, ok := workflowAddress(q)
			if !ok || coordinator != ev.PubKey.Hex() {
				return b, fmt.Errorf("allocation workflow quote mismatch")
			}
			b.Workflow = q[1]
		}
	}
	if offerings != 1 || runs != 1 {
		return b, fmt.Errorf("missing exact offering or workflow quote")
	}
	job, e1 := f.one("job", 2)
	mode, e2 := f.one("nix", 3)
	system, e3 := f.one("S", 2)
	cache, e4 := f.one("cache-write", 2)
	timeout, e5 := f.one("timeout", 2)
	seconds, ok := UintField(Field(timeout, 1))
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || !ok || seconds == 0 || Field(job, 1) == "" || Field(mode, 2) == "" || !enum(Field(mode, 1), "build", "run", "steps") ||
		!strings.HasPrefix(Field(system, 1), "nix:") || !slices.Contains(a.Selectors, system[1]) || !enum(Field(cache, 1), "none", "shared") {
		return b, fmt.Errorf("invalid allocation job, action, system, timeout, or cache policy")
	}
	b.Job, b.System = job[1], system[1]
	if mode[1] == "build" {
		if err := f.forbid("input", "secret", "grace", "run-step", "build-step"); err != nil {
			return b, err
		}
	}
	if (Field(f["o"][0], 1) == "pull_request" || len(f["E"]) != 0) && (ev.Content != "" || len(f["secret"]) != 0 || cache[1] != "none" || a.Isolation != "hardware-vm") {
		return b, fmt.Errorf("PR allocation violates isolation, cache, or secret policy")
	}
	if len(f["clone"]) == 0 || len(f["result-relay"]) == 0 {
		return b, fmt.Errorf("allocation requires clone and result destinations")
	}
	for _, c := range f["clone"] {
		if !cloneURL(Field(c, 1)) {
			return b, fmt.Errorf("invalid allocation clone URL")
		}
	}
	for _, r := range f["result-relay"] {
		if !relayURL(Field(r, 1)) {
			return b, fmt.Errorf("invalid result relay")
		}
		b.ResultRelays = append(b.ResultRelays, r[1])
	}
	b.InboxRelays = a.Inboxes
	if ev.Content == "" {
		if err := f.forbid("sender", "recipient", "encryption", "secret"); err != nil {
			return b, err
		}
	} else {
		sender, e1 := f.one("sender", 2)
		recipient, e2 := f.one("recipient", 2)
		enc, e3 := f.one("encryption", 2)
		if e1 != nil || e2 != nil || e3 != nil || !pubkey(Field(sender, 1)) || Field(recipient, 1) != a.Recipient || Field(enc, 1) != "nip44-v2" || len(f["secret"]) == 0 {
			return b, fmt.Errorf("invalid allocation encryption binding")
		}
	}
	return b, nil
}

// ParseAllocationCancellation verifies the outer proof and returns the exact
// embedded signed allocation bytes. The observation may be later than the
// allocation's latest start; that deadline is not a cancellation deadline.
func ParseAllocationCancellation(ev, ad *nostr.Event) (AllocationBinding, []byte, error) {
	f, err := envelope(ev)
	if err != nil {
		return AllocationBinding{}, nil, err
	}
	if (ev.Kind != AllocationCancel && ev.Kind != AllocationForce) || len(ev.Content) == 0 || len(ev.Content) > 1024*1024 {
		return AllocationBinding{}, nil, fmt.Errorf("invalid allocation cancellation proof envelope")
	}
	e, e1 := f.one("e", 2)
	p, e2 := f.one("p", 2)
	var embedded nostr.Event
	if e1 != nil || e2 != nil || json.Unmarshal([]byte(ev.Content), &embedded) != nil || embedded.PubKey != ev.PubKey || embedded.ID.Hex() != Field(e, 1) || embedded.CreatedAt > ev.CreatedAt {
		return AllocationBinding{}, nil, fmt.Errorf("allocation cancellation does not match signed proof")
	}
	b, err := ParseAllocationBinding(&embedded, ad, embedded.CreatedAt)
	if err != nil {
		return AllocationBinding{}, nil, err
	}
	if b.Provider != p[1] {
		return AllocationBinding{}, nil, fmt.Errorf("allocation cancellation recipient mismatch")
	}
	return b, []byte(ev.Content), nil
}

func validateExecutionCommon(f fields) error {
	if len(f["a"]) == 0 || len(f["c"]) == 0 {
		return fmt.Errorf("missing execution repository or commit")
	}
	if !repo(Field(f["a"][0], 1)) {
		return fmt.Errorf("invalid primary execution repository")
	}
	for _, a := range f["a"] {
		if !repo(Field(a, 1)) && !strings.HasPrefix(Field(a, 1), "30063:") {
			return fmt.Errorf("invalid execution repository")
		}
	}
	for _, c := range f["c"] {
		if !lowerHex(Field(c, 1), 20) && !lowerHex(Field(c, 1), 32) {
			return fmt.Errorf("invalid execution commit")
		}
	}
	w, e1 := f.one("w", 3)
	o, e2 := f.one("o", 2)
	if e1 != nil || e2 != nil || !relative(Field(w, 1)) || !lowerHex(Field(w, 2), 32) || !enum(Field(o, 1), "push", "pull_request", "manual", "issues", "release", "schedule") {
		return fmt.Errorf("invalid workflow trigger context")
	}
	if o[1] == "push" {
		r, err := f.one("r", 2)
		if err != nil || !gitRef(Field(r, 1)) {
			return fmt.Errorf("invalid push ref")
		}
	}
	if err := validateIssueRelease(f, o[1]); err != nil {
		return err
	}
	if o[1] == "pull_request" || o[1] == "manual" && len(f["E"]) != 0 {
		if len(f["r"]) != 0 {
			return fmt.Errorf("unexpected PR ref")
		}
		return validatePR(f)
	}
	return nil
}

func validatePR(f fields) error {
	for _, n := range []string{"E", "K", "P", "e", "k"} {
		t, err := f.one(n, 2)
		if err != nil {
			return err
		}
		v := t[1]
		if (enum(n, "E", "e") && !lowerHex(v, 32)) || (n == "K" && v != "1618") || (n == "k" && !enum(v, "1618", "1619")) || (n == "P" && !pubkey(v)) {
			return fmt.Errorf("invalid PR context field %s", n)
		}
	}
	parents := 0
	for _, t := range f["p"] {
		if Field(t, 3) != "job-provider" {
			if !pubkey(Field(t, 1)) {
				return fmt.Errorf("invalid PR parent pubkey")
			}
			parents++
		}
	}
	if parents != 1 {
		return fmt.Errorf("invalid PR parent pubkey cardinality")
	}
	return nil
}

func prParent(f fields) string {
	for _, t := range f["p"] {
		if Field(t, 3) != "job-provider" {
			return Field(t, 1)
		}
	}
	return ""
}

// ParseJobBinding checks run association and, for an allocated job, exact
// signer, quote, and common-tag binding. The caller supplies the allocation
// retained by the ledger and still validates evidence and backend authority.
func ParseJobBinding(ev, allocation *nostr.Event, now nostr.Timestamp) (JobBinding, error) {
	var out JobBinding
	f, err := envelope(ev)
	if err != nil {
		return out, err
	}
	if !((ev.Kind == JobResult || ev.Kind == JobProgress) && ev.CreatedAt <= now) {
		return out, fmt.Errorf("invalid job envelope")
	}
	if err := validateExecutionCommon(f); err != nil {
		return out, err
	}
	job, err := f.one("job", 2)
	if err != nil || job[1] == "" {
		return out, fmt.Errorf("invalid job name")
	}
	out.Job = job[1]
	out.Repository, out.Commit = f["a"][0][1], f["c"][0][1]
	out.Workflow, out.WorkflowSHA256 = f["w"][0][1], f["w"][0][2]
	var runQuote, allocationQuote nostr.Tag
	for _, q := range f["q"] {
		if strings.HasPrefix(Field(q, 1), strconv.Itoa(int(WorkflowProgress))+":") {
			if runQuote != nil {
				return out, fmt.Errorf("duplicate workflow quote")
			}
			runQuote = q
		}
		if Field(q, 4) == "job-allocation" {
			if allocationQuote != nil {
				return out, fmt.Errorf("duplicate allocation quote")
			}
			allocationQuote = q
		}
		if Field(q, 4) == "service-request" {
			return out, fmt.Errorf("job carries a standing service quote")
		}
	}
	coordinator, run, ok := workflowAddress(runQuote)
	if !ok {
		return out, fmt.Errorf("invalid job workflow quote")
	}
	out.Coordinator, out.RunID = coordinator, run
	if allocation != nil && allocationQuote == nil {
		return out, fmt.Errorf("allocated job lacks its allocation quote")
	}
	if allocationQuote != nil {
		if allocation == nil || Field(allocationQuote, 1) != allocation.ID.Hex() || Field(allocationQuote, 3) != coordinator || allocation.PubKey.Hex() != coordinator || allocation.CreatedAt > ev.CreatedAt || !relayURL(Field(allocationQuote, 2)) {
			return out, fmt.Errorf("job allocation quote mismatch")
		}
		a, err := envelope(allocation)
		if err != nil || allocation.Kind != Allocation {
			return out, fmt.Errorf("invalid signed allocation")
		}
		foundProvider, sameRun := false, false
		for _, p := range a["p"] {
			if Field(p, 3) == "job-provider" && Field(p, 1) == ev.PubKey.Hex() {
				foundProvider = true
			}
		}
		for _, q := range a["q"] {
			if Field(q, 1) == runQuote[1] {
				sameRun = true
			}
		}
		for _, name := range []string{"a", "c", "w", "o", "r", "E", "K", "P", "e", "k", "issue", "release", "release-asset"} {
			if len(f[name]) != len(a[name]) {
				return out, fmt.Errorf("job %s binding mismatch", name)
			}
			for i, t := range f[name] {
				matching := Field(t, 1) == Field(a[name][i], 1)
				if name == "w" || name == "a" || name == "issue" || name == "release" {
					matching = matching && Field(t, 2) == Field(a[name][i], 2)
				}
				if (name == "a" && strings.HasPrefix(Field(t, 1), "30063:")) || name == "issue" || name == "release" {
					matching = matching && Field(t, 3) == Field(a[name][i], 3)
				}
				if name == "issue" {
					matching = matching && Field(t, 4) == Field(a[name][i], 4)
				}
				if !matching {
					return out, fmt.Errorf("job %s binding mismatch", name)
				}
			}
		}
		if len(f["E"]) != 0 && prParent(f) != prParent(a) {
			return out, fmt.Errorf("job PR parent pubkey mismatch")
		}
		allocationJob, err := a.one("job", 2)
		if !foundProvider || !sameRun || err != nil || allocationJob[1] != out.Job {
			return out, fmt.Errorf("job does not match allocated signer, name, or run")
		}
		out.AllocID = allocation.ID.Hex()
	}
	if len(f["started_at"]) != 0 {
		t, err := f.one("started_at", 2)
		started, ok := UintField(Field(t, 1))
		if err != nil || !ok || started > uint64(ev.CreatedAt) || (allocationQuote != nil && started < uint64(allocation.CreatedAt)) {
			return out, fmt.Errorf("invalid job started_at")
		}
	}
	if ev.Kind == JobProgress {
		d, err := f.one("d", 2)
		if err != nil || out.AllocID == "" || d[1] != out.AllocID {
			return out, fmt.Errorf("job progress identity is not its allocation ID")
		}
		if _, err := expiration(ev, f, now, 1800); err != nil {
			return out, err
		}
		if err := f.forbid("conclusion", "exit_code", "output-omitted", "exec-termination", "exec-output", "exec-cleanup", "exec-cancellation", "skip-reason"); err != nil {
			return out, err
		}
	} else {
		if err := f.forbid("d", "expiration"); err != nil {
			return out, err
		}
		c, err := f.one("conclusion", 2)
		if err != nil || !conclusion(Field(c, 1)) {
			return out, fmt.Errorf("invalid job conclusion")
		}
		if len(f["skip-reason"]) != 0 {
			tag, err := f.one("skip-reason", 2)
			if err != nil || Field(tag, 1) != "condition" || c[1] != "skipped" || allocationQuote != nil || ev.PubKey.Hex() != out.Coordinator ||
				len(f["started_at"])+len(f["step"])+len(f["exit_code"])+len(f["artifact"])+len(f["artifacts"])+len(f["output"]) != 0 {
				return out, fmt.Errorf("invalid condition skip diagnostic")
			}
		}
		out.Conclusion = c[1]
	}
	return out, nil
}
