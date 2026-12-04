// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

// Package wire validates signed NIP-C1 events. Wire validation does not grant
// maintainer, repository, or provider authority.
package wire

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strconv"
	"strings"

	"fiatjaf.com/nostr"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
)

const (
	ManualTrigger            nostr.Kind = 9840
	JobResult                nostr.Kind = 9841
	WorkflowResult           nostr.Kind = 9842
	ServiceRequest           nostr.Kind = 9843
	ServiceStop              nostr.Kind = 9844
	Allocation               nostr.Kind = 9845
	WorkflowCancel           nostr.Kind = 9846
	AllocationCancel         nostr.Kind = 9847
	WorkflowForce            nostr.Kind = 9848
	AllocationForce          nostr.Kind = 9849
	CoordinatorAdvertisement nostr.Kind = 19843
	RequestReadiness         nostr.Kind = 19844
	LegacyOffering           nostr.Kind = 19845
	SecretUpdate             nostr.Kind = 29846
	WorkflowProgress         nostr.Kind = 39842
	RepositoryStatus         nostr.Kind = 39844
	ProviderOffering         nostr.Kind = 39845
	JobProgress              nostr.Kind = 39846
)

type fields map[string][]nostr.Tag

func envelope(ev *nostr.Event) (fields, error) {
	if err := nostrverify.ValidateEventIDAndSignature(ev); err != nil {
		return nil, err
	}
	if ev.CreatedAt < 0 {
		return nil, fmt.Errorf("negative created_at")
	}
	f := make(fields)
	for _, t := range ev.Tags {
		if len(t) != 0 {
			f[t[0]] = append(f[t[0]], t)
		}
	}
	return f, nil
}

func (f fields) one(name string, size int) (nostr.Tag, error) {
	t := f[name]
	if len(t) != 1 || len(t[0]) < size {
		return nil, fmt.Errorf("invalid %s tag cardinality or shape", name)
	}
	return t[0], nil
}

func (f fields) forbid(names ...string) error {
	for _, name := range names {
		if len(f[name]) != 0 {
			return fmt.Errorf("forbidden %s tag", name)
		}
	}
	return nil
}

func field(t nostr.Tag, i int) string {
	if i >= len(t) {
		return ""
	}
	return t[i]
}

func lowerHex(v string, size int) bool {
	if len(v) != size*2 || v != strings.ToLower(v) {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

func pubkey(v string) bool {
	if !lowerHex(v, 32) {
		return false
	}
	b, _ := hex.DecodeString(v)
	_, err := schnorr.ParsePubKey(b)
	return err == nil
}

func repo(v string) bool {
	kind, rest, ok := strings.Cut(v, ":")
	key, d, hasD := strings.Cut(rest, ":")
	return ok && hasD && kind == "30617" && pubkey(key) && d != "" && !strings.ContainsAny(d, "\x00\r\n")
}

func relayURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && (u.Scheme == "ws" || u.Scheme == "wss") && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(v, "?#")
}

func uintField(v string) (uint64, bool) {
	if v == "" || strings.IndexFunc(v, func(r rune) bool { return r < '0' || r > '9' }) != -1 {
		return 0, false
	}
	u, err := strconv.ParseUint(v, 10, 64)
	return u, err == nil
}

func relative(v string) bool {
	return v != "" && v != "." && v != ".." && path.Clean(v) == v && !strings.HasPrefix(v, "../") && !path.IsAbs(v) && !strings.ContainsAny(v, "\\\x00\r\n")
}

// Control is the addressing and immutable execution context of an inbound
// request. The caller must validate authority and resolve Git objects before
// admitting any work, including for manual restarts.
type Control struct {
	Kind                      nostr.Kind
	Coordinator               string
	Repositories              []string
	RunID                     string
	Commits                   []string
	Workflow, WorkflowSHA256  string
	RestartResult, RestartJob string
	Ref                       string
	PRRoot, PRParent          string
	OverrideJobs              []string
}

func ParseControl(ev *nostr.Event) (Control, error) {
	f, err := envelope(ev)
	if err != nil {
		return Control{}, err
	}
	if ev.Content != "" {
		return Control{}, fmt.Errorf("nonempty control content")
	}
	if err := f.forbid("d", "expiration"); err != nil {
		return Control{}, err
	}
	c := Control{Kind: ev.Kind}
	target, err := f.one("p", 2)
	if err != nil || !pubkey(field(target, 1)) {
		return Control{}, fmt.Errorf("invalid coordinator addressing")
	}
	c.Coordinator = target[1]
	for _, t := range f["a"] {
		if !repo(field(t, 1)) {
			return Control{}, fmt.Errorf("invalid repository address")
		}
		c.Repositories = append(c.Repositories, t[1])
	}
	if len(c.Repositories) == 0 || (ev.Kind != ManualTrigger && len(c.Repositories) != 1) {
		return Control{}, fmt.Errorf("invalid repository tag cardinality")
	}
	switch ev.Kind {
	case ServiceRequest, ServiceStop:
		return c, nil
	case WorkflowCancel, WorkflowForce:
		t, err := f.one("r", 2)
		if err != nil || !lowerHex(field(t, 1), 32) {
			return Control{}, fmt.Errorf("invalid cancellation run ID")
		}
		c.RunID = t[1]
	case ManualTrigger:
		if err := f.forbid("o", "rerun"); err != nil {
			return Control{}, err
		}
		_, repositoryID, _ := strings.Cut(strings.TrimPrefix(c.Repositories[0], "30617:"), ":")
		for _, a := range c.Repositories[1:] {
			_, d, _ := strings.Cut(strings.TrimPrefix(a, "30617:"), ":")
			if d != repositoryID {
				return Control{}, fmt.Errorf("manual repositories have different identifiers")
			}
		}
		if len(f["E"])+len(f["K"])+len(f["P"])+len(f["e"])+len(f["k"]) != 0 {
			root, rootErr := f.one("E", 2)
			kind, kindErr := f.one("K", 2)
			owner, ownerErr := f.one("P", 2)
			parent, parentErr := f.one("e", 2)
			parentKind, parentKindErr := f.one("k", 2)
			if rootErr != nil || kindErr != nil || ownerErr != nil || parentErr != nil || parentKindErr != nil ||
				!lowerHex(field(root, 1), 32) || field(kind, 1) != "1618" || !pubkey(field(owner, 1)) ||
				!lowerHex(field(parent, 1), 32) || !enum(field(parentKind, 1), "1618", "1619") || len(f["r"]) != 0 {
				return Control{}, fmt.Errorf("invalid manual PR context")
			}
			c.PRRoot, c.PRParent = root[1], parent[1]
		}
		for _, t := range f["c"] {
			if !lowerHex(field(t, 1), 20) && !lowerHex(field(t, 1), 32) {
				return Control{}, fmt.Errorf("invalid Git object ID")
			}
			c.Commits = append(c.Commits, t[1])
		}
		w, err := f.one("w", 3)
		if len(c.Commits) == 0 || err != nil || !relative(field(w, 1)) || !lowerHex(field(w, 2), 32) {
			return Control{}, fmt.Errorf("invalid manual workflow or commit binding")
		}
		c.Workflow, c.WorkflowSHA256 = w[1], w[2]
		if len(f["r"]) != 0 {
			r, err := f.one("r", 2)
			if err != nil || !gitRef(field(r, 1)) {
				return Control{}, fmt.Errorf("invalid manual ref")
			}
			c.Ref = r[1]
		}
		if err := validateManualOverrides(f); err != nil {
			return Control{}, err
		}
		for _, tag := range f["x"] {
			c.OverrideJobs = append(c.OverrideJobs, tag[3])
		}
		for _, tag := range f["f"] {
			c.OverrideJobs = append(c.OverrideJobs, tag[2])
		}
		if len(f["U"]) != 0 {
			u, err := f.one("U", 2)
			if err != nil || !lowerHex(field(u, 1), 32) || (len(u) > 2 && u[2] == "") {
				return Control{}, fmt.Errorf("invalid restart binding")
			}
			c.RestartResult, c.RestartJob = u[1], field(u, 2)
		}
	default:
		return Control{}, fmt.Errorf("not a NIP-C1 control kind")
	}
	return c, nil
}

func gitRef(v string) bool {
	if !strings.HasPrefix(v, "refs/heads/") && !strings.HasPrefix(v, "refs/tags/") {
		return false
	}
	if strings.Contains(v, "..") || strings.Contains(v, "@{") || strings.HasSuffix(v, ".") || strings.ContainsAny(v, " ~^:?*[\\\x7f") {
		return false
	}
	for _, p := range strings.Split(v, "/") {
		if p == "" || strings.HasPrefix(p, ".") || strings.HasSuffix(p, ".lock") || strings.IndexFunc(p, func(r rune) bool { return r < 32 }) >= 0 {
			return false
		}
	}
	return true
}

func validateManualOverrides(f fields) error {
	pins := map[string]bool{}
	for _, tag := range f["x"] {
		digest, url, job := field(tag, 1), field(tag, 2), field(tag, 3)
		if !lowerHex(digest, 32) || job == "" || pins[job] {
			return fmt.Errorf("invalid or duplicate manual environment override")
		}
		if url != "" {
			if _, _, err := environment(fields{"x": {tag}}); err != nil {
				return err
			}
		}
		pins[job] = true
	}
	predicates := map[[3]string]bool{}
	for _, tag := range f["f"] {
		path, rest, ok := strings.Cut(field(tag, 1), ":")
		operator, operand, ok2 := strings.Cut(rest, ":")
		job := field(tag, 2)
		if !ok || !ok2 || path == "" || job == "" || !enum(operator, "eq", "gte", "lte", "contains") {
			return fmt.Errorf("invalid manual requirement override")
		}
		for i := 0; i < len(path); i++ {
			if path[i] == '%' {
				if i+2 >= len(path) || !enum(path[i+1:i+3], "25", "3A") {
					return fmt.Errorf("invalid manual requirement path escape")
				}
				i += 2
			}
		}
		path = strings.NewReplacer("%25", "%", "%3A", ":").Replace(path)
		if strings.HasPrefix(path, "env/") {
			if len(path) <= 4 {
				return fmt.Errorf("invalid manual environment pointer")
			}
			for i := 4; i < len(path); i++ {
				if path[i] == '~' {
					if i+1 >= len(path) || !enum(path[i+1:i+2], "0", "1") {
						return fmt.Errorf("invalid manual environment pointer")
					}
					i++
				}
			}
		}
		var str string
		scalar := len(operand) > 0 && operand[0] == '"' && json.Unmarshal([]byte(operand), &str) == nil || enum(operand, "true", "false")
		n, err := strconv.ParseInt(operand, 10, 64)
		integer := err == nil && strconv.FormatInt(n, 10) == operand && n >= -9007199254740991 && n <= 9007199254740991
		if (!integer && !scalar) || (!integer && enum(operator, "gte", "lte")) {
			return fmt.Errorf("invalid manual requirement operand")
		}
		key := [3]string{job, path, operator}
		if predicates[key] {
			return fmt.Errorf("duplicate manual requirement")
		}
		predicates[key] = true
	}
	return nil
}
