package conformance

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"fiatjaf.com/nostr"
)

func TestFixtureIntegrity(t *testing.T) {
	var manifest struct {
		SchemaVersion int `json:"schema_version"`
		References    map[string]struct{ Commit string }
		Fixtures      struct {
			File  string
			Count int
		}
		Compatibility []struct{ Cases []string }
	}
	data, err := os.ReadFile("testdata/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	commit := regexp.MustCompile(`^[0-9a-f]{40}$`)
	for _, name := range []string{"grasp", "ngit-grasp", "ngit-ci", "ngit", "grasp-audit", "act"} {
		if !commit.MatchString(manifest.References[name].Commit) {
			t.Errorf("missing exact revision for %s", name)
		}
	}
	if manifest.SchemaVersion != 1 || manifest.Fixtures.File != "nip-c1.jsonl" {
		t.Fatal("unsupported fixture manifest")
	}
	f, err := os.Open(filepath.Join("testdata", manifest.Fixtures.File))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	seen := map[string]bool{}
	coverage := map[nostr.Kind]map[string]bool{}
	context := map[string][]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var c struct {
			Name, Source, Expect, Reason, Layer string
			Requires, Held                      []string
			Event                               nostr.Event
		}
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		if c.Name == "" || c.Source == "" || seen[c.Name] {
			t.Fatalf("invalid or duplicate fixture metadata: %q", c.Name)
		}
		if c.Expect != "accept" && (c.Expect != "reject" || c.Reason == "") {
			t.Fatalf("invalid expectation in %s", c.Name)
		}
		if !c.Event.CheckID() || !c.Event.VerifySignature() {
			t.Fatalf("invalid envelope in %s", c.Name)
		}
		seen[c.Name] = true
		context[c.Name] = append(c.Requires, c.Held...)
		if c.Layer != "relay-admission-only" {
			if coverage[c.Event.Kind] == nil {
				coverage[c.Event.Kind] = map[string]bool{}
			}
			coverage[c.Event.Kind][c.Expect] = true
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(seen) != manifest.Fixtures.Count {
		t.Errorf("got %d cases, manifest says %d", len(seen), manifest.Fixtures.Count)
	}
	for caseName, refs := range context {
		for _, name := range refs {
			if !seen[name] || name == caseName {
				t.Errorf("%s has invalid context case %s", caseName, name)
			}
		}
	}
	for _, note := range manifest.Compatibility {
		for _, name := range note.Cases {
			if !seen[name] {
				t.Errorf("compatibility note cites missing case %s", name)
			}
		}
	}
	for _, kind := range []nostr.Kind{9840, 9841, 9842, 9843, 9844, 9845, 9846, 9847, 9848, 9849, 19843, 19844, 29846, 39842, 39844, 39845, 39846} {
		if !coverage[kind]["accept"] || !coverage[kind]["reject"] {
			t.Errorf("kind %d needs positive and negative samples", kind)
		}
	}
}
