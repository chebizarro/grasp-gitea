package graspci

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
)

func TestSignedJobResultFields(t *testing.T) {
	coord, act := nostr.Generate(), nostr.Generate()
	const now nostr.Timestamp = 1770000000
	const relay = "wss://ci.example.org/"
	run := strings.Repeat("b", 64)
	common := nostr.Tags{{"a", "30617:" + coord.Public().Hex() + ":repo"}, {"c", strings.Repeat("a", 40)}, {"w", ".grasp/act/workflows/test.yml", strings.Repeat("d", 64)}, {"o", "push"}, {"r", "refs/heads/main"}}
	sign := func(key nostr.SecretKey) func(*nostr.Event) error {
		return func(e *nostr.Event) error { return e.Sign(key) }
	}
	job := ActJobEvidence{Job: "build", Conclusion: "success", Cells: []ActInvocationEvidence{{Job: "build", Conclusion: "success"}}}
	p := NixWorkflowPublisher{Key: coord.Public(), Now: func() nostr.Timestamp { return now }, Sign: sign(coord)}
	for _, tc := range []struct {
		name, conclusion, content string
		signer                    nostr.PubKey
		extra                     nostr.Tags
		publish                   func() (nostr.Event, error)
	}{
		{"act", "success", "", act.Public(), nil, func() (nostr.Event, error) {
			return SignActJobResult(common, coord.Public(), act.Public(), run, relay, job, now, sign(act))
		}},
		{"act restart refusal", "startup_failure", "act restart refused: the adapter does not preserve frozen job evidence; no job was started", coord.Public(), nostr.Tags{{"exec-termination", "not_started"}}, func() (nostr.Event, error) {
			return SignActRestartRefusal(common, coord.Public(), run, relay, job.Job, now, sign(coord))
		}},
		{"nix", "skipped", "", coord.Public(), nostr.Tags{{"skip-reason", "condition"}}, func() (nostr.Event, error) {
			b := NixPlanBinding{Common: slices.Clone(common), ResultRelays: []string{relay}}
			b.Common[2] = nostr.Tag{"w", ".grasp/nix/workflows/test.yml", strings.Repeat("d", 64)}
			out, err := p.Diagnostic(b, run, job.Job, "skipped", true)
			if err != nil {
				return nostr.Event{}, err
			}
			if len(out) != 1 || out[0].Destination != relay {
				t.Fatalf("wrong publication destinations: %v", out)
			}
			var e nostr.Event
			err = json.Unmarshal(out[0].Payload, &e)
			if out[0].EventID != e.ID.Hex() {
				t.Fatal("outbox ID differs from signed event ID")
			}
			return e, err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.publish()
			if err != nil {
				t.Fatal(err)
			}
			tags := append(slices.Clone(common), nostr.Tag{"q", "39842:" + coord.Public().Hex() + ":" + run, relay}, nostr.Tag{"job", "build"}, nostr.Tag{"conclusion", tc.conclusion})
			if tc.name == "nix" {
				tags[2] = nostr.Tag{"w", ".grasp/nix/workflows/test.yml", strings.Repeat("d", 64)}
			}
			tags = append(tags, tc.extra...)
			want := nostr.Event{Kind: wire.JobResult, CreatedAt: now, PubKey: tc.signer, Tags: tags, Content: tc.content}
			if got.Kind != want.Kind || got.CreatedAt != want.CreatedAt || got.PubKey != want.PubKey || got.Content != want.Content || !reflect.DeepEqual(got.Tags, want.Tags) || !got.CheckID() || !got.VerifySignature() {
				t.Fatalf("wrong signed event: got %+v, want fields %+v", got, want)
			}
		})
	}
}
