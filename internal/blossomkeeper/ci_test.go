package blossomkeeper

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestBlossomCIBinding(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.sqlite"))
	must(t, err)
	defer db.Close()
	coordinator := nostr.SecretKey{31: 5}.Public().Hex()
	owner := nostr.SecretKey{31: 7}.Public().Hex()
	execution := nostr.SecretKey{31: 6}
	ledger, err := db.ParityCILedger(coordinator)
	must(t, err)
	clock := time.Unix(1800000000, 0)
	svc := &Service{ci: ledger, now: func() time.Time { return clock }}
	repo := "30617:" + owner + ":repo"
	run := hash("run")
	workflow := hash("workflow")
	commit := strings.Repeat("a", 40)
	dest := "wss://relay.example/"
	makeResult := func(contents string) nostr.Event {
		ev := nostr.Event{Kind: 9841, CreatedAt: nostr.Timestamp(clock.Unix()), Content: contents, Tags: nostr.Tags{
			{"a", repo, dest}, {"c", commit}, {"w", "flow.yml", workflow}, {"o", "push"}, {"r", "refs/heads/main"},
			{"job", "test"}, {"q", "39842:" + coordinator + ":" + run, dest}, {"conclusion", "success"}, {"logs", "https://media.example/" + hash("blob")},
		}}
		must(t, ev.Sign(execution))
		return ev
	}
	result := makeResult("")
	observed := makeResult("not a result produced by our Act executor")
	raw, err := json.Marshal(result)
	must(t, err)
	obsRaw, err := json.Marshal(observed)
	must(t, err)
	// Fixture the exact payload left by the execution owner. A structurally
	// identical result in the intake observation ledger remains untrusted.
	queued, err := ledger.QueueWithStatus(ctx, store.ParityCIRun{RunID: run, ClaimKey: "keeper-fixture", Coordinate: repo, Commit: commit, WorkflowPath: "flow.yml", WorkflowSHA256: workflow, Family: "act", Backend: "act", Binding: `{"schema_version":1}`, Plan: `{"schema_version":1}`}, []store.ParityCIPublish{{EventID: result.ID.Hex(), Destination: dest, Payload: raw}}, nil, "test")
	must(t, err)
	if !queued {
		t.Fatal("run fixture was not queued")
	}
	must(t, ledger.RecordObservedJob(ctx, observed.ID.Hex(), run, "test", execution.Public().Hex(), dest, obsRaw))
	for _, tc := range []struct {
		ev         nostr.Event
		coordinate string
		want       bool
	}{
		{result, repo, true}, {observed, repo, false}, {result, repo + "-different", false},
	} {
		ok, err := svc.validatedCI(ctx, tc.ev, tc.coordinate)
		must(t, err)
		if ok != tc.want {
			t.Errorf("validation for %s (%s) = %v, want %v", tc.ev.ID, tc.coordinate, ok, tc.want)
		}
	}
}
