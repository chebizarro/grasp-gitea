package conformance

import (
	"bufio"
	"encoding/json"
	"os"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip44"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
)

func TestNIPC1GoldenEvents(t *testing.T) {
	f, err := os.Open("testdata/nip-c1.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	type fixture struct {
		Name, Expect, Layer string
		Event               nostr.Event
		Requires            []string
		ObservedRelay       string `json:"observed_relay"`
	}
	fixtures := make(map[string]fixture)
	var order []string
	for sc.Scan() {
		var c fixture
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		fixtures[c.Name] = c
		order = append(order, c.Name)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	var count int
	for _, name := range order {
		c := fixtures[name]
		if c.Layer == "relay-admission-only" {
			continue
		} // exercised by internal/repoadmission under -tags full
		dependency := func(kind nostr.Kind) *nostr.Event {
			for _, name := range c.Requires {
				if e := fixtures[name].Event; e.Kind == kind {
					return &e
				}
			}
			return nil
		}
		var validate func() error
		switch c.Event.Kind {
		case wire.ManualTrigger, wire.ServiceRequest, wire.ServiceStop, wire.WorkflowCancel, wire.WorkflowForce:
			validate = func() error { _, err := wire.ParseControl(&c.Event); return err }
		case wire.CoordinatorAdvertisement, wire.RequestReadiness, wire.RepositoryStatus, wire.ProviderOffering, wire.LegacyOffering:
			validate = func() error { _, err := wire.ParseAdvertisement(&c.Event, c.Event.CreatedAt); return err }
		case wire.WorkflowProgress, wire.WorkflowResult:
			validate = func() error {
				workflow, err := wire.ParseWorkflow(&c.Event, c.Event.CreatedAt)
				if err != nil {
					return err
				}
				for _, quote := range workflow.Jobs {
					var job nostr.Event
					for _, reference := range c.Requires {
						if v := fixtures[reference]; v.Event.ID.Hex() == quote.EventID {
							job = v.Event
						}
					}
					if err := wire.VerifyJobQuote(quote, &job); err != nil {
						return err
					}
				}
				return nil
			}
		case wire.Allocation:
			validate = func() error {
				_, err := wire.ParseAllocationBinding(&c.Event, dependency(wire.ProviderOffering), c.Event.CreatedAt)
				return err
			}
		case wire.AllocationCancel, wire.AllocationForce:
			validate = func() error {
				_, _, err := wire.ParseAllocationCancellation(&c.Event, dependency(wire.ProviderOffering))
				return err
			}
		case wire.JobProgress, wire.JobResult:
			validate = func() error {
				_, err := wire.ParseJobBinding(&c.Event, dependency(wire.Allocation), c.Event.CreatedAt)
				return err
			}
		case wire.SecretUpdate:
			validate = func() error {
				envelope, err := wire.ParseSecretEnvelope(&c.Event, dependency(wire.CoordinatorAdvertisement), c.ObservedRelay, c.Event.CreatedAt)
				if err != nil {
					return err
				}
				var testRecipient nostr.SecretKey
				testRecipient[31] = 8
				key, err := nip44.GenerateConversationKey(envelope.Sender, testRecipient)
				if err != nil {
					return err
				}
				plaintext, err := nip44.Decrypt(c.Event.Content, key)
				if err != nil {
					return err
				}
				_, err = wire.ParseSecretPlaintext([]byte(plaintext), c.Event.PubKey, c.Event.CreatedAt, nil)
				return err
			}
		default:
			t.Fatalf("no codec for %s (kind %d)", c.Name, c.Event.Kind)
		}
		count++
		t.Run(c.Name, func(t *testing.T) {
			if err := validate(); (err == nil) != (c.Expect == "accept") {
				t.Fatalf("expected %s; got %v", c.Expect, err)
			}
		})
	}
	if count != 45 {
		t.Fatalf("ran %d protocol fixture cases, want 45", count)
	}
}
