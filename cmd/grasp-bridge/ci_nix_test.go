package main

import (
	"fiatjaf.com/nostr"
	"strings"
	"testing"

	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci"
)

func TestManualNixRequiresObjectsInAdmittedState(t *testing.T) {
	commit, pr, tag, foreign := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40), strings.Repeat("d", 40)
	state := nostr.Event{Tags: nostr.Tags{{"refs/heads/main", commit}, {"refs/tags/v1", tag}}}
	peel := func(oid string) (string, error) {
		switch oid {
		case tag, foreign:
			return commit, nil
		default:
			return oid, nil
		}
	}
	for _, tc := range []struct {
		ref, commit string
		objects     []string
		want        bool
	}{
		{"", pr, []string{pr}, false}, {"refs/heads/main", commit, []string{commit}, true}, {"refs/heads/main", commit, []string{commit, tag}, false},
		{"refs/tags/v1", commit, []string{commit, tag}, true}, {"", commit, []string{commit, foreign}, false},
	} {
		if ciNixManualInState(state, tc.ref, tc.commit, tc.objects, peel) != tc.want {
			t.Fatalf("wrong state binding for %+v", tc)
		}
	}
}

func TestNixStartupDisabledDoesNotRegisterBackend(t *testing.T) {
	// With Nix off, startup must return before opening keys, touching the
	// ledger, creating a catalog, resolving a repository or dialing any relay.
	for _, ci := range []bool{false, true} {
		cfg := config.Config{}
		cfg.GRASPCIEnabled = ci
		intake := &graspci.Coordinator{}
		run, err := openCINix(cfg, nil, nil, intake, nil, ciRelayDialer{}, graspci.Publisher{}, nil, func(error) { t.Error("disabled Nix backend reported work") })
		if err != nil || run != nil || intake.Plan != nil || intake.PlanRestart != nil || intake.WakeBackend != nil || intake.PrepareQueued != nil {
			t.Fatalf("disabled Nix registered work with parity CI=%t: %v", ci, err)
		}
	}
}
