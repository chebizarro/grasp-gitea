package main

import (
	"testing"

	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci"
)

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
