package main

import (
	"testing"

	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci"
)

func TestActStartupDisabledWithoutGateOrManifest(t *testing.T) {
	for _, cfg := range []config.ParityConfig{
		{GRASPCIEnabled: false, GRASPCIActExecutorFile: "/nonexistent", GRASPCIActExecutor: &config.ActExecutorManifest{}, GRASPCIActSelectors: []string{"act:lab"}},
		{GRASPCIEnabled: true, GRASPCIActSelectors: []string{"act:lab"}},
	} {
		intake := new(graspci.Coordinator)
		publisher := new(graspci.Publisher)
		run, err := openCIAct(config.Config{ParityConfig: cfg}, nil, nil, intake, nil, publisher, nil, "", func(error) { t.Error("disabled act performed work") })
		if err != nil || run != nil || intake.Plan != nil || intake.PlanRestart != nil || intake.WakeBackend != nil || intake.PrepareQueued != nil || publisher.Capabilities != nil || publisher.CapabilityChanges != nil {
			t.Fatalf("disabled act changed bridge startup: %v", err)
		}
	}
}
