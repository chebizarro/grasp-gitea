package main

import (
	"strings"
	"testing"

	"github.com/sharegap/grasp-gitea/internal/config"
)

func TestParityBootRefusesUnwiredPrivateMode(t *testing.T) {
	cfg := config.Config{EmbeddedRelay: true}
	cfg.GRASP02Enabled = true
	cfg.GRASP08Enabled = true
	cfg.GRASPPrivatePublicOrigin = "https://private.example"
	cfg.GRASPPrivateMembers = []string{"fixture-member"}
	if err := validateParityBoot(&cfg); err == nil || !strings.Contains(err.Error(), "private relay and Git boundary is not installed") {
		t.Fatalf("expected explicit private activation refusal, got %v", err)
	}
	cfg.GRASP08Enabled = false
	if err := validateParityBoot(&cfg); err != nil {
		t.Fatalf("unexpected refusal of public configuration: %v", err)
	}
}
