package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/sharegap/grasp-gitea/internal/config"
)

func TestLifecycleRequiresGuardedNativeIngress(t *testing.T) {
	cfg := config.Config{EmbeddedRelay: true, ProfileSyncInterval: time.Minute, ProfileSyncWorkers: 1, ParityConfig: config.ParityConfig{GRASP02Enabled: true, GRASPLifecycleEnabled: true}}
	s := New(cfg)
	doc := s.Document()
	if err := s.validate(doc); err == nil || !strings.Contains(err.Error(), "bypass parked repository visibility") {
		t.Fatalf("lifecycle did not refuse unguarded ingress: %v", err)
	}
	doc.FullProxy.Enabled = true
	if err := s.validate(doc); err != nil {
		t.Fatal(err)
	}
}

func TestReadOnlyArchiveRequiresGuardedNativeIngress(t *testing.T) {
	cfg := config.Config{EmbeddedRelay: true, ProfileSyncInterval: time.Minute, ProfileSyncWorkers: 1, ParityConfig: config.ParityConfig{GRASP05Enabled: true, GRASPArchiveReadOnly: true}}
	s := New(cfg)
	doc := s.Document()
	if err := s.validate(doc); err == nil || !strings.Contains(err.Error(), "full_proxy.enabled") {
		t.Fatalf("read-only archive accepted unguarded native ingress: %v", err)
	}
	doc.FullProxy.Enabled = true
	if err := s.validate(doc); err != nil {
		t.Fatal(err)
	}
	cfg.GRASPArchiveReadOnly = false
	s = New(cfg)
	if err := s.validate(s.Document()); err == nil {
		t.Fatal("legacy ingress bypasses de-list and blacklist visibility even when archives are writable")
	}
	cfg.GRASP05Enabled = false
	s = New(cfg)
	if err := s.validate(s.Document()); err != nil {
		t.Fatalf("legacy ingress changed with W5 disabled: %v", err)
	}
}
