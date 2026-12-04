package archiveplacement

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestArchiveCapacitySurvivesRestartAndChargesGrowth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "budget.json")
	if _, err := OpenBudget(path, 0, 10); err == nil {
		t.Fatal("zero repository cap allowed")
	}
	b, err := OpenBudget(path, 2, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Reserve("first", 3); err != nil {
		t.Fatal(err)
	}
	b, err = OpenBudget(path, 2, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Reserve("second", 4); err != nil {
		t.Fatal(err)
	}
	if err := b.Reserve("third", 1); !errors.Is(err, ErrArchiveCapacity) {
		t.Fatalf("aggregate slots not bounded: %v", err)
	}
	if err := b.Reserve("second", 8); !errors.Is(err, ErrArchiveCapacity) {
		t.Fatalf("aggregate growth not bounded: %v", err)
	}
	if err := b.Release("first"); err != nil {
		t.Fatal(err)
	}
	if err := b.Reserve("second", 8); err != nil {
		t.Fatal(err)
	}
	if err := b.Reserve("third", 3); !errors.Is(err, ErrArchiveCapacity) {
		t.Fatalf("byte budget not enforced independently of slots: %v", err)
	}
	if err := b.Reserve("third", 2); err != nil {
		t.Fatal(err)
	}
}
