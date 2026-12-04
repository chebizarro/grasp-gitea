package proactivesync

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPendingStagingBudgetAndSourceIsolation(t *testing.T) {
	q := stagingQuota{}
	release, ok := q.receivers.Claim("127.0.0.1:1234")
	if !ok {
		t.Fatal("first source refused")
	}
	defer release()
	if _, ok := q.receivers.Claim("127.0.0.1:5678"); ok {
		t.Fatal("source changed ports and acquired twice")
	}
	other, ok := q.receivers.Claim("127.0.0.2:1234")
	if !ok {
		t.Fatal("another source was denied")
	}
	other()
	reserve := func(coord string, n int64, total, local int64) (func(), error) {
		return q.reserve(coord, n, func() (int64, int64, error) { return total, local, nil })
	}
	acquired, err := reserve("a", maxStagingCoordinate/2, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, e := reserve("a", maxStagingCoordinate/2+1, 0, 0); !errors.Is(e, errStageQuota) {
		t.Fatalf("coordinate quota: %v", e)
	}
	if _, e := reserve("b", 1, maxStagingTotal-maxStagingCoordinate/2, 0); !errors.Is(e, errStageQuota) {
		t.Fatalf("aggregate quota: %v", e)
	}
	acquired()
	if _, e := reserve("b", 1, 0, maxStagingCoordinate); !errors.Is(e, errStageQuota) {
		t.Fatalf("existing staged bytes not charged: %v", e)
	}
	released, e := reserve("b", 1, 0, 0)
	if e != nil {
		t.Fatal(e)
	}
	released()
	slow := &pendingBodyReader{ctx: t.Context(), source: strings.NewReader("unread"), deadline: time.Now().Add(-time.Second), progress: 1}
	if _, e := slow.Read(make([]byte, 10)); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatalf("single-byte progress extended deadline: %v", e)
	}
}

func TestPendingBodyProgressCannotExtendAbsoluteDeadline(t *testing.T) {
	absolute := time.Now().Add(2 * time.Second)
	ctx, cancel := context.WithDeadline(t.Context(), absolute)
	defer cancel()
	r := &pendingBodyReader{ctx: ctx, source: strings.NewReader(strings.Repeat("x", 128<<10))}
	for range 2 {
		if _, err := r.Read(make([]byte, 32<<10)); err != nil {
			t.Fatal(err)
		}
		if !r.deadline.Equal(absolute) {
			t.Fatalf("body progress extended absolute deadline: %v", r.deadline)
		}
	}
	cancel()
	if _, err := r.Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
		t.Fatalf("continued reading canceled upload: %v", err)
	}
}

func TestHydrationJobAndDestinationObjectBudgets(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	oid := strings.Repeat("a", 40)
	if e := os.Mkdir(filepath.Join(src, oid[:2]), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(src, oid[:2], oid[2:]), []byte("loose fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(src, "pack"), 0700); e != nil {
		t.Fatal(e)
	}
	b := &hydrationLimits{installed: objectUsage{objects: maxHydrationJobObjects}}
	ctx := context.WithValue(t.Context(), hydrationLimitsKey{}, b)
	if e := installJobObjects(ctx, src, dst); !errors.Is(e, errHydrationObjectQuota) {
		t.Fatalf("job count not enforced: %v", e)
	}
	b.installed = objectUsage{bytes: maxHydrationJobBytes}
	if e := installJobObjects(ctx, src, dst); !errors.Is(e, errHydrationObjectQuota) {
		t.Fatalf("job bytes not enforced: %v", e)
	}
	b.installed = objectUsage{}
	if e := os.Mkdir(filepath.Join(dst, "pack"), 0700); e != nil {
		t.Fatal(e)
	}
	idx := make([]byte, 8+256*4)
	binary.BigEndian.PutUint32(idx, 0xff744f63)
	binary.BigEndian.PutUint32(idx[4:], 2)
	binary.BigEndian.PutUint32(idx[len(idx)-4:], uint32(maxHydrationDestinationObjects))
	if e := os.WriteFile(filepath.Join(dst, "pack", "pack-"+oid+".idx"), idx, 0600); e != nil {
		t.Fatal(e)
	}
	if e := installJobObjects(ctx, src, dst); !errors.Is(e, errHydrationObjectQuota) {
		t.Fatalf("destination count not enforced: %v", e)
	}
	var sources []string
	for i := range maxHydrationSources + 1 {
		sources = append(sources, fmt.Sprintf("https://peer%d.test/repo.git", i))
	}
	if n := len(boundedSources(sources, 0)); n != maxHydrationSources {
		t.Fatalf("unbounded sources %d", n)
	}
	if last := boundedSources(sources, 1); len(last) != 1 || last[0] != sources[maxHydrationSources] {
		t.Fatalf("sources after window starved: %v", last)
	}
}
