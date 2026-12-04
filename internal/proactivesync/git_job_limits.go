package proactivesync

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxHydrationSources            = 8
	maxHydrationJobTime            = 8 * time.Minute
	maxHydrationJobBytes           = int64(512 << 20)
	maxHydrationJobObjects         = int64(250_000)
	maxHydrationDestinationBytes   = int64(32 << 30)
	maxHydrationDestinationObjects = int64(5_000_000)
)

var errHydrationObjectQuota = errors.New("hydration object database budget exhausted")

type objectUsage struct{ bytes, objects int64 }

func (v objectUsage) plus(other objectUsage) objectUsage {
	return objectUsage{v.bytes + other.bytes, v.objects + other.objects}
}
func (v objectUsage) exceeds(limit objectUsage) bool {
	return v.bytes > limit.bytes || v.objects > limit.objects
}

type hydrationLimits struct {
	mu          sync.Mutex
	installed   objectUsage
	transferred atomic.Int64
}
type hydrationLimitsKey struct{}

func jobLimits(ctx context.Context) *hydrationLimits {
	b, _ := ctx.Value(hydrationLimitsKey{}).(*hydrationLimits)
	return b
}

// Standard Git pack indexes encode the object count in the final entry of
// the cumulative fanout table (v1 at byte 0, v2 after magic and version).
func indexObjectCount(path string) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var head [8]byte
	if _, err = io.ReadFull(f, head[:]); err != nil {
		return 0, err
	}
	offset := int64(255 * 4)
	if binary.BigEndian.Uint32(head[:4]) == 0xff744f63 {
		if binary.BigEndian.Uint32(head[4:]) != 2 {
			return 0, errHydrationObjectQuota
		}
		offset += 8
	}
	var count [4]byte
	if _, err = f.ReadAt(count[:], offset); err != nil {
		return 0, err
	}
	return int64(binary.BigEndian.Uint32(count[:])), nil
}

// Count duplicate objects across packs conservatively. When measuring an
// incoming bundle, exclude files already installed at the destination.
func measureObjects(root, against string, limit objectUsage) (objectUsage, error) {
	var usage objectUsage
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		parts := strings.Split(rel, string(filepath.Separator))
		if len(parts) != 2 {
			return nil
		}
		pack := parts[0] == "pack" && strings.HasPrefix(parts[1], "pack-") && (strings.HasSuffix(parts[1], ".idx") || strings.HasSuffix(parts[1], ".pack"))
		loose := len(parts[0]) == 2 && hydrationOID(parts[0]+parts[1])
		if !pack && !loose {
			return nil
		}
		if !d.Type().IsRegular() {
			return errHydrationObjectQuota
		}
		if against != "" {
			if _, err := os.Lstat(filepath.Join(against, rel)); err == nil {
				return nil
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		usage.bytes += info.Size()
		if loose {
			usage.objects++
		} else if strings.HasSuffix(parts[1], ".idx") {
			n, err := indexObjectCount(path)
			if err != nil {
				return err
			}
			usage.objects += n
		}
		if usage.exceeds(limit) {
			return errHydrationObjectQuota
		}
		return nil
	})
	return usage, err
}

func installJobObjects(ctx context.Context, from, to string) error {
	b := jobLimits(ctx)
	if b == nil {
		b = &hydrationLimits{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	jobCap := objectUsage{maxHydrationJobBytes, maxHydrationJobObjects}
	repoCap := objectUsage{maxHydrationDestinationBytes, maxHydrationDestinationObjects}
	incoming, err := measureObjects(from, to, jobCap)
	if err != nil {
		return err
	}
	if b.installed.plus(incoming).exceeds(jobCap) {
		return errHydrationObjectQuota
	}
	current, err := measureObjects(to, "", repoCap)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if current.plus(incoming).exceeds(repoCap) {
		return errHydrationObjectQuota
	}
	// Charge before copying: a canceled/partial install can leave useful
	// object files behind, and must not recover its job budget on error.
	b.installed = b.installed.plus(incoming)
	return installPacks(ctx, from, to)
}
