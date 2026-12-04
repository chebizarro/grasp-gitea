package proactivesync

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
)

const maxStagingTotal = 2 << 30
const maxStagingCoordinate = 512 << 20
const maxPendingBodies = 8

var errStageQuota = errors.New("hydration staging quota exhausted")

type stagingQuota struct {
	mu        sync.Mutex
	reserved  map[string]int64
	receivers ReceiveSourceSlots
}

// ReceiveSourceSlots bounds anonymous Git request bodies globally and per source.
type ReceiveSourceSlots struct {
	mu      sync.Mutex
	sources map[string]bool
}

func (q *ReceiveSourceSlots) Claim(address string) (func(), bool) {
	ip, _, err := net.SplitHostPort(address)
	if err != nil {
		ip = address
	}
	if parsed := net.ParseIP(ip); parsed != nil {
		ip = parsed.String()
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.sources[ip] || len(q.sources) >= maxPendingBodies {
		return nil, false
	}
	if q.sources == nil {
		q.sources = make(map[string]bool)
	}
	q.sources[ip] = true
	return func() { q.mu.Lock(); defer q.mu.Unlock(); delete(q.sources, ip) }, true
}

// GitBodyReader enforces the pending Git body progress budget on a smart-HTTP request.
func GitBodyReader(ctx context.Context, w http.ResponseWriter, body io.Reader) (io.Reader, func()) {
	controller := http.NewResponseController(w)
	return &pendingBodyReader{ctx: ctx, source: body, controller: controller}, func() { _ = controller.SetReadDeadline(time.Time{}) }
}

// GitDiskUsage counts regular files without following symlinks.
func GitDiskUsage(path string, limit int64) (int64, error) { return diskTreeSize(path, limit) }

func diskTreeSize(path string, limit int64) (int64, error) {
	var total int64
	err := filepath.WalkDir(path, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return errStageQuota
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > limit-total {
			return errStageQuota
		}
		total += info.Size()
		return nil
	})
	return total, err
}

func (h *Hydrator) stageUsage(ctx context.Context, coordinate string) (int64, int64, error) {
	root := filepath.Dir(h.admission.HydrationStage(nostr.ID{}))
	if err := ensureAnnouncementStageRoot(root); err != nil {
		return 0, 0, err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0, 0, err
	}
	var total, perCoord int64
	for _, entry := range entries {
		raw, ok := strings.CutSuffix(entry.Name(), ".git")
		if !ok {
			continue
		}
		id, err := nostr.IDFromHex(raw)
		if err != nil || id.Hex() != raw {
			continue
		}
		size, err := diskTreeSize(filepath.Join(root, entry.Name()), maxStagingTotal-total)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, 0, err
		}
		total += size
		row, err := h.ledger.Admission(ctx, raw)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, 0, err
		}
		if err == nil && row.Coordinate == coordinate {
			perCoord += size
		}
	}
	return total, perCoord, nil
}

func (q *stagingQuota) reserve(coordinate string, bytes int64, usage func() (int64, int64, error)) (func(), error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if bytes < 0 || bytes > maxStagingCoordinate {
		return nil, errStageQuota
	}
	total, local, err := usage()
	if err != nil {
		return nil, err
	}
	for _, n := range q.reserved {
		total += n
	}
	local += q.reserved[coordinate]
	if total+bytes > maxStagingTotal || local+bytes > maxStagingCoordinate {
		return nil, errStageQuota
	}
	if q.reserved == nil {
		q.reserved = make(map[string]int64)
	}
	q.reserved[coordinate] += bytes
	return func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		q.reserved[coordinate] -= bytes
		if q.reserved[coordinate] == 0 {
			delete(q.reserved, coordinate)
		}
	}, nil
}

func (h *Hydrator) reserveStage(ctx context.Context, c string, bytes int64) (func(), error) {
	return h.stagingQuota.reserve(c, bytes, func() (int64, int64, error) { return h.stageUsage(ctx, c) })
}

func (h *Hydrator) installStage(ctx context.Context, c, objects, dest string) error {
	bytes, err := diskTreeSize(objects, maxStagingCoordinate)
	if err != nil {
		return err
	}
	release, err := h.reserveStage(ctx, c, bytes)
	if err != nil {
		return err
	}
	defer release()
	return installJobObjects(ctx, objects, dest)
}

// Progress must accumulate, rather than refreshing a deadline for each byte.
type pendingBodyReader struct {
	ctx        context.Context
	source     io.Reader
	controller *http.ResponseController
	progress   int
	deadline   time.Time
}

func (r *pendingBodyReader) Read(p []byte) (int, error) {
	const block = 32 << 10
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if r.deadline.IsZero() || r.progress >= block {
		r.deadline = time.Now().Add(10 * time.Second)
		if absolute, ok := r.ctx.Deadline(); ok && absolute.Before(r.deadline) {
			r.deadline = absolute
		}
		r.progress = 0
		if r.controller != nil {
			_ = r.controller.SetReadDeadline(r.deadline)
		}
	}
	if time.Now().After(r.deadline) {
		return 0, context.DeadlineExceeded
	}
	n, err := r.source.Read(p)
	r.progress += n
	if expired := r.ctx.Err(); expired != nil {
		return n, expired
	}
	return n, err
}
