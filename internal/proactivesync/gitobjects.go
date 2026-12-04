package proactivesync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sharegap/grasp-gitea/internal/safefetch"
)

var errGitMissing = errors.New("requested object unavailable from source")

const missingMemoLimit = 1024

func hydrationOID(oid string) bool {
	return (len(oid) == 40 || len(oid) == 64) && validHex.MatchString(oid) && strings.Trim(oid, "0") != ""
}

type missingMemo struct {
	tips   [32]byte
	expire time.Time
	oids   map[string]bool
}

type gitObjects struct {
	client *http.Client
	log    *slog.Logger
	budget gitBudget
	memoMu sync.Mutex
	memo   map[string]missingMemo
}

func (g *gitObjects) missing(source string, tips [32]byte, oid string) bool {
	g.memoMu.Lock()
	defer g.memoMu.Unlock()
	m := g.memo[source]
	return m.expire.After(g.budget.now()) && m.tips == tips && m.oids[oid]
}

func (g *gitObjects) remember(source string, tips [32]byte, oid string) {
	g.memoMu.Lock()
	defer g.memoMu.Unlock()
	now := g.budget.now()
	if g.memo == nil {
		g.memo = make(map[string]missingMemo)
	}
	m := g.memo[source]
	if m.tips != tips || !m.expire.After(now) {
		m = missingMemo{tips: tips, expire: now.Add(30 * time.Minute), oids: map[string]bool{}}
	}
	if len(g.memo) >= missingMemoLimit {
		var oldest string
		for k, v := range g.memo {
			if !v.expire.After(now) {
				delete(g.memo, k)
			} else if oldest == "" || v.expire.Before(g.memo[oldest].expire) {
				oldest = k
			}
		}
		if len(g.memo) >= missingMemoLimit {
			delete(g.memo, oldest)
		}
	}
	if len(m.oids) < 1024 {
		m.oids[oid] = true
	}
	g.memo[source] = m
}

// pass downloads objects to an unserved standalone object database. install
// is a local-only handoff run after a successful command; it must resolve and
// fence the canonical destination again before making objects available.
func (g *gitObjects) pass(ctx context.Context, source string, wants []string, recheck func() error, install func(string, []string) error) error {
	u, err := safefetch.GitCloneEndpoint(source)
	if err != nil {
		return err
	}
	permit, err := g.budget.acquirePass(ctx, strings.TrimSuffix(strings.ToLower(u.Hostname()), "."))
	if err != nil {
		return err
	}
	defer permit.release()
	ctx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	defer cancel()
	proxy, err := startSmartGitProxy(ctx, g.client, u)
	if err != nil {
		return err
	}
	defer proxy.close()
	scratch, err := os.MkdirTemp("", "grasp-git-hydrate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)
	if _, err = hydrationGit(ctx, g.log, scratch, gitOutputLimit, "init", "--bare", "--template=", "."); err != nil {
		return err
	}
	run := func(limit int, speculative bool, args ...string) ([]byte, error) {
		if err := recheck(); err != nil {
			return nil, err
		}
		if err := permit.command(speculative); err != nil {
			return nil, err
		}
		out, err := hydrationGit(ctx, g.log, scratch, limit, args...)
		if proxy.exceeded.Load() {
			return nil, errGitTransferLimit
		}
		if proxy.limited.Load() || errors.Is(err, errGitRateLimit) {
			permit.rateLimited()
			return nil, errGitRateLimit
		}
		return out, err
	}
	ad, err := run(gitAdvertisementLimit, false, "ls-remote", "--", proxy.url)
	if err != nil {
		return err
	}
	tips := map[string]bool{}
	var head string
	for line := range bytes.Lines(ad) {
		if first, ref, ok := bytes.Cut(line, []byte{'\t'}); ok && hydrationOID(string(first)) {
			tips[string(first)] = true
			if string(ref) == "HEAD" {
				head = string(first)
			}
		}
	}
	sorted := make([]string, 0, len(tips))
	for oid := range tips {
		sorted = append(sorted, oid)
	}
	slices.Sort(sorted)
	tipSet := sha256.Sum256([]byte(strings.Join(sorted, "\n")))
	if len(wants) == 0 {
		if len(sorted) == 0 {
			return errGitMissing
		}
		if head == "" {
			head = sorted[0]
		}
		wants = []string{head}
	}
	var advertised, residual []string
	for _, oid := range wants {
		if !hydrationOID(oid) {
			continue
		}
		if tips[oid] {
			advertised = append(advertised, oid)
		} else {
			residual = append(residual, oid)
		}
	}
	fetch := func(oids []string, spec bool) error {
		args := []string{"fetch", "--progress", "--no-write-fetch-head", "--refmap=", "--no-tags", "--no-recurse-submodules", "--no-auto-maintenance", "--", proxy.url}
		if _, err := run(gitOutputLimit, spec, append(args, oids...)...); err != nil {
			return err
		}
		return install(filepath.Join(scratch, "objects"), oids)
	}
	var failures error
	for batch := range slices.Chunk(advertised, 128) {
		if err := fetch(batch, false); err != nil {
			failures = errors.Join(failures, err)
			if errors.Is(err, errGitBudget) || errors.Is(err, errGitRateLimit) || errors.Is(err, errGitTransferLimit) || ctx.Err() != nil {
				return failures
			}
		}
	}
	for _, oid := range residual {
		if g.missing(source, tipSet, oid) {
			continue
		}
		if err := fetch([]string{oid}, true); err != nil {
			if errors.Is(err, errGitBudget) || errors.Is(err, errGitRateLimit) || errors.Is(err, errGitTransferLimit) || ctx.Err() != nil {
				return errors.Join(failures, err)
			}
			if errors.Is(err, errGitMissing) {
				g.remember(source, tipSet, oid)
			}
			failures = errors.Join(failures, err)
		}
	}
	return failures
}

// Fetch stores packs in the standalone repository. Install only content-
// addressed pack/index files, never refs, alternates, configs or bitmaps.
func installPacks(ctx context.Context, from, to string) error {
	source := filepath.Join(from, "pack")
	dest := filepath.Join(to, "pack")
	entries, err := os.ReadDir(source)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dest, 0755); err != nil {
		return err
	}
	// A pack must be present before its index becomes visible to readers.
	for _, ext := range []string{".pack", ".idx"} {
		for _, entry := range entries {
			name := entry.Name()
			oid, ok := strings.CutPrefix(strings.TrimSuffix(name, ext), "pack-")
			if !ok || !strings.HasSuffix(name, ext) || !hydrationOID(oid) || !entry.Type().IsRegular() {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := installPackFile(ctx, filepath.Join(source, name), filepath.Join(dest, name)); err != nil {
				return err
			}
		}
	}
	// receive-pack can leave small pushes as loose objects. Transfer only
	// canonical content-addressed files from the private object database.
	buckets, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, bucket := range buckets {
		prefix := bucket.Name()
		if !bucket.IsDir() || len(prefix) != 2 || strings.Trim(prefix, "0123456789abcdef") != "" {
			continue
		}
		files, err := os.ReadDir(filepath.Join(from, prefix))
		if err != nil {
			return err
		}
		for _, file := range files {
			if !file.Type().IsRegular() || !hydrationOID(prefix+file.Name()) {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Join(to, prefix), 0755); err != nil {
				return err
			}
			if err := installPackFile(ctx, filepath.Join(from, prefix, file.Name()), filepath.Join(to, prefix, file.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

func installPackFile(ctx context.Context, source, dest string) error {
	if _, err := os.Stat(dest); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	from, err := os.Open(source)
	if err != nil {
		return err
	}
	defer from.Close()
	temp, err := os.CreateTemp(filepath.Dir(dest), ".hydrate-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	if err := temp.Chmod(0444); err != nil {
		return err
	}
	buf := make([]byte, 256<<10)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := from.Read(buf)
		if n > 0 {
			if _, err := temp.Write(buf[:n]); err != nil {
				return err
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Link(temp.Name(), dest); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}
