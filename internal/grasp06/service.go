package grasp06

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/proactivesync"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

const StagingLifetime = 30 * time.Minute
const gitDeadline = 2 * time.Minute
const gitOutput = 1 << 20
const gitRefOutput = 16 << 20
const refPrefix = "refs/nostr/"

type Service struct {
	root             string
	origin           *url.URL
	maxPush, maxDisk int64
	maxRefs          int
	ledger           *store.SQLiteStore
	logger           *slog.Logger
	now              func() time.Time
	visible          func(context.Context, nostr.Event) (string, bool, error)
	slots            proactivesync.ReceiveSourceSlots
	// Serialize scratch state and quota reservations. Never invoke admission
	// or hosted placement while holding mu; both can call back into Prepare.
	mu       sync.Mutex
	reserved int64
	wake     chan struct{}
}

func New(root, publicURL string, maxPush, maxDisk int64, maxRefs int, ledger *store.SQLiteStore, logger *slog.Logger) (*Service, error) {
	origin, err := url.Parse(publicURL)
	if err != nil || (origin.Scheme != "https" && origin.Scheme != "http") || origin.Hostname() == "" || origin.User != nil || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" {
		return nil, errors.New("GRASP-06 needs a canonical GRASP_PUBLIC_URL")
	}
	if !filepath.IsAbs(root) || maxPush < 1 || maxRefs < 1 || maxDisk < 1 {
		return nil, errors.New("invalid submission storage configuration")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if err = os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	// Config rejects overlap (including resolved filesystem paths). The root
	// itself, unlike an OS mount alias in its parents, must not be a symlink.
	if err = realDir(root, false); err != nil {
		return nil, err
	}
	info, err := os.Stat(canonical)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0022 != 0 {
		return nil, errors.New("submission root is writable by others")
	}
	s := &Service{root: canonical, origin: origin, maxPush: maxPush, maxDisk: maxDisk, maxRefs: maxRefs, ledger: ledger, logger: logger, now: time.Now, wake: make(chan struct{}, 1)}
	for _, dir := range []string{s.staging(), s.incoming()} {
		if err = realDir(dir, true); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Service) staging() string        { return filepath.Join(s.root, ".staging") }
func (s *Service) incoming() string       { return filepath.Join(s.root, ".incoming") }
func (s *Service) stage(id string) string { return filepath.Join(s.staging(), id+".git") }
func (s *Service) repo(sc scope, create bool) (string, error) {
	if !fullHex(sc.owner, 64) || !validIdentifier(sc.identifier) {
		return "", errors.New("invalid submission directory")
	}
	owner := filepath.Join(s.root, sc.owner)
	if err := realDir(owner, create); err != nil {
		return "", err
	}
	path := filepath.Join(owner, sc.identifier+".git")
	if err := realDir(path, create); err != nil {
		return "", err
	}
	return path, nil
}

func (s *Service) git(ctx context.Context, path string, args ...string) ([]byte, error) {
	return proactivesync.RunLocalGit(ctx, s.logger, path, nil, nil, gitOutput, args...)
}
func (s *Service) init(ctx context.Context, path string) error {
	_, err := s.git(ctx, path, "init", "--bare", "--template=", "--object-format=sha1", ".")
	return err
}
func (s *Service) transfer(ctx context.Context, from, to, ref, oid string) error {
	if err := realDir(from, false); err != nil {
		return err
	}
	tip, err := s.git(ctx, from, "rev-parse", "--verify", ref)
	if err != nil || strings.TrimSpace(string(tip)) != oid {
		return errors.New("submission ref does not match the journal")
	}
	_, err = s.git(ctx, to, "fetch", "--no-tags", "--no-write-fetch-head", "--", from, ref)
	if err != nil {
		return err
	}
	typ, err := s.git(ctx, to, "cat-file", "-t", oid)
	if err != nil || strings.TrimSpace(string(typ)) != "commit" {
		return errors.New("submission object is not a commit")
	}
	return nil
}
func (s *Service) setRef(ctx context.Context, path, ref, oid string) error {
	out, err := s.git(ctx, path, "for-each-ref", "--format=%(objectname) %(symref)", ref)
	if err != nil {
		return err
	}
	if string(out) == oid+" \n" {
		return nil
	}
	if len(out) != 0 {
		return errors.New("submission ref already has a different tip or is symbolic")
	}
	_, err = s.git(ctx, path, "update-ref", "--no-deref", ref, oid, strings.Repeat("0", 40))
	return err
}

func (s *Service) Policy() *repoadmission.ContributorPolicy {
	return &repoadmission.ContributorPolicy{Match: s.Match, Ready: s.Ready, Prepare: s.Prepare, Notify: s.Wake}
}

// BindAdmission installs the shared relay visibility predicate before serving.
func (s *Service) BindAdmission(admission *repoadmission.Service) { s.visible = admission.Visible }

func (s *Service) submissionVisible(ctx context.Context, row store.Submission) (bool, error) {
	if s.visible == nil {
		return false, errors.New("submission admission visibility unavailable")
	}
	a, err := s.ledger.Admission(ctx, row.ID)
	if err != nil || a.Phase != "active" {
		return false, err
	}
	var ev nostr.Event
	if err := json.Unmarshal(a.Raw, &ev); err != nil {
		return false, err
	}
	if ev.ID.Hex() != row.ID || ev.PubKey.Hex() != row.Submitter || commitOf(ev) != row.Commit {
		return false, ErrBinding
	}
	coord, visible, err := s.visible(ctx, ev)
	return visible && coord == row.Target, err
}

func (s *Service) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Ready only consults durable, immutable stage metadata. Prepare validates
// Git and pins the stage against cleanup until the admission intent commits.
func (s *Service) Ready(ctx context.Context, ev nostr.Event, c nostrauthz.RepositoryCoordinate) (bool, error) {
	row, err := s.ledger.Submission(ctx, ev.ID.Hex())
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if row.Phase == "expired" || (row.Phase == "staged" && !row.Expires.After(s.now())) {
		return false, nil
	}
	if row.Submitter != ev.PubKey.Hex() || row.Identifier != c.RepoID || row.Commit != commitOf(ev) {
		return false, ErrBinding
	}
	return true, nil
}

var ErrBinding = errors.New("submission event does not match the staged author, clone or commit")

func (s *Service) Prepare(ctx context.Context, ev nostr.Event, c nostrauthz.RepositoryCoordinate) (func(), error) {
	s.mu.Lock()
	unlock := s.mu.Unlock
	ready, err := s.Ready(ctx, ev, c)
	if err != nil || !ready {
		unlock()
		if err == nil {
			err = errors.New("submission stage expired")
		}
		return nil, err
	}
	stage := s.stage(ev.ID.Hex())
	// Reserve pessimistically for a second packed copy. Do not consume bytes
	// already promised to concurrently reading request bodies.
	all, err := proactivesync.GitDiskUsage(s.root, s.maxDisk-s.reserved)
	if err == nil {
		_, err = proactivesync.GitDiskUsage(stage, s.maxDisk-s.reserved-all)
	}
	if err != nil {
		unlock()
		return nil, err
	}
	path, err := s.repo(scope{ev.PubKey.Hex(), c.RepoID}, true)
	if err == nil {
		err = s.init(ctx, path)
	}
	ref, oid := refPrefix+ev.ID.Hex(), commitOf(ev)
	if err == nil {
		err = s.transfer(ctx, stage, path, ref, oid)
	}
	if err == nil {
		err = s.setRef(ctx, path, ref, oid)
	}
	if err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

// Run retries local promotion and cleans abandoned data; it never queries a
// remote relay. Receipt signals wake it without waiting on the sweep timer.
func (s *Service) Run(ctx context.Context, promote func(context.Context, nostr.Event, time.Time) error) {
	timer := time.NewTicker(30 * time.Second)
	defer timer.Stop()
	for {
		if err := s.sweep(ctx, promote); err != nil && ctx.Err() == nil {
			s.logger.Warn("GRASP-06 reconciliation failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-timer.C:
		}
	}
}

func (s *Service) sweep(ctx context.Context, promote func(context.Context, nostr.Event, time.Time) error) error {
	s.mu.Lock()
	rows, err := s.cleanup(ctx, false)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	var failures error
	for _, r := range rows {
		if r.Phase != "staged" {
			continue
		}
		a, e := s.ledger.Admission(ctx, r.ID)
		if errors.Is(e, sql.ErrNoRows) {
			continue
		}
		if e != nil {
			failures = errors.Join(failures, e)
			continue
		}
		if a.Phase != "held" {
			continue
		}
		var ev nostr.Event
		if e = json.Unmarshal(a.Raw, &ev); e == nil {
			e = promote(ctx, ev, time.UnixMilli(a.Received))
		}
		failures = errors.Join(failures, e)
	}
	return failures
}

func (s *Service) spool(ctx context.Context, r io.Reader, limit int64) (*os.File, error) {
	f, err := os.CreateTemp(s.incoming(), "body-")
	if err != nil {
		return nil, err
	}
	n, err := io.Copy(f, io.LimitReader(r, limit+1))
	if err == nil && n > limit {
		err = errQuota
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		discard(f)
		return nil, err
	}
	return f, nil
}
func discard(f *os.File) { _ = f.Close(); _ = os.Remove(f.Name()) }
