package grasp06

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/proactivesync"
	"github.com/sharegap/grasp-gitea/internal/store"
)

var errQuota = errors.New("submission quota exhausted")

// receive-pack enforces this in quarantine, before committing any refs. Match
// with Git's object type, not the incoming ref's spelling or peeled target.
const receiveHook = `#!/bin/sh
set -eu
n=0
while IFS=' ' read -r old new ref; do
  n=$((n+1))
  test "$n" -le $(cat .grasp-max-refs) || exit 1
  case "$ref" in refs/nostr/*) ;; *) echo 'only refs/nostr/<event-id> is allowed' >&2; exit 1 ;; esac
  id=${ref#refs/nostr/}
  case "$id" in *[!0123456789abcdef]*) exit 1 ;; esac
  test ${#id} = 64 || exit 1
  test "$(git cat-file -t "$new")" = commit || exit 1
done
`

func (s *Service) reserve(bytes int64) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 2*bytes + (256 << 10)
	if _, err := proactivesync.GitDiskUsage(s.root, s.maxDisk-s.reserved-n); err != nil {
		return nil, errQuota
	}
	s.reserved += n
	return func() { s.mu.Lock(); defer s.mu.Unlock(); s.reserved -= n }, nil
}

func (s *Service) receive(ctx context.Context, w http.ResponseWriter, r *http.Request, sc scope) {
	if r.Header.Get("Content-Encoding") != "" {
		http.Error(w, "unsupported Git receive encoding", 415)
		return
	}
	limit := s.maxPush
	if r.ContentLength >= 0 {
		limit = r.ContentLength
	}
	if limit > s.maxPush {
		http.Error(w, "submission push too large", 413)
		return
	}
	// Opportunistically reclaim expired reservations before deciding capacity.
	s.mu.Lock()
	_, err := s.cleanup(ctx, false)
	s.mu.Unlock()
	if err != nil {
		http.Error(w, "submission cleanup unavailable", 503)
		return
	}
	release, err := s.reserve(limit)
	if err != nil {
		http.Error(w, "submission disk quota exhausted", 507)
		return
	}
	defer func() { release() }()
	body, clear := proactivesync.GitBodyReader(ctx, w, r.Body)
	defer clear()
	spool, err := s.spool(ctx, body, limit)
	if err != nil {
		if errors.Is(err, errQuota) {
			http.Error(w, "submission push too large", 413)
		} else {
			http.Error(w, "submission receive interrupted", 400)
		}
		return
	}
	defer discard(spool)
	scratch, err := os.MkdirTemp(s.incoming(), "receive-")
	if err != nil {
		http.Error(w, "submission quarantine unavailable", 503)
		return
	}
	defer os.RemoveAll(scratch)
	if err = s.init(ctx, scratch); err == nil {
		err = os.Mkdir(filepath.Join(scratch, "hooks"), 0700)
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(scratch, "hooks", "pre-receive"), []byte(receiveHook), 0700)
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(scratch, ".grasp-max-refs"), []byte(strconv.Itoa(s.maxRefs)), 0600)
	}
	if err != nil {
		http.Error(w, "submission quarantine unavailable", 503)
		return
	}
	out, err := proactivesync.RunLocalGit(ctx, s.logger, scratch, spool, nil, gitOutput,
		"-c", "receive.fsckObjects=true", "-c", "receive.denyDeletes=true", "-c", "receive.unpackLimit=1",
		"-c", "receive.maxInputSize="+strconv.FormatInt(s.maxPush, 10), "receive-pack", "--stateless-rpc", ".")
	if err != nil {
		http.Error(w, "submission Git receive refused", 400)
		return
	}
	refs, err := s.refs(ctx, scratch)
	if err == nil && len(refs) > 0 {
		discard(spool)
		release()
		release = func() {}
		err = s.record(ctx, sc, scratch, refs)
	}
	if errors.Is(err, ErrBinding) {
		// This is a semantic ref refusal, not a broken HTTP transport.
		// Discard the quarantine's success report and never publish its refs.
		w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
		writeRefusal(w, out, refs)
		return
	}
	if err != nil {
		status := 503
		if errors.Is(err, errQuota) {
			status = 507
		}
		http.Error(w, "submission could not be staged", status)
		return
	}
	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	_, _ = w.Write(out)
}

// receive-pack negotiated capabilities in quarantine. Preserve its sideband
// framing, if any, while replacing the unpublished success report.
func writeRefusal(w io.Writer, original []byte, refs map[string]string) {
	sideband := len(original) >= 5 && original[4] >= 1 && original[4] <= 3
	line := func(payload string) {
		packet := fmt.Sprintf("%04x%s", len(payload)+4, payload)
		if sideband {
			_, _ = fmt.Fprintf(w, "%04x\x01%s", len(packet)+5, packet)
		} else {
			_, _ = io.WriteString(w, packet)
		}
	}
	line("unpack ok\n")
	for _, id := range slices.Sorted(maps.Keys(refs)) {
		line("ng " + refPrefix + id + " submission does not match signed author, clone or commit\n")
	}
	if sideband {
		_, _ = io.WriteString(w, "0009\x010000")
	}
	_, _ = io.WriteString(w, "0000")
}

func (s *Service) record(ctx context.Context, sc scope, scratch string, refs map[string]string) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err = s.cleanup(ctx, false); err != nil {
		return err
	}
	existing, err := s.ledger.Submissions(ctx, sc.owner, sc.identifier)
	if err != nil {
		return err
	}
	now := s.now()
	var add []store.Submission
	for id, tip := range refs {
		prior, err := s.ledger.Submission(ctx, id)
		if err == nil {
			if prior.Phase == "expired" || prior.Submitter != sc.owner || prior.Identifier != sc.identifier || prior.Commit != tip {
				return ErrBinding
			}
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		a, err := s.ledger.Admission(ctx, id)
		if err == nil {
			var ev nostr.Event
			if json.Unmarshal(a.Raw, &ev) != nil {
				return errors.New("invalid signed submission journal entry")
			}
			c, claimed, e := s.Match(ev)
			if e != nil || !claimed || a.Phase != "held" || ev.PubKey.Hex() != sc.owner || c.RepoID != sc.identifier || commitOf(ev) != tip || !time.UnixMilli(a.Received).Add(StagingLifetime).After(now) {
				return ErrBinding
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		add = append(add, store.Submission{ID: id, Submitter: sc.owner, Identifier: sc.identifier, Commit: tip, Expires: now.Add(StagingLifetime)})
	}
	if len(existing)+len(add) > s.maxRefs {
		return errQuota
	}
	var created []string
	defer func() {
		if err != nil {
			for _, path := range created {
				_ = os.RemoveAll(path)
			}
		}
	}()
	for _, row := range add {
		total, e := proactivesync.GitDiskUsage(s.root, s.maxDisk-s.reserved)
		if e != nil {
			return errQuota
		}
		if _, e = proactivesync.GitDiskUsage(scratch, s.maxDisk-s.reserved-total); e != nil {
			return errQuota
		}
		path := s.stage(row.ID)
		if e = os.RemoveAll(path); e != nil {
			return e
		} // an unjournaled interrupted receive
		if e = os.Mkdir(path, 0700); e != nil {
			return e
		}
		created = append(created, path)
		ref := refPrefix + row.ID
		if e = s.init(ctx, path); e != nil {
			return e
		}
		if e = s.transfer(ctx, scratch, path, ref, row.Commit); e != nil {
			return e
		}
		if e = s.setRef(ctx, path, ref, row.Commit); e != nil {
			return e
		}
	}
	if _, e := proactivesync.GitDiskUsage(s.root, s.maxDisk-s.reserved); e != nil {
		return errQuota
	}
	if len(add) > 0 {
		if err = s.ledger.StageSubmissions(ctx, add, now); err != nil {
			return err
		}
		s.Wake()
	}
	return nil
}
