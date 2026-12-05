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
	"strings"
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
	release, err := s.reserve(roundBlocks(limit+1, s.blockSize)+s.blockSize, 1)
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
	cmd, pack, objects, err := inspectReceive(spool, s.maxRefs)
	if err != nil {
		status := 400
		if errors.Is(err, errQuota) {
			status = 413
		}
		http.Error(w, "submission command or pack limit exceeded", status)
		return
	}
	if len(cmd.refs) == 0 {
		return
	}
	for ref, tip := range cmd.refs {
		id, ok := strings.CutPrefix(ref, refPrefix)
		if !ok || !fullHex(id, 64) || strings.Trim(tip, "0") == "" {
			writeReceiveReport(w, cmd, "only commit pushes to refs/nostr/<event-id> are allowed")
			return
		}
	}
	maxFile, releaseGit, err := s.acquireReceive(pack, objects, len(cmd.refs))
	if err != nil {
		http.Error(w, "submission disk quota exhausted", 507)
		return
	}
	defer func() { releaseGit() }()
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
	args := append(append([]string(nil), packedOnly...), "-c", "receive.fsckObjects=true", "-c", "receive.denyDeletes=true", "-c", "receive.unpackLimit=1", "-c", "receive.maxInputSize="+strconv.FormatInt(max(pack, 1), 10), "receive-pack", "--stateless-rpc", ".")
	_, err = proactivesync.RunLimitedLocalGit(ctx, s.logger, scratch, spool, gitOutput, maxFile, args...)
	if err != nil {
		http.Error(w, "submission Git receive refused", 400)
		return
	}
	refs, err := s.refs(ctx, scratch)
	if err == nil {
		for ref, tip := range cmd.refs {
			if refs[strings.TrimPrefix(ref, refPrefix)] != tip {
				writeReceiveReport(w, cmd, "submission Git receive refused")
				return
			}
		}
		discard(spool)
		release()
		release = func() {}
		releaseGit()
		releaseGit = func() {}
		err = s.record(ctx, sc, scratch, refs)
	}
	if errors.Is(err, ErrBinding) {
		// This is a semantic ref refusal, not a broken HTTP transport.
		// Discard the quarantine's success report and never publish its refs.
		writeReceiveReport(w, cmd, "submission does not match signed author, clone or commit")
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
	// Complete a signed submission that was waiting on this receive. The
	// scratch lock is released: admission can call Prepare to pin the staged
	// candidate. Git-first receipt and interrupted promotion stay durable.
	if s.promoteReceived != nil {
		for id, tip := range refs {
			if err := s.promoteCandidate(ctx, id, sc.owner, sc.identifier, tip, s.promoteReceived); err != nil && ctx.Err() == nil {
				s.logger.Warn("GRASP-06 receipt promotion deferred", "event_id", id, "error", err)
			}
		}
	}
	writeReceiveReport(w, cmd, "")
}

// Only bridge-generated statuses go on the wire. Git's diagnostics may
// contain local paths; neither stdout sidebands nor stderr are forwarded.
func writeReceiveReport(w http.ResponseWriter, cmd receiveCommands, reason string) {
	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	sideband := cmd.sideband
	line := func(payload string) {
		packet := fmt.Sprintf("%04x%s", len(payload)+4, payload)
		if sideband {
			_, _ = fmt.Fprintf(w, "%04x\x01%s", len(packet)+5, packet)
		} else {
			_, _ = io.WriteString(w, packet)
		}
	}
	line("unpack ok\n")
	for _, ref := range slices.Sorted(maps.Keys(cmd.refs)) {
		if reason == "" {
			line("ok " + ref + "\n")
		} else {
			line("ng " + ref + " " + reason + "\n")
		}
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
	if _, err := s.repo(sc, false); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrBinding
	}
	existing, err := s.ledger.Submissions(ctx, sc.owner, sc.identifier)
	if err != nil {
		return err
	}
	candidates, err := s.ledger.SubmissionCandidates(ctx, sc.owner, sc.identifier)
	if err != nil {
		return err
	}
	used := len(candidates)
	for _, r := range existing {
		if r.Phase == "active" || r.Phase == "promoting" {
			used++
		}
	}
	now := s.now()
	var add []store.SubmissionCandidate
	for id, tip := range refs {
		if s.stageSuppressed != nil {
			denied, err := s.stageSuppressed(ctx, sc.owner, id)
			if err != nil {
				return err
			}
			if denied {
				return ErrBinding
			}
		}
		prior, err := s.ledger.Submission(ctx, id)
		if err == nil {
			if prior.Phase == "expired" || prior.Submitter != sc.owner || prior.Identifier != sc.identifier || prior.Commit != tip {
				return ErrBinding
			}
			if prior.Phase != "staged" {
				continue
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		c := candidate(sc, id, tip)
		if _, err := s.ledger.SubmissionCandidate(ctx, c); err == nil {
			continue
		} else if !errors.Is(err, sql.ErrNoRows) {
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
		c.Expires = now.Add(StagingLifetime)
		add = append(add, c)
	}
	if used+len(add) > s.maxRefs {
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
		limit, e := s.transferLimitLocked(false)
		if e != nil {
			return e
		}
		path := s.stage(row.Key)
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
		if e = s.transferWithLimit(ctx, scratch, path, ref, row.Commit, limit); e != nil {
			return e
		}
		if e = s.setRef(ctx, path, ref, row.Commit); e != nil {
			return e
		}
	}
	if _, _, e := s.roomLocked(false); e != nil {
		return errQuota
	}
	if len(add) > 0 {
		if err = s.ledger.StageCandidates(ctx, add); err != nil {
			return err
		}
		s.Wake()
	}
	return nil
}
