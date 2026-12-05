package proactivesync

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
)

const pendingPushLimit = 128 << 20
const pendingReceiveHook = `#!/bin/sh
set -eu
while IFS=' ' read -r old new ref; do
    if ! grep -F -x -q -- "$new $ref" .grasp-allowed-refs; then
        echo "ref update does not match the held signed repository state" >&2
        exit 1
    fi
done
`

// denyPendingReceive reports a rejected update without handing an unsigned
// pack to Git. Only the bounded command preamble is read.
func denyPendingReceive(w http.ResponseWriter, body io.Reader, reason string) {
	var refs []string
	var report, sideband bool
	for {
		var prefix [4]byte
		if _, err := io.ReadFull(body, prefix[:]); err != nil {
			break
		}
		n, err := strconv.ParseUint(string(prefix[:]), 16, 16)
		if err != nil || (n != 0 && (n < 4 || n > 4096)) {
			break
		}
		if n == 0 && len(refs) != 0 {
			w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
			if !report {
				_, _ = fmt.Fprintf(w, "%04xERR %s", 8+len(reason), reason)
				return
			}
			var status bytes.Buffer
			fmt.Fprintf(&status, "%04xunpack %s\n", 12+len(reason), reason)
			for _, ref := range refs {
				fmt.Fprintf(&status, "%04xng %s %s\n", 9+len(ref)+len(reason), ref, reason)
			}
			status.WriteString("0000")
			if sideband {
				_, _ = fmt.Fprintf(w, "%04x\x01%s0000", status.Len()+5, status.Bytes())
			} else {
				_, _ = w.Write(status.Bytes())
			}
			return
		}
		if n == 0 || len(refs) == 128 {
			break
		}
		pkt := make([]byte, n-4)
		if _, err := io.ReadFull(body, pkt); err != nil {
			break
		}
		command, caps, hasCaps := strings.Cut(string(pkt), "\x00")
		if hasCaps && len(refs) != 0 {
			break
		}
		for _, capability := range strings.Fields(caps) {
			report = report || capability == "report-status" || capability == "report-status-v2"
			sideband = sideband || capability == "side-band-64k"
		}
		fields := strings.Fields(command)
		if len(fields) != 3 || len(fields[0]) != 40 || len(fields[1]) != 40 || len(fields[2]) > 255 || !strings.HasPrefix(fields[2], "refs/") || strings.ContainsFunc(fields[2], func(r rune) bool { return r < 32 || r == 127 }) {
			break
		}
		if _, err := hex.DecodeString(fields[0] + fields[1]); err != nil {
			break
		}
		refs = append(refs, fields[2])
	}
	http.Error(w, "invalid Git receive commands", http.StatusBadRequest)
}

func (h *Hydrator) stageContent(ctx context.Context, stage string) string {
	out, err := hydrationGit(ctx, h.sync.logger, stage, gitOutputLimit, "rev-parse", "--verify", repoadmission.HydrationContentRef)
	if err != nil {
		return ""
	}
	oid := strings.TrimSpace(string(out))
	if !hydrationOID(oid) {
		return ""
	}
	return oid
}

// ServePendingGit gives current holds an empty read view and a separately
// authorized first push. Neither advertisement opens the staging repository.
func (h *Hydrator) ServePendingGit(w http.ResponseWriter, r *http.Request, npub, repo, subpath string) bool {
	subpath = strings.TrimPrefix(subpath, "/")
	if !strings.HasPrefix(npub, "npub1") {
		return false
	}
	get := r.Method == http.MethodGet && subpath == "info/refs" && r.URL.RawQuery == "service=git-receive-pack"
	post := r.Method == http.MethodPost && subpath == "git-receive-pack" && r.URL.RawQuery == ""
	read := r.Method == http.MethodGet && subpath == "info/refs" && r.URL.RawQuery == "service=git-upload-pack"
	readRPC := r.Method == http.MethodPost && subpath == "git-upload-pack" && r.URL.RawQuery == ""
	if !get && !post && !read && !readRPC {
		return false
	}
	kind, decoded, err := nip19.Decode(npub)
	if err != nil || kind != "npub" {
		return false
	}
	var owner string
	switch v := decoded.(type) {
	case nostr.PubKey:
		owner = v.Hex()
	case string:
		if pk, e := nostr.PubKeyFromHex(v); e == nil {
			owner = pk.Hex()
		}
	}
	if owner == "" {
		return false
	}
	coordinate := nostrauthz.RepositoryCoordinate{OwnerPubkey: owner, RepoID: repo}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if read || readRPC {
		return h.servePendingUpload(ctx, w, r, coordinate, readRPC)
	}
	ann, state, offer, err := h.admission.PendingGitOffer(ctx, coordinate)
	if err != nil {
		http.Error(w, "pending Git admission unavailable", http.StatusServiceUnavailable)
		return true
	}
	if !offer {
		deny, err := h.admission.PendingGitReceiveDenial(ctx, coordinate)
		if err != nil {
			http.Error(w, "pending Git admission unavailable", http.StatusServiceUnavailable)
			return true
		}
		if !deny {
			return false
		}
	}
	releaseSource, ok := h.stagingQuota.receivers.Claim(r.RemoteAddr)
	if !ok {
		http.Error(w, "pending Git source busy", http.StatusTooManyRequests)
		return true
	}
	defer releaseSource()
	acquireExecution := func() bool {
		select {
		case h.receiveSlots <- struct{}{}:
			return true
		default:
			http.Error(w, "pending Git receive capacity exhausted", http.StatusServiceUnavailable)
			return false
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	if get {
		if !acquireExecution() {
			return true
		}
		defer func() { <-h.receiveSlots }()
		empty, err := os.MkdirTemp("", "grasp-pending-advertise-")
		if err != nil {
			http.Error(w, "Git receive unavailable", 503)
			return true
		}
		defer os.RemoveAll(empty)
		if _, err = hydrationGit(ctx, h.sync.logger, empty, gitOutputLimit, "init", "--bare", "--template=", "."); err != nil {
			http.Error(w, "Git receive unavailable", 503)
			return true
		}
		out, err := hydrationGit(ctx, h.sync.logger, empty, gitOutputLimit, "receive-pack", "--stateless-rpc", "--advertise-refs", ".")
		if err != nil {
			http.Error(w, "Git receive unavailable", 503)
			return true
		}
		const service = "# service=git-receive-pack\n"
		w.Header().Set("Content-Type", "application/x-git-receive-pack-advertisement")
		_, _ = fmt.Fprintf(w, "%04x%s0000", len(service)+4, service)
		_, _ = w.Write(out)
		return true
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/x-git-receive-pack-request" || r.Header.Get("Content-Encoding") != "" {
		http.Error(w, "unsupported Git receive encoding", http.StatusUnsupportedMediaType)
		return true
	}
	if r.ContentLength > pendingPushLimit {
		http.Error(w, "pending Git push too large", http.StatusRequestEntityTooLarge)
		return true
	}
	limit := int64(pendingPushLimit)
	if r.ContentLength >= 0 {
		limit = r.ContentLength
	}
	reader, clearDeadline := GitBodyReader(ctx, w, r.Body)
	defer clearDeadline()
	if !offer {
		denyPendingReceive(w, io.LimitReader(reader, limit), "no eligible signed repository state")
		return true
	}
	releaseQuota, err := h.reserveStage(ctx, coordinate.String(), 2*limit+(1<<20))
	if err != nil {
		http.Error(w, "pending Git staging quota exhausted", http.StatusServiceUnavailable)
		return true
	}
	defer releaseQuota()
	body, err := os.CreateTemp("", "grasp-pending-receive-")
	if err != nil {
		http.Error(w, "Git receive unavailable", 503)
		return true
	}
	defer os.Remove(body.Name())
	defer body.Close()
	n, err := io.Copy(body, io.LimitReader(reader, limit+1))
	if err != nil {
		http.Error(w, "Git receive interrupted", 400)
		return true
	}
	if n > limit {
		http.Error(w, "pending Git push too large", http.StatusRequestEntityTooLarge)
		return true
	}
	if _, err := body.Seek(0, io.SeekStart); err != nil {
		http.Error(w, "Git receive unavailable", 503)
		return true
	}
	if !acquireExecution() {
		return true
	}
	defer func() { <-h.receiveSlots }()
	// No client body read or response write takes place while the local
	// staging fence is held. The active repository placement lock is unused.
	pushed := make(map[string]string)
	incomplete := false
	stage := h.admission.HydrationStage(ann.ID)
	lock := &h.stageLocks[ann.ID[0]]
	out, arrived, err := func() ([]byte, bool, error) {
		lock.Lock()
		defer lock.Unlock()
		current, latest, eligible, err := h.admission.PendingGitOffer(ctx, coordinate)
		if err != nil {
			return nil, false, err
		}
		if !eligible || current.ID != ann.ID || latest.ID != state.ID || h.stageContent(ctx, stage) != "" {
			return nil, false, fmt.Errorf("pending Git proof changed")
		}
		refs, _, err := nostrstate.ParseParitySignedRefs(latest)
		if err != nil {
			return nil, false, err
		}
		scratch, err := os.MkdirTemp("", "grasp-pending-quarantine-")
		if err != nil {
			return nil, false, err
		}
		defer os.RemoveAll(scratch)
		if _, err = hydrationGit(ctx, h.sync.logger, scratch, gitOutputLimit, "init", "--bare", "--template=", "."); err != nil {
			return nil, false, err
		}
		var approved strings.Builder
		for ref, oid := range refs {
			fmt.Fprintf(&approved, "%s %s\n", oid, ref)
		}
		if err := os.WriteFile(filepath.Join(scratch, ".grasp-allowed-refs"), []byte(approved.String()), 0600); err != nil {
			return nil, false, err
		}
		if err := os.MkdirAll(filepath.Join(scratch, "hooks"), 0700); err != nil {
			return nil, false, err
		}
		if err := os.WriteFile(filepath.Join(scratch, "hooks", "pre-receive"), []byte(pendingReceiveHook), 0700); err != nil {
			return nil, false, err
		}
		res, err := runHydrationGit(ctx, h.sync.logger, scratch, body, gitOutputLimit, "-c", "receive.fsckObjects=true", "-c", "receive.denyDeletes=true", "-c", "receive.unpackLimit=1", "-c", "receive.maxInputSize="+strconv.Itoa(pendingPushLimit), "receive-pack", "--stateless-rpc", ".")
		if err != nil {
			return res, false, err
		}
		for ref, oid := range refs {
			out, err := hydrationGit(ctx, h.sync.logger, scratch, gitOutputLimit, "rev-parse", "--verify", ref)
			if err == nil && strings.TrimSpace(string(out)) == oid {
				pushed[ref] = oid
			}
		}
		if len(pushed) != 0 {
			for _, oid := range refs {
				if len(h.missing(ctx, scratch, []string{oid})) != 0 {
					incomplete = true
					return nil, false, nil
				}
			}
			for _, oid := range pushed {
				current, latest, eligible, err := h.admission.PendingGitOffer(ctx, coordinate)
				if err != nil || !eligible || current.ID != ann.ID || latest.ID != state.ID {
					return res, false, fmt.Errorf("pending Git proof changed during receipt")
				}
				committed := false
				defer func() {
					if !committed {
						if err := removeAnnouncementStage(stage); err != nil {
							h.sync.logger.Warn("could not discard incomplete pending receive", "coordinate", coordinate.String(), "error", err)
						}
					}
				}()
				if err := h.prepareAnnouncementStage(ctx, stage); err != nil {
					return res, false, err
				}
				if err := h.installStage(ctx, coordinate.String(), filepath.Join(scratch, "objects"), filepath.Join(stage, "objects")); err != nil {
					return res, false, err
				}
				if _, err := hydrationGit(ctx, h.sync.logger, stage, gitOutputLimit, "update-ref", repoadmission.HydrationContentRef, oid); err != nil {
					return res, false, err
				}
				committed = true
				return res, true, nil
			}
		}
		return res, false, nil
	}()
	if arrived {
		// Complete local admission before acknowledging the push. The durable
		// queue still covers recovery, missing objects, and other held events.
		err = h.finishAnnouncementStage(ctx, ann.ID)
		if err == nil {
			err = h.releaseReceived(ctx, coordinate, state)
		}
		if err == nil {
			verified := false
			err = h.admission.WithCurrentState(ctx, repoadmission.FeedItem{Event: state, Coordinate: coordinate, Visible: true}, func(path string) error {
				for ref, oid := range pushed {
					out, err := hydrationGit(ctx, h.sync.logger, path, gitOutputLimit, "rev-parse", "--verify", ref)
					if err != nil || strings.TrimSpace(string(out)) != oid {
						return fmt.Errorf("pushed ref not installed at current placement")
					}
				}
				verified = true
				return nil
			})
			incomplete = err != nil || !verified
			if err != nil {
				h.sync.logger.Warn("pending receive did not verify served refs", "coordinate", coordinate.String(), "error", err)
				err = nil // report the unverified refs as rejected, not as a transport error
			}
		}
		generation, _, lookupErr := h.ledger.RepositoryVisibility(ctx, coordinate.String())
		if lookupErr == nil {
			lookupErr = h.ledger.QueueHydration(ctx, coordinate.String(), generation, h.now())
		}
		if lookupErr != nil {
			h.sync.logger.Warn("stage received objects; unable to wake hydration", "coordinate", coordinate.String(), "error", lookupErr)
		}
		h.Wake()
	}
	if err != nil {
		h.sync.logger.Warn("pending Git receive not completed", "coordinate", coordinate.String(), "error", err)
		http.Error(w, "pending Git receive unavailable", http.StatusConflict)
		return true
	}
	if incomplete {
		if _, err := body.Seek(0, io.SeekStart); err != nil {
			http.Error(w, "cannot report pending Git receive", http.StatusServiceUnavailable)
			return true
		}
		denyPendingReceive(w, body, "signed repository state is not installed")
		return true
	}
	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	_, _ = w.Write(out)
	return true
}
