package proactivesync

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
)

func (h *Hydrator) PendingLanding(ctx context.Context, npub, id string) (bool, error) {
	kind, key, err := nip19.Decode(npub)
	owner, ok := key.(nostr.PubKey)
	if err != nil || kind != "npub" || !ok || npub != nip19.EncodeNpub(owner) {
		return false, nil
	}
	return h.admission.PendingGitRead(ctx, nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Hex(), RepoID: id})
}

func (h *Hydrator) servePendingUpload(ctx context.Context, w http.ResponseWriter, r *http.Request, c nostrauthz.RepositoryCoordinate, rpc bool) bool {
	release, ok := h.pendingReadSources.Claim(r.RemoteAddr)
	if !ok {
		http.Error(w, "pending Git read source busy", http.StatusTooManyRequests)
		return true
	}
	defer release()
	allowed, err := h.admission.PendingGitRead(ctx, c)
	if err != nil {
		http.Error(w, "pending Git admission unavailable", 503)
		return true
	}
	if !allowed {
		return false
	}
	var input io.Reader
	if rpc {
		media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if media != "application/x-git-upload-pack-request" || r.Header.Get("Content-Encoding") != "" {
			http.Error(w, "unsupported Git upload request", 415)
			return true
		}
		reader, clear := GitBodyReader(ctx, w, r.Body)
		defer clear()
		data, err := io.ReadAll(io.LimitReader(reader, gitOutputLimit+1))
		if err != nil || len(data) > gitOutputLimit {
			http.Error(w, "invalid Git upload request", 400)
			return true
		}
		input = bytes.NewReader(data)
	}
	select {
	case h.pendingReadSlots <- struct{}{}:
		defer func() { <-h.pendingReadSlots }()
	default:
		http.Error(w, "pending Git capacity exhausted", 503)
		return true
	}
	empty, err := os.MkdirTemp("", "grasp-pending-upload-")
	if err == nil {
		defer os.RemoveAll(empty)
		_, err = hydrationGit(ctx, h.sync.logger, empty, gitOutputLimit, "init", "--bare", "--template=", "--initial-branch=main", ".")
	}
	if err != nil {
		http.Error(w, "pending Git upload unavailable", 503)
		return true
	}
	args := []string{"-c", "uploadpack.allowReachableSHA1InWant=true", "-c", "uploadpack.allowTipSHA1InWant=true", "-c", "uploadpack.allowFilter=true", "upload-pack", "--stateless-rpc"}
	if !rpc {
		args = append(args, "--advertise-refs")
	}
	v2 := r.Header.Get("Git-Protocol") == "version=2"
	out, err := runGitProcess(ctx, h.sync.logger, empty, input, nil, gitOutputLimit, "", r.Header.Get("Git-Protocol"), 0, append(args, ".")...)
	if err != nil && (!rpc || len(out) == 0) {
		http.Error(w, "pending Git upload refused", 400)
		return true
	}
	w.Header().Set("Cache-Control", "no-store")
	if rpc {
		w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
	} else {
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		const marker = "# service=git-upload-pack\n"
		if !v2 {
			_, _ = fmt.Fprintf(w, "%04x%s0000", len(marker)+4, marker)
		}
	}
	_, _ = w.Write(out)
	return true
}
