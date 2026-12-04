package grasp06

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/sharegap/grasp-gitea/internal/proactivesync"
)

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/prs/"), "/")
	if !strings.HasPrefix(r.URL.EscapedPath(), "/prs/") || len(parts) < 3 {
		http.NotFound(w, r)
		return
	}
	sc, ok := parseScope(parts[0], parts[1])
	if !ok {
		http.NotFound(w, r)
		return
	}
	endpoint := strings.Join(parts[2:], "/")
	discovery := r.Method == http.MethodGet && endpoint == "info/refs"
	service := endpoint
	if discovery {
		service = strings.TrimPrefix(r.URL.RawQuery, "service=")
		if r.URL.RawQuery != "service="+service {
			http.NotFound(w, r)
			return
		}
	}
	if (service != "git-upload-pack" && service != "git-receive-pack") || (!discovery && (r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery)) {
		http.NotFound(w, r)
		return
	}
	release, ok := s.slots.Claim(r.RemoteAddr)
	if !ok {
		http.Error(w, "submission source busy", http.StatusTooManyRequests)
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), gitDeadline)
	defer cancel()
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(time.Now().Add(gitDeadline))
	defer controller.SetWriteDeadline(time.Time{})
	w.Header().Set("Cache-Control", "no-store")
	if !discovery {
		media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if media != "application/x-"+service+"-request" {
			http.Error(w, "unsupported Git content type", 415)
			return
		}
		if service == "git-receive-pack" {
			s.receive(ctx, w, r, sc)
			return
		}
	}
	var want []byte
	if !discovery {
		body, clear := proactivesync.GitBodyReader(ctx, w, r.Body)
		defer clear()
		if r.Header.Get("Content-Encoding") == "gzip" {
			z, e := gzip.NewReader(body)
			if e != nil {
				http.Error(w, "invalid Git upload request", 400)
				return
			}
			defer z.Close()
			body = z
		} else if r.Header.Get("Content-Encoding") != "" {
			http.Error(w, "unsupported Git upload encoding", 415)
			return
		}
		const requestLimit = 1 << 20
		var bodyErr error
		want, bodyErr = io.ReadAll(io.LimitReader(body, requestLimit+1))
		if bodyErr != nil || len(want) > requestLimit {
			http.Error(w, "invalid Git upload request", 400)
			return
		}
	}
	var args []string
	var path string
	var err error
	var tips map[string]string
	if service == "git-upload-pack" {
		var release func()
		path, tips, release, err = s.readView(ctx, sc)
		defer release()
		if err == nil && path != "" {
			var mask *os.File
			mask, err = writeRefMask(tips)
			if err == nil {
				defer discard(mask)
				args = append(args, "-c", "include.path="+mask.Name())
			}
		}
	}
	if err != nil {
		http.Error(w, "submission Git view unavailable", 503)
		return
	}
	if path == "" {
		path, err = os.MkdirTemp("", "grasp-prs-empty-")
		if err == nil {
			defer os.RemoveAll(path)
			err = s.init(ctx, path)
		}
		if err != nil {
			http.Error(w, "submission Git unavailable", 503)
			return
		}
	}
	args = append(args, strings.TrimPrefix(service, "git-"), "--stateless-rpc")
	if discovery {
		out, err := proactivesync.RunLocalGit(ctx, s.logger, path, nil, nil, gitRefOutput, append(args, "--advertise-refs", ".")...)
		if err != nil {
			http.Error(w, "submission Git advertisement unavailable", 503)
			return
		}
		w.Header().Set("Content-Type", "application/x-"+service+"-advertisement")
		marker := "# service=" + service + "\n"
		_, _ = fmt.Fprintf(w, "%04x%s0000", len(marker)+4, marker)
		_, _ = w.Write(out)
		return
	}
	want, err = filterNegotiation(want, tips)
	if err != nil {
		w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
		_ = uploadPkt(w, "ERR submission Git upload refused\n")
		return
	}
	w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
	out := &responseOutput{ResponseWriter: w}
	_, err = proactivesync.RunLocalGit(ctx, s.logger, path, bytes.NewReader(want), &uploadWire{dst: out}, 0, append(args, ".")...)
	if err != nil && !out.started {
		http.Error(w, "Git upload refused", 400)
	}
}

type responseOutput struct {
	http.ResponseWriter
	started bool
}

func (w *responseOutput) Write(p []byte) (int, error) {
	w.started = true
	return w.ResponseWriter.Write(p)
}

func (s *Service) readView(ctx context.Context, sc scope) (string, map[string]string, func(), error) {
	noop := func() {}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.ledger.Submissions(ctx, sc.owner, sc.identifier)
	if err != nil {
		return "", nil, noop, err
	}
	// A per-command deny-by-default ref mask avoids a visibility gap between
	// writing the destination ref and finalizing the relay admission journal.
	refs := map[string]string{}
	for _, row := range rows {
		if row.Phase != "active" {
			continue
		}
		visible, e := s.submissionVisible(ctx, row)
		if e != nil {
			return "", nil, noop, e
		}
		if visible && fullHex(row.ID, 64) {
			refs[refPrefix+row.ID] = row.Commit
		}
	}
	if len(refs) == 0 {
		return "", nil, noop, nil
	}
	path, err := s.repo(sc, false)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil, noop, errors.New("active submission repository missing")
	}
	if err != nil {
		return "", nil, noop, err
	}
	actual, err := s.refs(ctx, path)
	if err != nil {
		return "", nil, noop, err
	}
	for ref, oid := range refs {
		if actual[strings.TrimPrefix(ref, refPrefix)] != oid {
			delete(refs, ref)
		}
	}
	if len(refs) == 0 {
		return "", nil, noop, nil
	}
	s.viewMu.RLock()
	return path, refs, s.viewMu.RUnlock, nil
}

func writeRefMask(refs map[string]string) (*os.File, error) {
	f, err := os.CreateTemp("", "grasp-prs-mask-")
	if err != nil {
		return nil, err
	}
	var config strings.Builder
	config.WriteString("[uploadpack]\n\thideRefs = refs/\n\tallowTipSHA1InWant = false\n\tallowReachableSHA1InWant = false\n\tallowAnySHA1InWant = false\n")
	for ref := range refs {
		config.WriteString("\thideRefs = !" + ref + "\n")
	}
	if _, err := io.WriteString(f, config.String()); err != nil {
		discard(f)
		return nil, err
	}
	return f, nil
}
