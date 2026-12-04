package api

import (
	"crypto/subtle"
	"net"
	"net/http"
	"strings"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspprivate"
)

// privateGitResponse restores boundary headers after the streaming proxy
// copies its backend response headers.
type privateGitResponse struct {
	http.ResponseWriter
	written bool
}

func (w *privateGitResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *privateGitResponse) WriteHeader(status int) {
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Git-Protocol")
	w.Header().Set("Cache-Control", "private, no-store")
	w.written = status >= 200
	w.ResponseWriter.WriteHeader(status)
}
func (w *privateGitResponse) Write(b []byte) (int, error) {
	if !w.written {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

type privateBoundary struct {
	members                               *graspprivate.Members
	origin, relay, edgeSecret, adminToken string
	key                                   nostr.PubKey
	hook                                  http.Handler
}

func (s *Server) SetPrivateBoundary(m *graspprivate.Members, origin, relay, edgeSecret, adminToken string, key nostr.PubKey, hook http.Handler) {
	s.private = &privateBoundary{m, origin, relay, edgeSecret, adminToken, key, hook}
}

// Dispatch before ServeMux path cleaning or any native route. No header
// supplied by a public client can select a native path at the nginx edge.
func (s *Server) privateIngress(operator http.Handler) http.Handler {
	p := s.private
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		local := net.ParseIP(host).IsLoopback() && r.Header.Get("X-Grasp-Public") == ""
		if local && p.edgeSecret != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Grasp-Operator")), []byte(p.edgeSecret)) == 1 {
			r = r.Clone(r.Context())
			r.Header.Del("X-Grasp-Operator")
			operator.ServeHTTP(w, r)
			return
		}
		switch r.URL.EscapedPath() {
		case "/repository-state/accepted", "/repository-state/proposed", "/repository-state/push-access":
			if local && r.Method == http.MethodGet && p.adminToken != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+p.adminToken)) == 1 {
				if r.URL.Path == "/repository-state/accepted" {
					p.hook.ServeHTTP(w, r)
				} else {
					operator.ServeHTTP(w, r)
				}
				return
			}
		case "/webhook/gitea":
			if local && s.webhookHandler != nil && r.Method == http.MethodPost {
				s.webhookHandler.ServeHTTP(w, r)
				return
			}
		case "/":
			if r.Method == http.MethodGet {
				if s.rootRelayHandler != nil && (strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || strings.Contains(r.Header.Get("Accept"), "application/nostr+json")) {
					s.rootRelayHandler.ServeHTTP(w, r)
				} else {
					w.Header().Set("Content-Type", "text/plain; charset=utf-8")
					_, _ = w.Write([]byte("Private GRASP service\n"))
				}
				return
			}
		case "/.well-known/nostr.json":
			if r.Method == http.MethodGet {
				w.Header().Set("Access-Control-Allow-Origin", "*")
				names := map[string]string{}
				relays := map[string][]string{}
				if name := r.URL.Query().Get("name"); name == "" || name == "_" {
					names["_"] = p.key.Hex()
					relays[p.key.Hex()] = []string{p.relay}
				}
				writeJSON(w, http.StatusOK, map[string]any{"names": names, "relays": relays})
				return
			}
		}
		npub, id, subpath, ok, err := parseNpubGitHTTPPath(r)
		if !ok || err != nil || (subpath != "" && subpath != "info/refs" && subpath != "git-upload-pack" && subpath != "git-receive-pack") {
			http.NotFound(w, r)
			return
		}
		s.gitHTTPNpubProxy(w, r, npub, id, subpath)
	})
}

func (s *Server) checkPrivateGit(w http.ResponseWriter, r *http.Request, npub, id, subpath string) (*http.Request, bool) {
	if s.private == nil {
		return r, true
	}
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Git-Protocol")
	w.Header().Set("Cache-Control", "private, no-store")
	if subpath != "" && subpath != "info/refs" && subpath != "git-upload-pack" && subpath != "git-receive-pack" {
		http.NotFound(w, r)
		return nil, false
	}
	if r.Method == http.MethodOptions {
		return r, true
	}
	if !s.private.members.AuthenticateGit(r, s.private.origin, npub, id) {
		graspprivate.GitUnauthorized(w)
		return nil, false
	}
	// The GRASP proof establishes membership only. Do not pass it or an
	// alternate session credential to native Git; ordinary write hooks apply.
	clean := r.Clone(r.Context())
	clean.Header = make(http.Header)
	for _, h := range []string{"Content-Type", "Git-Protocol"} {
		if value := r.Header.Get(h); value != "" {
			clean.Header.Set(h, value)
		}
	}
	return clean, true
}
