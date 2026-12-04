package graspprivate

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

const gitKind nostr.Kind = 27235
const gitWindow = 60

func repositoryPath(npub, id string) (string, bool) {
	prefix, pk, err := nip19.Decode(npub)
	if err != nil || prefix != "npub" || nip19.EncodeNpub(pk.(nostr.PubKey)) != npub || id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\\x00") {
		return "", false
	}
	return "/" + npub + "/" + url.PathEscape(id) + ".git", true
}

// uniqueTag refuses ambiguous signing constraints without interpreting payload.
func uniqueTag(tags nostr.Tags, name string) (string, bool) {
	var value string
	found := false
	for _, tag := range tags {
		if len(tag) == 0 || tag[0] != name {
			continue
		}
		if found || len(tag) != 2 {
			return "", false
		}
		found, value = true, tag[1]
	}
	return value, found
}

func current(created nostr.Timestamp, now time.Time, seconds int64) bool {
	return int64(created) >= now.Unix()-seconds && int64(created) <= now.Unix()+seconds
}

func (m *Members) AuthenticateGit(r *http.Request, origin, npub, id string) bool {
	path, ok := repositoryPath(npub, id)
	if !ok || len(r.Header.Values("Authorization")) != 1 {
		return false
	}
	scheme, b64, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Nostr") || len(b64) > 8192 {
		return false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil {
		return false
	}
	var ev nostr.Event
	if json.Unmarshal(raw, &ev) != nil || ev.Kind != gitKind || ev.Content != "" || !current(ev.CreatedAt, time.Now(), gitWindow) || !m.Contains(ev.PubKey) {
		return false
	}
	u, urlOK := uniqueTag(ev.Tags, "u")
	method, methodOK := uniqueTag(ev.Tags, "method")
	return urlOK && u == origin+path && methodOK && method == "GET" && nostrverify.ValidateEventIDAndSignature(&ev) == nil && m.Contains(ev.PubKey)
}

func GitUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Nostr method="GET"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusUnauthorized)
}

// GitTransport attaches a fresh scoped proof only for an approved HTTPS peer.
// The hydration proxy supplies only exact smart-HTTP endpoint requests.
type GitTransport struct {
	Members *Members
	Base    http.RoundTripper
	Sign    relay.AuthSigner
}

func (t GitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	u := req.URL
	if u.Scheme != "https" || u.User != nil || req.Host != "" && req.Host != u.Host {
		return nil, errors.New("private Git origin is not approved")
	}
	endpoint, err := relay.NormalizeEndpoint("wss://" + u.Host)
	if err != nil {
		return nil, errors.New("private Git origin is invalid")
	}
	normalized, _ := url.Parse(endpoint)
	origin := "https://" + normalized.Host
	if !t.Members.ApprovesOrigin(origin) {
		return nil, errors.New("private Git origin is not approved")
	}
	path, ok := smartGitRoot(u.EscapedPath())
	if !ok {
		return nil, errors.New("not a canonical private Git endpoint")
	}
	ev := nostr.Event{Kind: gitKind, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"u", origin + path}, {"method", "GET"}}}
	if err := t.Sign(&ev); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", "Nostr "+base64.StdEncoding.EncodeToString(raw))
	if !t.Members.ApprovesOrigin(origin) {
		return nil, errors.New("private Git origin is no longer approved")
	}
	return t.Base.RoundTrip(clone)
}

func smartGitRoot(path string) (string, bool) {
	for _, suffix := range []string{"/info/refs", "/git-upload-pack", "/git-receive-pack"} {
		root, ok := strings.CutSuffix(path, suffix)
		if !ok {
			continue
		}
		npub, encoded, sep := strings.Cut(strings.TrimPrefix(root, "/"), "/")
		id, err := url.PathUnescape(strings.TrimSuffix(encoded, ".git"))
		canonical, valid := repositoryPath(npub, id)
		return canonical, sep && err == nil && valid && canonical == root
	}
	return "", false
}
