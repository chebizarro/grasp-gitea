package blossomkeeper

import (
	"encoding/hex"
	"net/url"
	"path"
	"regexp"
	"strings"

	"fiatjaf.com/nostr"
)

const maxReferences = 64

var referenceToken = regexp.MustCompile(`(?i)(?:https?://|blossom:)[^\s<>"'\x60]+`)

func normalizeDigest(s string) string {
	if len(s) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(s); err != nil {
		return ""
	}
	return strings.ToLower(s)
}

func fromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	switch u.Scheme {
	case "blossom":
		stem, _, _ := strings.Cut(u.Opaque, ".")
		return normalizeDigest(stem)
	case "http", "https":
		if u.User != nil || u.Hostname() == "" {
			return ""
		}
		name, _, _ := strings.Cut(path.Base(u.Path), ".")
		return normalizeDigest(name)
	}
	return ""
}

// references maps each digest to a bounded list of source hints. A bare hash
// is a lookup on the configured keeper only, never a synthesized third-party URL.
func references(ev nostr.Event) map[string][]string {
	out := make(map[string][]string)
	add := func(digest, source string) {
		if digest == "" || (len(out) >= maxReferences && out[digest] == nil) {
			return
		}
		if _, ok := out[digest]; !ok {
			out[digest] = []string{}
		}
		u, err := url.Parse(source)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(source) > 2048 {
			return
		}
		for _, prev := range out[digest] {
			if prev == source {
				return
			}
		}
		if len(out[digest]) < 4 {
			out[digest] = append(out[digest], source)
		}
	}
	scan := func(value string) {
		for _, token := range referenceToken.FindAllString(value, maxReferences) {
			token = strings.TrimRight(token, ".,;)]}")
			digest := fromURL(token)
			add(digest, token)
			if digest == "" || !strings.HasPrefix(token, "blossom:") {
				continue
			}
			u, _ := url.Parse(token) // fromURL already parsed it
			for _, hint := range u.Query()["xs"] {
				if !strings.Contains(hint, "://") {
					hint = "https://" + hint
				}
				server, err := url.Parse(hint)
				if err == nil && server.Scheme == "https" && server.User == nil {
					add(digest, (&url.URL{Scheme: "https", Host: server.Host, Path: "/" + digest}).String())
				}
			}
		}
	}
	var digest string
	var conflictingHashes bool
	var sources []string
	for _, tag := range ev.Tags {
		if len(tag) < 2 {
			continue
		}
		if tag[0] == "imeta" {
			var hash string
			var urls []string
			for _, field := range tag[1:] {
				key, value, _ := strings.Cut(field, " ")
				switch key {
				case "x":
					hash = normalizeDigest(value)
				case "url", "fallback":
					urls = append(urls, value)
				}
			}
			add(hash, "")
			for _, raw := range urls {
				add(hash, raw)
				scan(raw)
			}
			continue
		}
		if ev.Kind == 1063 || ev.Kind == 30063 {
			switch tag[0] {
			case "x":
				if hash := normalizeDigest(tag[1]); hash != "" {
					add(hash, "")
					if digest != "" && digest != hash {
						conflictingHashes = true
					}
					digest = hash
				}
			case "url", "fallback":
				sources = append(sources, tag[1])
			}
		}
		// Only declared CI artifacts/logs are sources, not quotes or log tails.
		if ciKind(ev.Kind) && tag[0] != "logs" && tag[0] != "artifact" && tag[0] != "artifacts" {
			continue
		}
		for _, value := range tag[1:] {
			scan(value)
		}
	}
	if !conflictingHashes {
		for _, source := range sources {
			add(digest, source)
		}
	}
	if !ciKind(ev.Kind) {
		scan(ev.Content)
	}
	return out
}

func ciKind(k nostr.Kind) bool { return k == 9841 || k == 39846 }
