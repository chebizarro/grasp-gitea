// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package wire

import (
	"fmt"
	"net/url"
	"path"
	"strings"

	"fiatjaf.com/nostr"
)

type Advertisement struct {
	Expires                           nostr.Timestamp
	Families, Selectors               []string
	Admission, Policy, Billing        string
	Recipient                         string
	Inboxes                           []string
	Repository, Offering, Isolation   string
	Total, Available                  uint64
	EnvironmentDigest, EnvironmentURL string
}

func expiration(ev *nostr.Event, f fields, now nostr.Timestamp, max uint64) (nostr.Timestamp, error) {
	t, err := f.one("expiration", 2)
	value, ok := uintField(field(t, 1))
	if err != nil || !ok || value > uint64(1<<63-1) || value <= uint64(ev.CreatedAt) || value-uint64(ev.CreatedAt) > max || nostr.Timestamp(value) <= now || ev.CreatedAt > now {
		return 0, fmt.Errorf("invalid, expired, or not yet live expiration")
	}
	return nostr.Timestamp(value), nil
}

func enum(v string, values ...string) bool {
	for _, allowed := range values {
		if v == allowed {
			return true
		}
	}
	return false
}

func asciiFold(v string) string {
	b := []byte(v)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

func capabilities(f fields, selector string, mandatory, fold bool) ([]string, []string, error) {
	var families, selectors []string
	seenFamilies := make(map[string]bool)
	covered := make(map[string]bool)
	seenSelectors := make(map[string]bool)
	for _, tag := range f["W"] {
		v := field(tag, 1)
		if fold {
			v = asciiFold(v)
		}
		if v == "" || strings.ContainsAny(v, ": \t\r\n") || (!fold && seenFamilies[v]) {
			return nil, nil, fmt.Errorf("invalid runner family")
		}
		if !seenFamilies[v] {
			families = append(families, v)
			seenFamilies[v] = true
		}
	}
	for _, tag := range f[selector] {
		v := field(tag, 1)
		if fold {
			v = asciiFold(v)
		}
		family, label, ok := strings.Cut(v, ":")
		if !ok || !seenFamilies[family] || label == "" || (!fold && seenSelectors[v]) {
			return nil, nil, fmt.Errorf("invalid runner selector")
		}
		if !seenSelectors[v] {
			selectors = append(selectors, v)
			seenSelectors[v] = true
		}
		covered[family] = true
	}
	if len(covered) != len(families) || (mandatory && len(covered) == 0) {
		return nil, nil, fmt.Errorf("runner family lacks a selector")
	}
	return families, selectors, nil
}

func recipient(ev *nostr.Event, f fields, name string) (string, []string, error) {
	t, err := f.one(name, 4)
	if err != nil || field(t, 1) != "nip44-v2" || !pubkey(field(t, 2)) || t[2] == ev.PubKey.Hex() {
		return "", nil, fmt.Errorf("invalid %s recipient", name)
	}
	inboxes := append([]string(nil), t[3:]...)
	for _, inbox := range inboxes {
		if !relayURL(inbox) {
			return "", nil, fmt.Errorf("invalid inbox relay")
		}
	}
	return t[2], inboxes, nil
}

// ParseAdvertisement validates wire shape and lifetime. Actionability of a
// readiness list or repository status also requires a current coordinator ad.
func ParseAdvertisement(ev *nostr.Event, now nostr.Timestamp) (Advertisement, error) {
	f, err := envelope(ev)
	if err != nil {
		return Advertisement{}, err
	}
	if ev.Content != "" {
		return Advertisement{}, fmt.Errorf("nonempty advertisement content")
	}
	var a Advertisement
	max := uint64(1800)
	switch ev.Kind {
	case CoordinatorAdvertisement:
		if err := f.forbid("d", "runs_on"); err != nil {
			return a, err
		}
		m, e1 := f.one("M", 2)
		x, e2 := f.one("X", 2)
		a.Admission, a.Policy = field(m, 1), field(x, 1)
		if e1 != nil || e2 != nil || !enum(a.Admission, "operator-selected", "maintainer-request", "open") || !enum(a.Policy, "automatic", "request-required") {
			return a, fmt.Errorf("invalid coordinator policy")
		}
		if len(f["B"]) != 0 {
			b, err := f.one("B", 2)
			a.Billing = field(b, 1)
			if err != nil || !enum(a.Billing, "not-required", "out-of-band") {
				return a, fmt.Errorf("invalid billing policy")
			}
		}
		a.Families, a.Selectors, err = capabilities(f, "R", false, true)
		if err != nil {
			return a, err
		}
		if len(f["secrets-key"]) != 0 {
			a.Recipient, a.Inboxes, err = recipient(ev, f, "secrets-key")
			if err != nil {
				return a, err
			}
		}
	case RequestReadiness:
		max = 86400
		if err := f.forbid("d"); err != nil {
			return a, err
		}
		for _, name := range []string{"a", "p"} {
			seen := make(map[string]bool)
			for _, t := range f[name] {
				v := field(t, 1)
				if len(t) < 2 || len(t) > 3 || seen[v] || (name == "a" && !repo(v)) || (name == "p" && !pubkey(v)) || (field(t, 2) != "" && !relayURL(t[2])) {
					return a, fmt.Errorf("invalid readiness item")
				}
				seen[v] = true
			}
		}
	case RepositoryStatus:
		max = 86400
		if err := f.forbid("runs_on"); err != nil {
			return a, err
		}
		d, e1 := f.one("d", 2)
		s, e2 := f.one("s", 2)
		if e1 != nil || e2 != nil || !repo(field(d, 1)) || s[1] != "acting" || len(f["a"]) == 0 || field(f["a"][0], 1) != d[1] {
			return a, fmt.Errorf("invalid repository status identity")
		}
		a.Repository = d[1]
		last := ""
		for _, t := range f["a"][1:] {
			v := field(t, 1)
			if !repo(v) || v == a.Repository || v <= last {
				return a, fmt.Errorf("invalid maintainer closure")
			}
			last = v
		}
		for _, t := range f["workflow-path"] {
			if !relative(field(t, 1)) {
				return a, fmt.Errorf("invalid workflow path")
			}
		}
		seen := make(map[string]bool)
		for _, t := range f["secret"] {
			name := field(t, 1)
			if !secretName(name) || seen[name] {
				return a, fmt.Errorf("invalid inventory name")
			}
			seen[name] = true
			if len(t) > 2 {
				if _, ok := uintField(field(t, 3)); !pubkey(t[2]) || !ok || (len(t) > 4 && t[4] != "sealed") {
					return a, fmt.Errorf("invalid inventory origin")
				}
			}
		}
		a.Families, a.Selectors, err = capabilities(f, "R", false, true)
		if err != nil {
			return a, err
		}
	case ProviderOffering, LegacyOffering:
		if ev.Kind == ProviderOffering {
			d, err := f.one("d", 2)
			if err != nil || d[1] == "" {
				return a, fmt.Errorf("invalid offering identity")
			}
			a.Offering = d[1]
			a.EnvironmentDigest, a.EnvironmentURL, err = environment(f)
			if err != nil {
				return a, err
			}
		} else {
			if err := f.forbid("d", "W", "x"); err != nil {
				return a, err
			}
			f["W"] = []nostr.Tag{{"W", "nix"}}
			for i, t := range f["S"] {
				if field(t, 1) == "" || strings.Contains(t[1], ":") {
					return a, fmt.Errorf("invalid legacy Nix system")
				}
				f["S"][i] = nostr.Tag{"S", "nix:" + t[1]}
			}
		}
		a.Families, a.Selectors, err = capabilities(f, "S", true, false)
		if err != nil {
			return a, err
		}
		a.Recipient, a.Inboxes, err = recipient(ev, f, "allocation-key")
		if err != nil {
			return a, err
		}
		i, e1 := f.one("isolation", 2)
		c, e2 := f.one("capacity", 3)
		a.Isolation = field(i, 1)
		total, o1 := uintField(field(c, 1))
		available, o2 := uintField(field(c, 2))
		if e1 != nil || e2 != nil || !enum(a.Isolation, "direct", "hardware-vm", "weak-container") || !o1 || !o2 || total == 0 || available > total {
			return a, fmt.Errorf("invalid offering capacity or isolation")
		}
		a.Total, a.Available = total, available
	default:
		return a, fmt.Errorf("not a NIP-C1 advertisement kind")
	}
	a.Expires, err = expiration(ev, f, now, max)
	return a, err
}

func environment(f fields) (string, string, error) {
	if len(f["x"]) == 0 {
		return "", "", nil
	}
	t, err := f.one("x", 3)
	if err != nil || !lowerHex(field(t, 1), 32) || !cloneURL(field(t, 2)) {
		return "", "", fmt.Errorf("invalid environment identity")
	}
	u, _ := url.Parse(t[2])
	filename := path.Base(u.Path)
	if filename != t[1] && (!strings.HasPrefix(filename, t[1]+".") || len(filename) <= len(t[1])+1) {
		return "", "", fmt.Errorf("environment URL lacks its stated digest")
	}
	return t[1], t[2], nil
}

func secretName(v string) bool {
	for i, c := range v {
		if !(c == '_' || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9')) {
			return false
		}
	}
	return v != ""
}
