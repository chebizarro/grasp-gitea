// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

// Package purgatory defines Git object requirements and retention for held repository events.
package purgatory

import (
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip34"

	"github.com/sharegap/grasp-gitea/internal/relay"
)

// DefaultTTL is the GRASP-01 purgatory retention window.
const DefaultTTL = 30 * time.Minute

// RequiredSHAs returns the git object SHAs an event references: state-event
// branch/tag tips for kind 30618, the PR tip commit (c tag) for 1618/1619.
// Kinds with no git-object references return an empty slice.
func RequiredSHAs(ev *nostr.Event) []string {
	switch ev.Kind {
	case relay.KindRepositoryState:
		state := nip34.ParseRepositoryState(*ev)
		seen := map[string]struct{}{}
		var shas []string
		add := func(sha string) {
			if strings.Trim(sha, "0") == "" {
				return
			}
			if _, ok := seen[sha]; ok {
				return
			}
			seen[sha] = struct{}{}
			shas = append(shas, sha)
		}
		for _, sha := range state.Branches {
			add(sha)
		}
		for tag, sha := range state.Tags {
			if strings.HasSuffix(tag, "^{}") {
				continue
			}
			add(sha)
		}
		return shas
	case relay.KindPROpen, relay.KindPRUpdate:
		if tip := ev.Tags.Find("c"); tip != nil && len(tip) >= 2 && tip[1] != "" {
			return []string{tip[1]}
		}
		return nil
	default:
		return nil
	}
}
