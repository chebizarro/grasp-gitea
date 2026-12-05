package repoadmission

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"os/exec"
	"slices"
	"strconv"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// WithArchiveTransition installs the idempotent Gitea half of the journaled
// transition. Recovery runs it again if the process exits before finalization.
func WithArchiveTransition(fn func(context.Context, store.AdmissionRecord) error) Option {
	return func(s *Service) { s.archiveTransition = fn }
}

func WithArchiveReserve(fn func(context.Context, string, string, string, bool) error) Option {
	return func(s *Service) { s.archiveReserve = fn }
}

func (s *Service) ArchiveAccessEnabled() bool { return s.ledger.ArchiveAccessEnabled() }

func (s *Service) RepositoryBlacklisted(coord string) bool {
	return s.ledger.RepositoryBlacklisted(coord)
}

func (p Rules) archiveLists() config.ArchiveLists {
	if p.Config.GRASP05Enabled && p.ArchiveLists != nil {
		return p.ArchiveLists()
	}
	return config.ArchiveLists{Blacklist: p.Config.GRASPRepoBlacklist, Whitelist: p.Config.GRASPArchiveWhitelist, Services: p.Config.GRASPArchiveServices}
}

func matchesLegacyCoordinate(entries []string, c nostrauthz.RepositoryCoordinate) bool {
	pk, err := nostr.PubKeyFromHex(c.OwnerPubkey)
	if err != nil {
		return false
	}
	npub := nip19.EncodeNpub(pk)
	return slices.Contains(entries, npub) || slices.Contains(entries, npub+"/"+c.RepoID) || slices.Contains(entries, c.RepoID)
}

func ArchiveBlacklist(lists func() config.ArchiveLists) func(string) bool {
	return func(raw string) bool {
		c, err := nostrauthz.ParseRepositoryCoordinate(raw)
		return err == nil && matchesCoordinate(lists().Blacklist, c)
	}
}

func (p Rules) announcementDisposition(ctx context.Context, ev nostr.Event, c nostrauthz.RepositoryCoordinate) (string, error) {
	if p.Listed != nil && p.Listed(ev) {
		return "listed", nil
	}
	if !p.Config.GRASP08Enabled && (p.Config.GRASP02Enabled || p.Config.GRASP05Enabled) {
		member, err := p.listedMaintainer(ctx, ev)
		if err != nil {
			return "", err
		}
		if member {
			return "maintainer", nil
		}
	}
	if p.Config.GRASP05Enabled {
		lists := p.archiveLists()
		if p.Config.GRASPArchiveAll || matchesCoordinate(lists.Whitelist, c) || len(archiveServiceSources(ev, lists.Services)) != 0 {
			return "archive", nil
		}
		if p.currentListed(ctx, ev) {
			return "delisted", nil
		}
	}
	return "", rejected("blocked: announcement does not list this service")
}

// A same-identifier announcement can grant discovery, not hosting. A
// hosted owner's de-list cannot use discovery to retain its old placement.
func (p Rules) listedMaintainer(ctx context.Context, ev nostr.Event) (bool, error) {
	if p.Query == nil || p.Listed == nil || p.currentListed(ctx, ev) {
		return false, nil
	}
	if p.Ledger != nil {
		if disposition, err := p.Ledger.ArchiveDisposition(ctx, coordinate(ev.PubKey, ev.Tags.GetD()).String()); err != nil || disposition == "archive" {
			return false, err
		}
	}
	// A saved discovery is only a link in the graph, never an anchor.
	// Traverse from currently eligible listed announcements so revoking the
	// last invitation stops both self-replacement and downstream invitations.
	f := nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}, Tags: nostr.TagMap{"d": {ev.Tags.GetD()}}}
	links := make(map[string][]string)
	var queue []string
	for root := range p.Query(ctx, f, 500) {
		if !f.Matches(root) || nostrverify.ValidateEventIDAndSignature(&root) != nil || p.restrict(coordinate(root.PubKey, root.Tags.GetD())) != nil {
			continue
		}
		if p.Listed(root) {
			queue = append(queue, discoveryKeys(root)...)
			continue
		}
		if !p.Config.GRASP02Enabled || p.Ledger == nil {
			continue
		}
		_, visible, err := p.Ledger.AdmissionVisibility(ctx, root.ID.Hex())
		if err != nil {
			return false, err
		}
		if visible && root.PubKey != ev.PubKey {
			links[root.PubKey.Hex()] = discoveryKeys(root)
		}
	}
	if p.Config.GRASP02Enabled && p.HeldDiscovery != nil {
		holds, err := p.HeldDiscovery(ctx, ev.Tags.GetD(), p.Listed)
		if err != nil {
			return false, err
		}
		for _, root := range holds {
			if root.PubKey != ev.PubKey {
				queue = append(queue, discoveryKeys(root)...)
			}
		}
	}
	target := ev.PubKey.Hex()
	seen := make(map[string]bool)
	for len(queue) != 0 {
		key := queue[0]
		queue = queue[1:]
		if key == target {
			return true, nil
		}
		if !seen[key] {
			seen[key] = true
			queue = append(queue, links[key]...)
		}
	}
	return false, nil
}

// Indexed roles suppress the legacy fallback.
func discoveryKeys(ev nostr.Event) []string {
	hasRoles := false
	var roles, legacy []string
	for _, tag := range ev.Tags {
		if len(tag) == 0 {
			continue
		}
		switch tag[0] {
		case "maintainers":
			legacy = append(legacy, tag[1:]...)
		case "M", "m", "o":
			hasRoles = true
			if tag[0] == "o" || len(tag) < 2 || len(tag)%2 == 0 && len(tag) != 2 {
				continue
			}
			pk, err := nostr.PubKeyFromHex(tag[1])
			if err != nil {
				continue
			}
			valid := true
			for _, boundary := range tag[2:] {
				if _, err := strconv.ParseUint(boundary, 10, 64); err != nil {
					valid = false
					break
				}
			}
			if valid {
				roles = append(roles, pk.Hex())
			}
		}
	}
	if hasRoles {
		return roles
	}
	return legacy
}

func (p Rules) currentListed(ctx context.Context, ev nostr.Event) bool {
	if p.Query == nil || p.Listed == nil {
		return false
	}
	f := nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}, Authors: []nostr.PubKey{ev.PubKey}, Tags: nostr.TagMap{"d": {ev.Tags.GetD()}}}
	for prior := range p.Query(ctx, f, 1) {
		if f.Matches(prior) && p.Listed(prior) && nostrverify.ValidateEventIDAndSignature(&prior) == nil {
			return true
		}
	}
	return false
}

func (p Rules) archiveProofSources(ev nostr.Event, c nostrauthz.RepositoryCoordinate) []string {
	lists := p.archiveLists()
	if p.Config.GRASPArchiveAll || matchesCoordinate(lists.Whitelist, c) {
		return nil
	}
	return archiveServiceSources(ev, lists.Services)
}

func ArchiveProofRef(source string) string {
	return fmt.Sprintf("refs/grasp-hydration/archive-proof/%x", sha256.Sum256([]byte(source)))
}

func HasArchiveProof(ctx context.Context, stage string, sources []string) bool {
	if len(sources) == 0 {
		return true
	}
	for _, source := range sources {
		if exec.CommandContext(ctx, "git", "--git-dir", stage, "rev-parse", "--verify", ArchiveProofRef(source)+"^{object}").Run() == nil {
			return true
		}
	}
	return false
}

func archiveServiceSources(ev nostr.Event, services []string) []string {
	if len(services) == 0 {
		return nil
	}
	path := "/" + nip19.EncodeNpub(ev.PubKey) + "/" + url.PathEscape(ev.Tags.GetD()) + ".git"
	var matched []string
	for _, tag := range ev.Tags {
		if len(tag) < 2 || tag[0] != "clone" {
			continue
		}
		for _, raw := range tag[1:] {
			u, err := url.Parse(raw)
			if err == nil && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.EscapedPath() == path && (u.Scheme == "https" || u.Scheme == "http") && slices.Contains(services, config.ArchiveServiceHostname(u.Hostname())) {
				matched = append(matched, raw)
			}
		}
	}
	return matched
}
