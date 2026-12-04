package repoadmission

import (
	"context"
	"net/url"
	"slices"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
)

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
	if p.Config.GRASP05Enabled {
		if p.listedMaintainer(ctx, ev) {
			return "maintainer", nil
		}
		lists := p.archiveLists()
		if p.Config.GRASPArchiveAll || matchesCoordinate(lists.Whitelist, c) || archiveServiceMatch(ev, lists.Services) {
			return "archive", nil
		}
	}
	return "", rejected("blocked: announcement does not list this service")
}

// Only another current, visible, service-listed announcement can grant the
// exception. An archive or a self-signed replacement cannot upgrade itself.
func (p Rules) listedMaintainer(ctx context.Context, ev nostr.Event) bool {
	if p.Query == nil || p.Listed == nil {
		return false
	}
	f := nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}, Tags: nostr.TagMap{"d": {ev.Tags.GetD()}}}
	// A de-listing replacement cannot inherit write access through another
	// root's maintainer tag. It must independently qualify for archive.
	self := f
	self.Authors = []nostr.PubKey{ev.PubKey}
	for prior := range p.Query(ctx, self, 1) {
		if self.Matches(prior) && p.Listed(prior) && nostrverify.ValidateEventIDAndSignature(&prior) == nil {
			return false
		}
	}
	for root := range p.Query(ctx, f, 500) {
		if root.PubKey == ev.PubKey || !f.Matches(root) || !p.Listed(root) || nostrverify.ValidateEventIDAndSignature(&root) != nil {
			continue
		}
		if p.restrict(coordinate(root.PubKey, root.Tags.GetD())) != nil {
			continue
		}
		for _, tag := range root.Tags {
			if len(tag) > 1 && tag[0] == "maintainers" && slices.Contains(tag[1:], ev.PubKey.Hex()) {
				return true
			}
		}
	}
	return false
}

func archiveServiceMatch(ev nostr.Event, services []string) bool {
	if len(services) == 0 {
		return false
	}
	for _, tag := range ev.Tags {
		if len(tag) < 2 || tag[0] != "clone" {
			continue
		}
		for _, raw := range tag[1:] {
			u, err := url.Parse(raw)
			if err == nil && u.User == nil && (u.Scheme == "https" || u.Scheme == "http") && slices.Contains(services, config.ArchiveServiceHostname(u.Hostname())) {
				return true
			}
		}
	}
	return false
}
