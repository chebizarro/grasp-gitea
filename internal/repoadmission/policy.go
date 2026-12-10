package repoadmission

import (
	"context"
	"database/sql"
	"errors"
	"iter"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"

	"github.com/sharegap/grasp-gitea/internal/store"
)

type Rules struct {
	HeldDiscovery   func(context.Context, string, func(nostr.Event) bool) ([]nostr.Event, error)
	PrivateMember   func(nostr.PubKey) bool
	Contributor     *ContributorPolicy
	Config          config.ParityConfig
	RepositoriesDir string
	Ledger          *store.SQLiteStore
	Listed          func(nostr.Event) bool
	ArchiveLists    func() config.ArchiveLists
	Allowed         func(nostrauthz.RepositoryCoordinate) bool
	ResolveState    func(context.Context, *nostr.Event) (store.Mapping, error)
	Query           func(context.Context, nostr.Filter, int) iter.Seq[nostr.Event]
	CoordinateOf    func(context.Context, nostr.Event) (string, bool, error)
	WalkVisible     func(context.Context, nostr.Filter, func(nostr.Event) bool) error
}

func IsCollaboration(kind nostr.Kind) bool {
	switch kind {
	case nostr.KindPatch, nostr.KindGitPullRequest, nostr.KindGitPullRequestUpdate, nostr.KindIssue, nostr.KindStatusOpen, nostr.KindStatusApplied, nostr.KindStatusClosed, nostr.KindStatusDraft, nostr.KindComment:
		return true
	}
	return false
}
func isAnchor(kind nostr.Kind) bool {
	switch kind {
	case nostr.KindPatch, nostr.KindGitPullRequest, nostr.KindGitPullRequestUpdate, nostr.KindIssue:
		return true
	}
	return false
}
func coordinate(owner nostr.PubKey, d string) nostrauthz.RepositoryCoordinate {
	return nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Hex(), RepoID: d}
}
func (p Rules) parity() bool { return p.Config.GRASP02Enabled || p.Config.GRASPCIEnabled }
func matchesCoordinate(entries []string, c nostrauthz.RepositoryCoordinate) bool {
	pk, err := nostr.PubKeyFromHex(c.OwnerPubkey)
	if err != nil {
		return false
	}
	npub := nip19.EncodeNpub(pk)
	for _, entry := range entries {
		owner, id, pair := strings.Cut(entry, "/")
		switch {
		case pair:
			if owner == npub && id == c.RepoID {
				return true
			}
		case strings.HasPrefix(owner, "npub1"):
			if owner == npub {
				return true
			}
		default:
			if entry == c.RepoID {
				return true
			}
		}
	}
	return false
}
func (p Rules) restrict(c nostrauthz.RepositoryCoordinate) error {
	if key(c) == "" || !p.parity() {
		return nil
	}
	match := matchesCoordinate
	if !p.Config.GRASP05Enabled {
		match = matchesLegacyCoordinate
	}
	if match(p.archiveLists().Blacklist, c) {
		return rejected("blocked: repository is blacklisted")
	}
	if len(p.Config.GRASPRepoWhitelist) > 0 && !match(p.Config.GRASPRepoWhitelist, c) {
		return rejected("blocked: repository is not whitelisted")
	}
	if p.Allowed != nil && !p.Allowed(c) {
		return rejected("blocked: repository owner is not allowlisted")
	}
	return nil
}
func (p Rules) mapping(ctx context.Context, c nostrauthz.RepositoryCoordinate) (store.Mapping, error) {
	pk, err := nostr.PubKeyFromHex(c.OwnerPubkey)
	if err != nil {
		return store.Mapping{}, err
	}
	return p.Ledger.GetMapping(ctx, nip19.EncodeNpub(pk), c.RepoID)
}
func (p Rules) path(m store.Mapping) string {
	if m.Owner == "" {
		return ""
	}
	name := m.RepoName
	if name == "" {
		name = m.RepoID
	}
	if name == "" {
		return ""
	}
	owner := m.Owner
	if p.Config.GRASPLifecycleEnabled {
		owner, name = m.PhysicalRepositoryNames()
	}
	return filepath.Join(p.RepositoriesDir, owner, name+".git")
}

func (p Rules) Evaluate(ctx context.Context, in Input) (d Decision, err error) {
	ev := in.Event
	parity := p.parity() && in.Origin != historical
	if parity && p.Config.GRASP08Enabled && (ev.Kind == nostr.KindRepositoryAnnouncement || lifecycleKind(ev.Kind)) {
		member := p.PrivateMember
		if member == nil {
			member = func(pk nostr.PubKey) bool { return slices.Contains(p.Config.GRASPPrivateMembers, pk.Hex()) }
		}
		if !member(ev.PubKey) {
			return d, rejected("restricted: event author is not a member")
		}
	}
	mailbox := parity && p.Config.GRASP02Enabled && p.Config.GRASP03Enabled
	if mailbox && IsMailboxIdentity(ev.Kind) {
		_, _, service := p.Config.CIActorKeys()
		if service != (nostr.PubKey{}) && ev.PubKey == service {
			return d, nil
		}
	}
	if parity && p.Config.GRASPLifecycleEnabled && lifecycleKind(ev.Kind) {
		return d, nil
	}
	switch ev.Kind {
	case nostr.KindRepositoryAnnouncement:
		if id := strings.TrimSpace(ev.Tags.GetD()); id != "" {
			d.Coordinate = coordinate(ev.PubKey, id)
		}
		d.Disposition = "listed"
		if parity {
			if err := p.restrict(d.Coordinate); err != nil {
				return d, err
			}
			d.Disposition, err = p.announcementDisposition(ctx, ev, d.Coordinate)
			if err != nil {
				return d, err
			}
			if d.Disposition == "archive" {
				d.ArchiveSources = p.archiveProofSources(ev, d.Coordinate)
				d.SuspendsListing = len(d.ArchiveSources) > 0 && p.currentListed(ctx, ev)
			}
		}
		if p.Config.GRASP02Enabled && parity && d.Disposition != "maintainer" && key(d.Coordinate) != "" {
			m, err := p.mapping(ctx, d.Coordinate)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return d, err
			}
			if m.Migrating {
				return d, prerequisite("blocked: repository migration in progress")
			}
			d.RepoPath = p.path(m)
		}
		return d, nil
	case nostr.KindRepositoryState:
		if in.Origin != historical {
			parse := nostrstate.ParseSignedRefs
			if parity && p.Config.GRASP02Enabled {
				parse = nostrstate.ParseHoldableParitySignedRefs
			}
			if !parity {
				parse = nostrstate.ParseLegacySignedRefs
			}
			if _, _, err := parse(ev); err != nil {
				return d, rejected("invalid: " + err.Error())
			}
		}
		if p.ResolveState == nil {
			return d, errors.New("repository state authority resolver unavailable")
		}
		if strings.TrimSpace(ev.Tags.GetD()) == "" {
			return d, rejected("invalid: repository state event missing d tag")
		}
		m, err := p.ResolveState(ctx, &ev)
		if err != nil {
			if parity && (in.Origin == Sync || p.Config.GRASP02Enabled) && errors.Is(err, nostrauthz.ErrAuthorityUnavailable) {
				return d, prerequisite("blocked: repository state authority unavailable")
			}
			if parity && p.Config.GRASP02Enabled && errors.Is(err, nostrauthz.ErrUnauthorized) {
				return d, hostedStateUnauthorized("blocked: repository state signer is not authorized for a hosted repository")
			}
			if errors.Is(err, nostrauthz.ErrUnauthorized) || errors.Is(err, nostrauthz.ErrAmbiguousRepository) || errors.Is(err, nostrauthz.ErrAuthorityUnavailable) {
				return d, rejected("blocked: repository state signer is not authorized for a hosted repository")
			}
			return d, err
		}
		d.Coordinate = nostrauthz.RepositoryCoordinate{OwnerPubkey: m.Pubkey, RepoID: m.RepoID}
		if parity {
			if err := p.restrict(d.Coordinate); err != nil {
				return d, err
			}
		}
		if in.Origin == historical {
			return d, nil
		}
		if m.Migrating {
			return d, errors.New("repository placement is changing")
		}
		d.RepoPath = p.path(m)
		if d.RepoPath == "" {
			return d, errors.New("repository placement is incomplete")
		}
		return d, nil
	}
	collaboration := IsCollaboration(ev.Kind)
	if !collaboration && !parity {
		return d, rejected("blocked: only GRASP repository and collaboration events are accepted")
	}
	if !collaboration && ev.Kind == nostr.KindUserGraspList {
		return d, nil
	}
	if parity && IsMailboxIdentity(ev.Kind) {
		if !mailbox {
			return d, rejected("blocked: identity kind requires dedicated policy")
		}
		return d, p.admitMailboxIdentity(ctx, in)
	}
	if parity && p.Config.GRASP06Enabled && p.Contributor != nil {
		c, claimed, err := p.Contributor.Match(ev)
		if claimed {
			if err != nil {
				return d, rejected("invalid: " + err.Error())
			}
			for _, tag := range ev.Tags {
				if len(tag) < 2 || (tag[0] != "a" && tag[0] != "A" && tag[0] != "q") {
					continue
				}
				if candidate, err := nostrauthz.ParseRepositoryCoordinate(tag[1]); err == nil {
					if err := p.restrict(candidate); err != nil {
						return d, err
					}
				}
			}
			d.Coordinate, d.contributor = c, p.Contributor
			return d, nil
		}
	}
	direct := false
	missingReference := false
	for _, tag := range ev.Tags {
		if len(tag) < 2 {
			continue
		}
		name, value := tag[0], tag[1]
		if name == "a" || (parity && (name == "A" || name == "q")) {
			if c, err := nostrauthz.ParseRepositoryCoordinate(value); err == nil {
				if parity {
					if err := p.restrict(c); err != nil {
						return d, err
					}
				}
				if _, e := p.mapping(ctx, c); e == nil {
					_, visible, e := p.Ledger.RepositoryVisibility(ctx, c.String())
					if e != nil {
						return d, e
					}
					if visible && (!parity || collaboration || p.visibleAnnouncement(ctx, c)) {
						if !direct {
							d.Coordinate = c
							direct = true
						}
					} else {
						missingReference = true
					}
				} else if !errors.Is(e, sql.ErrNoRows) {
					return d, e
				} else {
					missingReference = true
				}
			}
			if parity && !collaboration {
				if k, pk, identifier, ok := parseAddress(value); ok {
					found := false
					for parent := range p.Query(ctx, nostr.Filter{Kinds: []nostr.Kind{k}, Authors: []nostr.PubKey{pk}, Tags: nostr.TagMap{"d": []string{identifier}}}, 1) {
						if parent.Kind == k && parent.PubKey == pk && parent.Tags.GetD() == identifier {
							found = true
							if err := p.parent(ctx, &d, parent, parity, direct); err != nil {
								return d, err
							}
						}
					}
					missingReference = missingReference || !found
				}
			}
		}
		if mailbox && collaboration && (name == "a" || name == "A" || name == "q") {
			if parent, ok := p.mailboxAddressParent(ctx, value); ok && p.inMailboxThread(ctx, parent, make(map[nostr.ID]bool)) {
				if err := p.parent(ctx, &d, parent, parity, direct); err != nil {
					return d, err
				}
			}
		}
		if name == "e" || name == "E" || (parity && name == "q") {
			if id, err := nostr.IDFromHex(value); err == nil {
				found := false
				for parent := range p.Query(ctx, nostr.Filter{IDs: []nostr.ID{id}}, 1) {
					if parent.ID == id {
						found = true
					}
					if parent.ID == id && (!collaboration || isAnchor(parent.Kind) || mailbox && p.inMailboxThread(ctx, parent, make(map[nostr.ID]bool))) {
						if err := p.parent(ctx, &d, parent, parity, direct); err != nil {
							return d, err
						}
					}
				}
				missingReference = missingReference || !found
			}
		}
	}
	if parity && !collaboration && !direct && len(d.Parents) == 0 {
		// Inbound references are exact as well: tag names are not folded.
		for _, name := range []string{"e", "E", "q", "a", "A"} {
			targets := []string{}
			if name == "e" || name == "E" || name == "q" {
				targets = append(targets, ev.ID.Hex())
			}
			if ev.Kind.IsAddressable() && (name == "a" || name == "A" || name == "q") {
				addr, _ := replacement(ev)
				targets = append(targets, addr)
			}
			if len(targets) == 0 {
				continue
			}
			for parent := range p.Query(ctx, nostr.Filter{Tags: nostr.TagMap{name: targets}}, 1) {
				if err := p.parent(ctx, &d, parent, parity, false); err != nil {
					return d, err
				}
			}
		}
	}
	if direct || len(d.Parents) > 0 {
		if in.Origin != historical && (ev.Kind == nostr.KindGitPullRequest || ev.Kind == nostr.KindGitPullRequestUpdate) {
			if key(d.Coordinate) == "" {
				return d, rejected("blocked: PR target has no resolved hosted repository")
			}
			m, err := p.mapping(ctx, d.Coordinate)
			if err != nil {
				return d, err
			}
			if m.Migrating {
				return d, errors.New("repository placement is changing")
			}
			d.RepoPath = p.path(m)
			if d.RepoPath == "" {
				return d, errors.New("repository placement is incomplete")
			}
		}
		return d, nil
	}
	if parity && !collaboration && slices.Contains(p.Config.AdmissionOwnerKeys(), ev.PubKey) {
		return d, nil
	}
	if parity && in.Origin == Sync && missingReference {
		return d, prerequisite("blocked: referenced repository or event is not available")
	}
	if collaboration {
		return d, rejected("blocked: collaboration events must reference a hosted repository or accepted issue/patch/PR")
	}
	return d, rejected("blocked: event must reference a hosted repository or accepted event")
}

func (p Rules) visibleAnnouncement(ctx context.Context, c nostrauthz.RepositoryCoordinate) bool {
	pk, err := nostr.PubKeyFromHex(c.OwnerPubkey)
	if err != nil {
		return false
	}
	for ann := range p.Query(ctx, nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}, Authors: []nostr.PubKey{pk}, Tags: nostr.TagMap{"d": []string{c.RepoID}}}, 1) {
		if ann.PubKey == pk && ann.Kind == nostr.KindRepositoryAnnouncement && ann.Tags.GetD() == c.RepoID {
			return true
		}
	}
	return false
}

func (p Rules) parent(ctx context.Context, d *Decision, parent nostr.Event, parity, direct bool) error {
	if p.CoordinateOf != nil {
		raw, visible, err := p.CoordinateOf(ctx, parent)
		if err != nil {
			return err
		}
		if !visible {
			return nil
		}
		if raw != "" {
			c, err := nostrauthz.ParseRepositoryCoordinate(raw)
			if err != nil {
				return err
			}
			if parity {
				if err := p.restrict(c); err != nil {
					return err
				}
			}
			if parity && (parent.Kind == nostr.KindGitPullRequest || parent.Kind == nostr.KindGitPullRequestUpdate) {
				contributor, err := p.Ledger.IsContributorAdmission(ctx, parent.ID.Hex())
				if err != nil {
					return err
				}
				if contributor {
					if !p.visibleAnnouncement(ctx, c) {
						return nil
					}
					if _, err := p.Ledger.GetProvisionedMappingByRepoAddr(ctx, c.OwnerPubkey, c.RepoID); err != nil {
						if errors.Is(err, sql.ErrNoRows) {
							return nil
						}
						return err
					}
				}
			}
			if !direct && key(d.Coordinate) == "" {
				d.Coordinate = c
			}
		}
	}
	d.Parents = append(d.Parents, parent.ID.Hex())
	return nil
}

func parseAddress(raw string) (kind nostr.Kind, pk nostr.PubKey, d string, ok bool) {
	parts := strings.SplitN(raw, ":", 3)
	if len(parts) != 3 {
		return
	}
	k, err := strconv.ParseUint(parts[0], 10, 16)
	if err != nil {
		return
	}
	kind = nostr.Kind(k)
	if !kind.IsAddressable() {
		return
	}
	pk, err = nostr.PubKeyFromHex(parts[1])
	if err != nil {
		return
	}
	return kind, pk, parts[2], true
}
