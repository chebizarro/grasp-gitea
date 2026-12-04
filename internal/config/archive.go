package config

import (
	"fmt"
	"slices"
	"strings"
)

// ArchiveLists is the live, non-secret portion of GRASP-05 policy.
type ArchiveLists struct {
	Blacklist []string `json:"blacklist,omitempty"`
	Whitelist []string `json:"whitelist,omitempty"`
	Services  []string `json:"services,omitempty"`
}

func (p ParityConfig) ArchiveLists() ArchiveLists {
	return ArchiveLists{Blacklist: slices.Clone(p.GRASPRepoBlacklist), Whitelist: slices.Clone(p.GRASPArchiveWhitelist), Services: slices.Clone(p.GRASPArchiveServices)}
}

func (a ArchiveLists) Clone() ArchiveLists {
	return ArchiveLists{slices.Clone(a.Blacklist), slices.Clone(a.Whitelist), slices.Clone(a.Services)}
}

func (a ArchiveLists) Validate() error {
	for _, entries := range [][]string{a.Blacklist, a.Whitelist} {
		for _, entry := range entries {
			if normalized, ok := parityMatch(entry); !ok || normalized != entry {
				return fmt.Errorf("invalid archive policy repository match %q", entry)
			}
		}
	}
	for _, entry := range a.Services {
		if normalized, ok := parityHostname(entry); !ok || normalized != entry {
			return fmt.Errorf("invalid archive policy service domain %q", entry)
		}
	}
	return nil
}

func ArchiveServiceHostname(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}
