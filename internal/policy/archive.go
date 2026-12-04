package policy

import "github.com/sharegap/grasp-gitea/internal/config"

func archiveSeed(cfg config.Config) *config.ArchiveLists {
	if !cfg.GRASP05Enabled {
		return nil
	}
	lists := cfg.ParityConfig.ArchiveLists()
	return &lists
}

func (s *Store) ArchiveLists(fallback config.ParityConfig) config.ArchiveLists {
	if p := s.Current(); p != nil {
		return p.Archive
	}
	return fallback.ArchiveLists()
}
