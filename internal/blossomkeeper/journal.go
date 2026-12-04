package blossomkeeper

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/sharegap/grasp-gitea/internal/store"
)

// The SQLite projection can be rebuilt from the feed; this journal cannot be
// inferred from either the projection or the server's list. Only an upload
// acknowledged after a persisted intent confers deletion authority.
type claim struct {
	Size      int64
	Pool      string
	Confirmed bool
}
type journal struct {
	path           string
	Origin, Signer string
	Claims         map[string]claim
}

func openJournal(path, origin, signer string) (*journal, error) {
	j := &journal{path: path, Origin: origin, Signer: signer, Claims: map[string]claim{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return j, nil
	}
	if err != nil {
		return nil, err
	}
	// Decode into an empty value so required identity fields cannot be omitted.
	var disk journal
	if err = json.Unmarshal(raw, &disk); err != nil {
		return nil, err
	}
	if disk.Origin != origin || disk.Signer != signer || disk.Claims == nil {
		return nil, errors.New("Blossom claim journal identity mismatch")
	}
	for digest, c := range disk.Claims {
		if digest == "" || normalizeDigest(digest) != digest || c.Size < 0 || c.Pool != "member" && c.Pool != "nonmember" {
			return nil, errors.New("invalid Blossom claim journal")
		}
	}
	j.Claims = disk.Claims
	return j, nil
}

// replace commits an intent, receipt, or release by atomic rename. Sync both
// the file and its directory before permitting dependent side effects.
func (j *journal) replace(digest string, c *claim) error {
	dir := filepath.Dir(j.path)
	f, err := os.CreateTemp(dir, ".blossom-claims-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	copy := *j
	copy.Claims = make(map[string]claim, len(j.Claims)+1)
	for k, v := range j.Claims {
		copy.Claims[k] = v
	}
	if c == nil {
		delete(copy.Claims, digest)
	} else {
		copy.Claims[digest] = *c
	}
	if err = json.NewEncoder(f).Encode(&copy); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), j.path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return err
	}
	j.Claims = copy.Claims
	return nil
}

func (j *journal) fits(digest string, c claim, q store.BlossomQuotas) bool {
	limit := q.NonMember
	if c.Pool == "member" {
		limit = q.Member
	}
	if c.Size > limit {
		return false
	}
	left := limit - c.Size
	for key, other := range j.Claims {
		if key == digest || other.Pool != c.Pool {
			continue
		}
		if other.Size > left {
			return false
		}
		left -= other.Size
	}
	return true
}
