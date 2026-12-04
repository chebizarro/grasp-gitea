package archiveplacement

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sync"
)

var ErrArchiveCapacity = errors.New("archive storage capacity exhausted")

// Budget durably reserves a count and a logical-byte high-water mark per
// archived coordinate. The bridge is the sole Git hydration writer.
type Budget struct {
	mu           sync.Mutex
	path         string
	repos, bytes int64
	entries      map[string]int64
}

func OpenBudget(path string, repos, bytes int64) (*Budget, error) {
	if repos <= 0 || bytes <= 0 {
		return nil, errors.New("archive repository and byte limits must be finite and positive")
	}
	b := &Budget{path: path, repos: repos, bytes: bytes, entries: map[string]int64{}}
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(raw, &b.entries); err != nil || b.entries == nil {
			return nil, errors.New("invalid archive capacity ledger")
		}
		for _, n := range b.entries {
			if n <= 0 {
				return nil, errors.New("invalid archive byte reservation")
			}
		}
	}
	return b, nil
}

func (b *Budget) Reserve(coord string, bytes int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	current := b.entries[coord]
	if bytes <= current {
		return nil
	}
	if current == 0 && int64(len(b.entries)) >= b.repos {
		return ErrArchiveCapacity
	}
	left := b.bytes
	for key, n := range b.entries {
		if key != coord {
			if n > left {
				return ErrArchiveCapacity
			}
			left -= n
		}
	}
	if bytes > left {
		return ErrArchiveCapacity
	}
	b.entries[coord] = bytes
	if err := b.save(); err != nil {
		// No Git write is allowed until a reservation is durable. Restore the
		// previous in-memory value so a retry cannot skip persistence.
		if current == 0 {
			delete(b.entries, coord)
		} else {
			b.entries[coord] = current
		}
		return err
	}
	return nil
}

func (b *Budget) Coordinates() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, 0, len(b.entries))
	for coord := range b.entries {
		out = append(out, coord)
	}
	return out
}

func (b *Budget) Release(coord string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	prev, ok := b.entries[coord]
	if !ok {
		return nil
	}
	delete(b.entries, coord)
	if err := b.save(); err != nil {
		b.entries[coord] = prev
		return err
	}
	return nil
}

func (b *Budget) save() error {
	raw, err := json.Marshal(b.entries)
	if err != nil {
		return err
	}
	dir := filepath.Dir(b.path)
	file, err := os.CreateTemp(dir, ".archive-budget-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(raw)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	if err = os.Rename(file.Name(), b.path); err != nil {
		return err
	}
	return syncDirectory(dir)
}

// RepositoryBytes accounts for files already stored in the repository and
// pessimistically adds incoming objects before installing them. A minimum
// allocation covers an empty bare repository and ordinary ref/hook metadata.
func RepositoryBytes(root, incoming, objects string) (int64, error) {
	total := int64(1 << 20)
	measure := func(dir string, skip func(string) bool) error {
		if dir == "" {
			return nil
		}
		return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if skip != nil && skip(path) {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("unexpected archive file %s", path)
			}
			if info.Size() > math.MaxInt64-total {
				return ErrArchiveCapacity
			}
			total += info.Size()
			return nil
		})
	}
	if err := measure(root, nil); err != nil {
		return 0, err
	}
	if err := measure(incoming, func(path string) bool {
		if objects == "" {
			return false
		}
		rel, err := filepath.Rel(incoming, path)
		if err != nil {
			return false
		}
		a, e := os.Stat(filepath.Join(objects, rel))
		i, f := os.Stat(path)
		return e == nil && f == nil && a.Mode().IsRegular() && a.Size() == i.Size()
	}); err != nil {
		return 0, err
	}
	return total, nil
}
