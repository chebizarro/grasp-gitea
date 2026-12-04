// Package archiveplacement guards physical routes during the interval between
// starting Gitea creation and durably recording its immutable ID and hook.
package archiveplacement

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func Directory(dbPath string) string { return dbPath + ".archive-placements" }

func marker(dir, owner, repo string) string {
	key := strings.ToLower(owner) + "\x00" + strings.ToLower(repo)
	return filepath.Join(dir, fmt.Sprintf("%x", sha256.Sum256([]byte(key))))
}

func Owned(dir, owner, repo, coordinate string) (bool, error) {
	raw, err := os.ReadFile(marker(dir, owner, repo))
	if os.IsNotExist(err) {
		return false, nil
	}
	return err == nil && string(raw) == coordinate, err
}

func CoordinatePending(dir, coord string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return false, err
		}
		if string(body) == coord {
			return true, nil
		}
	}
	return false, nil
}

func Pending(dir, owner, repo string) (bool, error) {
	_, err := os.Lstat(marker(dir, owner, repo))
	if os.IsNotExist(err) {
		return false, nil
	}
	return err == nil, err
}

// Reserve writes the guard before Gitea can publish the name. Keep it on an
// ambiguous creation outcome; no unlinked repository may be silently adopted.
func Reserve(dir, owner, repo, coordinate string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(dir)); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.WriteString(coordinate)
	err = errors.Join(writeErr, tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	path := marker(dir, owner, repo)
	if err = os.Link(tmp.Name(), path); err != nil {
		if !os.IsExist(err) {
			return err
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if string(body) != coordinate {
			return errors.New("repository name is reserved by another coordinate")
		}
	}
	return syncDirectory(dir)
}

func Release(dir, owner, repo, coordinate string) error {
	path := marker(dir, owner, repo)
	body, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if string(body) != coordinate {
		return nil
	}
	if err = os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return syncDirectory(dir)
}

func syncDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
