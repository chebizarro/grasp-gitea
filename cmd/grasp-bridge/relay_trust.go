package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Bind the LMDB directory separately so choosing a fresh SQLite ledger cannot
// reclassify retained relay bytes. Refuse even an initialized unmarked LMDB
// in private mode; there is deliberately no public-to-private import.
func bindRelayTrust(dir string, private bool) error {
	want := "public\n"
	if private {
		want = "private\n"
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	const stagingPrefix = ".grasp-trust-profile-"
	marker := filepath.Join(dir, "grasp-trust-profile")
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	// Serialize profile checks and marker publication without putting a lock
	// file in the directory that must be empty for a first private boot.
	for {
		err := unix.Flock(int(parent.Fd()), unix.LOCK_EX)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		break
	}
	check := func() error {
		have, err := os.ReadFile(marker)
		if err != nil {
			return err
		}
		if string(have) != want {
			return errors.New("relay storage trust profile mismatch; start a private service on fresh storage; never serve private storage publicly")
		}
		// Persist the published directory entry even if another starter won
		// the link and has not synced the directory yet.
		return parent.Sync()
	}
	if err := check(); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if private {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		if len(entries) != 0 {
			return errors.New("unmarked relay storage contains data; start a private service on fresh storage")
		}
	}
	// Publish only complete marker bytes. An exclusive open of the final
	// filename would let simultaneous starters observe an empty marker.
	f, err := os.CreateTemp(dir, stagingPrefix)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = io.WriteString(f, want)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Link(f.Name(), marker); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return check()
}
