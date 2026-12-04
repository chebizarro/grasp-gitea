package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	marker := filepath.Join(dir, "grasp-trust-profile")
	check := func() error {
		have, err := os.ReadFile(marker)
		if err != nil {
			return err
		}
		if string(have) != want {
			return errors.New("relay storage trust profile mismatch; start a private service on fresh storage; never serve private storage publicly")
		}
		return nil
	}
	if err := check(); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return errors.New("unmarked relay storage contains data; start a private service on fresh storage; legacy public data requires offline verification and enrollment")
	}
	f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return check()
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprint(f, want)
	return errors.Join(err, f.Sync(), f.Close())
}
