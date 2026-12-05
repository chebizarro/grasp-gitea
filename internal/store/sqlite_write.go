package store

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/mattn/go-sqlite3"
)

// ErrAdmissionBusy means SQLite could not finish a storage operation within
// its configured busy budget. It is an operational error, not an event refusal.
var ErrAdmissionBusy = errors.New("repository admission storage busy; retry event")

func retryableAdmissionStorage(err error) error {
	var sqliteErr sqlite3.Error
	if errors.As(err, &sqliteErr) && sqliteErr.Code == sqlite3.ErrBusy {
		return fmt.Errorf("%w: %w", ErrAdmissionBusy, err)
	}
	return err
}

func sqliteStoreDSN(path string) (string, error) {
	name, query := path, ""
	if i := strings.IndexByte(path, '?'); i >= 0 {
		name, query = path[:i], path[i+1:]
	}
	options, err := url.ParseQuery(query)
	if err != nil {
		return "", err
	}
	// Explicit store transactions mutate state. Take SQLite's single writer
	// reservation before any SELECT in those transactions. Its existing busy
	// handler waits for competing writers here, not on a WAL snapshot upgrade
	// that can never succeed. Keep pooled stand-alone WAL reads concurrent.
	options.Set("_txlock", "immediate")
	// Apply per connection: deleted/replaced secret-frontier cells must be zeroed.
	options.Set("_secure_delete", "on")
	return name + "?" + options.Encode(), nil
}
