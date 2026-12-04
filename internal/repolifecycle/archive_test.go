package repolifecycle

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"fiatjaf.com/nostr"
)

func TestArchiveRejectsSymlinkDirectoryAndEnforcesBudgets(t *testing.T) {
	base, repo := t.TempDir(), t.TempDir()
	var owner nostr.PubKey
	rel, err := ArchivePath(owner, "repo", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "elsewhere"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("elsewhere", filepath.Join(base, ".archive")); err != nil {
		t.Fatal(err)
	}
	if err := WriteArchive(t.Context(), base, rel, repo); err == nil {
		t.Fatal("accepted symlink archive directory")
	}
	if err := os.Remove(filepath.Join(base, ".archive")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "HEAD"), []byte("12345678"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeArchive(t.Context(), base, rel, repo, archiveLimits{4, 4096, 10, 3}); err == nil {
		t.Fatal("accepted over-budget input")
	}
	if err := writeArchive(t.Context(), base, rel, repo, archiveLimits{16, 4096, 10, 1}); err != nil {
		t.Fatal(err)
	}
	another, err := ArchivePath(owner, "repo", time.Unix(101, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeArchive(t.Context(), base, another, repo, archiveLimits{16, 4096, 10, 1}); err == nil {
		t.Fatal("accepted over-budget archive count")
	}
	if _, err := os.Stat(filepath.Join(base, another)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("published over-budget archive: %v", err)
	}
}

func TestWriteArchiveRecoversInterruptedStaging(t *testing.T) {
	base, repo := t.TempDir(), t.TempDir()
	var owner nostr.PubKey
	relative, err := ArchivePath(owner, "project", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	final := filepath.Join(base, relative)
	if err := os.MkdirAll(filepath.Dir(final), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(final+".pending", []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	head := filepath.Join(repo, "HEAD")
	if err := os.WriteFile(head, []byte("ref: refs/heads/main\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteArchive(context.Background(), base, relative, repo); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(final + ".pending"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending archive remains: %v", err)
	}
	if err := os.WriteFile(head, []byte("new contents"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteArchive(context.Background(), base, relative, repo); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(final)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	if _, err := tr.Next(); err != nil {
		t.Fatal(err)
	}
	hdr, err := tr.Next()
	if err != nil || hdr.Name != "repository.git/HEAD" {
		t.Fatalf("HEAD: %v, %v", hdr, err)
	}
	contents, err := io.ReadAll(tr)
	if err != nil || string(contents) != "ref: refs/heads/main\n" {
		t.Fatalf("existing archive was not preserved: %q, %v", contents, err)
	}
	if _, err := tr.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("archive trailer: %v", err)
	}
}

func TestWriteArchiveRejectsIncompleteAlternate(t *testing.T) {
	base, repo := t.TempDir(), t.TempDir()
	var owner nostr.PubKey
	relative, err := ArchivePath(owner, "project", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "objects", "info"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "objects", "info", "alternates"), []byte("../../../shared/objects\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteArchive(context.Background(), base, relative, repo); err == nil {
		t.Fatal("archive did not detect missing external objects")
	}
	if _, err := os.Stat(filepath.Join(base, relative)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("archive published: %v", err)
	}
}

func TestWriteArchiveErrorLeavesNoPublishedData(t *testing.T) {
	base, repo := t.TempDir(), t.TempDir()
	var owner nostr.PubKey
	relative, err := ArchivePath(owner, "project", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(repo, "HEAD")); err != nil {
		t.Fatal(err)
	}
	if err := WriteArchive(context.Background(), base, relative, repo); err == nil {
		t.Fatal("symlink should fail archive")
	}
	for _, name := range []string{relative, relative + ".pending"} {
		if _, err := os.Stat(filepath.Join(base, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("archive entry %q remains: %v", name, err)
		}
	}
}
