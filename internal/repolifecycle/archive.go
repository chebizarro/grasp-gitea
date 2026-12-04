package repolifecycle

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
)

// ArchiveRequestPath adds immutable request identity so distinct requests at
// the same clock tick cannot share a completed archive.
func ArchiveRequestPath(owner nostr.PubKey, identifier string, parkedAt time.Time, id nostr.ID) (string, error) {
	path, err := ArchivePath(owner, identifier, parkedAt)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(path, ".tar.gz") + "-" + id.Hex() + ".tar.gz", nil
}

// ArchivePath derives an immutable relative path from the parked placement's
// owner and the journal receipt time. Recovery must use the recorded path,
// not choose a timestamp again.
func ArchivePath(owner nostr.PubKey, identifier string, parkedAt time.Time) (string, error) {
	if !pathComponent(identifier) {
		return "", errors.New("invalid archive identifier")
	}
	return filepath.Join(".archive", nip19.EncodeNpub(owner), identifier+"-"+strconv.FormatInt(parkedAt.UnixNano(), 10)+".tar.gz"), nil
}

func pathComponent(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\\x00")
}

// WriteArchive publishes a complete archive by rename, without mutating the
// repository. The caller owns the repository quiesce guard and one journal
// operation for relative; it must persist relative before calling this method.
// archiveBase must be bridge-owned and outside the Gitea-served tree.
type archiveLimits struct {
	input, total    int64
	files, archives int
}

var archiveWriteMu sync.Mutex

func WriteArchive(ctx context.Context, archiveBase, relative, repository string) error {
	return writeArchive(ctx, archiveBase, relative, repository, archiveLimits{2 << 30, 8 << 30, 50000, 4096})
}

func writeArchive(ctx context.Context, archiveBase, relative, repository string, limits archiveLimits) error {
	archiveWriteMu.Lock()
	defer archiveWriteMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	p := strings.Split(filepath.ToSlash(relative), "/")
	if len(p) != 3 || p[0] != ".archive" || !pathComponent(p[1]) || !pathComponent(p[2]) || !strings.HasSuffix(p[2], ".tar.gz") {
		return errors.New("invalid lifecycle archive path")
	}
	base, err := os.OpenRoot(archiveBase)
	if err != nil {
		return err
	}
	defer base.Close()
	archives, err := openArchiveDir(base, p[0], true)
	if err != nil {
		return err
	}
	defer archives.Close()
	dest, err := openArchiveDir(archives, p[1], true)
	if err != nil {
		return err
	}
	defer dest.Close()
	relative = p[2]
	if fi, err := dest.Lstat(relative); err == nil {
		if !fi.Mode().IsRegular() {
			return errors.New("lifecycle archive is not a regular file")
		}
		return syncArchiveRoots(dest, archives, base)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	source, err := os.OpenRoot(repository)
	if err != nil {
		return err
	}
	defer source.Close()
	if _, err := source.Lstat("objects/info/alternates"); err == nil {
		return errors.New("cannot archive a repository with an alternate object database")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	pending := relative + ".pending"
	// A replay owns the same name. Discard only our interrupted staging file,
	// never an earlier committed archive or a directory.
	if fi, err := dest.Lstat(pending); err == nil {
		if !fi.Mode().IsRegular() {
			return errors.New("lifecycle staging path is not a regular file")
		}
		if err := dest.Remove(pending); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tmp, err := dest.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = tmp.Close(); _ = dest.Remove(pending) }()
	remaining, err := archiveSpace(archives, limits)
	if err != nil {
		return err
	}
	zip := gzip.NewWriter(&archiveLimitWriter{w: tmp, remaining: remaining})
	files := 0
	input := int64(0)
	tarball := tar.NewWriter(zip)
	archiveErr := fs.WalkDir(source.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		fi, err := entry.Info()
		if err != nil {
			return err
		}
		if !fi.IsDir() && !fi.Mode().IsRegular() {
			return fmt.Errorf("unsupported Git archive entry: %s", path)
		}
		files++
		if fi.Mode().IsRegular() {
			input += fi.Size()
		}
		if files > limits.files || input > limits.input {
			return errors.New("repository archive input budget exceeded")
		}
		hdr, err := tar.FileInfoHeader(fi, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(filepath.Join("repository.git", path))
		if err := tarball.WriteHeader(hdr); err != nil || fi.IsDir() {
			return err
		}
		f, err := source.Open(path)
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(tarball, archiveReader{ctx: ctx, r: f}, fi.Size())
		return errors.Join(copyErr, f.Close())
	})
	if err := errors.Join(archiveErr, tarball.Close(), zip.Close()); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := dest.Rename(pending, relative); err != nil {
		return err
	}
	return syncArchiveRoots(dest, archives, base)
}

// RemoveArchive expires only a journaled artifact, never a physical repository.
func RemoveArchive(archiveBase, relative string) error {
	p := strings.Split(filepath.ToSlash(relative), "/")
	if len(p) != 3 || p[0] != ".archive" || !pathComponent(p[1]) || !pathComponent(p[2]) || !strings.HasSuffix(p[2], ".tar.gz") {
		return errors.New("invalid lifecycle archive path")
	}
	root, err := os.OpenRoot(archiveBase)
	if err != nil {
		return err
	}
	defer root.Close()
	a, err := openArchiveDir(root, p[0], false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer a.Close()
	dest, err := openArchiveDir(a, p[1], false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dest.Close()
	relative = p[2]
	fi, err := dest.Lstat(relative)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("lifecycle archive is not a regular file")
	}
	if err := dest.Remove(relative); err != nil {
		return err
	}
	return syncArchiveRoots(dest, a, root)
}

func openArchiveDir(root *os.Root, name string, create bool) (*os.Root, error) {
	if create {
		if err := root.Mkdir(name, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		return nil, errors.New("lifecycle archive component is not a real directory")
	}
	child, err := root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	after, err := child.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		child.Close()
		return nil, errors.New("lifecycle archive directory changed while opening")
	}
	return child, nil
}

func syncArchiveRoots(roots ...*os.Root) error {
	for _, r := range roots {
		f, err := r.Open(".")
		if err != nil {
			return err
		}
		if err := errors.Join(f.Sync(), f.Close()); err != nil {
			return err
		}
	}
	return nil
}

func archiveSpace(root *os.Root, limits archiveLimits) (int64, error) {
	remaining, count, entries := limits.total, 0, 0
	err := fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		entries++
		if entries > 2*limits.archives+2 {
			return errors.New("archive directory entry budget exceeded")
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return errors.New("unexpected lifecycle archive entry")
		}
		f, err := d.Info()
		if err != nil {
			return err
		}
		remaining -= f.Size()
		if strings.HasSuffix(path, ".tar.gz") {
			count++
		}
		if remaining <= 0 || count >= limits.archives {
			return errors.New("lifecycle archive storage budget exceeded")
		}
		return nil
	})
	return remaining, err
}

type archiveLimitWriter struct {
	w         io.Writer
	remaining int64
}

func (w *archiveLimitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		return 0, errors.New("lifecycle archive output budget exceeded")
	}
	n, err := w.w.Write(p)
	w.remaining -= int64(n)
	return n, err
}

func syncArchiveDirs(root *os.Root, dir string) error {
	for _, path := range []string{dir, filepath.Dir(dir), "."} {
		f, err := root.Open(path)
		if err != nil {
			return err
		}
		if err := errors.Join(f.Sync(), f.Close()); err != nil {
			return err
		}
	}
	return nil
}

type archiveReader struct {
	ctx context.Context
	r   io.Reader
}

func (r archiveReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}
