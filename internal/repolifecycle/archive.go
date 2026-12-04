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
func WriteArchive(ctx context.Context, archiveBase, relative, repository string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p := strings.Split(filepath.ToSlash(relative), "/")
	if len(p) != 3 || p[0] != ".archive" || !pathComponent(p[1]) || !pathComponent(p[2]) || !strings.HasSuffix(p[2], ".tar.gz") {
		return errors.New("invalid lifecycle archive path")
	}
	dest, err := os.OpenRoot(archiveBase)
	if err != nil {
		return err
	}
	defer dest.Close()
	dir := filepath.Join(p[0], p[1])
	if err := dest.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if fi, err := dest.Lstat(relative); err == nil {
		if !fi.Mode().IsRegular() {
			return errors.New("lifecycle archive is not a regular file")
		}
		return syncArchiveDirs(dest, dir)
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
	zip := gzip.NewWriter(tmp)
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
	return syncArchiveDirs(dest, dir)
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
	fi, err := root.Lstat(relative)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("lifecycle archive is not a regular file")
	}
	if err := root.Remove(relative); err != nil {
		return err
	}
	return syncArchiveDirs(root, filepath.Join(p[0], p[1]))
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
