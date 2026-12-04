package grasp06

import (
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const maxPackObjects = 65536
const maxScratchEntries = 262144

// A packed-only receive/fetch can write one pack and its index, with temporary
// copies, lockfiles and rename overlap. Reverse indexes and maintenance are off.
const packFileAllowance = 8
const bareEntries = 48

var packedOnly = []string{"-c", "pack.writeReverseIndex=false", "-c", "pack.writeBitmaps=false", "-c", "core.multiPackIndex=false", "-c", "core.logAllRefUpdates=false", "-c", "receive.shallowUpdate=false", "-c", "receive.advertisePushOptions=false"}

type receiveCommands struct {
	refs     map[string]string // full ref -> expected object
	sideband bool
}

// Inspect command boundaries and the pack header before Git opens quarantine.
// The object-count bound also bounds the index. Git remains responsible for
// verifying the entire pack, object graph and hash.
func inspectReceive(f *os.File, maxRefs int) (cmd receiveCommands, packBytes int64, objects uint32, err error) {
	defer func() {
		_, e := f.Seek(0, io.SeekStart)
		if err == nil {
			err = e
		}
	}()
	cmd.refs = map[string]string{}
	for {
		var prefix [4]byte
		if _, e := io.ReadFull(f, prefix[:]); e != nil {
			return cmd, 0, 0, e
		}
		n, e := strconv.ParseUint(string(prefix[:]), 16, 16)
		if e != nil {
			return cmd, 0, 0, errors.New("invalid Git command framing")
		}
		if n == 0 {
			break
		}
		if n < 4 || n > 4096 {
			return cmd, 0, 0, errors.New("invalid Git command size")
		}
		if len(cmd.refs) >= maxRefs {
			return cmd, 0, 0, errQuota
		}
		p := make([]byte, n-4)
		if _, e = io.ReadFull(f, p); e != nil {
			return cmd, 0, 0, e
		}
		line, caps, capable := strings.Cut(strings.TrimSuffix(string(p), "\n"), "\x00")
		if len(cmd.refs) == 0 && capable {
			for _, v := range strings.Fields(caps) {
				cmd.sideband = cmd.sideband || v == "side-band-64k"
			}
		}
		parts := strings.Split(line, " ")
		if len(parts) != 3 || !fullHex(parts[0], 40) || !fullHex(parts[1], 40) || strings.IndexFunc(parts[2], func(r rune) bool { return r < 33 || r == 127 }) >= 0 || parts[2] == "" {
			return cmd, 0, 0, errors.New("invalid Git command")
		}
		if _, dup := cmd.refs[parts[2]]; dup {
			return cmd, 0, 0, errors.New("duplicate Git command")
		}
		cmd.refs[parts[2]] = parts[1]
	}
	if len(cmd.refs) == 0 {
		return cmd, 0, 0, nil
	}
	off, e := f.Seek(0, io.SeekCurrent)
	if e != nil {
		return cmd, 0, 0, e
	}
	info, e := f.Stat()
	if e != nil {
		return cmd, 0, 0, e
	}
	if info.Size() == off {
		return cmd, 0, 0, nil
	}
	var header [12]byte
	if _, e = io.ReadFull(f, header[:]); e != nil {
		return cmd, 0, 0, e
	}
	version := binary.BigEndian.Uint32(header[4:8])
	if string(header[:4]) != "PACK" || (version != 2 && version != 3) {
		return cmd, 0, 0, errors.New("invalid Git pack header")
	}
	objects = binary.BigEndian.Uint32(header[8:])
	if objects > maxPackObjects {
		return cmd, 0, objects, errQuota
	}
	return cmd, info.Size() - off, objects, nil
}

func allocationUnit(path string) (int64, error) {
	var info syscall.Statfs_t
	if err := syscall.Statfs(path, &info); err != nil {
		return 0, err
	}
	return max(4096, int64(info.Bsize)), nil
}

func roundBlocks(n, unit int64) int64 { return (n + unit - 1) / unit * unit }

// Charge actual allocated blocks and at least a block per inode. No symlinks
// or special files are followed; directories and sparse files aren't free.
func diskUsage(path string, bytes int64, entries int, unit int64) (int64, int, error) {
	var used int64
	var count int
	err := filepath.WalkDir(path, func(_ string, entry fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return errQuota
		}
		info, e := entry.Info()
		if e != nil {
			return e
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errQuota
		}
		used += max(unit, int64(st.Blocks)*512)
		count++
		if used > bytes || count > entries {
			return errQuota
		}
		return nil
	})
	return used, count, err
}

func (s *Service) roomLocked(maintenance bool) (int64, int, error) {
	limit := s.maxDisk
	// Keep space to compact a served repository even after anonymous intake
	// exhausted its allowance. Git mutation and compaction share the writer gate.
	if !maintenance {
		limit /= 2
	}
	entries := maxScratchEntries - s.reservedEntries
	limit -= s.reserved
	used, count, err := diskUsage(s.root, limit, entries, s.blockSize)
	return limit - used, entries - count, err
}

func (s *Service) reserve(bytes int64, entries int) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	room, num, err := s.roomLocked(false)
	if err != nil || room < bytes || num < entries {
		return nil, errQuota
	}
	s.reserved += bytes
	s.reservedEntries += entries
	return func() { s.mu.Lock(); defer s.mu.Unlock(); s.reserved -= bytes; s.reservedEntries -= entries }, nil
}

// Limit each pack artifact in the kernel and reserve its maximum aggregate
// footprint plus the fixed bare layout and the validated command fanout.
func (s *Service) acquireReceive(pack int64, objects uint32, refs int) (int64, func(), error) {
	// Allow enough in the smaller shell units while budgeting the maximum.
	maxFile := roundBlocks(2*max(pack+1024, int64(objects)*64+8192), s.blockSize)
	entries := bareEntries + packFileAllowance + 3*refs
	release, err := s.reserve(maxFile*packFileAllowance+int64(entries)*s.blockSize, entries)
	return maxFile, release, err
}

func (s *Service) transferLimitLocked(maintenance bool) (int64, error) {
	room, entries, err := s.roomLocked(maintenance)
	if err != nil || entries < bareEntries+packFileAllowance || room <= int64(bareEntries+packFileAllowance)*s.blockSize {
		return 0, errQuota
	}
	cap := (room - int64(bareEntries+packFileAllowance)*s.blockSize) / packFileAllowance / s.blockSize * s.blockSize
	if cap < s.blockSize {
		return 0, errQuota
	}
	return cap, nil
}
