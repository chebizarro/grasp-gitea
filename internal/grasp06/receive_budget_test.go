package grasp06

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharegap/grasp-gitea/internal/proactivesync"
)

func TestSubmissionPackCountCheckedBeforeReceive(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "rpc"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_ = uploadPkt(f, strings.Repeat("0", 40)+" "+strings.Repeat("a", 40)+" refs/nostr/"+strings.Repeat("b", 64)+"\x00report-status side-band-64k")
	_, _ = f.WriteString("0000PACK")
	_ = binary.Write(f, binary.BigEndian, uint32(2))
	_ = binary.Write(f, binary.BigEndian, uint32(maxPackObjects+1))
	_, _ = f.Seek(0, 0)
	if _, _, _, err = inspectReceive(f, 1); !errors.Is(err, errQuota) {
		t.Fatalf("oversize object count: %v", err)
	}
	if off, _ := f.Seek(0, 1); off != 0 {
		t.Fatal("inspection did not rewind body")
	}
}

func TestSubmissionAllocatedBlocksAndInodes(t *testing.T) {
	dir := t.TempDir()
	unit, err := allocationUnit(dir)
	if err != nil {
		t.Fatal(err)
	}
	sparse := filepath.Join(dir, "sparse")
	f, err := os.Create(sparse)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = f.Truncate(1 << 28); err != nil {
		t.Fatal(err)
	}
	used, n, err := diskUsage(dir, 4*unit, 2, unit)
	if err != nil || n != 2 || used < 2*unit {
		t.Fatalf("allocated usage: %d bytes, %d inodes: %v", used, n, err)
	}
	if _, _, err = diskUsage(dir, 4*unit, 1, unit); !errors.Is(err, errQuota) {
		t.Fatalf("inode limit: %v", err)
	}
}

func TestSubmissionGitFileLimitIsEnforcedInProcess(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	log := slog.Default()
	if _, err := proactivesync.RunLocalGit(ctx, log, dir, nil, nil, gitOutput, "init", "--bare", "--template=", "."); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 65536)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	if _, err := proactivesync.RunLimitedLocalGit(ctx, log, dir, bytes.NewReader(b), gitOutput, 4096, "hash-object", "-w", "--stdin"); err == nil {
		t.Fatal("Git wrote an object larger than RLIMIT_FSIZE")
	}
	if err := filepath.WalkDir(filepath.Join(dir, "objects"), func(path string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		i, e := d.Info()
		if e != nil {
			return e
		}
		if i.Size() > 4096 {
			t.Errorf("oversize artifact: %s = %d", path, i.Size())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSubmissionUploadDoesNotForwardProcessDiagnostics(t *testing.T) {
	var wire, out bytes.Buffer
	_ = uploadPkt(&wire, "\x02local Git progress in /secret/quarantine.git\n")
	_ = uploadPkt(&wire, "\x03fatal: cannot open /secret/quarantine.git\n")
	_ = uploadPkt(&wire, "ERR /secret/quarantine.git\n")
	_ = uploadPkt(&wire, "\x01PACKdata")
	wire.WriteString("0000")
	filter := &uploadWire{dst: &out}
	for _, b := range wire.Bytes() {
		if _, err := filter.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(out.String(), "secret") || !strings.Contains(out.String(), "PACKdata") || !strings.Contains(out.String(), "upload refused") {
		t.Fatalf("unsafe or malformed output %q", out.String())
	}
}
