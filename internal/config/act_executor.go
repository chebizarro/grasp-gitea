package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"fiatjaf.com/nostr"
)

const ActPinnedVersion = "0.2.99"
const ActRuntimeSocketDir = "/run/grasp-act"
const maxActExecutorFile = 64 << 10

var actImageDigest = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*(?::[0-9]+)?/[a-z0-9][a-z0-9._/-]*@sha256:[a-f0-9]{64}$`)
var actAbsolutePath = regexp.MustCompile(`^/[a-zA-Z0-9_./-]+$`)

type ActExecutorManifest struct {
	SchemaVersion   int                        `json:"schema_version"`
	ContributorLane string                     `json:"contributor_lane,omitempty"`
	Lanes           map[string]ActExecutorLane `json:"lanes"`
}

type ActExecutorLane struct {
	RuntimeEndpoint string               `json:"runtime_endpoint"`
	Image           string               `json:"image"`
	ActBinary       string               `json:"act_binary"`
	ActVersion      string               `json:"act_version"`
	Isolation       string               `json:"isolation"`
	Resources       ActExecutorResources `json:"resources"`
}

type ActExecutorResources struct {
	CPUQuotaMillis int `json:"cpu_quota_millis"`
	MemoryMiB      int `json:"memory_mib"`
	ScratchMiB     int `json:"scratch_mib"`
	OutputBytes    int `json:"output_bytes"`
	PIDs           int `json:"pids"`
	TimeoutSeconds int `json:"timeout_seconds"`
}

// ActLane resolves only selectors explicitly enabled in both boot settings and
// the operator manifest. Missing entries never fall back to a legacy runtime.
func (p ParityConfig) ActLane(selector string) (ActExecutorLane, bool) {
	if p.GRASPCIEnabled && p.GRASPCIActExecutor != nil {
		for _, enabled := range p.GRASPCIActSelectors {
			if enabled == selector {
				lane, ok := p.GRASPCIActExecutor.Lanes[selector]
				return lane, ok
			}
		}
	}
	return ActExecutorLane{}, false
}

func (p ParityConfig) OpenCIActSigner() (nostr.SecretKey, error) {
	const role = "GRASP_CI_ACT_SIGNER_FILE"
	info, err := os.Lstat(p.GRASPCIActSignerFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nostr.SecretKey{}, fmt.Errorf("invalid %s", role)
	}
	key, err := readParitySigner(role, p.GRASPCIActSignerFile, info)
	if err != nil {
		return nostr.SecretKey{}, err
	}
	if key.Public() != p.ciActPub {
		clear(key[:])
		return nostr.SecretKey{}, fmt.Errorf("%s changed after boot validation", role)
	}
	return key, nil
}

func LoadActExecutorManifest(file string) (*ActExecutorManifest, error) {
	if !filepath.IsAbs(file) || filepath.Clean(file) != file {
		return nil, errors.New("manifest file must be an absolute clean path")
	}
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open manifest: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || !ok || (owner.Uid != 0 && owner.Uid != uint32(os.Geteuid())) {
		return nil, errors.New("manifest must be a regular owner-only file owned by root or the bridge account")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxActExecutorFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxActExecutorFile {
		return nil, errors.New("manifest exceeds size limit")
	}
	if err := checkActManifestJSON(json.NewDecoder(bytes.NewReader(data)), 0); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m ActExecutorManifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("manifest must be one JSON object")
	}
	if m.SchemaVersion != 1 || m.Lanes == nil || len(m.Lanes) > 64 {
		return nil, errors.New("expected schema_version 1 and at most 64 lanes")
	}
	for selector, lane := range m.Lanes {
		if _, ok := parityActSelector(selector); !ok {
			return nil, errors.New("invalid lane selector")
		}
		if err := lane.validate(); err != nil {
			return nil, fmt.Errorf("lane %s: %w", selector, err)
		}
	}
	if m.ContributorLane != "" {
		lane, ok := m.Lanes[m.ContributorLane]
		if !ok || lane.Isolation != "hardware-vm" {
			return nil, errors.New("contributor_lane must reference a hardware-vm lane")
		}
	}
	return &m, nil
}

// encoding/json accepts duplicate keys and case-insensitive field names. At
// the trust boundary reject both rather than permit ambiguous review input.
func checkActManifestJSON(d *json.Decoder, depth int) error {
	if depth > 5 {
		return errors.New("manifest nesting too deep")
	}
	tok, err := d.Token()
	if err != nil {
		return err
	}
	if tok == json.Delim('{') {
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			k, ok := key.(string)
			if !ok || k != strings.ToLower(k) || seen[k] {
				return errors.New("noncanonical or duplicate manifest key")
			}
			seen[k] = true
			if err := checkActManifestJSON(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	if _, ok := tok.(json.Delim); ok {
		return errors.New("unexpected manifest structure")
	}
	return nil
}

func (l ActExecutorLane) validate() error {
	socket, ok := strings.CutPrefix(l.RuntimeEndpoint, "unix://")
	if !ok || !actAbsolutePath.MatchString(socket) || !strings.HasPrefix(socket, ActRuntimeSocketDir+"/") || filepath.Clean(socket) != socket || !strings.HasSuffix(socket, ".sock") || filepath.Base(socket) == "docker.sock" {
		return errors.New("runtime must use a dedicated Unix socket under /run/grasp-act, not docker.sock")
	}
	if !actImageDigest.MatchString(l.Image) || strings.Contains(l.Image, "//") {
		return errors.New("image requires a registry/repository and immutable SHA-256 digest")
	}
	repo, _, _ := strings.Cut(l.Image, "@")
	_, repo, _ = strings.Cut(repo, "/")
	if path.Clean(repo) != repo || strings.Contains(repo, "/../") || strings.HasPrefix(repo, "../") {
		return errors.New("invalid image repository")
	}
	if !actAbsolutePath.MatchString(l.ActBinary) || path.Clean(l.ActBinary) != l.ActBinary || l.ActVersion != ActPinnedVersion {
		return errors.New("absolute image binary path and act version 0.2.99 required")
	}
	if l.Isolation != "container" && l.Isolation != "hardware-vm" {
		return errors.New("isolation must be container or hardware-vm")
	}
	r := l.Resources
	if r.CPUQuotaMillis < 100 || r.CPUQuotaMillis > 16000 || r.MemoryMiB < 128 || r.MemoryMiB > 32768 || r.ScratchMiB < 32 || r.ScratchMiB > 32768 || r.OutputBytes < 65536 || r.OutputBytes > 4<<20 || r.PIDs < 16 || r.PIDs > 1024 || r.TimeoutSeconds < 1 || r.TimeoutSeconds > 3600 {
		return errors.New("missing or out-of-range execution resource bounds")
	}
	return nil
}
