package config

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// ParityConfig is boot-only. W0 validates configuration but does not wire or
// advertise any of these capabilities.
type ParityConfig struct {
	GRASP02Enabled, GRASP03Enabled, GRASP05Enabled, GRASP06Enabled, GRASP08Enabled      bool
	GRASPLifecycleEnabled, GRASPDeletionDisrespector                                    bool
	GRASPRepoBlacklist, GRASPRepoWhitelist, GRASPArchiveWhitelist, GRASPArchiveServices []string
	GRASPArchiveAll, GRASPArchiveReadOnly                                               bool
	GRASPArchiveMaxRepos, GRASPArchiveMaxBytes                                          int64
	GRASP03BootstrapRelays                                                              []string
	GRASSPRSRoot                                                                        string
	GRASSPRSMaxPushBytes, GRASSPRSMaxRefs, GRASSPRSMaxDiskBytes                         int64
	GRASPPrivateMembers                                                                 []string
	GRASPPrivatePublicOrigin                                                            string
	GRASPHoldingRetention                                                               time.Duration
	GRASPBlossomKeeperURL, GRASPBlossomKeeperSignerFile                                 string
	GRASPBlossomMemberBytes, GRASPBlossomNonmemberBytes                                 int64
	GRASPServiceSignerFile, GRASPCICoordinatorSignerFile, GRASPCIActSignerFile          string
	GRASPCIEnabled, GRASPCINixEnabled                                                   bool
	GRASPCIExecutionPolicy, GRASPCIStateMode                                            string
	GRASPCIRelays, GRASPCIActSelectors                                                  []string
	GRASPCIActExecutorFile                                                              string
	GRASPCIActExecutor                                                                  *ActExecutorManifest
	GRASPCIProviderPubkeys, GRASPCISecretProviderPubkeys, GRASPCISecretInboxRelays      []string
	GRASPPrivateCIBunkerRelays                                                          []string
	GRASPCISecretStorageKeyFile, GRASPCIOperatorSecretsFile                             string

	prsRootExplicit, bootstrapRelaysExplicit, ciRelaysExplicit bool
	admissionOwnerKeys                                         []nostr.PubKey
	ciCoordinatorPub, ciActPub, servicePub, keeperPub          nostr.PubKey
}

func (c *Config) loadParity() error {
	p := &c.ParityConfig
	p.GRASPArchiveReadOnly = true
	for _, setting := range []struct {
		key string
		dst *bool
	}{
		{"GRASP02_ENABLED", &p.GRASP02Enabled}, {"GRASP03_ENABLED", &p.GRASP03Enabled},
		{"GRASP05_ENABLED", &p.GRASP05Enabled}, {"GRASP06_ENABLED", &p.GRASP06Enabled},
		{"GRASP08_ENABLED", &p.GRASP08Enabled}, {"GRASP_LIFECYCLE_ENABLED", &p.GRASPLifecycleEnabled},
		{"GRASP_ARCHIVE_ALL", &p.GRASPArchiveAll}, {"GRASP_ARCHIVE_READ_ONLY", &p.GRASPArchiveReadOnly},
		{"GRASP_DELETION_DISRESPECTOR", &p.GRASPDeletionDisrespector},
		{"GRASP_CI_ENABLED", &p.GRASPCIEnabled}, {"GRASP_CI_NIX_ENABLED", &p.GRASPCINixEnabled},
	} {
		if raw, set := os.LookupEnv(setting.key); set {
			value, err := strconv.ParseBool(strings.TrimSpace(raw))
			if err != nil {
				return fmt.Errorf("%s must be a boolean", setting.key)
			}
			*setting.dst = value
		}
	}
	if p.GRASPCIEnabled {
		p.GRASPCIActExecutorFile = strings.TrimSpace(os.Getenv("GRASP_CI_ACT_EXECUTOR_FILE"))
		if p.GRASPCIActExecutorFile != "" {
			manifest, err := LoadActExecutorManifest(p.GRASPCIActExecutorFile)
			if err != nil {
				return fmt.Errorf("GRASP_CI_ACT_EXECUTOR_FILE: %w", err)
			}
			p.GRASPCIActExecutor = manifest
		}
	}
	for _, setting := range []struct {
		key           string
		dst           *int64
		fallback, max int64
	}{
		{"GRASP_ARCHIVE_MAX_REPOS", &p.GRASPArchiveMaxRepos, 128, 1 << 20},
		{"GRASP_ARCHIVE_MAX_BYTES", &p.GRASPArchiveMaxBytes, 16 << 30, 1 << 50},
		{"GRASP_PRS_MAX_PUSH_BYTES", &p.GRASSPRSMaxPushBytes, 128 << 20, 1 << 40},
		{"GRASP_PRS_MAX_REFS", &p.GRASSPRSMaxRefs, 64, 65536},
		{"GRASP_PRS_MAX_DISK_BYTES", &p.GRASSPRSMaxDiskBytes, 10 << 30, 1 << 50},
		{"GRASP_BLOSSOM_MEMBER_BYTES", &p.GRASPBlossomMemberBytes, 50 << 30, 1<<63 - 1},
		{"GRASP_BLOSSOM_NONMEMBER_BYTES", &p.GRASPBlossomNonmemberBytes, 10 << 30, 1<<63 - 1},
	} {
		*setting.dst = setting.fallback
		if raw, set := os.LookupEnv(setting.key); set {
			value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
			if err != nil || value <= 0 || value > setting.max {
				return fmt.Errorf("%s must be between 1 and %d", setting.key, setting.max)
			}
			*setting.dst = value
		}
	}
	p.GRASPHoldingRetention = 90 * 24 * time.Hour
	if raw, set := os.LookupEnv("GRASP_HOLDING_RETENTION"); set {
		value, err := time.ParseDuration(strings.TrimSpace(raw))
		if err != nil || value <= 0 {
			return fmt.Errorf("GRASP_HOLDING_RETENTION must be a positive duration")
		}
		p.GRASPHoldingRetention = value
	}
	for _, setting := range []struct {
		key      string
		dst      *string
		fallback string
	}{
		{"GRASP_PRS_ROOT", &p.GRASSPRSRoot, ""}, {"GRASP_PRIVATE_PUBLIC_ORIGIN", &p.GRASPPrivatePublicOrigin, ""},
		{"GRASP_BLOSSOM_KEEPER_URL", &p.GRASPBlossomKeeperURL, ""}, {"GRASP_BLOSSOM_KEEPER_SIGNER_FILE", &p.GRASPBlossomKeeperSignerFile, ""},
		{"GRASP_SERVICE_SIGNER_FILE", &p.GRASPServiceSignerFile, ""}, {"GRASP_CI_COORDINATOR_SIGNER_FILE", &p.GRASPCICoordinatorSignerFile, ""},
		{"GRASP_CI_ACT_SIGNER_FILE", &p.GRASPCIActSignerFile, ""}, {"GRASP_CI_EXECUTION_POLICY", &p.GRASPCIExecutionPolicy, "automatic"},
		{"GRASP_CI_SECRET_STORAGE_KEY_FILE", &p.GRASPCISecretStorageKeyFile, ""}, {"GRASP_CI_OPERATOR_SECRETS_FILE", &p.GRASPCIOperatorSecretsFile, ""},
		{"GRASP_CI_STATE_MODE", &p.GRASPCIStateMode, "single"},
	} {
		*setting.dst = setting.fallback
		if raw, set := os.LookupEnv(setting.key); set {
			*setting.dst = strings.TrimSpace(raw)
		}
	}
	for _, setting := range []struct {
		key       string
		dst       *[]string
		normalize func(string) (string, bool)
	}{
		{"GRASP_REPO_BLACKLIST", &p.GRASPRepoBlacklist, parityMatch}, {"GRASP_REPO_WHITELIST", &p.GRASPRepoWhitelist, parityMatch},
		{"GRASP_ARCHIVE_WHITELIST", &p.GRASPArchiveWhitelist, parityMatch}, {"GRASP_ARCHIVE_SERVICES", &p.GRASPArchiveServices, parityHostname},
		{"GRASP03_BOOTSTRAP_RELAYS", &p.GRASP03BootstrapRelays, parityRelay}, {"GRASP_PRIVATE_MEMBERS", &p.GRASPPrivateMembers, parityPubkey},
		{"GRASP_CI_RELAYS", &p.GRASPCIRelays, parityRelay}, {"GRASP_CI_ACT_SELECTORS", &p.GRASPCIActSelectors, parityActSelector},
		{"GRASP_CI_PROVIDER_PUBKEYS", &p.GRASPCIProviderPubkeys, parityPubkey}, {"GRASP_CI_SECRET_PROVIDER_PUBKEYS", &p.GRASPCISecretProviderPubkeys, parityPubkey},
		{"GRASP_CI_SECRET_INBOX_RELAYS", &p.GRASPCISecretInboxRelays, parityRelay},
		{"GRASP_PRIVATE_CI_BUNKER_RELAYS", &p.GRASPPrivateCIBunkerRelays, parityRelay},
	} {
		raw := strings.TrimSpace(os.Getenv(setting.key))
		if raw == "" {
			continue
		}
		seen := make(map[string]bool)
		for _, item := range strings.Split(raw, ",") {
			value, ok := setting.normalize(strings.TrimSpace(item))
			if !ok {
				return fmt.Errorf("%s contains an invalid entry", setting.key)
			}
			if !seen[value] {
				*setting.dst = append(*setting.dst, value)
				seen[value] = true
			}
		}
	}
	p.prsRootExplicit = p.GRASSPRSRoot != ""
	p.bootstrapRelaysExplicit = len(p.GRASP03BootstrapRelays) > 0
	p.ciRelaysExplicit = len(p.GRASPCIRelays) > 0
	if !p.prsRootExplicit {
		root, err := filepath.Abs(filepath.Join(filepath.Dir(c.DBPath), "prs"))
		if err != nil {
			return fmt.Errorf("determine default GRASP_PRS_ROOT: %w", err)
		}
		p.GRASSPRSRoot = root
	}
	if err := c.validateParitySettings(); err != nil {
		return err
	}
	if p.GRASP06Enabled || p.prsRootExplicit {
		return validatePRSRoot(p.GRASSPRSRoot, c.GiteaRepositoriesDir, c.EmbeddedRelayDB, c.DBPath)
	}
	return nil
}

func (c *Config) validateParitySettings() error {
	p := &c.ParityConfig
	profiles := p.GRASP02Enabled || p.GRASP03Enabled || p.GRASP05Enabled || p.GRASP06Enabled || p.GRASP08Enabled
	keeper := p.GRASPBlossomKeeperURL != "" || p.GRASPBlossomKeeperSignerFile != ""
	if (profiles || keeper || p.GRASPLifecycleEnabled || p.GRASPCIEnabled || p.GRASPCINixEnabled) && !parityFullBuild {
		return fmt.Errorf("GRASP parity requires build tag 'full'")
	}
	if (p.GRASP03Enabled || p.GRASP05Enabled || p.GRASP06Enabled || p.GRASP08Enabled) && !p.GRASP02Enabled {
		return fmt.Errorf("GRASP03_ENABLED, GRASP05_ENABLED, GRASP06_ENABLED and GRASP08_ENABLED require GRASP02_ENABLED")
	}
	if p.GRASPLifecycleEnabled && !p.GRASP02Enabled {
		return fmt.Errorf("GRASP_LIFECYCLE_ENABLED requires GRASP02_ENABLED")
	}
	if p.GRASP06Enabled && p.GRASP08Enabled {
		return fmt.Errorf("GRASP06_ENABLED cannot be combined with GRASP08_ENABLED")
	}
	if profiles && p.GRASPServiceSignerFile == "" {
		return fmt.Errorf("GRASP_SERVICE_SIGNER_FILE is required for GRASP-02/03/05/06/08")
	}
	if p.GRASPPrivatePublicOrigin == "" && p.GRASP08Enabled {
		p.GRASPPrivatePublicOrigin = c.GraspPublicURL
	}
	if p.GRASPPrivatePublicOrigin != "" || p.GRASP08Enabled {
		origin, ok := parityHTTPSOrigin(p.GRASPPrivatePublicOrigin)
		if !ok {
			return fmt.Errorf("GRASP_PRIVATE_PUBLIC_ORIGIN must be a canonical HTTPS origin")
		}
		p.GRASPPrivatePublicOrigin = origin
	}
	if p.GRASP08Enabled && len(p.GRASPPrivateMembers) == 0 {
		return fmt.Errorf("GRASP_PRIVATE_MEMBERS is required when GRASP08_ENABLED=true")
	}
	if keeper {
		if p.GRASPBlossomKeeperURL == "" || p.GRASPBlossomKeeperSignerFile == "" {
			return fmt.Errorf("GRASP_BLOSSOM_KEEPER_URL and GRASP_BLOSSOM_KEEPER_SIGNER_FILE must be configured together")
		}
		origin, ok := parityHTTPSOrigin(p.GRASPBlossomKeeperURL)
		if !ok {
			return fmt.Errorf("GRASP_BLOSSOM_KEEPER_URL must be an HTTPS origin")
		}
		// This deployment has no approved private Blossom origin binding.
		if p.GRASP08Enabled {
			return fmt.Errorf("GRASP-08 cannot use an unapproved Blossom keeper origin")
		}
		p.GRASPBlossomKeeperURL = origin
	}
	if p.GRASPCIExecutionPolicy != "automatic" && p.GRASPCIExecutionPolicy != "request-required" {
		return fmt.Errorf("GRASP_CI_EXECUTION_POLICY must be automatic or request-required")
	}
	if p.GRASPCIStateMode != "single" && p.GRASPCIStateMode != "shared" {
		return fmt.Errorf("GRASP_CI_STATE_MODE must be single or shared")
	}
	if p.GRASPCIStateMode == "shared" && c.PostgresDSN == "" {
		return fmt.Errorf("GRASP_CI_STATE_MODE=shared requires POSTGRES_DSN")
	}
	if p.GRASPCIEnabled && p.GRASPCICoordinatorSignerFile == "" {
		return fmt.Errorf("GRASP_CI_COORDINATOR_SIGNER_FILE is required when GRASP_CI_ENABLED=true")
	}
	if len(p.GRASPCIActSelectors) > 0 && p.GRASPCIActSignerFile == "" {
		return fmt.Errorf("GRASP_CI_ACT_SELECTORS requires GRASP_CI_ACT_SIGNER_FILE")
	}
	if p.GRASPCINixEnabled && (!p.GRASPCIEnabled || p.GRASP08Enabled || len(p.GRASPCIProviderPubkeys) == 0) {
		return fmt.Errorf("GRASP_CI_NIX_ENABLED requires public GRASP_CI_ENABLED and GRASP_CI_PROVIDER_PUBKEYS")
	}
	if p.GRASP08Enabled && c.LoomEnabled && c.LoomDispatchMode != "local" {
		return fmt.Errorf("remote Loom dispatch cannot be combined with GRASP08_ENABLED")
	}
	if (len(p.GRASPCISecretInboxRelays) > 0) != (p.GRASPCISecretStorageKeyFile != "") {
		return fmt.Errorf("GRASP_CI_SECRET_INBOX_RELAYS and GRASP_CI_SECRET_STORAGE_KEY_FILE must be configured together")
	}
	providers := make(map[string]bool)
	for _, key := range p.GRASPCIProviderPubkeys {
		providers[key] = true
	}
	for _, key := range p.GRASPCISecretProviderPubkeys {
		if !providers[key] {
			return fmt.Errorf("GRASP_CI_SECRET_PROVIDER_PUBKEYS must be a subset of GRASP_CI_PROVIDER_PUBKEYS")
		}
	}
	return c.validateParityCredentials()
}

// ValidateParityStartup checks effective topology after the persisted policy
// overlay. Connectivity, destination trust and private ingress require live
// enforcement by the later owning work streams, not a boot-time DNS probe.
func (c *Config) ValidateParityStartup() error {
	p := &c.ParityConfig
	if !p.bootstrapRelaysExplicit {
		p.GRASP03BootstrapRelays = append([]string(nil), c.RelayURLs...)
	}
	if !p.ciRelaysExplicit && !p.GRASP08Enabled {
		p.GRASPCIRelays = append([]string(nil), c.RelayURLs...)
	}
	if (p.GRASP02Enabled || p.GRASP03Enabled || p.GRASP05Enabled || p.GRASP06Enabled || p.GRASP08Enabled || p.GRASPLifecycleEnabled || p.GRASPCIEnabled || p.GRASPBlossomKeeperURL != "") && !c.EmbeddedRelay {
		return fmt.Errorf("GRASP parity requires an enabled embedded relay")
	}
	if p.GRASPCIEnabled && len(c.CITriggerRepos) == 0 {
		return fmt.Errorf("GRASP_CI_ENABLED requires CI_TRIGGER_REPOS")
	}
	if p.GRASPCIEnabled && p.GRASP08Enabled && !p.ciRelaysExplicit {
		return fmt.Errorf("private CI requires explicit protected GRASP_CI_RELAYS")
	}
	if p.GRASPCINixEnabled && len(p.GRASPCIRelays) == 0 {
		return fmt.Errorf("GRASP_CI_NIX_ENABLED requires discovery relays")
	}
	for _, group := range []struct {
		key     string
		urls    []string
		enabled bool
	}{
		{"GRASP03_BOOTSTRAP_RELAYS", p.GRASP03BootstrapRelays, p.GRASP03Enabled},
		{"GRASP_CI_RELAYS", p.GRASPCIRelays, p.GRASPCIEnabled},
		{"GRASP_CI_SECRET_INBOX_RELAYS", p.GRASPCISecretInboxRelays, true},
		{"GRASP_PRIVATE_CI_BUNKER_RELAYS", p.GRASPPrivateCIBunkerRelays, p.GRASP08Enabled},
	} {
		if !group.enabled {
			continue
		}
		for _, raw := range group.urls {
			if _, ok := parityRelay(raw); !ok || (p.GRASP08Enabled && !strings.HasPrefix(raw, "wss://")) {
				return fmt.Errorf("%s contains an invalid relay for this profile", group.key)
			}
		}
	}
	return nil
}

var (
	parityIdentifier = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	parityDNSLabel   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

func parityMatch(raw string) (string, bool) {
	owner, identifier, pair := strings.Cut(raw, "/")
	if pair || strings.HasPrefix(strings.ToLower(owner), "npub1") {
		typ, value, err := nip19.Decode(owner)
		if err != nil || typ != "npub" || (pair && !parityIdentifier.MatchString(identifier)) {
			return "", false
		}
		pk, ok := value.(nostr.PubKey)
		if !ok || !validParityPubkey(pk) {
			return "", false
		}
		owner = nip19.EncodeNpub(pk)
		if pair {
			return owner + "/" + identifier, true
		}
		return owner, true
	}
	return raw, parityIdentifier.MatchString(raw)
}

func parityHostname(raw string) (string, bool) {
	host := ArchiveServiceHostname(raw)
	if len(host) > 253 || net.ParseIP(host) != nil {
		return "", false
	}
	for _, label := range strings.Split(host, ".") {
		if !parityDNSLabel.MatchString(label) {
			return "", false
		}
	}
	return host, true
}

func parityURL(raw string, schemes ...string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return nil, false
	}
	if port := u.Port(); port != "" {
		if value, err := strconv.ParseUint(port, 10, 16); err != nil || value == 0 {
			return nil, false
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return nil, false
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		if ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			return nil, false
		}
	} else if _, ok := parityHostname(u.Hostname()); !ok {
		return nil, false
	}
	for _, scheme := range schemes {
		if u.Scheme == scheme {
			return u, true
		}
	}
	return nil, false
}

func parityHTTPSOrigin(raw string) (string, bool) {
	u, ok := parityURL(raw, "https")
	if !ok || (u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return "", false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if port := u.Port(); port != "" && port != "443" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return "https://" + host, true
}

func parityRelay(raw string) (string, bool) { _, ok := parityURL(raw, "ws", "wss"); return raw, ok }
func parityPubkey(raw string) (string, bool) {
	if typ, v, err := nip19.Decode(raw); err == nil && typ == "npub" {
		if pk, ok := v.(nostr.PubKey); ok {
			return pk.Hex(), validParityPubkey(pk)
		}
	}
	pk, err := nostr.PubKeyFromHex(raw)
	return pk.Hex(), err == nil && validParityPubkey(pk)
}

func validParityPubkey(pk nostr.PubKey) bool {
	_, err := schnorr.ParsePubKey(pk[:])
	return err == nil
}
func parityActSelector(raw string) (string, bool) {
	label, ok := strings.CutPrefix(raw, "act:")
	return raw, ok && parityIdentifier.MatchString(label) && label == strings.ToLower(label)
}

// AdmissionOwnerKeys returns only public identities; no signer is opened or retained.
func (p ParityConfig) AdmissionOwnerKeys() []nostr.PubKey {
	return append([]nostr.PubKey(nil), p.admissionOwnerKeys...)
}

// CIActorKeys returns the public signer identities validated at boot.
func (p ParityConfig) CIActorKeys() (coordinator, actPublisher, service nostr.PubKey) {
	return p.ciCoordinatorPub, p.ciActPub, p.servicePub
}

func (c *Config) validateParityCredentials() error {
	p := &c.ParityConfig
	p.admissionOwnerKeys = nil
	p.ciCoordinatorPub, p.ciActPub, p.servicePub, p.keeperPub = nostr.PubKey{}, nostr.PubKey{}, nostr.PubKey{}, nostr.PubKey{}
	if p.GRASPServiceSignerFile == "" && p.GRASPCICoordinatorSignerFile == "" && p.GRASPCIActSignerFile == "" &&
		p.GRASPBlossomKeeperSignerFile == "" && p.GRASPCISecretStorageKeyFile == "" && p.GRASPCIOperatorSecretsFile == "" {
		return nil
	}
	pubkeys := make(map[nostr.PubKey]string)
	if typ, v, err := nip19.Decode(c.BridgeNsec); err == nil && typ == "nsec" {
		if sk, ok := v.(nostr.SecretKey); ok {
			pubkeys[sk.Public()] = "BRIDGE_NSEC"
		}
	}
	var files []os.FileInfo
	for _, x := range []struct {
		key, path string
		signer    bool
	}{
		{"GRASP_SERVICE_SIGNER_FILE", p.GRASPServiceSignerFile, true},
		{"GRASP_CI_COORDINATOR_SIGNER_FILE", p.GRASPCICoordinatorSignerFile, true},
		{"GRASP_CI_ACT_SIGNER_FILE", p.GRASPCIActSignerFile, true},
		{"GRASP_BLOSSOM_KEEPER_SIGNER_FILE", p.GRASPBlossomKeeperSignerFile, true},
		{"GRASP_CI_SECRET_STORAGE_KEY_FILE", p.GRASPCISecretStorageKeyFile, false},
		{"GRASP_CI_OPERATOR_SECRETS_FILE", p.GRASPCIOperatorSecretsFile, false},
	} {
		if x.path == "" {
			continue
		}
		if !filepath.IsAbs(x.path) {
			return fmt.Errorf("%s must be absolute", x.key)
		}
		info, err := os.Lstat(x.path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%s must be an owner-only regular file", x.key)
		}
		for _, other := range files {
			if os.SameFile(info, other) {
				return fmt.Errorf("%s must be a separate file", x.key)
			}
		}
		files = append(files, info)
		if !x.signer {
			continue
		}
		sk, err := readParitySigner(x.key, x.path, info)
		if err != nil {
			return err
		}
		pub := sk.Public()
		if previous, ok := pubkeys[pub]; ok {
			return fmt.Errorf("%s must not reuse the %s signer", x.key, previous)
		}
		pubkeys[pub] = x.key
		switch x.key {
		case "GRASP_SERVICE_SIGNER_FILE":
			p.servicePub = pub
		case "GRASP_CI_COORDINATOR_SIGNER_FILE":
			p.ciCoordinatorPub = pub
		case "GRASP_CI_ACT_SIGNER_FILE":
			p.ciActPub = pub
		case "GRASP_BLOSSOM_KEEPER_SIGNER_FILE":
			p.keeperPub = pub
			continue // Never grant the keeper admission-owner privileges.
		default:
			continue
		}
		p.admissionOwnerKeys = append(p.admissionOwnerKeys, pub)
	}
	if p.GRASPCISecretStorageKeyFile != "" {
		key, err := c.OpenCIStorageKey()
		clear(key[:])
		if err != nil {
			return err
		}
	}
	return nil
}

// OpenServiceSigner reopens the dedicated service signer and verifies that
// it still matches the identity validated at boot.
func (p ParityConfig) OpenServiceSigner() (nostr.SecretKey, error) {
	info, err := os.Lstat(p.GRASPServiceSignerFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nostr.SecretKey{}, fmt.Errorf("invalid GRASP_SERVICE_SIGNER_FILE")
	}
	sk, err := readParitySigner("GRASP_SERVICE_SIGNER_FILE", p.GRASPServiceSignerFile, info)
	if err != nil {
		return nostr.SecretKey{}, err
	}
	if len(p.admissionOwnerKeys) == 0 || p.admissionOwnerKeys[0] != sk.Public() {
		return nostr.SecretKey{}, fmt.Errorf("service signer changed after boot validation")
	}
	return sk, nil
}

func (p ParityConfig) OpenBlossomKeeperSigner(bridgePubkey ...string) (nostr.SecretKey, error) {
	const name = "GRASP_BLOSSOM_KEEPER_SIGNER_FILE"
	info, err := os.Lstat(p.GRASPBlossomKeeperSignerFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nostr.SecretKey{}, fmt.Errorf("invalid %s", name)
	}
	sk, err := readParitySigner(name, p.GRASPBlossomKeeperSignerFile, info)
	if err != nil {
		return nostr.SecretKey{}, err
	}
	if sk.Public() != p.keeperPub {
		return nostr.SecretKey{}, fmt.Errorf("keeper signer changed after boot validation")
	}
	for _, pub := range bridgePubkey {
		if strings.EqualFold(pub, sk.Public().Hex()) {
			return nostr.SecretKey{}, fmt.Errorf("keeper signer must differ from connected bridge signer")
		}
	}
	for _, pub := range []nostr.PubKey{p.ciCoordinatorPub, p.ciActPub, p.servicePub} {
		if sk.Public() == pub {
			return nostr.SecretKey{}, fmt.Errorf("keeper signer must differ from service and CI signers")
		}
	}
	return sk, nil
}

func readParitySigner(key, path string, expected os.FileInfo) (nostr.SecretKey, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nostr.SecretKey{}, fmt.Errorf("cannot open %s", key)
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(expected, actual) || actual.Mode().Perm()&0o077 != 0 {
		return nostr.SecretKey{}, fmt.Errorf("%s changed during validation", key)
	}
	data, err := io.ReadAll(io.LimitReader(f, 257))
	defer clear(data)
	if err != nil || len(data) > 256 {
		return nostr.SecretKey{}, fmt.Errorf("cannot read %s", key)
	}
	typ, v, err := nip19.Decode(strings.TrimSpace(string(data)))
	sk, ok := v.(nostr.SecretKey)
	var scalar btcec.ModNScalar
	invalid := scalar.SetBytes((*[32]byte)(&sk)) != 0 || scalar.IsZero()
	scalar.Zero()
	if err != nil || typ != "nsec" || !ok || invalid {
		return nostr.SecretKey{}, fmt.Errorf("%s must contain a valid nsec", key)
	}
	return sk, nil
}

func validatePRSRoot(root string, forbidden ...string) error {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return fmt.Errorf("GRASP_PRS_ROOT must be a clean absolute directory")
	}
	for path := root; ; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if !os.IsNotExist(err) {
			if err != nil || !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
				return fmt.Errorf("GRASP_PRS_ROOT must not traverse symlinks or group/world-writable directories")
			}
			if st, ok := info.Sys().(*syscall.Stat_t); !ok || (st.Uid != 0 && int(st.Uid) != os.Geteuid()) {
				return fmt.Errorf("GRASP_PRS_ROOT has an unsafe owner")
			}
		}
		if filepath.Dir(path) == path {
			break
		}
	}
	for _, path := range forbidden {
		if path == "" {
			continue
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return fmt.Errorf("cannot resolve protected path for GRASP_PRS_ROOT")
		}
		other, _, err := resolveDirectoryAncestor(abs)
		if err != nil {
			return fmt.Errorf("cannot inspect protected path for GRASP_PRS_ROOT")
		}
		if parityContains(root, other) || parityContains(other, root) {
			return fmt.Errorf("GRASP_PRS_ROOT overlaps Gitea, relay or bridge database storage")
		}
	}
	return nil
}

// Resolve symlinks in the existing prefix without creating a scratch directory.
func resolveDirectoryAncestor(path string) (string, os.FileInfo, error) {
	prefix := path
	for {
		info, err := os.Stat(prefix)
		if err == nil {
			actual, err := filepath.EvalSymlinks(prefix)
			rel, _ := filepath.Rel(prefix, path)
			if rel != "." && !info.IsDir() {
				return "", nil, fmt.Errorf("ancestor is not a directory")
			}
			return filepath.Join(actual, rel), info, err
		}
		parent := filepath.Dir(prefix)
		if !os.IsNotExist(err) || parent == prefix {
			return "", nil, err
		}
		if _, err := os.Lstat(prefix); !os.IsNotExist(err) {
			return "", nil, fmt.Errorf("invalid path component")
		}
		prefix = parent
	}
}

func parityContains(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

// OpenCICoordinatorSigner reopens the exact signer validated during boot.
func (p ParityConfig) OpenCICoordinatorSigner() (nostr.SecretKey, error) {
	const role = "GRASP_CI_COORDINATOR_SIGNER_FILE"
	info, err := os.Lstat(p.GRASPCICoordinatorSignerFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nostr.SecretKey{}, fmt.Errorf("invalid %s", role)
	}
	signer, err := readParitySigner(role, p.GRASPCICoordinatorSignerFile, info)
	if err != nil {
		return nostr.SecretKey{}, err
	}
	if signer.Public() != p.ciCoordinatorPub {
		return nostr.SecretKey{}, fmt.Errorf("%s changed after boot validation", role)
	}
	return signer, nil
}

// CIReservedSigningKeys identifies locally configured signing roles that
// cannot be reused by a repository's NIP-46 bunker connection.
func (c Config) CIReservedSigningKeys() []nostr.PubKey {
	keys := []nostr.PubKey{c.servicePub, c.ciCoordinatorPub, c.ciActPub, c.keeperPub}
	if kind, decoded, err := nip19.Decode(c.BridgeNsec); err == nil && kind == "nsec" {
		if sk, ok := decoded.(nostr.SecretKey); ok {
			keys = append(keys, sk.Public())
			clear(sk[:])
		}
	}
	return keys
}

// OpenCIStorageKey rechecks decoded key separation using the actual bytes
// read at worker startup, not file identity or filename alone.
// CIStoragePublicKey detects key reuse without exposing secret storage bytes.
func CIStoragePublicKey(key [32]byte) nostr.PubKey {
	defer clear(key[:])
	var scalar btcec.ModNScalar
	defer scalar.Zero()
	if scalar.SetByteSlice(key[:]) || scalar.IsZero() {
		return nostr.PubKey{}
	}
	return nostr.SecretKey(key).Public()
}

func (c Config) OpenCIStorageKey(activeBridgeKeys ...nostr.PubKey) ([32]byte, error) {
	keyFile, err := os.OpenFile(c.GRASPCISecretStorageKeyFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return [32]byte{}, fmt.Errorf("cannot open CI secret storage key")
	}
	defer keyFile.Close()
	info, err := keyFile.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return [32]byte{}, fmt.Errorf("CI secret storage key must be owner-only and regular")
	}
	raw, err := io.ReadAll(io.LimitReader(keyFile, 128))
	if err != nil {
		return [32]byte{}, fmt.Errorf("cannot read CI secret storage key")
	}
	defer clear(raw)
	var key [32]byte
	if len(raw) == 32 {
		copy(key[:], raw)
	} else {
		input := bytes.TrimSpace(raw)
		if len(input) != 64 {
			return [32]byte{}, fmt.Errorf("CI secret storage key must be 32 raw bytes or 64 hex digits")
		}
		if _, err := hex.Decode(key[:], input); err != nil {
			return [32]byte{}, fmt.Errorf("invalid CI secret storage key hex")
		}
	}

	if key == ([32]byte{}) {
		return [32]byte{}, fmt.Errorf("CI secret storage key must not be zero")
	}
	if pub := CIStoragePublicKey(key); pub != (nostr.PubKey{}) && slices.Contains(activeBridgeKeys, pub) {
		clear(key[:])
		return [32]byte{}, fmt.Errorf("CI secret storage key must not reuse an active bridge signing identity")
	}
	if typ, decoded, err := nip19.Decode(c.BridgeNsec); err == nil && typ == "nsec" {
		if signer, ok := decoded.(nostr.SecretKey); ok && subtle.ConstantTimeCompare(signer[:], key[:]) == 1 {
			clear(key[:])
			return [32]byte{}, fmt.Errorf("GRASP_CI_SECRET_STORAGE_KEY_FILE must not reuse BRIDGE_NSEC key material")
		}
	}
	for _, role := range []struct{ name, path string }{
		{"GRASP_SERVICE_SIGNER_FILE", c.GRASPServiceSignerFile},
		{"GRASP_CI_COORDINATOR_SIGNER_FILE", c.GRASPCICoordinatorSignerFile},
		{"GRASP_CI_ACT_SIGNER_FILE", c.GRASPCIActSignerFile},
		{"GRASP_BLOSSOM_KEEPER_SIGNER_FILE", c.GRASPBlossomKeeperSignerFile},
	} {
		if role.path == "" {
			continue
		}
		info, err := os.Lstat(role.path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			clear(key[:])
			return [32]byte{}, fmt.Errorf("invalid %s", role.name)
		}
		signer, err := readParitySigner(role.name, role.path, info)
		equal := subtle.ConstantTimeCompare(signer[:], key[:]) == 1
		clear(signer[:])
		if err != nil {
			clear(key[:])
			return [32]byte{}, err
		}
		if equal {
			clear(key[:])
			return [32]byte{}, fmt.Errorf("GRASP_CI_SECRET_STORAGE_KEY_FILE must not reuse %s key material", role.name)
		}
	}
	return key, nil
}
