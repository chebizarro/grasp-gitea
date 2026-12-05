package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspprivate"
	"github.com/sharegap/grasp-gitea/internal/hooks"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/policy"
	"github.com/sharegap/grasp-gitea/internal/publisher"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/safefetch"
	"github.com/sharegap/grasp-gitea/internal/store"
	"strings"
)

const privateLocalRelay = "ws://in-process/"

func privateGate(profiles []*profileRegistry) *graspprivate.Gate {
	if len(profiles) == 0 || profiles[0] == nil {
		return nil
	}
	return profiles[0].private
}

func privateRelayEndpoint(cfg config.Config) (string, error) {
	origin, err := url.Parse(cfg.GRASPPrivatePublicOrigin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		return "", errors.New("invalid private HTTPS origin")
	}
	return relay.NormalizeEndpoint("wss://" + origin.Host)
}

func validLocalPort(port string) bool {
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n != 0
}

func validatePrivateBoot(cfg *config.Config) error {
	if cfg.GRASP06Enabled || !cfg.GRASP02Enabled || len(cfg.GRASPPrivateMembers) == 0 {
		return errors.New("GRASP-08 requires GRASP-02 and explicit members, and cannot coexist with GRASP-06")
	}
	for _, raw := range cfg.GRASPPrivateMembers {
		key, err := nostr.PubKeyFromHex(raw)
		if err != nil || key == (nostr.PubKey{}) {
			return errors.New("invalid GRASP_PRIVATE_MEMBERS")
		}
	}
	endpoint, err := privateRelayEndpoint(*cfg)
	if err != nil {
		return err
	}
	if cfg.GraspRelayURL != "" {
		relayURL, err := relay.NormalizeEndpoint(cfg.GraspRelayURL)
		if err != nil || relayURL != endpoint {
			return errors.New("GRASP_RELAY_URL must match the private public origin")
		}
	}
	cfg.GraspRelayURL, cfg.GraspPublicURL = endpoint, cfg.GRASPPrivatePublicOrigin
	if _, err := cfg.OpenServiceSigner(); err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(cfg.Listen)
	backend, backendErr := url.Parse(cfg.GiteaURL)
	if err != nil || !validLocalPort(port) || !net.ParseIP(host).IsLoopback() || backendErr != nil || backend.Scheme != "http" || !net.ParseIP(backend.Hostname()).IsLoopback() || !validLocalPort(backend.Port()) || backend.User != nil || backend.RawQuery != "" || backend.Fragment != "" || (backend.Path != "" && backend.Path != "/") {
		return errors.New("GRASP-08 requires loopback-only LISTEN and GITEA_URL with explicit ports")
	}
	if err := policy.RequireGuardedRepositoryIngress(*cfg, cfg.FullProxyEnabled); err != nil {
		return err
	}
	if len(cfg.EdgeSharedSecret) < 43 || cfg.AdminAPIToken == "" {
		return errors.New("GRASP-08 requires an operator edge secret and hook administrator token")
	}
	if cfg.GiteaAdminUser == "" || cfg.GitBackendUser == "" || cfg.GitBackendPassword == "" || strings.EqualFold(cfg.GitBackendUser, cfg.GiteaAdminUser) {
		return errors.New("GRASP-08 requires a dedicated GIT_BACKEND_USER and GIT_BACKEND_PASSWORD distinct from the Gitea administrator")
	}
	if cfg.GRASPBlossomKeeperURL != "" || cfg.SignetBunkerURL != "" {
		return errors.New("GRASP-08 cannot use external Blossom retention or a remote bridge signer")
	}
	return validatePrivateBackend(backend)
}

// The supported topology co-locates Gitea and the TLS edge. Reject a configured
// backend that also answers on a non-loopback interface (including wildcard
// binds); deployment must also disable SSH and remove other edge routes.
func validatePrivateBackend(backend *url.URL) error {
	dialer := net.Dialer{Timeout: 200 * time.Millisecond}
	conn, err := dialer.Dial("tcp", backend.Host)
	if err != nil {
		return errors.New("GRASP-08 loopback Gitea backend is not reachable")
	}
	_ = conn.Close()
	interfaces, err := net.Interfaces()
	if err != nil {
		return errors.New("cannot verify GRASP-08 backend isolation")
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return errors.New("cannot verify GRASP-08 backend interface isolation")
		}
		for _, addr := range addrs {
			ip, _, err := net.ParseCIDR(addr.String())
			if err != nil || ip.IsLoopback() {
				continue
			}
			host := ip.String()
			if ip.To4() == nil && ip.IsLinkLocalUnicast() {
				host += "%" + iface.Name
			}
			conn, err := dialer.Dial("tcp", net.JoinHostPort(host, backend.Port()))
			if err == nil {
				_ = conn.Close()
				return errors.New("GRASP-08 backend port is reachable outside loopback")
			}
		}
	}
	return nil
}

func preparePrivateHooks(st *store.SQLiteStore, installer *hooks.Installer) error {
	mappings, err := st.ListMappings(context.Background())
	if err != nil {
		return err
	}
	for _, m := range mappings {
		if m.Migrating {
			return errors.New("private deployment has an unfinished repository move")
		}
		if m.HookInstalled {
			if err := installer.InstallAt(m.Owner, m.RepoName, m.Npub, m.RepoID); err != nil {
				return fmt.Errorf("install private receive hook: %w", err)
			}
		}
	}
	return nil
}

func privateStatusAuthority(admission *repoadmission.Service) func(context.Context, store.Mapping, nostr.PubKey) (bool, error) {
	return func(ctx context.Context, mapping store.Mapping, actor nostr.PubKey) (bool, error) {
		var pool []nostr.Event
		err := admission.WalkVisible(ctx, nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}, Tags: nostr.TagMap{"d": {mapping.RepoID}}}, func(ev nostr.Event) bool { pool = append(pool, ev); return true })
		if err != nil {
			return false, err
		}
		coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: mapping.Pubkey, RepoID: mapping.RepoID}
		return nostrauthz.NewResolver(pool).IsAuthorized(actor.Hex(), coord.String())
	}
}

func installPrivatePublisher(admission *repoadmission.Service, p *publisher.Service, local string) {
	p.SetPrivateRelay(func(ctx context.Context, ev nostr.Event) error {
		return admission.IngestSync(ctx, ev, local)
	}, func(ctx context.Context, eid nostr.ID) (*nostr.Event, error) {
		var hit *nostr.Event
		err := admission.WalkVisible(ctx, nostr.Filter{IDs: []nostr.ID{eid}}, func(ev nostr.Event) bool { hit = &ev; return false })
		return hit, err
	})
}

// Private CI uses only in-process delivery or the same freshly confirmed,
// currently referenced private peers as repository sync. A signed event in a
// persisted public-mode outbox does not confer permission to dial its relay.
func privateCIDialer(d ciRelayDialer, gate *graspprivate.Gate, key nostr.PubKey) (ciRelayDialer, error) {
	local, err := relay.NewClientForEndpoint(privateLocalRelay, gate.InProcessTransport(key), nil)
	if err != nil {
		return d, err
	}
	d.local = local
	d.privateRemote = func(ctx context.Context, endpoint string) (*relay.Session, error) {
		if !gate.Members.Approves(endpoint) {
			return nil, errors.New("private CI destination is not a current approved peer")
		}
		caps, err := d.remote.Probe(ctx, endpoint)
		if err != nil {
			return nil, err
		}
		gate.Members.Observe(endpoint, caps)
		if !graspprivate.PrivatePeer(endpoint, caps) {
			return nil, &relay.Refusal{Reason: "restricted: refusing public CI destination"}
		}
		return gate.Members.ConnectApproved(ctx, d.remote, endpoint)
	}
	return d, nil
}

func privateGitClient(members *graspprivate.Members, sign relay.AuthSigner) *http.Client {
	client := safefetch.GitHTTPClient()
	client.Transport = graspprivate.GitTransport{Members: members, Base: client.Transport, Sign: sign}
	return client
}
