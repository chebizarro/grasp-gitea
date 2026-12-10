// Package nixprovider implements the coordinator side of the native Nix
// provider protocol. Providers, not the bridge, execute allocations.
package nixprovider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/bits"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/safefetch"
)

const maxOfferings = 4096
const maxManifestBytes = 1 << 20

type offeringKey struct {
	Provider nostr.PubKey
	Name     string
}

// Candidate carries the exact signed advertisement and an observed relay hint.
// Capacity is advisory: the ledger must recheck active reservations when it
// atomically persists an allocation for this revision.
type Candidate struct {
	Provider         nostr.PubKey
	ID               nostr.ID
	Offering, Relay  string
	Available, Total uint64
	raw              []byte
	secretApproved   bool
}

func (c Candidate) SignedJSON() []byte { return slices.Clone(c.raw) }

type cachedOffering struct {
	Candidate
	created  nostr.Timestamp
	ad       wire.Advertisement
	values   map[string]any
	manifest any
}

// ReservationCount includes current local reservations made for the offering,
// not only this advertisement revision. Zero availability is never overridden.
type ReservationCount func(provider, offering string) uint64

type Selection struct {
	System, Environment string
	Requirements        workflow.Requirements
	Secrets             bool
	Excluded            map[nostr.ID]bool
}

type Catalog struct {
	mu               sync.Mutex
	approved, secret map[nostr.PubKey]bool
	http             *http.Client
	offers           map[offeringKey]cachedOffering
	changed          chan struct{}
	discovery        map[string]bool
}

func NewCatalog(approved, secrets []nostr.PubKey) (*Catalog, error) {
	if len(approved) == 0 || len(approved) > 256 {
		return nil, fmt.Errorf("invalid Nix provider allowlist size")
	}
	c := &Catalog{approved: map[nostr.PubKey]bool{}, secret: map[nostr.PubKey]bool{}, http: safefetch.NewClient(), offers: map[offeringKey]cachedOffering{}, changed: make(chan struct{})}
	for _, k := range approved {
		if k == (nostr.PubKey{}) {
			return nil, fmt.Errorf("empty Nix provider key")
		}
		c.approved[k] = true
	}
	for _, k := range secrets {
		if !c.approved[k] {
			return nil, fmt.Errorf("secret provider is not ordinarily approved")
		}
		c.secret[k] = true
	}
	return c, nil
}

// RequireDiscovery makes production candidates wait for their source relay's EOSE.
func (c *Catalog) RequireDiscovery() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.discovery = map[string]bool{}
	c.wakeLocked()
}
func (c *Catalog) discoveryReady(endpoint string, ready bool) {
	endpoint, err := relay.NormalizeEndpoint(endpoint)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.discovery != nil && c.discovery[endpoint] != ready {
		c.discovery[endpoint] = ready
		c.wakeLocked()
	}
}
func (c *Catalog) currentLocked(id nostr.ID, now nostr.Timestamp) bool {
	for _, o := range c.offers {
		if o.ID == id && o.ad.Expires > now && o.Available > 0 && o.ad.Isolation == "hardware-vm" && (c.discovery == nil || c.discovery[o.Relay]) && (o.ad.EnvironmentDigest == "" || o.manifest != nil) {
			return true
		}
	}
	return false
}
func (c *Catalog) Current(id nostr.ID, now nostr.Timestamp) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.currentLocked(id, now)
}

// ReserveCurrent linearizes the local catalog replacement with the ledger write.
// The callback must only persist the already signed allocation, not perform I/O to peers.
func (c *Catalog) ReserveCurrent(id nostr.ID, now nostr.Timestamp, write func() (bool, error)) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.currentLocked(id, now) {
		return false, nil
	}
	return write()
}

// Changed returns a broadcast generation. Take it before selecting to avoid
// losing a wake racing a capacity check.
func (c *Catalog) Changed() <-chan struct{} { c.mu.Lock(); defer c.mu.Unlock(); return c.changed }
func (c *Catalog) Wake()                    { c.mu.Lock(); defer c.mu.Unlock(); c.wakeLocked() }
func (c *Catalog) wakeLocked()              { close(c.changed); c.changed = make(chan struct{}) }

// Observe handles one live or retained event. Invalid/unapproved events never
// commit a catalog revision. A valid newer zero-capacity or weaker-isolation
// ad supersedes the old revision rather than leaving it eligible.
func (c *Catalog) Observe(ctx context.Context, ev nostr.Event, source string, now nostr.Timestamp) (bool, error) {
	if ev.Kind != wire.ProviderOffering || !c.approved[ev.PubKey] || ev.CreatedAt > now {
		return false, nil
	}
	if len(ev.Tags) > 512 {
		return false, fmt.Errorf("oversized offering")
	}
	relayURL, err := relay.NormalizeEndpoint(source)
	if err != nil {
		return false, err
	}
	// Validate the signed lifetime at publication. An expired but newer
	// replacement can retire the previous version; Candidates never selects it.
	ad, err := wire.ParseAdvertisement(&ev, ev.CreatedAt)
	if err != nil {
		return false, err
	}
	if len(ad.Offering) > 256 {
		return false, fmt.Errorf("oversized offering identity")
	}
	key := offeringKey{ev.PubKey, ad.Offering}
	newer := func(prev cachedOffering) bool {
		return ev.CreatedAt > prev.created || (ev.CreatedAt == prev.created && strings.Compare(ev.ID.Hex(), prev.ID.Hex()) < 0)
	}
	c.mu.Lock()
	old, ok := c.offers[key]
	c.mu.Unlock()
	if ok && !newer(old) {
		return false, nil
	}
	values, err := resourceValues(ev.Tags)
	if err != nil {
		return false, err
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return false, err
	}
	if len(raw) > 64<<10 {
		return false, fmt.Errorf("oversized offering event")
	}
	// Retire the old revision before any outbound I/O. A changed manifest
	// makes the replacement temporarily ineligible, never the old offer.
	var manifest any
	if old.manifest != nil && ad.EnvironmentDigest == old.ad.EnvironmentDigest && ad.EnvironmentURL == old.ad.EnvironmentURL {
		manifest = old.manifest
	}
	offer := cachedOffering{Candidate: Candidate{ev.PubKey, ev.ID, ad.Offering, relayURL, ad.Available, ad.Total, raw, c.secret[ev.PubKey]}, created: ev.CreatedAt, ad: ad, values: values, manifest: manifest}
	c.mu.Lock()
	if prev, ok := c.offers[key]; ok && !newer(prev) {
		c.mu.Unlock()
		return false, nil
	}
	for k, prior := range c.offers {
		if prior.created+1800 <= now {
			delete(c.offers, k)
		}
	}
	if _, exists := c.offers[key]; !exists && len(c.offers) >= maxOfferings {
		c.mu.Unlock()
		return false, fmt.Errorf("provider catalog quota exceeded")
	}
	c.offers[key] = offer
	c.wakeLocked()
	c.mu.Unlock()
	if manifest != nil || ad.EnvironmentDigest == "" || ad.Expires <= now || ad.Available == 0 || ad.Isolation != "hardware-vm" {
		return true, nil
	}
	manifest, err = c.loadManifest(ctx, ad.EnvironmentURL, ad.EnvironmentDigest)
	if err != nil {
		return true, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if current, ok := c.offers[key]; ok && current.ID == ev.ID {
		current.manifest = manifest
		c.offers[key] = current
		c.wakeLocked()
	}
	return true, nil
}

func (c *Catalog) loadManifest(ctx context.Context, endpoint, digest string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	response, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("offering manifest unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("offering manifest unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxManifestBytes+1))
	if err != nil || len(raw) > maxManifestBytes {
		return nil, fmt.Errorf("offering manifest exceeds read limit or failed")
	}
	hash := sha256.Sum256(raw)
	if hex.EncodeToString(hash[:]) != digest {
		return nil, fmt.Errorf("offering manifest digest mismatch")
	}
	manifest, err := decodeUniqueJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid offering manifest: %w", err)
	}
	object, ok := manifest.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("offering manifest must be an object")
	}
	return object, nil
}

func (c *Catalog) Candidates(now nostr.Timestamp, want Selection, reservations ReservationCount) []Candidate {
	c.mu.Lock()
	offers := make([]cachedOffering, 0, len(c.offers))
	for _, o := range c.offers {
		if c.discovery == nil || c.discovery[o.Relay] {
			offers = append(offers, o)
		}
	}
	c.mu.Unlock()
	var result []Candidate
	for _, o := range offers {
		if o.created > now || o.ad.Expires <= now || o.Available == 0 || o.ad.Isolation != "hardware-vm" || !slices.Contains(o.ad.Selectors, "nix:"+want.System) || want.Excluded[o.ID] || want.Secrets && !c.secret[o.Provider] {
			continue
		}
		if (o.ad.EnvironmentDigest != "" && o.manifest == nil) || (want.Environment != "" && want.Environment != o.ad.EnvironmentDigest) || !want.Requirements.Matches(o.values, o.manifest) {
			continue
		}
		candidate := o.Candidate
		if reservations != nil {
			used := reservations(o.Provider.Hex(), o.Offering)
			if used >= o.Available {
				continue
			}
			candidate.Available -= used
		}
		result = append(result, candidate)
	}
	slices.SortFunc(result, func(a, b Candidate) int {
		ah, al := bits.Mul64(a.Available, b.Total)
		bh, bl := bits.Mul64(b.Available, a.Total)
		if ah != bh || al != bl {
			if ah > bh || ah == bh && al > bl {
				return -1
			}
			return 1
		}
		if n := strings.Compare(a.Provider.Hex(), b.Provider.Hex()); n != 0 {
			return n
		}
		return strings.Compare(a.Offering, b.Offering)
	})
	return result
}

type Dialer interface {
	Connect(context.Context, string) (*relay.Session, error)
	Probe(context.Context, string) (relay.Capabilities, error)
}

// DiscoverRelay keeps one author-scoped REQ through EOSE and live delivery.
// The caller owns reconnect/backoff and any multi-relay readiness policy.
func (c *Catalog) DiscoverRelay(ctx context.Context, d Dialer, endpoint string, onEOSE func(), invalid func(error)) error {
	if _, err := d.Probe(ctx, endpoint); relay.ParkPeer(err) || relay.RateLimited(err) {
		return err
	}
	s, err := d.Connect(ctx, endpoint)
	if err != nil {
		return err
	}
	defer s.Close()
	authors := make([]nostr.PubKey, 0, len(c.approved))
	for a := range c.approved {
		authors = append(authors, a)
	}
	slices.SortFunc(authors, func(a, b nostr.PubKey) int { return strings.Compare(a.Hex(), b.Hex()) })
	boundary := nostr.Timestamp(time.Now().Unix() - 1800)
	sub, err := s.Subscribe(ctx, nostr.Filter{Kinds: []nostr.Kind{wire.ProviderOffering}, Authors: authors, Since: boundary})
	if err != nil {
		return err
	}
	defer sub.Close()
	c.discoveryReady(endpoint, false)
	defer c.discoveryReady(endpoint, false)
	read, stopCatchup := context.WithTimeout(ctx, 30*time.Second)
	defer func() { stopCatchup() }()
	for {
		frame, err := sub.Next(read)
		if err != nil {
			stopCatchup()
			return err
		}
		switch frame.Type {
		case "EVENT":
			if _, err := c.Observe(ctx, frame.Event, endpoint, nostr.Now()); err != nil && invalid != nil {
				invalid(err)
			}
		case "EOSE":
			c.discoveryReady(endpoint, true)
			stopCatchup()
			read = ctx
			if onEOSE != nil {
				onEOSE()
				onEOSE = nil
			}
		case "CLOSED":
			c.discoveryReady(endpoint, false)
			authCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			err := sub.RetryAuth(authCtx, frame.Reason)
			cancel()
			stopCatchup()
			if err != nil {
				return err
			}
			read, stopCatchup = context.WithTimeout(ctx, 30*time.Second)
		}
	}
}
