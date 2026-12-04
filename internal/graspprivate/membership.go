// Package graspprivate owns the GRASP-08 service-wide access boundary.
package graspprivate

import (
	"context"
	"maps"
	"net/url"
	"slices"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

const peerObservationTTL = 10 * time.Minute

type peerObservation struct {
	key     nostr.PubKey
	expires time.Time
	timer   *time.Timer
}

type Members struct {
	visibilityMu      sync.RWMutex
	refreshMu         sync.Mutex
	mu                sync.RWMutex
	explicit          map[nostr.PubKey]bool
	refs              map[string]int
	refExpiry         map[string]time.Time // last qualifying reference, zero for an indefinite one
	owners            map[string]*peerObservation
	effective         map[nostr.PubKey]bool
	sessions          map[*memberSession]struct{}
	generation        uint64
	referencesChanged chan struct{}
	membersChanged    chan struct{}
}

type memberSession struct {
	key      nostr.PubKey
	endpoint string
	cancel   context.CancelFunc
}

func NewMembers(keys []string) *Members {
	m := &Members{explicit: make(map[nostr.PubKey]bool), refs: make(map[string]int), owners: make(map[string]*peerObservation), sessions: make(map[*memberSession]struct{}), referencesChanged: make(chan struct{}), membersChanged: make(chan struct{})}
	for _, key := range keys {
		if pk, err := nostr.PubKeyFromHex(key); err == nil && validOwner(pk) {
			m.explicit[pk] = true
		}
	}
	m.effective = maps.Clone(m.explicit)
	return m
}

// FenceVisibility keeps credentials from observing the previous membership
// between a visibility commit and publication of its new member snapshot.
func (m *Members) FenceVisibility(commit func() error, refresh func()) error {
	m.visibilityMu.Lock()
	defer m.visibilityMu.Unlock()
	if err := commit(); err != nil {
		return err
	}
	refresh()
	return nil
}

func (m *Members) Contains(key nostr.PubKey) bool {
	if m.explicit[key] {
		return true
	} // immutable boot members never depend on a catalog scan
	m.visibilityMu.RLock()
	defer m.visibilityMu.RUnlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireLocked(time.Now())
	return m.effective[key]
}

// Snapshot gives in-process consumers a consistent membership generation.
func (m *Members) Snapshot() (uint64, map[nostr.PubKey]bool, <-chan struct{}) {
	m.visibilityMu.RLock()
	defer m.visibilityMu.RUnlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireLocked(time.Now())
	return m.generation, maps.Clone(m.effective), m.membersChanged
}

// Attach atomically checks access and registers a revocation callback.
func (m *Members) Attach(key nostr.PubKey, cancel context.CancelFunc) (func(), bool) {
	m.visibilityMu.RLock()
	defer m.visibilityMu.RUnlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireLocked(time.Now())
	if !m.effective[key] {
		return nil, false
	}
	return m.attach(&memberSession{key: key, cancel: cancel}), true
}

func (m *Members) attach(s *memberSession) func() {
	m.sessions[s] = struct{}{}
	return func() { m.mu.Lock(); delete(m.sessions, s); m.mu.Unlock() }
}

func (m *Members) rebuild() {
	next := maps.Clone(m.explicit)
	for peer, observation := range m.owners {
		if m.refs[peer] > 0 {
			next[observation.key] = true
		}
	}
	if !maps.Equal(next, m.effective) {
		m.effective = next
		m.generation++
		close(m.membersChanged)
		m.membersChanged = make(chan struct{})
	}
	for session := range m.sessions {
		if !next[session.key] || (session.endpoint != "" && (m.owners[session.endpoint] == nil || m.owners[session.endpoint].key != session.key)) {
			session.cancel()
			delete(m.sessions, session)
		}
	}
}

// SetReferences publishes the current set from visible, accepted announcements.
// Probe results for peers that have ceased to be referenced are discarded.
func (m *Members) SetReferences(refs map[string]int) { m.setReferences(refs, nil) }

func (m *Members) setReferences(refs map[string]int, expiry map[string]time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if maps.Equal(m.refs, refs) && maps.Equal(m.refExpiry, expiry) {
		return
	}
	m.refs = maps.Clone(refs)
	m.refExpiry = maps.Clone(expiry)
	close(m.referencesChanged)
	m.referencesChanged = make(chan struct{})
	for peer, observation := range m.owners {
		if m.refs[peer] == 0 {
			observation.timer.Stop()
			delete(m.owners, peer)
		}
	}
	m.rebuild()
}

func (m *Members) Observe(endpoint string, caps relay.Capabilities) {
	m.observe(endpoint, caps, time.Now())
}

func (m *Members) observe(endpoint string, caps relay.Capabilities, observedAt time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireLocked(time.Now())
	if m.refs[endpoint] == 0 || (m.refExpiry[endpoint] != (time.Time{}) && !time.Now().Before(m.refExpiry[endpoint])) {
		return
	}
	if prior := m.owners[endpoint]; prior != nil {
		prior.timer.Stop()
		delete(m.owners, endpoint)
	}
	key, err := nostr.PubKeyFromHex(caps.PubKey)
	expires := observedAt.Add(peerObservationTTL)
	if err == nil && validOwner(key) && PrivatePeer(endpoint, caps) && time.Now().Before(expires) {
		observation := &peerObservation{key: key, expires: expires}
		observation.timer = time.AfterFunc(time.Until(expires), func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.owners[endpoint] == observation {
				delete(m.owners, endpoint)
				m.rebuild()
			}
		})
		m.owners[endpoint] = observation
	}
	m.rebuild()
}

func (m *Members) expireLocked(now time.Time) {
	changed := false
	for peer, observation := range m.owners {
		if expiry := m.refExpiry[peer]; !now.Before(observation.expires) || (!expiry.IsZero() && !now.Before(expiry)) {
			observation.timer.Stop()
			delete(m.owners, peer)
			changed = true
		}
	}
	if changed {
		m.rebuild()
	}
}

func validOwner(pk nostr.PubKey) bool {
	_, err := schnorr.ParsePubKey(pk[:])
	return err == nil
}

func PrivatePeer(endpoint string, caps relay.Capabilities) bool {
	u, err := url.Parse(endpoint)
	return err == nil && u.Scheme == "wss" && slices.Contains(caps.Profiles, "GRASP-08")
}

func (m *Members) Approves(endpoint string) bool {
	m.visibilityMu.RLock()
	defer m.visibilityMu.RUnlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireLocked(time.Now())
	_, ok := m.owners[endpoint]
	return ok
}

func (m *Members) ApprovesOrigin(origin string) bool {
	m.visibilityMu.RLock()
	defer m.visibilityMu.RUnlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireLocked(time.Now())
	for endpoint := range m.owners {
		u, _ := url.Parse(endpoint)
		if u.Scheme == "wss" && "https://"+u.Host == origin {
			return true
		}
	}
	return false
}
