// Package graspprivate owns the GRASP-08 service-wide access boundary.
package graspprivate

import (
	"context"
	"maps"
	"net/url"
	"slices"
	"sync"

	"fiatjaf.com/nostr"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

type Members struct {
	mu                sync.RWMutex
	explicit          map[nostr.PubKey]bool
	refs              map[string]int
	owners            map[string]nostr.PubKey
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
	m := &Members{explicit: make(map[nostr.PubKey]bool), refs: make(map[string]int), owners: make(map[string]nostr.PubKey), sessions: make(map[*memberSession]struct{}), referencesChanged: make(chan struct{}), membersChanged: make(chan struct{})}
	for _, key := range keys {
		if pk, err := nostr.PubKeyFromHex(key); err == nil && validOwner(pk) {
			m.explicit[pk] = true
		}
	}
	m.effective = maps.Clone(m.explicit)
	return m
}

func (m *Members) Contains(key nostr.PubKey) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.effective[key]
}

// Snapshot gives in-process consumers a consistent membership generation.
func (m *Members) Snapshot() (uint64, map[nostr.PubKey]bool, <-chan struct{}) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.generation, maps.Clone(m.effective), m.membersChanged
}

// Attach atomically checks access and registers a revocation callback.
func (m *Members) Attach(key nostr.PubKey, cancel context.CancelFunc) (func(), bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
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
	for peer, pk := range m.owners {
		if m.refs[peer] > 0 {
			next[pk] = true
		}
	}
	if !maps.Equal(next, m.effective) {
		m.effective = next
		m.generation++
		close(m.membersChanged)
		m.membersChanged = make(chan struct{})
	}
	for session := range m.sessions {
		if !next[session.key] || (session.endpoint != "" && m.owners[session.endpoint] != session.key) {
			session.cancel()
			delete(m.sessions, session)
		}
	}
}

// SetReferences publishes the current set from visible, accepted announcements.
// Probe results for peers that have ceased to be referenced are discarded.
func (m *Members) SetReferences(refs map[string]int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if maps.Equal(m.refs, refs) {
		return
	}
	m.refs = maps.Clone(refs)
	close(m.referencesChanged)
	m.referencesChanged = make(chan struct{})
	for peer := range m.owners {
		if m.refs[peer] == 0 {
			delete(m.owners, peer)
		}
	}
	m.rebuild()
}

func (m *Members) Observe(endpoint string, caps relay.Capabilities) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refs[endpoint] == 0 {
		return
	}
	key, err := nostr.PubKeyFromHex(caps.PubKey)
	if err != nil || !validOwner(key) || !PrivatePeer(endpoint, caps) {
		delete(m.owners, endpoint)
	} else {
		m.owners[endpoint] = key
	}
	m.rebuild()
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
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.owners[endpoint]
	return ok
}

func (m *Members) ApprovesOrigin(origin string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for endpoint := range m.owners {
		u, _ := url.Parse(endpoint)
		if u.Scheme == "wss" && "https://"+u.Host == origin {
			return true
		}
	}
	return false
}
