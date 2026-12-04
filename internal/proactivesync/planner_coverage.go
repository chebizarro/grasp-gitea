package proactivesync

import "sync"

type scopeIdentity struct{ endpoint, filter string }
type coverageState struct{ live, retained bool }

type plannerCoverage struct {
	mu       sync.Mutex
	report   func(bool, bool)
	desired  map[scopeIdentity]coverageState
	deferred bool
	stopped  bool
}

func (c *plannerCoverage) plan(scopes map[string]filtersByKey, deferred bool) {
	if c.report == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	next := make(map[scopeIdentity]coverageState)
	for endpoint, filters := range scopes {
		for hash := range filters {
			key := scopeIdentity{endpoint, hash}
			next[key] = c.desired[key]
		}
	}
	c.desired = next
	c.deferred = deferred
	c.notify()
}

func (c *plannerCoverage) ready(key scopeIdentity, state coverageState) {
	if c.report == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.desired[key]; ok {
		c.desired[key] = state
		c.notify()
	}
}

func (c *plannerCoverage) stop() {
	if c.report == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopped = true
	c.notify()
}

func (c *plannerCoverage) notify() {
	live, retained := !c.stopped && !c.deferred, !c.stopped && !c.deferred
	for _, state := range c.desired {
		live = live && state.live
		retained = retained && state.retained
	}
	c.report(live, retained)
}
