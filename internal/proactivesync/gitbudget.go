package proactivesync

import (
	"context"
	"slices"
	"strings"

	"errors"
	"github.com/sharegap/grasp-gitea/internal/safefetch"
	"sync"
	"time"
)

const (
	domainPasses       = 5
	domainCommands     = 60
	domainSpeculations = 6
	passSpeculations   = 2
)

// A wave is ordered but can hedge a stalled pass to one different domain.
// Both passes are joined before starting another wave or releasing the
// coordinate's object-database claim.
func boundedSources(sources []string, attempt int) []string {
	valid := make([]string, 0, len(sources))
	seen := map[string]bool{}
	for _, src := range sources {
		if !seen[src] && gitSourceDomain(src) != "" {
			seen[src] = true
			valid = append(valid, src)
		}
	}
	if len(valid) <= maxHydrationSources {
		return valid
	}
	windows := (len(valid) + maxHydrationSources - 1) / maxHydrationSources
	first := (attempt % windows) * maxHydrationSources
	return valid[first:min(len(valid), first+maxHydrationSources)]
}

func runGitWaves(ctx context.Context, sources []string, pass func(context.Context, string), complete func() bool) {
	seen := make(map[int]bool)
	for i, source := range sources {
		if ctx.Err() != nil || complete() {
			return
		}
		if seen[i] {
			continue
		}
		seen[i] = true
		primary := gitSourceDomain(source)
		if primary == "" {
			continue
		}
		hedge := -1
		for j := i + 1; j < len(sources); j++ {
			if other := gitSourceDomain(sources[j]); !seen[j] && other != "" && other != primary {
				hedge = j
				break
			}
		}
		wave, cancel := context.WithCancel(ctx)
		done := make(chan struct{}, 2)
		launch := func(source string) { go func() { defer func() { done <- struct{}{} }(); pass(wave, source) }() }
		launch(source)
		active := 1
		var timer *time.Timer
		var timerC <-chan time.Time
		if hedge >= 0 {
			timer = time.NewTimer(30 * time.Second)
			timerC = timer.C
		}
		canceled := ctx.Done()
		for active > 0 {
			select {
			case <-done:
				active--
				if complete() {
					cancel()
					timerC = nil
				}
			case <-timerC:
				timerC = nil
				if !complete() && ctx.Err() == nil {
					seen[hedge] = true
					active++
					launch(sources[hedge])
				}
			case <-canceled:
				canceled = nil
				timerC = nil
				cancel()
			}
		}
		if timer != nil {
			timer.Stop()
		}
		cancel()
	}
}

func gitSourceDomain(raw string) string {
	u, err := safefetch.GitCloneEndpoint(raw)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

var errGitBudget = errors.New("hydration destination budget exhausted")

type gitBudget struct {
	mu      sync.Mutex
	now     func() time.Time
	domains map[string]*domainBudget
}

type domainBudget struct {
	active                int
	commands, speculative []time.Time
	pausedUntil           time.Time
	turns                 []chan struct{}
	changed               chan struct{}
}

type gitPermit struct {
	budget      *gitBudget
	domain      *domainBudget
	speculative int
}

func recentCommands(times []time.Time, now time.Time) []time.Time {
	for len(times) > 0 && !times[0].Add(time.Minute).After(now) {
		times = times[1:]
	}
	return times
}

func (b *gitBudget) acquire(domain string) (*gitPermit, error) { return b.acquirePass(nil, domain) }

// At most one pass per coordinate per domain enters the queue. Give queued
// coordinates their turn before admitting a returning coordinate; don't wait
// on minute budgets or cooldowns when another source can be tried instead.
func (b *gitBudget) acquirePass(ctx context.Context, domain string) (*gitPermit, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	if b.domains == nil {
		b.domains = make(map[string]*domainBudget)
	}
	for k, d := range b.domains {
		if d.active == 0 && len(d.turns) == 0 && !d.pausedUntil.After(now) && len(recentCommands(d.commands, now)) == 0 {
			delete(b.domains, k)
		}
	}
	d := b.domains[domain]
	if d == nil {
		d = &domainBudget{changed: make(chan struct{})}
		b.domains[domain] = d
	}
	if ctx == nil && (len(d.turns) != 0 || d.active >= domainPasses) {
		return nil, errGitBudget
	}
	ticket := make(chan struct{})
	d.turns = append(d.turns, ticket)
	defer func() {
		d.turns = slices.DeleteFunc(d.turns, func(other chan struct{}) bool { return other == ticket })
		d.notify()
	}()
	for {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		now = b.now()
		if d.pausedUntil.After(now) || len(recentCommands(d.commands, now)) >= domainCommands {
			return nil, errGitBudget
		}
		if d.active < domainPasses && d.turns[0] == ticket {
			d.active++
			return &gitPermit{budget: b, domain: d}, nil
		}
		changed := d.changed
		b.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-changed:
		}
		b.mu.Lock()
	}
}

func (d *domainBudget) notify() { close(d.changed); d.changed = make(chan struct{}) }

func (p *gitPermit) release() {
	p.budget.mu.Lock()
	defer p.budget.mu.Unlock()
	p.domain.active--
	p.domain.notify()
}

func (p *gitPermit) command(speculative bool) error {
	b, d := p.budget, p.domain
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	d.commands = recentCommands(d.commands, now)
	d.speculative = recentCommands(d.speculative, now)
	if d.pausedUntil.After(now) || len(d.commands) >= domainCommands {
		return errGitBudget
	}
	if speculative {
		if p.speculative >= passSpeculations || len(d.speculative) >= domainSpeculations || len(d.commands) >= domainCommands/2 {
			return errGitBudget
		}
		p.speculative++
		d.speculative = append(d.speculative, now)
	}
	d.commands = append(d.commands, now)
	return nil
}

func (p *gitPermit) rateLimited() {
	p.budget.mu.Lock()
	defer p.budget.mu.Unlock()
	p.domain.pausedUntil = p.budget.now().Add(time.Minute)
	p.domain.notify()
}
