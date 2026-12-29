# khatru: fix data race between broadcasts and listener changes

Base: `8f05cbee13c1` (master, 2026-12-24). Patch: `0001-khatru-fix-data-race-between-broadcasts-and-listener.patch`.

## What races, and where

`dispatcher` (`khatru/listener.go:34-41`) indexes listeners in four sets: `byAuthor` and `byKind`
(xsync maps whose values are `*set.SliceSet[int]`) plus the plain fields `fallbackTags` and
`fallbackNothing`.

- **Writers:** `addSubscription()` and `removeSubscription()` change those sets **in place**:
  `Add` at `listener.go:73, 86, 94, 96` and `Remove` at `:118, 136, 149, 151`. They are
  called only from `addListener` (`:310`), `removeListenerId` (`:347`) and
  `removeClientAndListeners` (`:370`), so `Relay.clientsMutex` serializes them with each other.
  Callers: REQ at `handlers.go:313/347`, CLOSE at `:356`, disconnect at `:140`.
- **Reader:** `candidates()` (`listener.go:161-264`) walks the same sets with **no lock**
  during every broadcast: `notifyListeners` (`:387`), called from `handlers.go:263` and
  `BroadcastEvent`/`ForceBroadcastEvent` (`broadcasting.go:10, 15`). The reads are at
  `:167, 173, 182, 199, 217, 237, 251`. `xsync.Compute` only makes the replacement of a map
  *entry* atomic. It does nothing for a set that is mutated inside the callback while another
  goroutine reads it.
- **Not affected:** expiration and negentropy don't touch the listener index.

### The interleaving

`SliceSet.Slice()` returns the set's backing array. `Add`/`Remove` shift elements inside it.

A broadcaster holding `s.Slice()` while a REQ, CLOSE or disconnect on any connection removes an
earlier entry sees the rest shifted left. It skips one listener and reads the stale last
element again, delivering that event twice.

Separately, a set emptied by `removeSubscription` is `setPool.Put` while a broadcaster may
still be iterating it. The pool can then hand it to a different kind or author. The kind-only
branch (`:216-233`) does not re-check `filter.Kinds`, so this path can deliver an event to a
listener of another kind. That conclusion comes from reading the code; no test isolated it.

This is not only a race-detector finding. Without `-race`, the delivery test below fails
100 out of 100 times on unpatched master, with these messages:
`stable listener {"authors":[...]} missed events`, `stable listener {"kinds":[1],"authors":[...]} got events more than once`,
`stable listener {"#t":["race"]} missed events`, `stable listener {} got events more than once`,
`listener late-N got event N more than once`.

## Reproduce

Apply only the test file to unpatched master, then:

```
git apply --include=khatru/listener_race_test.go 0001-*.patch
go test -race -count=1 -run 'TestListenerRace|TestListenerBroadcastDelivery' ./khatru/
go test -count=100 -run 'TestListenerBroadcastDelivery' ./khatru/
```

On master (Go 1.26.2, darwin/arm64):
- under `-race`, all six tests fail (exit 1), and every test reports `WARNING: DATA RACE` in
  20 out of 20 separate processes (`go test -race -c`, then each test run alone, 20 times).
  Inside a single `-count=N` process, only the first iterations fail, because the race runtime
  reports each stack pair once per process;
- without `-race`, `TestListenerBroadcastDeliveryUnderChurn` fails 100 out of 100. The other
  five tests pass without `-race`, since they only assert listener counts.

Trimmed report from `TestListenerRaceBroadcastVsReq`:

```
WARNING: DATA RACE
Write at 0x00c0001ac030 by goroutine 28:
  fiatjaf.com/lib/set.(*SliceSet[int]).Add()            fiatjaf.com/lib@v0.3.7/set/sliceset.go:33
  fiatjaf.com/nostr/khatru.(*dispatcher).addSubscription.func2()   khatru/listener.go:86
  github.com/puzpuzpuz/xsync/v3.(*MapOf[...]).Compute()  xsync/v3@v3.5.1/mapof.go:306
  fiatjaf.com/nostr/khatru.(*dispatcher).addSubscription()         khatru/listener.go:82
  fiatjaf.com/nostr/khatru.(*Relay).addListener()                  khatru/listener.go:324
  fiatjaf.com/nostr/khatru.(*Relay).HandleWebsocket.func2.2()      khatru/handlers.go:347

Previous read at 0x00c0001ac030 by goroutine 26:
  fiatjaf.com/lib/set.(*SliceSet[int]).Slice()          fiatjaf.com/lib@v0.3.7/set/sliceset.go:144
  fiatjaf.com/nostr/khatru.(*Relay).notifyListeners.(*dispatcher).candidates.func1()  khatru/listener.go:217
  fiatjaf.com/nostr/khatru.(*Relay).notifyListeners()              khatru/listener.go:390
  fiatjaf.com/nostr/khatru.(*Relay).BroadcastEvent()               khatru/broadcasting.go:10
```

Across the tests, every writer line and every reader line listed above appears in a detector
report.

## What the patch changes

`khatru/listener.go` only, and only the dispatcher. No public API changes.

- **Stored sets are now immutable.** `addSubscription`/`removeSubscription` build a modified
  copy with the set's own `Union`/`Difference` (`setWith`/`setWithout`) and publish it:
  - for `byAuthor`/`byKind`, as the return value of the existing `Compute` callback;
  - for `fallbackTags`/`fallbackNothing`, now `atomic.Value`s, with a `Store`.
- **Writers stay serialized as before.** They still run under `clientsMutex`, which is what
  makes the fallback load-then-store safe. A comment on the struct records that.
- **`setPool` is removed.** A replaced set may still be in use by a broadcast, so recycling it
  is unsafe.
- **`candidates()` is unchanged** except for reading the fallback sets through `loadSet()`.
  Broadcasts still take no lock and hold nothing across `WriteJSON`.

### `addListener`'s return value and `cancel`

The patch does not touch `addListener` or the REQ handler, and it keeps the contract from
8f05cbe ("returns false if the client is already gone, in which case the caller still owns
cancel"):
- both `return false` paths (`ws.Context` done, or `ws` no longer in `rl.clients`) return
  before the dispatcher is touched, so a gone client leaves the index unchanged and the REQ
  handler's deferred `cancelReqCtx` still runs;
- `return true` happens only after `addSubscription` has indexed the listener and its `cancel`
  is stored in `rl.clients[ws]`. `addSubscription` cannot fail, so a listener is indexed if and
  only if `addListener` returns true.

Nothing observable through the protocol changes, so the tests need no change for it.

### Why it's safe

- A broadcast iterates whatever snapshot it loaded, and no writer ever touches that snapshot.
- Membership is still decided by `subscriptions.Load(ssid)`, which was already concurrent-safe.
- A listener whose removal has completed is therefore never yielded by a broadcast that
  starts afterwards.
- A listener present for a broadcast's whole duration is yielded exactly once.

## Tests (`khatru/listener_race_test.go`)

The tests use real relays (`httptest.NewServer`) with bare `fasthttp/websocket` clients, so they
see exactly what goes over the wire. Two goroutines call `BroadcastEvent` in a loop while the test
goroutine mutates listeners.

- **Synchronization comes from protocol acknowledgements, not sleeps:**
  - a REQ waits for its EOSE, which khatru sends after `addListener`;
  - a removal waits for `OnListenerRemoved`.
- **Event and filter coverage:** events rotate so that `candidates()` takes each of its
  branches (author+kind, kind only, author only, and a kind bucket that keeps being emptied).
  Filters cover all four index sets.

| Test | Interleaving |
|---|---|
| `TestListenerRaceBroadcastVsReq` | broadcast vs new REQs on another connection |
| `TestListenerRaceBroadcastVsClose` | broadcast vs CLOSE |
| `TestListenerRaceBroadcastVsDisconnect` | broadcast vs connections dropping |
| `TestListenerRaceBroadcastVsReplace` | broadcast vs REQs that reuse 8 subscription ids on one connection |
| `TestListenerRaceRemoveByIdVsRemoveByConnection` | CLOSEs on all connections racing their disconnection, while broadcasting; each listener must be removed exactly once |
| `TestListenerBroadcastDeliveryUnderChurn` | functional (details below) |

The two removal paths in `TestListenerRaceRemoveByIdVsRemoveByConnection` are serialized by
`clientsMutex`. The race it catches is with the broadcasters.

`TestListenerBroadcastDeliveryUnderChurn` checks four things:
- every listener open for the whole run receives each matching event exactly once, and nothing
  it doesn't match;
- no listener receives an event twice;
- no listener receives an event whose broadcast began after its `OnListenerRemoved` fired;
- a listener on an unrelated kind receives nothing.

Before the assertions it broadcasts a final event, which guarantees every earlier frame on each
connection has been read.

Results with the patch, applied with `git am` on a fresh clone of `8f05cbee13c1`:
- the new tests pass `-race -count=50` and `-count=200`, and also 20 out of 20 separate `-race`
  processes per test;
- `go test ./khatru/...` and `go test -race ./khatru/...` pass, as they do on master;
- `FuzzDispatcherCandidates`, `FuzzRandomListenerIdRemoving` and `FuzzRouterListenersPabloCrash`
  each ran for 20s with `-fuzz` without failure. `FuzzRandomListenerClientRemoving` does not;
  see below;
- `go vet ./khatru/...` output is identical before and after (one existing finding,
  `relay.go:323: possible misuse of unsafe.Pointer`, exit 1 on master too).

## Cost

### Broadcast path

There is no measurable change. `BenchmarkDispatcherCandidates` (1000 listeners, all
matching; Apple M4 Max, 10 runs each):

| | median ns/op | allocs/op |
|---|---|---|
| before | 29,278 | 0 |
| after | 29,286 | 0 |

The ranges overlap. The only added work is two `atomic.Value` loads.

### Adding or removing a listener

This path pays instead: it copies the sets it touches, O(n) in the listeners sharing that
author/kind/fallback set. It runs under `clientsMutex`.

| one add + one remove, n listeners on one kind | before | after |
|---|---|---|
| n = 1,000 | 0.19 µs, 224 B | 8.5 µs, 16.7 KB |
| n = 10,000 | 0.21 µs, 224 B | 86 µs, 164 KB |
| n = 100,000 | 0.25 µs, 224 B | 0.82 ms, 1.6 MB |

`BenchmarkDispatcherAddRemove` in the patch covers the mixed case: 1000 listeners, 0.19 µs → 3.4 µs.

For reference, removing the oldest of 100k listeners already cost 13 µs before the patch,
because of the in-place shift (0.36 ms after).

### Known cost: `FuzzRandomListenerClientRemoving` times out

Because each add copies the set, building up n listeners on one kind costs O(n²) in total, and
so does removing them all. `FuzzRandomListenerClientRemoving` does exactly that, with every
listener on kind 1, and its input sizes are unbounded. Run as plain tests:

| fuzzer input (websockets, subs, freq) | listeners | before | after |
|---|---|---|---|
| (200, 174, 0) | 34,800 | 0.06 s | 3.36 s |
| (238, 266, 0) | 63,308 | 0.17 s | 11.19 s |

Go's fuzz engine kills a worker after 10s on one input, so with this patch
`go test -run '^$' -fuzz '^FuzzRandomListenerClientRemoving$' -fuzztime=20s ./khatru/` failed
4 out of 4 runs ("fuzzing process hung or terminated unexpectedly: exit status 2", after
10-12s). On master the same command passed 3 out of 4 runs. The fourth reported
`context deadline exceeded` at the 20s limit, not a hung worker.

In a relay this means a single REQ costs O(n) in the listeners already on its kind or author.
The broadcast path is not affected.

### Alternative considered

An `RWMutex` with `candidates()` collecting into a buffer would keep updates cheap. It would
instead put a shared lock and an O(n) copy or collection on every broadcast, which happens more
often than REQ/CLOSE. If maintainers prefer cheaper updates at very large listener counts,
other options are:
- storing plain `[]int` with append-only adds (ssids increase monotonically), so only removals
  copy;
- removing from the index lazily, since `candidates()` already skips ssids missing from
  `subscriptions`.

Both are larger changes than this fix.
