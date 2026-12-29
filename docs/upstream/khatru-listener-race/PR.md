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

Outside the tests, only `khatru/listener.go`, and only the dispatcher. No public API changes and
no new dependencies.

- **Each index entry is now an `ssidList`:** a sorted `[]int` of listener ids plus a `stale`
  counter. It is stored by value in `byAuthor`/`byKind` and in an `atomic.Pointer` for
  `fallbackTags`/`fallbackNothing`. Once an entry is stored, none of its elements is ever written
  again.
- **Adding appends.** `serial` only grows, so appending keeps the list sorted. When the backing
  array has spare capacity, the new id goes into the first free slot, past the end of every list
  stored so far. The longer list is then published by the existing `Compute` callback (or
  `atomic.Pointer.Store` for the fallbacks). Amortised O(1), like `append`.
- **Removing is lazy.** `removeSubscription` first deletes the subscription from `subscriptions`,
  which `candidates()` already checks for every id. It then only increments `stale` on each list
  the subscription was in. Once `stale` reaches a quarter of a list, the live ids are copied into
  a new array. An entry whose compacted list is empty is deleted, as before.
- **`setPool` is removed.** An old list may still be in use by a broadcast, so recycling it is
  unsafe. `fiatjaf.com/lib/set` is no longer used by `listener.go`; the module still needs
  `fiatjaf.com/lib` for `channelmutex`.
- **Writers stay serialized** by `clientsMutex`, as before. A comment on the struct records that.
- **`candidates()` is unchanged** apart from reading `.ssids` and `has()`. Broadcasts still take
  no lock, allocate nothing and hold nothing across `WriteJSON`.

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

### Why it's safe

- **No element a broadcast can see is ever written.** An add writes slot `len(latest)`, which no
  stored list covers. Compaction always writes a new array, and nothing ever shortens a list in
  place. So a later add can never land in a slot that an older list still covers.
- **Publication is a synchronization point.** `xsync.MapOf.Compute` stores a fresh entry with
  `atomic.StorePointer`, and `Load` reads it with `atomic.LoadPointer`. The fallbacks use
  `atomic.Pointer`. The slot written by an add therefore happens-before any read through the list
  that includes it.
- **Membership is still decided by `subscriptions.Load(ssid)`.** Removal deletes there first, so
  a listener whose removal has completed is never yielded by a broadcast that starts afterwards.
  Ids are never reused, so a removed id still in `kindSubs` cannot make `kindSubs.has()` true for
  a different live listener.
- **A listener whose add completed before a broadcast, and that stays open, is yielded exactly
  once.** It is in each list it belongs to exactly once: a filter that repeats an author or kind
  is caught by comparing with the last element, since during its own `addSubscription` only the
  new id can be last.
- **No entry made only of removed ids can persist.** After each completed removal, `stale` is at
  least the number of removed ids in the list. A repeated author or kind can only make it larger,
  which makes compaction come earlier. So removing the last live id always compacts, and the
  entry is deleted.

## Tests

- **`khatru/listener_race_test.go`** (unchanged from the earlier draft, plus benchmarks): real
  relays (`httptest.NewServer`) with bare `fasthttp/websocket` clients, so the tests see exactly
  what goes over the wire. Two goroutines call `BroadcastEvent` in a loop while the test goroutine
  changes listeners. It compiles against unpatched master, so it reproduces the bug there.
- **`khatru/dispatcher_snapshot_test.go`** (new): uses the dispatcher directly and covers what the
  new lists make risky. It uses the new types, so it only compiles with the fix.

Synchronization comes from protocol acknowledgements, not sleeps: a REQ waits for its EOSE (khatru
sends it after `addListener`), and a removal waits for `OnListenerRemoved`. Events rotate so that
`candidates()` takes each of its branches, and the filters cover all four index sets.

| Test | Interleaving |
|---|---|
| `TestListenerRaceBroadcastVsReq` | broadcast vs new REQs on another connection |
| `TestListenerRaceBroadcastVsClose` | broadcast vs CLOSE |
| `TestListenerRaceBroadcastVsDisconnect` | broadcast vs connections dropping |
| `TestListenerRaceBroadcastVsReplace` | broadcast vs REQs that reuse 8 subscription ids on one connection |
| `TestListenerRaceRemoveByIdVsRemoveByConnection` | CLOSEs on all connections racing their disconnection, while broadcasting; each listener must be removed exactly once |
| `TestListenerBroadcastDeliveryUnderChurn` | every listener open for the whole run gets each matching event exactly once and nothing else; nothing is delivered twice, or after `OnListenerRemoved`; a listener on an unrelated kind gets nothing |
| `TestDispatcherIterationKeepsItsSnapshot` | an iteration of `candidates()` keeps yielding exactly its 3-element list while adds write into that list's spare slot (the test checks that the same array is reused), the list grows, is compacted, and is appended to again |
| `TestDispatcherAddAfterRemove` | for each filter shape, including one that repeats its author and kind: add, partly remove (compaction), add again, remove all (index entries deleted), repeat; double removal and removal of an unknown id change nothing |
| `TestDispatcherBroadcastVsAddRemove` | one goroutine iterates `candidates()` while another adds and removes 20,000 listeners of every shape; each listener present the whole time is yielded exactly once, and nothing is yielded twice |
| `TestDispatcherManyListenersOnOneKind` | adding and removing 10,000 listeners on one kind must allocate less than 64 MB (about 4 MB in practice; copying on every add or remove would allocate about 400 MB). Measured in bytes, not time, so a slow machine can't make it fail |

To check that the new tests catch what they are meant to, I ran them against broken variants of
the fix:
- compacting into the old array: data races, and missed and duplicate deliveries;
- no check for a repeated author or kind: `TestDispatcherAddAfterRemove` and
  `TestDispatcherBroadcastVsAddRemove` fail;
- copying on every add: `TestDispatcherIterationKeepsItsSnapshot` and
  `TestDispatcherManyListenersOnOneKind` fail;
- compacting on every removal: `TestDispatcherManyListenersOnOneKind` fails.

## Results

With the patch applied by `git am` on a fresh clone of `8f05cbee13c1` (Go 1.26.2, darwin/arm64):

| Command | Exit |
|---|---|
| `go test -race -count=50 -run 'TestListenerRace\|TestListenerBroadcastDelivery' ./khatru/` | 0 |
| `go test -count=200 -run 'TestListenerRace\|TestListenerBroadcastDelivery' ./khatru/` | 0 |
| `go test ./khatru/...` and `go test -race ./khatru/...` | 0, 0 |
| `go test -race -count=20 -run TestDispatcher ./khatru/` | 0 |
| each new test in 20 separate `-race` processes | 20 out of 20 for all ten |
| `go vet ./khatru/...` | 1, output identical to master (`relay.go:323: possible misuse of unsafe.Pointer`) |

Fuzzers, `go test -run '^$' -fuzz '^<name>$' -fuzztime=20s ./khatru/`, on the same machine, with
the same commands on unpatched master:

| Fuzzer | patched | master |
|---|---|---|
| `FuzzRandomListenerClientRemoving` | 4 of 4 passed | 4 of 4 passed |
| `FuzzDispatcherCandidates` | passed | passed |
| `FuzzRouterListenersPabloCrash` | passed | passed |
| `FuzzReplaceableEvents` | passed | passed |
| `FuzzRandomListenerIdRemoving` | 5 of 13 passed | 6 of 13 passed |

`FuzzRandomListenerIdRemoving` fails intermittently on master too. Every failure on either tree
was "fuzzing process hung or terminated unexpectedly: exit status 2", never "context deadline
exceeded". The machine was heavily loaded during those runs (load average 20 to 50 on 14 cores).
Every input the engine recorded runs in 0.2 to 1.5 s as a plain test on either tree, usually faster
with the patch (for example 0.70 s against 1.49 s for (297, 237, 0, 0)). Single runs on both trees
occasionally spiked to 5 to 14 s on the same inputs. With an empty fuzz cache per tree (a separate
`GOCACHE`), both passed 3 of 4. Two things make this fuzzer heavy: it allows up to 1024 × 1024
listeners, and its `moduloOrder` helper is quadratic.

Against unpatched master with only `listener_race_test.go` applied, the tests still fail: all six
fail under `-race` with `WARNING: DATA RACE`, and `TestListenerBroadcastDeliveryUnderChurn` fails
100 out of 100 without `-race`.

## Cost

Apple M4 Max, Go 1.26.2. Medians; benchmarks are in the patch.

### Adding and removing listeners

`BenchmarkDispatcherOneKindBuildUp`: n listeners on one kind, then all of them removed in a
strided order:

| n | master | copy-on-write draft | this patch |
|---|---|---|---|
| add 1,000 | 151 µs | 1.59 ms | 134 µs |
| add 10,000 | 1.52 ms | 141 ms | 1.38 ms |
| add 63,308 | 13.2 ms | 5.47 s | 12.6 ms |
| add + remove 1,000 | 294 µs | 3.25 ms | 268 µs |
| add + remove 10,000 | 5.24 ms | 302 ms | 3.23 ms |
| add + remove 63,308 | 147 ms | 11.0 s | 25.2 ms |

Master's removal is quadratic in total too, because each removal shifts the rest of the set in
place; that is fast `memmove`, but still O(n) per removal.

Cost of a single operation with this patch:
- **add:** amortised O(1) per author/kind the filter lists, as `append` is;
- **remove:** amortised O(1) per author/kind. It does one `Compute`, and on average about four
  `subscriptions.Load` calls for the compaction. The removal that triggers a compaction costs O(n)
  in the size of that list, and compaction allocates the new array.

`BenchmarkDispatcherAddRemove` (one add and one remove, 1,000 mixed listeners): master 193 ns and
5 allocs, copy-on-write draft 3,416 ns and 12 allocs, this patch 240 ns and 3 allocs.

`FuzzRandomListenerClientRemoving`'s inputs, run as plain tests:

| fuzzer input (websockets, subs, freq) | listeners | master | copy-on-write draft | this patch |
|---|---|---|---|---|
| (200, 174, 0) | 34,800 | 0.05 s | 3.38 s | 0.02 s |
| (238, 266, 0) | 63,308 | 0.16 s | 11.2 s | 0.04 s |

### Broadcast path

A list with no removed ids costs the same to iterate as before. A list can hold removed ids up
to the compaction point, and each one costs a failed `subscriptions.Load` (13 to 29 ns here). In the
worst case that adds a third to the ids scanned. These benchmarks measure only `candidates()`;
a real broadcast also writes to every matching connection, which costs far more per listener.

| | master | copy-on-write draft | this patch |
|---|---|---|---|
| `BenchmarkDispatcherCandidates` (1,000 mixed, all matching) | 29.2 µs | 29.3 µs | 29.1 µs |
| one kind, 1,000 listeners | 33.3 µs | 33.3 µs | 33.5 µs |
| one kind, 1,000 + 332 removed (worst case) | 33.4 µs | 33.2 µs | 37.9 µs (+13%) |
| one kind, 100,000 listeners | 4.16 ms | 4.43 ms | 4.41 ms |
| one kind, 100,000 + 33,332 removed (worst case) | 4.43 ms | 4.98 ms | 5.39 ms (+22%) |

All of them allocate nothing.

## Alternatives considered

- **Copy-on-write sets (the earlier draft of this patch):** copy the whole set on every add and
  remove, then swap it in. It is simple and keeps the broadcast path exactly as fast, but building
  up n listeners on one key is O(n²): 63,308 listeners take 11.2 s, against 0.16 s on master. With
  it, `FuzzRandomListenerClientRemoving` failed 4 out of 4 runs under `-fuzz` (the worker was
  killed after 10 s on one input).
- **Append-only adds, but copying on every remove:** fixes adds, but removing all n listeners is
  still O(n²) with an allocation per removal. 63,308 listeners took 1.46 s, about 9 times master,
  so a somewhat larger fuzzer input would again be killed where master survives.
- **Compacting at half instead of a quarter:** halves the compaction work, but a list can then hold
  as many removed ids as live ones. With n live and n-1 removed ids, a broadcast measured +29%
  against master at 1,000 listeners and +25% at 100,000.
- **An `RWMutex` per dispatcher:** the read lock would have to be held across `WriteJSON` while
  iterating, which lets one slow client stall every REQ and CLOSE. The other option, collecting
  candidates into a buffer under the lock, allocates or copies on every broadcast.
