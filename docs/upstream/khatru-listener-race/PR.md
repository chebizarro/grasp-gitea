# khatru: fix data race between broadcasts and listener changes

Base: `26892fc52a80` (master). Patch: `0001-khatru-fix-data-race-between-broadcasts-and-listener.patch`.

## What races, and where

`dispatcher` (`khatru/listener.go:34-41`) indexes listeners in four sets: `byAuthor` and `byKind`
(xsync maps whose values are `*set.SliceSet[int]`) plus the plain fields `fallbackTags` and
`fallbackNothing`.

- **Writers:** `addSubscription()` and `removeSubscription()` change those sets **in place**:
  `Add` at `listener.go:73, 86, 94, 96` and `Remove` at `:118, 136, 149, 151`. They are
  called only from `addListener`, `removeListenerId` and `removeClientAndListeners`, so
  `Relay.clientsMutex` serializes them with each other. Callers: REQ at `handlers.go:313/338`,
  CLOSE at `:352`, disconnect at `:140`.
- **Reader:** `candidates()` (`listener.go:161-264`) walks the same sets with **no lock**
  during every broadcast: `notifyListeners`, called from `handlers.go:263` and
  `BroadcastEvent`/`ForceBroadcastEvent`. The reads are at `:167, 173, 182, 199, 217, 237, 251`.
  `xsync.Compute` only makes the replacement of a map *entry* atomic. It does nothing for a
  set that is mutated inside the callback while another goroutine reads it.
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
`stable listener {"#t":["race"]} missed events`, `listener late-N got event N more than once`.

## Reproduce

Apply only the test file to unpatched master, then:

```
git apply --include=khatru/listener_race_test.go 0001-*.patch
go test -race -count=1 -run 'TestListenerRace|TestListenerBroadcastDelivery' ./khatru/
```

Every test in the file reports `WARNING: DATA RACE` in 20 out of 20 separate processes
(`go test -race -c`, then each test run alone, 20 times). Inside a single `-count=N` process,
only the first iterations fail, because the race runtime reports each stack pair once per
process. Trimmed report from `TestListenerRaceBroadcastVsReq` (Go 1.26.2, darwin/arm64):

```
WARNING: DATA RACE
Write at 0x00c0002ae000 by goroutine 28:
  fiatjaf.com/lib/set.(*SliceSet[int]).Add()            fiatjaf.com/lib@v0.3.7/set/sliceset.go:33
  fiatjaf.com/nostr/khatru.(*dispatcher).addSubscription.func2()   khatru/listener.go:86
  github.com/puzpuzpuz/xsync/v3.(*MapOf[...]).Compute()  xsync/v3@v3.5.1/mapof.go:306
  fiatjaf.com/nostr/khatru.(*dispatcher).addSubscription()         khatru/listener.go:82
  fiatjaf.com/nostr/khatru.(*Relay).addListener()                  khatru/listener.go:323
  fiatjaf.com/nostr/khatru.(*Relay).HandleWebsocket.func2.2()      khatru/handlers.go:338

Previous read at 0x00c0002ae000 by goroutine 26:
  fiatjaf.com/lib/set.(*SliceSet[int]).Slice()          fiatjaf.com/lib@v0.3.7/set/sliceset.go:144
  fiatjaf.com/nostr/khatru.(*Relay).notifyListeners.(*dispatcher).candidates.func1()  khatru/listener.go:217
  fiatjaf.com/nostr/khatru.(*Relay).notifyListeners()              khatru/listener.go:385
  fiatjaf.com/nostr/khatru.(*Relay).BroadcastEvent()               khatru/broadcasting.go:10
```

Across the tests, the detector reports every writer line above against every reader line
above.

## What the patch changes

`khatru/listener.go` only. No public API changes.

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

Results with the patch:
- the new tests pass `-race -count=50` and `-count=200`, and also 20 out of 20 separate `-race`
  processes per test;
- the existing tests pass with and without `-race`;
- `FuzzDispatcherCandidates` and the listener fuzzers each ran for 20s with `-fuzz` without
  failure;
- `go vet` output is identical before and after.

`TestWithServiceURL` fails on master with or without this patch (a NIP-11 icon URL mismatch,
unrelated to this change).

## Cost

### Broadcast path

There is no measurable change. `BenchmarkDispatcherCandidates` (1000 listeners, all
matching; Apple M4 Max, 10 runs each):

| | median ns/op | allocs/op |
|---|---|---|
| before | 29,100 | 0 |
| after | 29,330 | 0 |

The ranges overlap. The only added work is two `atomic.Value` loads.

### Adding or removing a listener

This path pays instead: it copies the sets it touches, O(n) in the listeners sharing that
author/kind/fallback set. It runs under `clientsMutex`.

| one add + one remove, n listeners on one kind | before | after |
|---|---|---|
| n = 1,000 | 0.18 µs, 224 B | 7.9 µs, 16.7 KB |
| n = 10,000 | 0.21 µs, 224 B | 84 µs, 164 KB |
| n = 100,000 | 0.24 µs, 224 B | 0.80 ms, 1.6 MB |

`BenchmarkDispatcherAddRemove` in the patch covers the mixed case: 1000 listeners, 0.19 µs → 3.4 µs.

For reference, removing the oldest of 100k listeners already cost 13 µs before the patch,
because of the in-place shift. At 100k the after cost is mostly GC.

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
