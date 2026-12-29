# Upstream fix: khatru listener-index data race

This directory holds a draft upstream contribution to khatru (Go module `fiatjaf.com/nostr`). It
fixes the data race that `scripts/test-race.sh` reports between `khatru/listener.go:86` and
`:217` (beads `phase1-6cm`). Nothing here has been sent upstream.

- `0001-khatru-fix-data-race-between-broadcasts-and-listener.patch`: the fix plus tests, in
  `git format-patch` form.
- `PR.md`: the pull-request description.

Upstream base: commit `8f05cbee13c1789cec8bf924cb07caef7e1150a0`, master as of 2026-12-24,
pseudo-version `v0.0.0-20261224050349-8f05cbee13c1`. Remote:
`https://pyramid.fiatjaf.com/npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6/nostrlib.git`

Refreshed on 2026-12-28 from a draft based on `26892fc52a80`. The fix and tests did not change.

**Open before sending:** upstream's `FuzzRandomListenerClientRemoving` times out under `-fuzz`
with this patch (see "Known cost" in `PR.md`). Decide whether to send it as is, with that
disclosed, or to make adds cheaper first.

## Apply

```sh
git clone https://pyramid.fiatjaf.com/npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6/nostrlib.git
cd nostrlib
git checkout 8f05cbee13c1
git am /path/to/0001-khatru-fix-data-race-between-broadcasts-and-listener.patch
```

## Test

```sh
go test -race -count=50 -run 'TestListenerRace|TestListenerBroadcastDelivery' ./khatru/
go test -count=200 -run 'TestListenerRace|TestListenerBroadcastDelivery' ./khatru/
go test -race ./khatru/...
```

To see the race, apply only the tests with
`git apply --include=khatru/listener_race_test.go <patch>` and run the first command.

## Our pin

The patch also applies cleanly (`git apply --check`, `patch --dry-run`) to our pin,
`v0.0.0-20260902034142-316ef6591fa2`. There, `khatru/listener.go` still has the older
`addListener` with no return value. The patch does not touch `addListener` or `handlers.go`,
so it doesn't depend on that change. On a scratch copy of the pin, the patched package builds
and the new tests pass `-race -count=20`.

On master no extra flags are needed. On the pin, the full khatru suite needs
`-gcflags='fiatjaf.com/nostr=-d=checkptr=0'` under `-race`, because of an unrelated
`checkptr` failure in `nostr.writeJSONString` that master already fixes.
