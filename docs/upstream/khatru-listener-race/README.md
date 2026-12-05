# Upstream fix: khatru listener-index data race

This directory holds a draft upstream contribution to khatru (Go module `fiatjaf.com/nostr`). It
fixes the data race that `scripts/test-race.sh` reports between `khatru/listener.go:86` and
`:217` (beads `phase1-6cm`). Nothing here has been sent upstream.

- `0001-khatru-fix-data-race-between-broadcasts-and-listener.patch`: the fix plus tests, in
  `git format-patch` form.
- `PR.md`: the pull-request description.

Upstream base: commit `26892fc52a80fd86b66ae1fdf8976881c51da5db`, master as of 2026-11-09,
pseudo-version `v0.0.0-20261109232600-26892fc52a80`. Remote:
`https://pyramid.fiatjaf.com/npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6/nostrlib.git`

The patch also applies cleanly to our current pin, `v0.0.0-20260902034142-316ef6591fa2`, where
`khatru/listener.go` is byte-identical.

## Apply

```sh
git clone https://pyramid.fiatjaf.com/npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6/nostrlib.git
cd nostrlib
git checkout 26892fc52a80
git am /path/to/0001-khatru-fix-data-race-between-broadcasts-and-listener.patch
```

## Test

```sh
go test -race -count=50 -run 'TestListenerRace|TestListenerBroadcastDelivery' ./khatru/
go test -race ./khatru/...   # TestWithServiceURL already fails on master, unrelated
```

To see the race, apply only the tests with
`git apply --include=khatru/listener_race_test.go <patch>` and run the first command.

On master no extra flags are needed. On the pin, the full khatru suite needs
`-gcflags='fiatjaf.com/nostr=-d=checkptr=0'` under `-race`, because of an unrelated
`checkptr` failure in `nostr.writeJSONString` that master already fixes.
