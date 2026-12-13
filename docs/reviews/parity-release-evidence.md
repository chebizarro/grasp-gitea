# W13 release evidence — parity gate not met

## Release criteria

- Require exit 0 with no skipped required checks from the isolated, all-spec audit against a disposable public URL. The audit covers GRASP-01 and GRASP-06 only; qualify GRASP-02, 03, 05, 08, lifecycle and Blossom separately before advertising each profile.
- Use pinned, unmodified ngit for init, clone, signed push, both PR arrival orders, and CI status by commit and PR root, with matching native Gitea status.
- Compare the same Nix commit on both coordinators against the same real providers and execution policy (their defaults differ). Exercise kind 9843 under `request-required` and compare selection, binding, conclusions, per-job outcomes and evidence; IDs, signatures, timing and relay hints need not match.
- Verify the GRASP act locations alongside legacy roots, including empty canonical roots, collisions and symlink refusal.
- `close_subscription` is waived by owner decision on 2026-12-10: `scripts/grasp-audit-local.sh` exits 0 only when every failed check is listed in `scripts/grasp-audit-waivers.txt`, and prints waived checks. The cause is unchanged: neither the pinned khatru nor upstream `26892fc52a80` registers live ID-only listeners (`phase1-ub4`). The waiver is not a conformance claim.

## Waiver run (2026-12-10)

Bridge `dd1dfdc` plus the waiver change, Darwin arm64, same pinned `ngit-grasp`
checkout and stock `ngit` binaries as below.

| Command | Exit | Evidence |
|---|---|---|
| `go vet ./...`, `go vet -tags full ./...` | 0 | |
| `go test -count=1 ./...`, `go test -count=1 -tags full ./...` | 0 | No failing package. |
| `scripts/grasp-audit-local.sh <ngit-grasp> 02,06,lifecycle 18491` | 0 | Audit itself exit 1: GRASP-01 61/1/0, GRASP-06 11/0/1. Only failure `close_subscription`, waived. |
| `scripts/grasp-audit-local.sh <ngit-grasp> off 18495` | 1 | GRASP-01 14/48/0, GRASP-06 1/0/11; unwaived failures still fail the script. |
| `scripts/ngit-e2e-local.sh "$HOME/.local/bin" 18501` | 0 | Stock client flow. |

Criterion (a) is met only under the waiver; (b) and (d) pass locally; (c) is
still not met. `scripts/test-race.sh` was not rerun.

## Independent review follow-up

Tested bridge `3225497179f1cb1a85c0b79d3b07ca5a45ba0e66` on 2026-12-04 PST
(2026-12-05 UTC), Go 1.26.2 on Darwin arm64, Docker 29.8.2, and Gitea
1.24.6 (`sha256:2edc102cbb636ae1ddac5fa0c715aa5b03079dee13ac6800b2cef6d4e912e718`).
`ngit-grasp` and `grasp-audit` are at `9807a7a89473548c860523c043dc4858d4699a70`;
`ngit-ci` is still `8b2b76914e343b316f608989e3e334065f6961b2`. Stock `ngit`
3.2.0 and `git-remote-nostr` hashes match the revision table below. This
follow-up did not rerun the Rust wire checks, audit-off profile, or execute `act`.

| Review finding | Disposition and regression evidence |
|---|---|
| 1. One refusal blocks the feed | Definitive refusals record a no-index reflected event and log the reason, then acknowledge the feed item. Transient failures advance the cursor only after durably deferring work; retries retain order per repository and alternate with fresh work. `TestPermanentNativePullRefusalDoesNotBlockAnotherRepository` and `TestRepositoryConsumerDefersOneCoordinateAndRetainsOrder`. |
| 2. Exemption not parity-gated | The exemption requires the installer’s `GRASP_HOOK_HELD_PR_LOOKUP=1`. The installed-hook test verifies that an otherwise valid native head update is still rejected all-off, as on `main`. |
| 3. Wrong transport | Authenticated `/repository-state/push-access` is now on the dedicated hook listener. `TestInstalledNativePullHookUsesOnlyDedicatedSocketAndChecksPlacement` executes an actual receive with that socket as the only access-check endpoint. |
| 4. Private native-PR ingress | No membership bypass found: the bridge’s private edge does not expose native PR creation, even to a member, and a client cannot select the backend identity. `TestGRASP08PrivateBoundary` tests denial on the direct native Gitea API path, including with the bridge admin bearer on the untrusted listener. This does not prove that a separately exposed Gitea service or SSH port is isolated. |
| 5. Recheck placement at mutation | Native creation runs inside the placement fence. Gitea metadata is read by repository ID and checked against the physical name; Gitea’s repair and PR creation endpoints are name-addressed. The bridge rechecks generation and writability immediately before mutation. `TestNativePullRefusalAndPlacementRecheck` and the installed-hook test cover denied placement. The bridge fence is not a lock against an out-of-band Gitea admin rename. |
| 6. Bound emptiness repair | At most one mutating repair GET per observed empty episode, including across restart. A definitive refusal is recorded; an uncertain repair remains deferred and rereads metadata without resending the repair GET. Observing nonempty clears the claim. Tested by `TestNativePullRepairOncePerObservedEmptyTransition` and `TestUncertainNativePullRepairIsNotRetriedOrMarkedPermanent`. |
| 7. Restore legacy path | All-off uses the stored case-preserving owner/name without fallback. `TestLegacyReflectorDoesNotFallBackToLogicalRepoName`. |
| 8. Test the actual contracts | A 1619 update with a distinct 1618 root goes through both production planners and the durable outbox, then the embedded relay returns the result kinds to stock-client filters through EOSE. `TestCILiveOnlyAndEarlyJobAttribution/stock_client_discovery`, `TestCIRelayWrongIDAndNegativeOKParkWithoutAck` and the real installed-hook receive test. |

`TestNativePullConflictRecoversOnlyExactExistingPull` also covers a POST
whose response was lost: a Gitea duplicate response is not a permanent skip.
The index from the response is only a hint; read the PR and verify both repo
IDs and branch names before recording the link.

The SQLite upgrade adds **only** `repo_feed_deferred` (consumer, accepted
sequence FK to `repo_feed`, coordinate, due time, attempts; indexed by
consumer/coordinate/sequence) and `repo_native_pull_repair` (Gitea repository
ID and refusal bit). No existing table or column is replaced or rewritten.
`TestUpgradeAddsReflectorBookkeepingWithoutResettingFeed` reopens a populated
pre-change database in place, checks existing feed rows and the reflector
offset, and exercises the new durable deferral and repair bookkeeping.

### Final review-gate commands

| Command | Exit | Result |
|---|---:|---|
| `go vet ./...` | 0 | Default build |
| `go vet -tags full ./...` | 0 | Embedded build |
| `go test -count=1 ./...` | 0 | Default tests |
| `go test -tags full -count=1 ./...` | 0 | Embedded tests, including the review regressions above |
| `scripts/ngit-e2e-local.sh "$HOME/.local/bin" 24560` | 0 | Stock run; both native PR heads and both native CI statuses verified |
| `scripts/grasp-audit-local.sh /Users/bizarro/Documents/Dev/ngit-grasp 02,06,lifecycle 24570` | 1 | **72 pass / 1 fail / 1 not applicable.** GRASP-01: 61/1/0 (`close_subscription` timed out); GRASP-06: 11/0/1 (`prs_namespace_404_when_grasp06_not_advertised`). |

Stock run at port base `24560`. `<run>` is the disposable scratch root,
`<npub>` is the throwaway owner, and `<root1>` and `<root2>` are the event IDs
below encoded as `nevent` for the stock CLI.

| Step | Exit |
|---|---:|
| Network preflight `python3 - 24561 24564`, `ngit --version`, `ngit --customize` | 0 each |
| `ngit --nsec-file <run>/client/owner.key --repo-relay-only init --name w13-local --identifier w13-local --description 'Disposable W13 test' --grasp-server http://127.0.0.1:24561 --json` | 0 |
| `git clone nostr://<npub>/ws%3A%2F%2F127.0.0.1%3A24561/w13-local <run>/client/nostr-clone` and `git clone https://127.0.0.1:24564/<npub>/w13-local.git <run>/client/https-clone` | 0 each |
| `ngit account login --nsec-file <run>/client/owner.key --secret-storage file` and two signed-state `git push origin main` | 0 each |
| `ngit --nsec-file <run>/client/contributor.key --repo-relay-only send --force-pr --subject 'Local audit PR' --description 'Disposable PR' --json HEAD~1`, `ngit pr list --json`, and `ngit pr checkout <root1>` in a fresh clone | 0 each |
| `ngit --nsec-file <run>/client/contributor.key --repo-relay-only --verbose send --git-server http://127.0.0.1:24561 --force-pr --subject 'Local audit event-first PR' --description 'Disposable second PR' --json HEAD~1` and `ngit pr checkout <root2>` | 0 each |
| `ngit ci status 7f3170f6a3b7c2f36270653dc9b430b6e37438c9 --watch --json` and the same command without `--watch` | 0 each, concluded / success |
| `ngit ci status <root1> --watch --json` and the same command without `--watch` | 0 each, concluded / success |
| Authenticated native PR-head and CI-status checks | 0 |

Native PR #1 linked root
`c5a9fca5e41428089e0dc3a17dcdae0cb99faa4e847f4f19941f5a15ccd88e6d` to
`3696d103d1a35d32e90160aa13b4244a4081cbfc`. Native PR #2 linked root
`5c2b410d652e2cf1a231ff12f301a1fd2a5bd632960e4ae3bbac3bf771e8d1a2` to
`90012e64455908c6b2e632e231b72b3bb166bf25`. Gitea recorded `success` for
`hive-ci/.grasp/nix/workflows/disposable.yaml` on the pushed commit and PR #1
commit. For PR #2, the client reported an already-existing `refs/nostr` on the
additional canonical push after the `/prs/` submission; the overall command,
checkout, and exact native-head check passed. No create-PR HTTP 500 was
observed in this run; `phase1-4wf` remains unresolved. The harness now prints
the bridge/Gitea diagnostic on a native-create 500 even if deferred work later
succeeds.

The stock run used only the two disposable loopback endpoints and isolated
HOME, XDG directories, Git configuration, and signing keys. Preflight denied
non-loopback IPv4, non-loopback IPv6 and the unrelated loopback backend port.
No test events were published outside the machine. No disposable containers,
volumes, listeners, or scratch directories remained.

**Release verdict: FAIL.** (a) fails on `close_subscription`; (b) passes in
this local run; (c) is not met (no hardware Nix provider or side-by-side real
coordinator test); (d) remains met by the W11 discovery coverage in the full
Go suite. This run does not prove the deployed enforcement or other items in
[Not verified](#not-verified).

## Rebased release matrix (phase1-rro)

Run on 2026-12-04 PST / 2026-12-05 UTC (Darwin arm64, Go 1.26.2, Docker
29.8.2). Rebased onto `main` at `42827ae45b45f6f7c2700e23f6f098f75e8a79da`,
which contains the W11 merge `28b4f0a`. Product base before the RRO patch:
`6cf010490e410324cf5db1505936e40901486139`. Reference `ngit-grasp` and
`grasp-audit` are pinned to `9807a7a89473548c860523c043dc4858d4699a70`;
`ngit-ci` is `8b2b76914e343b316f608989e3e334065f6961b2`. Stock `ngit` is
3.2.0, binaries and Gitea image as recorded below. `act` was not run by
this matrix; the act workflow discovery test does not require an executor.
The earlier W13 and W97 receipts below are historical, not current verdicts.

| Criterion | Verdict on the rebased branch |
|---|---|
| (a) `grasp-audit` passes | **FAIL.** Parity-on still exits 1 on `close_subscription`. |
| (b) Unmodified `ngit` works end to end | **PASS in the completed local run.** Native PRs and scripted CI by commit and PR root passed. An earlier attempt returned an intermittent native Gitea compare error; repeatability is not established. |
| (c) Equivalent Nix outcomes on both coordinators | **NOT MET.** Scripted results and Rust wire compatibility are not a hardware-provider/real coordinator comparison. |
| (d) Read both GRASP act workflow locations alongside legacy roots | **PASS.** `TestActDiscoveryPrecedence` passed on the W11-merged branch. This is discovery, not a real act execution result. |

**Overall release verdict: FAIL. Criteria (a) and (c) are not met.**

| Command | Exit | Evidence |
|---|---:|---|
| `go vet ./...` | 0 | Default |
| `go vet -tags full ./...` | 0 | Embedded |
| `go test -count=1 ./...` | 0 | Default |
| `go test -tags full -count=1 ./...` | 0 | Embedded; includes golden common tags and relay discovery |
| `scripts/grasp-audit-local.sh /Users/bizarro/Documents/Dev/ngit-grasp 02,06,lifecycle 24470` | 1 | 72 pass / 1 fail / 1 not applicable; `close_subscription` timed out |
| `scripts/grasp-audit-local.sh /Users/bizarro/Documents/Dev/ngit-grasp off 24480` | 1 | 15 / 48 / 11 |
| `sh internal/graspci/nixprovider/check-rust-wire.sh /Users/bizarro/Documents/Dev/ngit-ci` | 0 | Pinned provider parser and protocol fixtures, not real interop |
| `sh internal/graspci/check-bunker-rust-wire.sh /Users/bizarro/Documents/Dev/ngit-ci` | 0 | Pinned sealing parser/cryptography, not a real remote signer |
| `go test -v -count=1 ./internal/graspci/workflow -run '^TestActDiscoveryPrecedence$'` | 0 | Canonical/legacy GRASP and forge workflow roots; artifact/executor not needed |
| `scripts/ngit-e2e-local.sh "$HOME/.local/bin" 24490` | 1 | Both CI targets concluded successfully. One native PR returned 500 from the Gitea compare path, so the native verification failed. |
| `scripts/ngit-e2e-local.sh "$HOME/.local/bin" 24500` | 0 | Stock local flow, including both native PRs, both CI targets and corresponding native statuses. |

### Wire comparison and delivery

Stock 3.2.0 builds its target filter in `src/bin/ngit/ci_projection.rs:126–140`:
`#c` is lowercased and `#E` is the PR root. The four run evidence kinds
are 9841, 9842, 39842 and 39846; the stock filter also includes service and
manual control kinds from `CONSUMED_CI_KINDS`. Workflow events are read
from repository relays, not from the Gitea statuses API.

| Fields | Reference and bridge behavior |
|---|---|
| `a` | Required owner coordinate; optional hints and maintainer coordinates. Bridge emits the owner coordinate and first result-relay hint. |
| `c`, `w`, `o` | Lowercase checkout commit first (annotated tag object follows where applicable), workflow path and content digest, normalized trigger. |
| Push `r` | `refs/heads/...` or `refs/tags/...`; separate 9842 `r` identifies the run, not a PR ref. |
| PR `E/K/P`, `e/k/p` | Root event/kind/author and parent event/kind/author, no Git ref. Both act and Nix use the shared verified PR resolver. Fix: decimal `k=1618`/`1619`, not `nostr.Kind.String()`. |
| 39842 and 9842 | Both follow `ngit-ci/src/nix_run_events.rs` and use the same common binding for act and Nix. Act 9841 omits a Nix allocation quote; allocated Nix provider evidence retains it. |

`TestCILiveOnlyAndEarlyJobAttribution/stock_client_discovery` uses the
production PR resolver and signed result constructors against embedded relay
admission, and checks positive OK plus EVENT/EOSE for the client filters.
`internal/conformance/testdata/ngit-ci-discovery.json` pins the expected
push/PR common shapes. Red checks with Go overlays (`bad-k.json` and
`no-alias.json`) each exited 1; the normal test exited 0. The test is relay
compatibility evidence, not real act execution.

The result destinations still use the repository announcement (and retain its
public wire hints). Before correction, the public loopback alias fell through
to the remote dialer and was rejected by SSRF policy. The exact configured
public alias now delivers to the same owned listener as the internal endpoint;
other endpoints and private peer membership are unchanged. In the stock
run the outbox recorded positive ACKs for 39842/9842 on that destination.

### Stock run on port base 24500

| Step | Exit | Evidence |
|---|---:|---|
| Network preflight, stock `ngit --version`, `ngit --customize` | 0 each | Allowed only disposable local HTTP/WS and HTTPS sockets; non-loopback IPv4/IPv6 and unrelated loopback port refused. Isolated home, keys and Git config. |
| `ngit init`, `git clone` over `nostr://` and canonical HTTPS npub path, two subsequent `git push origin main` | 0 each | Hosted ref updates accepted with signed state. |
| Contributor `ngit send --force-pr ... HEAD~1`, `ngit pr list --json` and fresh `ngit pr checkout` | 0 each | Canonical Git-first submission and fetch. |
| Contributor `ngit send --git-server http://127.0.0.1:24501 --force-pr ... HEAD~1`, fresh `ngit pr checkout` | 0 each | `/prs/` staging path; arrival order established by the W97 diagnostic (held event before Git). Checkout could fall back to the hosted mirror. |
| `ngit ci status 8b480dc9e9d75cca3af5359f88fd2890367253fd --watch --json` and `ngit ci status <same commit> --json` | 0 each | `concluded`, `success`. |
| `ngit ci status <PR #1 Nostr root 34e5c87c3f22167b6552f9a64e350ea9aa550fab3e5cdc3f2b22a45a82b9ad03> --watch --json` and `ngit ci status <same root> --json` | 0 each | `concluded`, `success` for PR commit `4d1ab56fb4265db37feccdc2581e32889bbc24b0`. The script passes the root as `nevent`. |
| Authenticated Gitea PR and commit status checks | 0 | Native PRs #1 and #2 at the exact reflected heads; native `hive-ci/.grasp/nix/workflows/disposable.yaml` was `success` for the pushed commit and PR #1 commit. |

No test events or fetches went to public relays. `ngit-fixture` signs only
scripted results on the disposable relay and performs no Nix builds. This
run did not exercise the act executor, a live NIP-46 signer, or real providers.

The first complete CI-success attempt (24490) was not green: Gitea 1.24.6
returned `500`/Git exit `129`, `Not a git repository` during native PR
comparison. The image's `routers/api/v1/repo/pull.go:1204–1207` calls
`GetCompareInfo`; `modules/git/repo_compare.go:119–125,140–154` executes the
failing diff. That locates the failure but does not establish why Git could
not see the repository during that call. No Git workaround or retry was
added; the next run preserved independent native status verification and was
recorded separately. This intermittent failure remains open as `phase1-4wf`.

## Original W13 release matrix

Run on 2026-12-04 PST (2026-12-05 UTC), Darwin arm64, Go 1.26.2 and Docker
29.8.2. Scope: disposable local targets and fixtures, not a deployed stack.
Issue `phase1-b33.14` remains open (in progress). The original W13 run is
preserved below; see [the W97 follow-up](#w97-follow-up) for the subsequent
native PR fix and rerun.

## Revisions

| Component | Revision actually used |
|---|---|
| Bridge / Linux hook | `77c2b344268b94a5143c12efbe281615e651549d` (W13 changes the harness and docs, not product code) |
| Gitea | `gitea/gitea:1.24.6`, manifest digest `sha256:2edc102cbb636ae1ddac5fa0c715aa5b03079dee13ac6800b2cef6d4e912e718` |
| `ngit-grasp` | `9807a7a89473548c860523c043dc4858d4699a70` |
| `grasp-audit` | 0.3.0 built `--locked` from `ngit-grasp` at the same commit, clean `grasp-audit/` and lockfile |
| `ngit-ci` | `8b2b76914e343b316f608989e3e334065f6961b2`, parser/sealing source only |
| Stock `ngit` | 3.2.0; binary SHA-256 `9f5866dc48e792fc832fea968cd2fc0dd30e1f9442a226750c3532cc0a24f394`; `git-remote-nostr` SHA-256 `da6f827f7cc02bdb7266c7f8c8bc2838a199fc45ddab35bc2d8531fcf70c2ba9`; source commit not independently established |
| `act` | Not run, absent from PATH and `/usr/bin/act`. Fixture manifest pin (not executed): v0.2.99, `9ae6f10002ba61c3af7112d2a2df1458e22d872a`. |

## Original acceptance results

| Criterion | Verdict | Evidence |
|---|---|---|
| (a) `grasp-audit` passes | **FAIL** | Parity-on local audit exit 1: 72 pass, 1 fail, 1 not applicable. Parity-off exit 1: 15 pass, 48 fail, 11 not applicable. The on-profile GRASP-06 suite had 11 pass and zero fail; this does not clear GRASP-01. |
| (b) Unmodified `ngit` init, clone, push, PR, CI | **NOT MET** | Init, both clones, signed hosted update and one git-first PR worked. Native PR reflection failed; event-first and CI were not run. |
| (c) Equivalent Nix workflow outcomes on both coordinators | **NOT MET** | Pinned Rust parser accepted the Go wire fixtures; no hardware provider or side-by-side coordinator run. |
| (d) Read `ngit-ci` act workflow locations alongside legacy roots | **NOT MET on tested revision** | `internal/hiveci/runner.go:549–566` lists only `.gitea/workflows`, `.github/workflows` and `.hive/workflows`. The legacy execution fixture passes but there is no `TestActDiscoveryPrecedence` in this checkout. W11 adds `.grasp/act/workflows/` and `.ngit/act/workflows/` discovery and had not merged on this revision. Rerun (d) after W11 lands. |

**Overall: FAIL. None of the four release acceptance criteria is met on this revision.**

## Commands and exit codes

| Command | Exit | Result |
|---|---:|---|
| `go vet ./...` | 0 | Default build |
| `go vet -tags full ./...` | 0 | Embedded build |
| `go test -count=1 ./...` | 0 | Default package suite, including existing non-relay regressions |
| `go test -tags full -count=1 ./...` | 0 | Full package suite, including existing repository provisioning, moves, lifecycle, API and auth fixtures; does not substitute for deployed regression testing |
| `scripts/grasp-audit-local.sh /Users/bizarro/Documents/Dev/ngit-grasp 02,06,lifecycle 24260` | 1 | Isolated `--spec all --local --json`, `http://127.0.0.1:24261`. GRASP-01 61/1/0; GRASP-06 11/0/1 (404 requirement inapplicable with GRASP-06 advertised). |
| `scripts/grasp-audit-local.sh /Users/bizarro/Documents/Dev/ngit-grasp off 24270` | 1 | Same audit, `http://127.0.0.1:24271`. GRASP-01 14/48/0; GRASP-06 1/0/11 (disabled). |
| `scripts/ngit-e2e-local.sh "$HOME/.local/bin" 24280` | 2 | Partial stock flow; step exits and untested cells below. |
| `sh internal/graspci/nixprovider/check-rust-wire.sh /Users/bizarro/Documents/Dev/ngit-ci` | 0 | `TestNixProviderWireInterop`; `TestNixProviderRestartAndCancellation`; pinned Rust parser, not a provider deployment |
| `sh internal/graspci/check-bunker-rust-wire.sh /Users/bizarro/Documents/Dev/ngit-ci` | 0 | `TestCIBunkerPinnedRustWire`; `TestCISecretPlaintextRejectsExtraField`; pinned Rust sealing source, not a real remote signer |
| `go test -race -tags full -count=1 ./internal/{relay,proactivesync,grasp06,repoadmission,blossomkeeper,graspci}` | 1 | All six packages stopped on `checkptr: pointer arithmetic result points to invalid allocation` in `fiatjaf.com/nostr@v0.0.0-20260902034142-316ef6591fa2/event.go:245`, `writeJSONString` during signing; no clean race result, and not itself a race report. No instrumentation disabled. Follow-up: `phase1-36y`. |
| `CARGO_TARGET_DIR=<scratch>/audit-cargo cargo test --locked --manifest-path /Users/bizarro/Documents/Dev/ngit-grasp/grasp-audit/Cargo.toml` | 0 | 112 passed, 5 ignored. Audit crate tests, not a passing bridge audit. |

Enabled-audit failure: `close_subscription` timed out observing subscription
closure. The test (`grasp-audit/src/specs/grasp01/nip01_smoke.rs:164–244`)
waits for EOSE, closes the first subscription, opens a control subscription,
then requires live delivery to the control without delivery to the closed
subscription. The timeout does not show which wait failed; it does not prove
that the relay ignores CLOSE. Relevant bridge visibility and broadcast seams:
`cmd/grasp-bridge/embedded_full.go:404,437,560–571`. No timeout or coverage
was changed. Audit follow-up: `phase1-b33.17`. With parity off, failures include unprovisioned repositories,
fixture dependency cascades, and announcement-policy disagreements. These are
failures, not 48 independently diagnosed bridge defects.

## Profiles and focused local evidence

Command (exit 0; all named tests below passed):

```bash
go test -tags full -count=1 -v ./cmd/grasp-bridge ./internal/{proactivesync,grasp06,repoadmission,blossomkeeper,conformance,hiveci} -run 'Test(GRASP02HistoryLiveHydration|GRASP03InboxTopology|GRASP05ArchiveAdmission|GRASP06SubmissionMatrix|GRASP08PrivateBoundary|RepositoryLifecycleRecovery|BlossomKeeperRetention|NIPC1GoldenEvents|RunnerRunsActForRepositoryStateAndRecordsCommitStatus)'
```

| Profile or path | Evidence | Limit |
|---|---|---|
| GRASP-01 | Two local external audits, results above | Neither audit passed overall |
| GRASP-02 | `TestGRASP02HistoryLiveHydration` | Loopback integration, not staging; no server-role NIP-77 |
| GRASP-03 | `TestGRASP03InboxTopology` | Local author/inbox topology; no timeout reproduced in this run |
| GRASP-05 | `TestGRASP05ArchiveAdmission` | Local Git/Gitea fixture; no deployed ingress evidence |
| GRASP-06 | `TestGRASP06SubmissionMatrix`; enabled external suite 11/0/1 | Both arrival orders at fixture level, not both with stock `ngit` |
| GRASP-08 | `TestGRASP08PrivateBoundary` | Separate private local fixture, GRASP-06 off; no deployed ingress evidence |
| NIP-09 / NIP-62 | `TestRepositoryLifecycleRecovery` | Local hold/recovery fixture, not deployed enforcement |
| Blossom retention | `TestBlossomKeeperRetention` | Scripted local server, not a real Blossom deployment |
| NIP-C1 / native status | `TestNIPC1GoldenEvents`, Rust wire checks, `TestRunnerRunsActForRepositoryStateAndRecordsCommitStatus` | Wire/legacy status fixtures only; not discovery of an executing run by stock `ngit` |

## Stock-client command log

See `scripts/ngit-e2e-local.sh`. The installed `ngit --help`, `init --help`
and `--customize`, and the [ngit configuration guide](https://ngit.dev/configuration)
distinguish publication controls from discovery defaults. The script sets all
five relay/GRASP defaults to the disposable endpoint and sets repo-relay-only
for `ngit` and its Git helper. Client `HOME`, all relevant `XDG_*` paths,
Git config/cache, signing keys and CA are disposable. It does not use macOS
Keychain login storage, a live signer, or a global CA installation.

The client ran under macOS `sandbox-exec`, with outbound TCP allowed only to
loopback ports 24281 (HTTP/WS) and 24284 (HTTPS edge), other networking and
Mach lookups denied. The pre-publication socket probe connected to both allowed
ports and received `EPERM` for IPv4 and IPv6 non-loopback and an unrelated
loopback port. All relay reports showed one local destination. Bridge outbound
TCP was also confined to loopback. No test event was published outside this
machine, and no public relay was used for fetch. The HTTPS clone exercises
the canonical npub path over a disposable TLS edge, not a deployed domain.
A prior WSS attempt with a private CA failed in the stock client's TLS trust
path (`UnknownIssuer`, init exit 1, zero relays accepted it). The final run
used local WS as the announced relay and scoped CA trust to Git for HTTPS.

Commands use `$H` for the disposable client home, `$NPUB` for the freshly
announced owner, `$NOSTR` for `nostr://$NPUB/ws%3A%2F%2F127.0.0.1%3A24281/w13-local`,
and `$PR` for the returned `nevent` root.

| Step / command | Exit | Observation |
|---|---:|---|
| `python3 - 24281 24284` (inline sandbox socket probe) | 0 | Local allows and external denies as above |
| `ngit --version`; `ngit --customize` | 0 each | 3.2.0; all relay overrides available |
| `git config --global user.name 'Local audit'`; `git config --global user.email audit@example.test`; `git config --global nostr.signer-socket false`; `git config --global nostr.repo-relay-only true`; `git config --global nostr.skill-reminders false` | 0 each | Disposable Git configuration |
| `git init -b main owner`; `git commit --allow-empty -m 'Local audit initial commit'` | 0 each | Fresh local repo and commit |
| `ngit --nsec-file "$H/owner.key" --repo-relay-only init --name w13-local --identifier w13-local --description 'Disposable W13 test' --grasp-server http://127.0.0.1:24281 --json` | 0 | Announcement accepted; `ngit` reported signed state and initial push |
| `git remote -v`; `git clone "$NOSTR" "$H/nostr-clone"`; `git clone "https://127.0.0.1:24284/$NPUB/w13-local.git" "$H/https-clone"` | 0 each | Both clone transports worked |
| `ngit account login --nsec-file "$H/owner.key" --secret-storage file`; `git push origin main` | 0 each | Explicit push of the already-published tip was a no-op, not another signed update |
| `git commit --allow-empty -m 'Local audit second commit'`; `git push origin main` | 0 each | One new state event accepted by one relay and Git ref advanced |
| `git fetch origin`; `git switch -c pr/w13 origin/main`; `git commit --allow-empty -m 'Local audit contributor commit'` | 0 each | Contributor branch from the new tip |
| `ngit --nsec-file "$H/contributor.key" --repo-relay-only send --force-pr --subject 'Local audit PR' --description 'Disposable PR' --json HEAD~1` | 0 | Different npub; logs show commit data sent before publication and one relay accepted the root. No receipt proving this used `/prs/` rather than the hosted Git path. |
| `ngit pr list --json`; `ngit pr checkout "$PR"` | 0 each | Root shown as open; checkout made a tracking branch in the submitting clone, not an independent PR fetch from a fresh clone |
| Stock PR with event before Git data | NOT RUN | This run selected Git-first. The [upstream changelog](https://ngit.dev/ngit/changelog/) describes capability-based ordering; no published capability or client behavior was overridden to force event-first. |
| `ngit ci status <commit> --json`; `ngit ci status "$PR" --json`; native status comparison | NOT RUN | No scripted execution backend was started; a PR listing with CI state `none` is not CI evidence. |

The bridge logged a native Gitea PR creation failure (`404 The target couldn't
be found`). `internal/reflector/reflector.go:543–565` materializes the
reflected branch; `:593–599` calls Gitea and on failure records a rejection;
`:813` logs the record without PR creation. The stock client still listed
and checked out the Nostr PR. This traces the failure to the native creation
boundary, not to a proven cause of the 404 inside Gitea. No product behavior
was changed to bypass it. The harness stops with an incomplete gate. Follow-up: `phase1-w97`.

## W97 follow-up

Date: 2026-12-04 PST / 2026-12-05 UTC. Local and fetched `origin/main` were
both `77c2b344268b94a5143c12efbe281615e651549d` (includes bunker sealing);
rebasing was a no-op. Rerun uses that product baseline with the W97 changes
in this branch. Client, Go, Docker, references and Gitea image as above. Gitea
source was inspected read-only, including the image revision
`08c6ea6728ee35a16f9a39588e725044b7f389cd` from its OCI label.

### Native PR root cause and fix

The reflector POSTed to `/api/v1/repos/<physical owner>/w13-local/pulls`,
with base `main`, head `grasp-reflected/<1618 event ID>` (same repo), and
the Nostr PR title/body. Gitea trace ended at `routers/api/v1/api.go:691–710`
(`mustAllowPulls` in the image revision), **before branch comparison**.
Git showed both refs at the expected commits. The API reported `empty=true`,
`mirror=false`, `private=false`, `archived=false`, with admin/push/pull
permission. Gitea's `models/repo/repo.go:644–651` denies PRs while the stored
repo model says empty. Parity hydration (`a39b335`) copies verified data and
installs signed refs directly; that route does not perform Gitea's normal
first-branch bookkeeping (`services/repository/push.go:276–288`).

`internal/gitea/client.go` now verifies the target identity and asks Gitea to
reconcile an empty public model with the branches on disk before making the
native PR request. This uses Gitea's own on-disk-recovery path
(`routers/web/repo/view_home.go:249–309`), no credential forwarding, no
redirect following and no direct DB writes. It checks identity, flags and
nonempty state again. An empty protected repository fails closed rather than
routing around private authentication. `WithCurrentReflection` still fences
ref writes and now explicitly checks the repository's current write policy.

After reconciliation, live Gitea reached branch comparison but returned
500: its trusted same-forge push to `refs/pull/1/head` was blocked by the
GRASP pre-receive hook. `services/pull/pull.go:583–590` and
`modules/repository/env.go:41–49` identify that internal operation. The hook
now recognizes only the server-marked single native PR head update, checks
that it names a commit, and uses the authenticated placement/write-access
check in guarded modes. Ordinary client pushes still cannot write `refs/pull/`.

`TestParityGitFirstPRReconcilesGiteaEmptyMetadata` uses Git smart HTTP at
the canonical route to install the contributor ref before submitting the
signed event to the reflector. With only the reconciliation call removed
via a Go overlay, it exited 1 and the simulated Gitea returned 404; with the
fix it exits 0. `TestNativePullHeadRequiresGiteaInternalSingleCommitUpdate`
covers the native-only exception and client/mixed/deletion denials.

### W97 rerun evidence

| Command or step | Exit | Observation |
|---|---:|---|
| `go test -overlay <scratch>/without.json -run '^TestParityGitFirstPRReconcilesGiteaEmptyMetadata$' -count=1 ./internal/reflector` | 1 | Expected red: PR create got 404 and no native PR was created. |
| `go test ./scripts/ngit-fixture ./cmd/grasp-pre-receive ./internal/reflector -run 'Test(NativePull\|ParityGitFirst)' -count=1` | 0 | Focused regressions with the fix. |
| `bash scripts/grasp-audit-local.sh --ngit-e2e "$HOME/.local/bin" off 24420` | 1 | Same stock setup and Gitea credentials, all parity switches off. Init, clones, signed pushes, send and list exited 0; fresh-clone checkout exited 1 because the root was not in its relay-backed data. No native PR POST reached Gitea. `empty=true` despite `refs/heads/main` was also observed off, so stale metadata is not unique to parity. The exact PR 404 was only reproduced on the parity path (no paired parity-off 404 to bisect). |
| `GOFLAGS=-overlay=<scratch>/ordering.json scripts/ngit-e2e-local.sh "$HOME/.local/bin" 24400` | 1 | Diagnostic logging only: `/prs/` receive found the second PR already `held` before its Git data was recorded. The command and fresh clone checkout both exited 0; this proves event-first staging. |
| `scripts/ngit-e2e-local.sh "$HOME/.local/bin" 24430` | 1 | Unmodified stock client and normal bridge build. Init, both clones, two subsequent signed pushes, canonical Git-first send, `/prs/` send and both fresh-clone PR checkouts exited 0. Both native POSTs returned 201, with Gitea PRs #1 and #2. CI did not conclude (details below). |
| `go vet ./...` | 0 | Default build |
| `go vet -tags full ./...` | 0 | Embedded build |
| `go test -count=1 ./...` | 0 | Default package suite |
| `go test -tags full -count=1 ./...` | 0 | Embedded package suite |
| `scripts/grasp-audit-local.sh /Users/bizarro/Documents/Dev/ngit-grasp 02,06,lifecycle 24440` | 1 | Parity fixture; 72 pass / 1 fail (`close_subscription`) / 1 not applicable. |

### CI remains blocked

The disposable scripted Nix provider advertised through the embedded relay
with a distinct allocation key and checked the workflow and job name. Its
results would be wire fixtures, not Nix execution or hardware proof. Stock
`ngit ci status <commit> --json` and `ngit ci status <PR-root> --json` both
exited 0 with `ci.state=none` and no results; `--watch` timed out (watchdog
exit 124). The authenticated Gitea statuses query returned no success.

Two source-backed CI blockers were recorded in `phase1-rro`:

- `cmd/grasp-bridge/ci_startup.go:978` formats `parent.Kind` with `fmt.Sprint`.
  The pinned `nostr.Kind.String` returns a display name with the number in
  angle brackets, not the numeric `k` the wire validator requires.
  `internal/graspci/wire/execution.go:244–253` rejects it, stalling CI's
  accepted-feed consumer at the real PR event.
- Workflow `39842` outbox rows targeting the repository's public loopback
  alias were `relay_not_acknowledged`, while the embedded endpoint
  acknowledged coordinator advertisement. `ci_startup.go:282–318` selects the
  loopback-authorized client only for the exact embedded endpoint; repository
  result destinations are derived from the announcement (`:532–540`), and
  the ordinary remote client rejects nonpublic destinations. The test did not
  relax SSRF protection or add a configuration key to work around this.

Every stock invocation used the disposable home, keys and Git configuration
and a client sandbox restricted to the run's local HTTP/WS and HTTPS ports.
The preflight verified both allowed sockets and rejected remote IPv4, remote
IPv6 and an unrelated loopback socket. No events or fetches went to a public
relay.

These paths are in the CI files reserved for W11, which were not edited here.
Criterion (b) stays **NOT MET**; (c) still requires real provider/coordinator
comparison, and (d) still requires a run after W11 merges. (a) still fails.

## Not verified

- Deployed nginx and Gitea archive, private and lifecycle enforcement,
  including alternate Git/API/LFS/attachment routes and **direct Gitea SSH
  isolation**. GRASP-02 on staging and the disposable public-URL audit were
  not run; audit traffic was local only.
- Real hardware-VM Nix provider and same-commit side-by-side against real
  `ngit-ci`, including `request-required` service request, selection, binding,
  outcomes and evidence comparison. Standalone upstream coordinator suites
  were not run; only the two pinned validators above were run.
- Real Blossom server; real NIP-46 remote signer for secret sealing. Bunker
  sealing is implemented.
- Shared-ledger Postgres across multiple bridges with a configured DSN.
- Deployed validation of the [bridge NIP-77 responder](../deploy/grasp-parity.md#negentropy-nip-77-on-the-embedded-relay),
  parity-mode remote act through Loom (not implemented; `phase1-b33.18`),
  and hardware isolation for contributor act runs.
- A per-phase Nostr protocol review receipt was not independently verified.
  No product or Nostr behavior changes were made by W13.

## 2026-12-12 — Gitea 1.26.2 local qualification

**Qualified for the repository default.** Local disposable Gitea (Linux ARM64)
used `gitea/gitea:1.26.2@sha256:7d13848af12645600a5f9d93ee2560daa9c6fa6b5b859b7bff3a5e1c0b661031`
(OCI image-index digest). The source review and unsupported surface dispositions
are in [Gitea 1.26.2 surface review](gitea-1.26.2-surface.md). This is not a
statement about live production or an existing-data migration.

The full Linux AMD64 bridge was compiled using the populated Go module cache
(`GOPROXY=off` inside the build container) and packaged in a disposable local
image. No Dockerfile, module override, or credential changes were required in
the repository. The existing-image Compose runs set `GRASP_GIT_CREDENTIALS` to
`/dev/null` solely for interpolation; there was no Compose build.

| Command | Exit | Evidence |
| --- | ---: | --- |
| `GITEA_IMAGE=gitea/gitea:1.26.2 E2E_USE_EXISTING_BRIDGE_IMAGE=true GRASP_BRIDGE_IMAGE=grasp-bridge:qualify-kbxoex-reviewed GRASP_GIT_CREDENTIALS=/dev/null bash scripts/repository-ownership-e2e.sh` | 0 | Startup/provisioning ownership, repair and hook checks. |
| `GITEA_IMAGE=gitea/gitea:1.26.2 E2E_USE_EXISTING_BRIDGE_IMAGE=true GRASP_BRIDGE_IMAGE=grasp-bridge:qualify-kbxoex-reviewed GRASP_GIT_CREDENTIALS=/dev/null bash scripts/phase1-deployment-e2e.sh` | 0 | 10/10 stages: canonical TLS/nginx, web-login cookie and handoff defenses, REST/NIP-98, LFS upload/download/locks, hook quota and timeout. |
| `GITEA_IMAGE=gitea/gitea:1.26.2 E2E_USE_EXISTING_BRIDGE_IMAGE=true GRASP_BRIDGE_IMAGE=grasp-bridge:qualify-kbxoex-reviewed GRASP_GIT_CREDENTIALS=/dev/null bash scripts/phase2-package-registry-e2e.sh` | 0 | All 15 Phase 2C fixtures passed, including scope denial and streaming; no fixture refresh. The original banner said 1.24.6 (fixture provenance), but the script checked the running image ID against 1.26.2. OCI and Terraform were excluded. |
| `GRASP_PROPOSAL_TEST_GITEA_URL="$url" GRASP_PROPOSAL_TEST_GITEA_TOKEN="$token" GRASP_PROPOSAL_TEST_REPOSITORIES="$dir/git/repositories" go test -count=1 -v ./internal/reflector -run '^TestProposalDisposableGitea$'` | 0 | Standalone 1.26.2 container with loopback ephemeral port, fresh bind-mounted `/data`, local admin token, and auto-initialized `org1/repo1` on `main`. One native PR with three commits after recovery from the intentionally lost create response. |
| `GITEA_IMAGE=gitea/gitea:1.26.2 bash scripts/ngit-e2e-local.sh` | 0 | Stock local client with the fixture's network confinement. |
| `GITEA_IMAGE=gitea/gitea:1.26.2 bash scripts/grasp-audit-local.sh /Users/bizarro/Documents/Dev/ngit-grasp 02,06,lifecycle` | 0 | Raw audit exit 1: GRASP-01 61 pass, `close_subscription` waived; GRASP-06 11 pass, 1 not applicable. |

Setup failures were not version failures. With the earlier bridge tag
`grasp-bridge:qualify-kbxoex-amd64`, Phase 1 originally exited 7 on **both**
versions because the one-bridge fixture used the two-replica nginx template.
The fixture now renders single-bridge upstreams for both HTTP and relay. A
Phase 2 run on 1.24.6 with that fix exited 0; the 1.26.2 attempts that collided
on local port 443 exited 1 before assertions, then the serial 1.26.2 run passed.
Earlier Compose startup attempts also exited 1 before assertions on both
versions, first for missing interpolation or an ARM64 image where the fixture
required AMD64. The 1.24.6 comparator used image-index digest
`sha256:2edc102cbb636ae1ddac5fa0c715aa5b03079dee13ac6800b2cef6d4e912e718`.

The six Go gates passed after the bridge fixes and before the pin update.
On the post-pin run, build, both vet commands, and tidy passed, but
`go test -count=1 ./...` exited 1 at
`TestGateRevocationClosesNegentropySession` (`revoked member still holds 1
negentropy sessions`). The test also failed once in 50 isolated executions
(`go test -run '^TestGateRevocationClosesNegentropySession$' -count=50 ./internal/graspprivate`, exit 1).
All 16 repository-local packages in the test's dependency closure, `go.mod`,
and `go.sum` are unchanged from `main`. The isolated test does not use Gitea. This
intermittent gate failure is not a Gitea compatibility finding. The full-tag
suite was skipped by `&&` and then passed when run separately
(`go test -count=1 -tags full ./...`, exit 0).

Not verified: live ingress/production, existing-data upgrades and downgrades,
external identity sources, object-storage direct delivery, live mirror
callback, or OCI token revocation. New upstream surface entries without a
corresponding live matrix case have source and/or bridge unit coverage only.

## 2026-12-12 — Gitea 28.4.0 local qualification

**Default promoted to 28.4.0 after a follow-up.** All required 28.4.0 container
checks passed, but the full-tag Go suite first failed on the scripted
scheduler fixture. That failure was traced to bridge commit `9d6b272` (a CI
refactor unrelated to Gitea: 18 of 192 starved runs failed with it, 0 of 192
with it reverted), the commit was reverted, the Go gates were rerun, and the
default was then moved from 1.26.2. The [surface review](gitea-28.4.0-surface.md) distinguishes source and policy
coverage from the local fixture matrix. Docker Desktop on Darwin ARM64 ran
Linux ARM64 `gitea/gitea:28.4.0@sha256:aa90e8f00b755b0d665214ab9c14447ea44d3190dbe6b6d0cb46cd9c4f55d309`
(OCI image-index digest). The Linux AMD64 bridge used the full build and a
populated, read-only Go module cache (`GOPROXY=off`). The temporary runtime
image used the repository's regular Alpine runtime instructions; no build
workaround was committed. For the Compose commands below, the fixture used
these environment variables instead of building the bridge:

```sh
export E2E_USE_EXISTING_BRIDGE_IMAGE=true
export GRASP_BRIDGE_IMAGE=grasp-bridge:qualify-a8xq-reviewed
export GRASP_GIT_CREDENTIALS=/dev/null
```

| Command | Exit | Evidence |
| --- | ---: | --- |
| `GITEA_IMAGE=gitea/gitea:28.4.0 bash scripts/repository-ownership-e2e.sh` | 0 | Bridge-installed hooks and a native push owned by git:git; explicit offline ownership repair passed. |
| `GITEA_IMAGE=gitea/gitea:28.4.0 bash scripts/phase1-deployment-e2e.sh` | 0 | 10/10: canonical TLS/nginx, cookie handoff and spoof/replay denials, REST/NIP-98, LFS objects and locks, hook quota and timeout. |
| `GITEA_IMAGE=gitea/gitea:28.4.0 bash scripts/phase2-package-registry-e2e.sh` | 0 | All 15 Phase 2C fixtures without refreshing fixtures, including scope denial and streaming. OCI and Terraform excluded. |
| `GRASP_PROPOSAL_TEST_GITEA_URL="$url" GRASP_PROPOSAL_TEST_GITEA_TOKEN="$token" GRASP_PROPOSAL_TEST_REPOSITORIES="$dir/git/repositories" go test -count=1 -v ./internal/reflector -run '^TestProposalDisposableGitea$'` | 0 | Standalone fresh 28.4.0, loopback ephemeral port, local admin PAT, auto-initialized `org1/repo1` on `main`. One native PR with three commits after the intentionally lost create response. |
| `GITEA_IMAGE=gitea/gitea:28.4.0 bash scripts/ngit-e2e-local.sh "$HOME/.local/bin" 24600` | 0 | Confined stock ngit client, including native PR heads and commit statuses. |
| `GITEA_IMAGE=gitea/gitea:28.4.0 bash scripts/grasp-audit-local.sh /Users/bizarro/Documents/Dev/ngit-grasp 02,06,lifecycle 24640` | 0 | Raw audit exit 1: GRASP-01 61 pass, `close_subscription` waived; GRASP-06 11 pass, 1 not applicable. |
| `GITEA_IMAGE=gitea/gitea:1.26.2 bash scripts/ngit-e2e-local.sh "$HOME/.local/bin" 24680` | 0 | Same ngit fixture and native assertions. |
| `GITEA_IMAGE=gitea/gitea:1.26.2 bash scripts/grasp-audit-local.sh /Users/bizarro/Documents/Dev/ngit-grasp 02,06,lifecycle 24720` | 0 | Same audit counts and waiver as 28.4.0. |
| `GITEA_IMAGE=gitea/gitea:1.24.6 bash scripts/ngit-e2e-local.sh "$HOME/.local/bin" 24760` | 0 | Same ngit fixture and native assertions. |
| `GITEA_IMAGE=gitea/gitea:1.24.6 bash scripts/grasp-audit-local.sh /Users/bizarro/Documents/Dev/ngit-grasp 02,06,lifecycle` | 0 | Same audit counts and waiver as 28.4.0. |

Regression image-index digests were `sha256:7d13848af12645600a5f9d93ee2560daa9c6fa6b5b859b7bff3a5e1c0b661031` for 1.26.2
and `sha256:2edc102cbb636ae1ddac5fa0c715aa5b03079dee13ac6800b2cef6d4e912e718` for 1.24.6.

The initial standalone proposal fixture probed before Gitea was serving HTTP:
`curl` exited 52 (empty reply) on **both** 28.4.0 and 1.26.2, before Go ran.
Waiting for the disposable health endpoint before setup resolved that fixture
error. It was not a 28.x compatibility failure. An initial scratch Docker
packaging attempt also exited 1 because the entrypoint was copied to the wrong
build-context path; correcting the scratch context did not change repository
files. The 1.24.6 audit at port base 24800 exited 1 in the Python bind preflight
(`EADDRINUSE`), before starting Gitea; the serial audit used the normal port base.

The first final-code Go gate run under concurrent Docker/audit activity passed
build, both vets and tidy, then default tests exited 1 in
`TestNixSchedulerScriptedProvider/lease_takeover` (`run did not finalize`),
so the full-tag test step did not run in that attempt. This scripted test uses
no Gitea server. Its 17 repository-local dependency directories and Go module
files match `main`; the same top-level test was previously recorded as
load-sensitive in `phase1-b33.19`. No test, timeout or assertion was changed.

On the serial rerun after the parallel fixtures finished, the required chain
returned the following (the tests used `-count=1`):

| Gate | Exit |
| --- | ---: |
| `go build ./...` | 0 |
| `go vet ./...` | 0 |
| `go vet -tags full ./...` | 0 |
| `go mod tidy -diff` | 0 |
| `go test -count=1 ./...` | 0 |
| `go test -count=1 -tags full ./...` | 1 |

The full-tag failure was the same `TestNixSchedulerScriptedProvider/lease_takeover`:
`job does not match allocated signer, name, or run` followed by
`run did not finalize`. The serial failure means load alone was not established
as its cause. On a scratch source archive of `main` (`b0e5745`),
`go test -count=1 -tags full -v ./internal/graspci -run '^TestNixSchedulerScriptedProvider$/^lease_takeover$'`
printed the same two job-mismatch diagnostics but passed (exit 0), so the
full-suite timeout was not reproduced by the isolated baseline run. The
separate `TestGateRevocationClosesNegentropySession` flake did not occur.

Not verified: production/staging ingress, in-place data migration or rollback,
external auth providers, live external mirrors, standalone browser workflows
for the new web routes, native Gitea runner/Actions execution, external artifact
storage, native deploy-key token interoperability, or OCI token revocation.
The package catalog excludes OCI and Terraform; unsupported and indirect
surfaces were reviewed at source and targeted bridge refusals were unit tested.
