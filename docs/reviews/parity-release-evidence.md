# W13 release evidence — parity gate not met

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

## Acceptance (§2.1 and §9)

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
  sealing exists on this checkout; the preceding plan's implementation note
  predates that change.
- Shared-ledger Postgres across multiple bridges with a configured DSN.
- Server-role NIP-77 (disabled), parity-mode remote act through Loom (not
  implemented), and hardware isolation for contributor act runs.
- A per-phase Nostr protocol review receipt was not independently verified.
  No product or Nostr behavior changes were made by W13.
