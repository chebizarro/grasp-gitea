# GRASP-01/06 isolated audit qualification

Reference: `ngit-grasp` `9807a7a` (`grasp-audit` 0.3.0), GRASP spec checkout `f35b4f9`; disposable local full-build bridge and Gitea 1.24.6. The reference checkouts were not modified.

## Reproduce locally

From this checkout, with Docker, Go, Cargo, Git, Python 3, curl and OpenSSL available:

```sh
scripts/grasp-audit-local.sh /path/to/ngit-grasp 02,06,lifecycle 24120 >audit-enabled.json
scripts/grasp-audit-local.sh /path/to/ngit-grasp off 24130 >audit-off.json
```

Arguments are the untouched `ngit-grasp` checkout, the comma-separated public profile numbers (or `off`), and the first of four free local ports: Gitea, public bridge, embedded relay, and the private Git-hook listener. The script builds the full bridge, the Linux hook and the pinned audit, reports nonpassing test IDs on stderr, emits JSON on stdout, and preserves the audit exit code. Signal and exit handlers stop the processes and remove the disposable Docker resources and private temporary tree, including audit-created workspaces. Save stdout outside that tree to retain evidence. The historical absolute paths below are receipts, not retained fixtures.

## W14: lifecycle-enabled audit

Bridge baseline: remote `main` at `641c559fb72ae0e4f3d371976af96db695c54c9c`. The only baseline harness change was to accept `lifecycle` alongside `02,06`, selecting `GRASP_LIFECYCLE_ENABLED=true` and `GITEA_FULL_PROXY_ENABLED=true`. It is not an advertised profile. Reference audit: unchanged `9807a7a`.

```sh
ref=/Users/bizarro/Documents/Dev/ngit-grasp
scripts/grasp-audit-local.sh "$ref" 02,06,lifecycle 24310 >w14-baseline-enabled.json
scripts/grasp-audit-local.sh "$ref" off 24320 >w14-baseline-off.json
scripts/grasp-audit-local.sh "$ref" 02,06,lifecycle 24330 >w14-first.json 2>w14-first.log
scripts/grasp-audit-local.sh "$ref" 02,06,lifecycle 24340 >w14-hosted.json 2>w14-hosted.log
scripts/grasp-audit-local.sh "$ref" 02,06,lifecycle 24350 >w14-target.json 2>w14-target.log
scripts/grasp-audit-local.sh "$ref" off 24360 >w14-off.json 2>w14-off.log
scripts/grasp-audit-local.sh "$ref" 02,06,lifecycle 24370 >w14-receive.json 2>w14-receive.log
for p in 24380 24390 24400; do
  RUST_LOG=nostr_sdk::relay::inner=debug timeout 300 scripts/grasp-audit-local.sh "$ref" 02,06,lifecycle "$p" >"w14-final-$p.json" 2>"w14-final-$p.log"
done
scripts/grasp-audit-local.sh "$ref" off 24360 >w14-final-off.json 2>w14-final-off.log
```

| Stage / run | Exit | GRASP-01 pass/fail/skip | GRASP-06 pass/fail/skip | Total pass/fail/skip |
|---|---:|---:|---:|---:|
| Target baseline `isolated-2c6b6c4b` | 1 | 19/43/0 | 8/3/1 | 27/46/1 |
| Off baseline `isolated-58effbcb` | 1 | 10/52/0 | 1/0/11 | 11/52/11 |
| Local first-push completion + root CORS, `isolated-aac9885e` | 1 | 44/18/0 | 10/1/1 | 54/19/1 |
| Disposable hosted Git credentials, `isolated-9c74ddf5` | 1 | 48/14/0 | 10/1/1 | 58/15/1 |
| Deny-only pending receive + mismatched-ref cleanup, `isolated-bb2ab167` | 1 | 51/11/0 | 10/1/1 | 61/12/1 |
| Off control with root CORS, `isolated-e5c429b3` | 1 | 14/48/0 | 1/0/11 | 15/48/11 |
| Mapped receive completion + held-PR check, `isolated-ee268f92` | 1 | 54/8/0 | 11/0/1 | 65/8/1 |
| Final target 1/3, `isolated-fbc1f70b` | 1 | 54/8/0 | 11/0/1 | 65/8/1 |
| Final target 2/3, `isolated-18a98124` | 1 | 54/8/0 | 11/0/1 | 65/8/1 |
| Final target 3/3, `isolated-3b015c8c` | 1 | 54/8/0 | 11/0/1 | 65/8/1 |
| Final off, `isolated-35ffdb05` | 1 | 14/48/0 | 1/0/11 | 15/48/11 |

First-push completion uses the normal placement and admission fences, not a shortened hydration deadline. The Go test checks visibility and installed refs immediately after push with no worker, plus durable recovery after a provisioning failure. In the live run all four CORS checks, `send_receive_event`, `create_subscription`, owner-state push, and both forward GRASP-06 mirror assertions passed. The remaining GRASP-06 skip (`prs_namespace_404_when_grasp06_not_advertised`) is not applicable to this configuration. Public root CORS is the only observed parity-off **audit** difference. Separate parity-off hardening: the legacy proposal client refuses redirects and validates the full signed ref set; refreshing archive access on downgrade can rewrite previously marked managed hooks to remove parity-only checks. Neither hardening change adds a legacy admission rule or NIP-11 capability. The off run changes exactly the four root CORS checks from fail to pass. Legacy provisioning remains asynchronous; neither held-transport fixes nor the canonical mapped-push barrier run with GRASP-02 disabled.

For hosted pushes, the runner provisions disposable Gitea backend and hook credentials instead of using a public write challenge as part of the test. Full builds use the same admission completion after Gitea's receive report and before relaying a successful report. This checks local Git state and current policy only. The result buffer is bounded to 1 MiB; an oversize upstream report is a transport failure, not positive Git acknowledgement. The authenticated pre-receive tip lookup returns only the scalar commit for an ordinary held or active PR at the exact canonical coordinate. Deploy the existing hook admin secret on the protected Git hook network; the new tip endpoint uses a scoped derivative rather than sending the admin bearer. The pre-receive check is not the only fence: completion rechecks known PRs and removes a mismatched late ref using its expected old value. The initial pending path denies updates without signed state at the Git ref level without unpacking their packs. Archive-only and unknown paths do not gain a write offer.

All GRASP-06 mirror checks passed once standard hosted pushes released their holds before returning. Admission-by-reference and `send_receive_event` passed after fixture setup worked; no reference policy was loosened. `deletion_by_event_id_removes_purgatory_state_event` also passed. The table below lists all eight remaining target-mode failures by actual test or fixture dependency.

| Remaining check(s) | Evidence and disposition |
|---|---|
| `close_subscription` | `nip01_smoke.rs:173–226` opens two exact-ID subscriptions and expects a future EVENT on the control. The pinned `fiatjaf.com/nostr` `316ef6591fa2` `khatru/handlers.go:309–333` emits EOSE for an ID filter but deliberately registers no live listener when `filter.IDs != nil`. The control therefore cannot receive the live EVENT whether or not CLOSE worked. In `isolated-fbc1f70b`, both exact-ID subscriptions reached EOSE and event `3a1137a5…` got a positive OK, but control `68526d9d…` received no EVENT before the audit deadline. This is a dependency limitation in live exact-ID REQ, not evidence that the CLOSE handler failed to remove a registered subscription. No alternate filter or dependency fork was substituted. |
| `state_event_accepted_for_purgatory_announcement` | `purgatory.rs:330–344` uses `abc123` in a signed ref. NIP-34 § Repository State Announcements specifies a `commit-id`; `internal/nostrstate/signed_refs.go` and pending receive require a full object ID so an absent object can be bound unambiguously to the signed state. Do not authorize a Git update from a mutable prefix. |
| `deletion_by_coordinate_removes_purgatory_state_event` | The audit fails at the reciprocal announcement, with `blocked: announcement does not list this service`, before it sends the deletion. GRASP-01 `01.md:7` requires service listing unless GRASP-05 is implemented. The maintained exception is scoped to GRASP-05 (`internal/repoadmission/archive.go:58–76`); this run does not enable it. The failure is not evidence that coordinate deletion was evaluated. |
| `test_push_authorized_by_confirmed_maintainer_state` | The fixture at `fixtures.rs:1558–1609` sends a reciprocal announcement for the maintainer's own canonical path, then sends the maintainer's state for the owner. That separate listed path has not received its related Git data, so the reciprocal announcement is held. In `isolated-fbc1f70b`, both reciprocal event `c840dc948e2d…` and its state `86915d34b47d…` received positive `OK`; a subsequent exact-ID `REQ` for the state received only EOSE, not EVENT. A read-only live ledger snapshot on port 24390 distinguishes the coordinates: announcement `9fba466201f1…` was held at maintainer `f29dc865…`; state `9ce785be7e57…` was signed by that maintainer but held at owner `7da595ed…`. The remaining gap is the held-state handoff to the hosted Git hook: `internal/api/repository_state.go` looks up proposals by the repository owner's author tuple (`internal/store/purgatory.go:99–110`), and `cmd/grasp-pre-receive/main.go` additionally requires an owner signature. A coordinate-scoped maintainer proposal proof is still needed. Simply dropping the signer check or serving the held state through REQ would not be safe. |
| `test_push_authorized_by_recursive_maintainer_state`, `accept_maintainer_discovery_announcement_without_service`, `test_head_set_after_state_event_with_existing_commit`, `test_head_set_after_git_push_with_required_oids` | All fail inside the first maintainer fixture above, before the checks' own assertions. Independently, the recursive fixture (`fixtures.rs:1205` onward) deliberately submits a non-listed announcement, which is rejected in this profile for the same reason as the coordinate-deletion setup. These are not observed HEAD failures. |

**Disposition:** `phase1-b33.17` remains in progress. The three final target runs used the same bridge code (`46b3494`) and matched by `(spec, check ID, outcome)`, not just totals. No run exited 0. The parity-off delta was exactly four CORS failures becoming passes, with no other outcome changed. Cleanup checks found no audit containers, labelled volumes, or `grasp-audit-local.*` temporary trees. The reference checkout remained clean at `9807a7a`.

**Go gates:** `go vet ./...`, `go vet -tags full ./...`, `go test -count=1 ./...`, and `go test -tags full -count=1 ./...` each exited **0**.

**Nostr Protocol Smells review (W14 diff):** No new relay poll, timer-based subscription completion, ignored relay frame, broadened filter, or alteration to curation/reference rules. Receive completion is triggered by local Git completion and goes through the existing durable admission, visibility and placement checks. The held-PR hook is a coordinate-scoped, authenticated local rejection proof, not a public subscription or accepted-feed publication. Review identified races between event admission and Git's ref update, and between durable promotion and Git application; regression coverage checks a late mismatched ref under placement and an interrupted application retried from active admission. The pre-existing exact-ID live REQ limitation described above remains.

## W14 security follow-up after `3e2d369`

Rebased onto `origin/main` at `aa30a7b` (including W9); no keeper files changed. Reference `9807a7a` was untouched. The owner confirmed the pre-fix target result and explicitly deferred the exact-ID `close_subscription` decision. The dependency, audit and fixtures are unmodified.

| Review item | Verification and disposition |
|---|---|
| 1. False first-push success | Confirmed: one approved scratch ref could stage a pack with other signed objects missing. Check all signed objects in quarantine before staging. After release, verify every acknowledged ref against the still-current served placement under the placement fence; send Git `ng` instead of scratch `ok` if proof is incomplete. The first-push test exercises the incomplete pack and then a successful push with bare `HEAD`. |
| 2. Cross-coordinate hosted authorization | Confirmed: relay lookup by signer plus `d` did not bind the journal's canonical repository. With GRASP-02, both active and held state go through the same coordinate-indexed journal and current signer/placement/lifecycle validation. No relay-only fallback. The coordinate tests cover both held and active proofs and reject use at another coordinate; the parity-off lookup order remains unchanged. |
| 3. Mapped receive work | Confirmed: read of an unfinished upstream report preceded the old completion deadline; every relevant row was inspected after a successful receive. Four concurrent mapped receives, a two-minute request limit, a 15-second upstream report deadline, and a fixed 1 MiB report cap bound the work. A complete receive report supplies exact successful PR ref IDs for indexed lookup; a heads/tags update can additionally reconcile the current signed repository state. The hook bounds batch size; truncated or partial-status reports cannot trigger reconciliation. Tests cover saturation, a stalled body, and direct and sideband report parsing. |
| 4. Late PR repair | Confirmed: HTTP 502 after Gitea commits is not a rollback. The synchronous and durable accepted-feed paths now share expected-old repair. A test commits the mismatched ref, cancels synchronous completion, and checks that durable reconciliation restores the signed tip. |
| 5. Hidden tip lookup | Both parity state and tip proofs are unavailable through the public mux. A loopback-only listener serves same-host installs; the hardened Compose overlay mounts a private Unix socket into only the bridge and Gitea. The lookup still authenticates, binds to the exact coordinate, and returns just the scalar tip internally. Pinned `ngit-grasp` `src/git/authorization.rs:1340–1380` checks accepted first, then held PRs, and rejects a conflicting tip for either. The public receive result uses the same generic conflict for both; it reveals neither storage phase nor expected tip. Unknown IDs can still be distinguished from a conflicting signed event by the result; matching the reference and its two wrong-commit checks requires that distinction. |
| 6. Unsigned spool | Confirmed. A denied pending push parses only the bounded command preamble, without opening a spool or reading the pack. The test supplies a reader that rejects access to the pack and a missing spool directory. |
| 7. Discovery and mailboxes | Confirmed. Admission now checks the ledger's hosted repository visibility before accepting mailbox identities, even when GRASP-05 is off. Planner snapshots already exclude discovery-only coordinates. |
| 8. Relay-wide archive writer | Confirmed. The durable native forge transition executes outside the relay writer; a coordinate's transition stays in flight, and phase, placement generation and lifecycle are checked before finalization. A blocked forge transition test verifies unrelated events can be accepted while the transition remains invisible. |
| 9. Invitation revocation and HEAD | Confirmed. New discovery must trace to a currently eligible listed anchor. First receive uses the same parity parser as admission, including bare `HEAD` with an explicitly signed branch. |

**Discovery after revocation:** The bridge does not proactively retract an already accepted discovery announcement when it loses its last valid invitation. The announcement can remain visible, but cannot confer anything new: neither a replacement by its author nor a downstream discovery can rely on it without a current path to a listed anchor. Discovery never grants hosting, mailbox eligibility, or CI authority. In contrast, the pinned reference hard-deletes orphaned dependents when it processes deletion of a kind-30617 coordinate (`ngit-grasp/src/nostr/lifecycle/deletion/archival.rs:204–227`); the bridge does not implement that cascade for orphaned discovery events.

**Lifecycle quiesce versus an in-flight native Gitea receive:** This was assessed by source inspection only. No live test overlapped a native Gitea receive with lifecycle quiescence. `withQuiescedLifecyclePlacement` installs the `reference-transaction` guard and marker, then runs `CheckQuiescentAt` and `VerifyMigrationAt` before changing the served view. The guard rejects new `prepared` transactions once the marker exists; the quiescence check refuses a placement with `.lock` files or `objects/incoming-*` left by an in-flight Git transaction. No crossing was found by inspection for the supported files ref backend; this is not a live-race test result.

**Parity off:** The root path now allows only `Content-Type`, as required; canonical Git still allows `Git-Protocol`. Legacy proposal redirect refusal and full-ref validation, and rewrite of previously marked managed hooks on downgrade, are hardening changes outside the root CORS fix. The parity authority lookup, signed-release behavior, and mapped completion path do not run with all switches off.

**Additional `/prs/` timing defect:** The interim `24560` run reached 61/1/0 (GRASP-01) and 10/1/1 (GRASP-06), exit 1. `prs_push_mirrors_to_announced_repo` stopped at its single visibility query 300 ms after `/prs/` acknowledged the push (`mirroring.rs:212–229`), before it tested the mirror. The `/prs/` path staged the data and woke a worker but did not itself attempt the matching promotion. It now invokes existing contributor admission for the exact signed events matching the pushed refs, outside the scratch lock and before replying. Git-first receipt is still hidden until a signed event arrives, and the existing sweep recovers interruptions. `TestGRASP06SubmissionMatrix` checks immediate visibility without the sweep or a running worker.

**Nostr Protocol Smells review:** The follow-up does not add a relay poll, subscription-close timer, broad REQ, ignored protocol frame, or new relay dependency. It reconciles on a complete Git receive report and reuses the accepted-feed journal for durable repair. The read deadline bounds an upstream Git body; it does not stand in for Nostr event delivery. The diff review found two additional issues and both were fixed: a shared private socket is needed between Compose containers, and an unterminated report (including sideband) must not trigger completion. The socket has Go transport/restart tests; the Mode A + hardening Compose configuration also passed `docker compose config --quiet`. The audit uses the loopback listener, not the Compose socket.

### Security follow-up qualification

```sh
ref=/Users/bizarro/Documents/Dev/ngit-grasp
for p in 24600 24610 24620; do
  timeout 280 scripts/grasp-audit-local.sh "$ref" 02,06,lifecycle "$p" >"w14-sec-$p.json" 2>"w14-sec-$p.log"
done
timeout 280 scripts/grasp-audit-local.sh "$ref" off 24630 >w14-sec-24630.json 2>w14-sec-24630.log
```

| Run | Exit | GRASP-01 pass/fail/skip | GRASP-06 pass/fail/skip | Total pass/fail/skip |
|---|---:|---:|---:|---:|
| Before security changes, target `3e2d369` (owner rerun) | 1 | 61/1/0 | 11/0/1 | 72/1/1 |
| Before security changes, off (prior qualification) | 1 | 14/48/0 | 1/0/11 | 15/48/11 |
| Interim `24560`, `isolated-f131476e` | 1 | 61/1/0 | 10/1/1 | 71/2/1 |
| Final target `24600`, `isolated-37b4893f` | 1 | 61/1/0 | 11/0/1 | 72/1/1 |
| Final target `24610`, `isolated-b876f0c6` | 1 | 61/1/0 | 11/0/1 | 72/1/1 |
| Final target `24620`, `isolated-0d844c22` | 1 | 61/1/0 | 11/0/1 | 72/1/1 |
| Final off `24630`, `isolated-9845cb8b` | 1 | 14/48/0 | 1/0/11 | 15/48/11 |

The three final target runs on bridge code `5482b34` matched all 74 `(spec, check ID, outcome)` tuples. `test_push_rejected_wrong_commit`, `test_push_to_nostr_ref_with_wrong_commit_after_event_received_rejected`, and both forward mirror checks passed. The only failure was `close_subscription`, left unchanged on the owner's instruction; the only skip was the GRASP-06-disabled namespace check, which was not applicable. The on-profile audit is still exit 1, not a clean pass. The off counts matched the prior qualification and all per-check outcomes matched the security checkpoint on port `24590`. No audit containers, labelled volumes, or `grasp-audit-local.*` trees remained. The reference checkout remained clean at `9807a7a`.

**Additional Go regressions:** `TestParityHookBindsHeldAndAcceptedMaintainerStateToOwnerCoordinate` pushes through the installed hook to two hosted repositories with different owners, one identifier, and an independently verified shared maintainer. It verifies the journal bound the event to A via the signed `a` tag, proves the old relay selector would use the accepted event at B, then checks that parity accepts A and rejects B while held and while active without consulting that selector. `TestProposedStateHookValidatesCoordinateAndFullID` also rejects a proof response naming a different owner with the same identifier. `TestGRASP02PendingFirstPush` follows a single signed bare-`HEAD` event through real first receive and a hosted push through the installed hook, then replays the hydration job and verifies that it restores both the signed non-default symbolic HEAD and branch tip. These tests and report changes do not change production code; the external audit was not rerun. With the regression tests in place, `go vet ./...`, `go vet -tags full ./...`, `go test -count=1 ./...`, and `go test -tags full -count=1 ./...` each exited **0**.

**Go gates on `5482b34`:** `go vet ./...` = **0**; `go vet -tags full ./...` = **0**; `go test -count=1 ./...` = **0**; `go test -tags full -count=1 ./...` = **0**.

## W14 follow-up: maintainer discovery and inert states

This pass follows the owner decision to prefer the reference's maintainer-discovery rule over the literal GRASP-01 service-listing sentence. A same-identifier current announcement can invite the author (including a still-eligible listed hold); a currently accepted external author can replace its own discovery announcement while still invited. A hosted de-list is not a discovery path. Public discovery announcements are served as relay events without Git placement, hosted sync coverage, private membership, archive capacity release, or CI authority. Git may use a held intermediate announcement only for a reciprocal path from an already visible owner. It is not added to the relay view or CI authority pool. The conformance manifest records the distinction. Indexed discovery roles use the pinned reference's role-history parity and numeric-boundary checks, not a new wall-clock scheduler.

The authenticated hosted Git hook now resolves a proposal by exact canonical repository coordinate, with the same current signed-state resolver and lifecycle check as admission. It cannot use an expired, stale, unauthorized, abbreviated, or cross-coordinate proposal. Legacy owner-only responses remain owner-only. Abbreviated hexadecimal object IDs pass shape validation only for inert holds; no object resolution, fetch, ref application or push proof consumes them. They expire on the existing hold deadline. Parity accepts both reference HEAD spellings only when the named branch appears in the signed state. Discovery-only and parked repositories do not make the hosted Git and relay coverage probes report a false outage.

### Qualification

Rebased onto `origin/main` at `aa30a7b`, which included the W9 merge. There were no conflicts and no changes to the keeper. Final bridge code: `8438943`. Reference checkout: unchanged `9807a7a`.

```sh
ref=/Users/bizarro/Documents/Dev/ngit-grasp
for p in 24470 24450; do
  RUST_LOG=nostr_sdk::relay::inner=debug timeout 280 scripts/grasp-audit-local.sh "$ref" 02,06,lifecycle "$p" >"w14-r2-$p.json" 2>"w14-r2-$p.log"
done
RUST_LOG=nostr_sdk::relay::inner=debug GIT_TRACE_PACKET="$PWD/w14-r2-packets.log" timeout 280 scripts/grasp-audit-local.sh "$ref" 02,06,lifecycle 24490 >w14-r2-24490.json 2>w14-r2-24490.log
timeout 280 scripts/grasp-audit-local.sh "$ref" off 24480 >w14-r2-24480.json 2>w14-r2-24480.log
```

The `24490` diagnostic attempt used the unmodified audit; it clears inherited `GIT_*` variables for fixture subprocesses, so the packet trace setting produced no trace and did not change the Git invocation.

| Run | Exit | GRASP-01 pass/fail/skip | GRASP-06 pass/fail/skip | Total pass/fail/skip |
|---|---:|---:|---:|---:|
| Before follow-up (three identical target runs) | 1 | 54/8/0 | 11/0/1 | 65/8/1 |
| Final target `24470`, `isolated-a0d0ece1` | 1 | 61/1/0 | 11/0/1 | 72/1/1 |
| Final target `24490`, `isolated-72b1d3bc` | 1 | 61/1/0 | 11/0/1 | 72/1/1 |
| Final target `24450`, `isolated-ce4ce8aa` | 1 | 61/1/0 | 11/0/1 | 72/1/1 |
| Final off `24480`, `isolated-8d247ab1` | 1 | 14/48/0 | 1/0/11 | 15/48/11 |

Interim evidence: `24410` reached 57/5/0 on GRASP-01, and `24420` reached 59/3/0; both had 1/0/11 on GRASP-06 with GRASP-06 absent at the audit's discovery gate. The planner was treating external discovery relay hints as mandatory hosted coverage; the follow-up removes those coordinates from the hosted coverage snapshot. `24430` (rebased, before the review fix) reached 71/2/1, with an additional clone transport failure (`fatal: expected 'packfile'`) before the second HEAD test's assertion. `24440` exited 2 at startup when its NIP-11 preflight saw only GRASP-01, so it did not run the audit and is not counted as a final result. The final off result matched prior parity-off qualification by check ID and outcome, not just totals.

All three final target runs matched by `(spec, check ID, outcome)`. Both maintainer push cases, discovery replacement, coordinate deletion, the inert-state case, and both HEAD cases passed in each. The remaining failure is `close_subscription`; the one skip is the GRASP-06-disabled namespace check and is not applicable. No audit containers, labelled volumes or private audit temporary trees remained. The reference checkout was still clean.

**Go gates on `8438943`:** `go vet ./...` = 0; `go vet -tags full ./...` = 0; `go test -count=1 ./...` = 0; `go test -tags full -count=1 ./...` = 0.

**Nostr Protocol Smells review:** The follow-up adds no relay polling, timer-based subscription completion, relay-frame suppression or new dependency. Discovery and the proposal interface read the local admission journal, and the only new deadline is expiry for an inert hold in the existing worker. Review found a storage error was being mistaken for an absent invitation; that failure is now propagated and tested. Role history follows the pinned reference's current-role interpretation, with no future activation scheduler. CLOSE remains a dependency behavior, not an audit-specific bridge path.

### Exact-ID live REQ and CLOSE

No contained bridge-only hook was found in the pinned khatru. `OnRequest` gets the filter by value and the websocket/subscription ID via context, but cannot register the listener. `addListener` is private. `OnListenerRemoved` is called only for a registered listener; a bare `CLOSE` for an exact-ID-only subscription skips it. `OnDisconnect` is connection-wide, not a per-subscription close. Sending directly from admission would therefore retain closed subscriptions or require the bridge to intercept and order REQ/CLOSE itself. We did not add such a path or fork the dependency.

| Option | Cost / boundary |
|---|---|
| Upstream listener fix and dependency update | Small upstream code change plus regression coverage for exact-ID subscription indexing, delivery and cleanup. It preserves a single owner of per-connection subscription state; bridge integration waits for a reviewable pin. |
| Pinned patch via `replace` | Gives immediate control over deployment, but creates a maintained module fork and requires explicit approval, reproducible packaging and a plan to remove the replacement. Not applied. |
| Bridge-side listener registry | Requires WebSocket ingress/CLOSE interception, ordered EOSE and visibility fences, replay/deduplication, per-connection quotas, and disconnect/replace cleanup. Higher cost and more contract surface than an upstream fix. Not applied. |

## Security review follow-up

- Unsigned Git candidates now use the additive `grasp06_candidates` table, unique on `(submitter, identifier, event_id, commit)`. `grasp06_submissions` keeps its existing event-ID key for the immutable signed binding. Legacy staged rows are migrated without renaming Git directories. The new `grasp06_admissions` table persists verified contributor provenance, including legacy event-first holds, independently of Git ref lifetime.
- Hosted-only reflection and Hive-CI acknowledge an unhosted contribution without blocking the feed. A current visible target announcement still allows normal provisioning retries. The NIP-C1 coordinator already returns an ineligible scope for missing mappings, and the Nix worker reauthorizes at handoff; no changes to either were needed. An unhosted acknowledgement does not create deferred work or make a future hosting decision replay old contributors into automation.
- Terminal submissions release refs with expected-old guards, compact remaining packs and release quota. Unsigned candidate expiry does not open the served repository. Cleanup failures are isolated, and a mismatched physical ref cannot be advertised. Receive admission accounts for allocated blocks and inodes, bounds packed object count before invoking Git, and applies kernel file-size limits to packed-only scratch and transfer processes.
- Contributor PRs cannot independently authorize ordinary references for an unhosted target or seed ordinary hydration. Mirroring checks a current visible exact-coordinate announcement under the placement fence. Raw upload negotiation rejects unadvertised wants, omits unadvertised haves and filters Git diagnostics rather than returning local paths.
- `TestGRASP06SubmissionMatrix` exercises durable consumer acknowledgement and a subsequent hosted event, the actual placement fence, expiry reclaiming capacity, a retained mapping with an expired announcement, and raw Git wants/haves. The Nostr protocol review found no new relay polling, timeout-based subscription closure or ignored relay replies: the announcement lookup is a scoped local admission read and reconciliation is driven by the durable feed and local signals. Upgrade recovery now verifies canonical legacy holds before restoring contributor provenance.

## Clone before the first push

- `ngit-grasp/grasp-audit/src/fixtures.rs:458,483,1430–1517,2423–2443`: `ValidRepoServed` needs `OwnerStateDataPushed`. With the announcement and signed owner state sent, it clones the canonical repository, creates the pinned commit, pushes `main`, and checks that the state is served. Clone is before first push; success does not require a populated checkout. `grasp-audit/src/git.rs:37–60,67–93` uses a noninteractive Git environment and distinguishes a Git ref refusal from an HTTP/transport error; a 404 is not a successful empty clone or an evaluated push.
- `grasp-audit/src/specs/grasp01/git_clone.rs:49–90,217–319` probes a newly announced repo; `repository_creation.rs:46–116,126–197` separately requires accessible `info/refs` and 2xx HTML at the bare URL. `purgatory.rs:148–211,227–295` distinguishes a hidden held announcement from an accessible Git endpoint. The GRASP-06 forward cases use `ValidRepoServed` (`specs/grasp06/mirroring.rs:125,360`); reverse uses `PREvent2Served` and `ValidRepoServed` (`:587–599`), chaining through `src/fixtures.rs:472,2094–2165`.
- `grasp/01.md:19–21,30–42`: keep the accepted announcement event unserved while waiting for data; provide unauthenticated smart HTTP for each accepted announcement, authorize signed-state pushes, set HEAD when the data arrives, and provide capability advertisement. A browser landing page is recommended, not mandatory. An empty smart-HTTP view satisfies bootstrap without publishing the held event or inventing branch refs.
- Reference server: `ngit-grasp/src/nostr/policy/announcement.rs:353–374,396–417` initializes the bare thin view **before** `src/purgatory/mod.rs:1019` records the hold. `src/http/mod.rs:608–685` dispatches Git by canonical path; `src/git/handlers.rs:37–109,472–489` gives 200 with real Git advertisement/RPC when the view exists, 404 if absent. The pending initial view has no refs. Bare-path GET gives 200 HTML when the view exists (`src/http/mod.rs:855–892`). Push authorization is separate and compares signed state/ref data (`src/git/authorization.rs:135–184,690–695`); an empty clone does not authorize a push.
- Bridge: `PendingGitRead` in `internal/repoadmission/hydration.go` uses exact-coordinate current-hold state and revalidates signature, NIP-40/time limits, tombstones, and policy via `checkHeldAnnouncement`. `internal/proactivesync/pending_upload.go` uses a disposable empty bare repository, not the anonymous receive scratch directory, with independent read slots. The signed receive offer and quotas are unchanged. `TestGRASP02PendingFirstPush` covers empty clone → signed state/push → admitted clone, hidden relay event and staged refs, and independent capacity.

## All-parity-off control

Before this change the enabled held path gave upload discovery 404 with a signed receive offer at 200. All-parity-off also failed the audit's early clone/HTTP probes, but through a different mechanism: announcements were immediately served (`repo_admission` active), and no mapping existed at the probes. `cmd/grasp-bridge/main.go` dispatches listed legacy announcements on the accepted feed to `HandleAnnouncementEvent`; `internal/provisioner/provisioner.go:405–450` performs identity/profile resolution before creating a Gitea repo (`internal/nip05resolve/resolve.go:25–26,61–93,137` has an eight-second relay timeout). After provisioning actually completed, the same control's canonical upload discovery gave 200 and clones succeeded. Turning off the hold therefore does not make the audit's timing assumption reliable.

## Remaining failure classes

- **Hosted fixture dependencies:** `OwnerStateDataPushed` checks relay visibility once, 200 ms after push (`fixtures.rs:1498–1517`); the bridge provisions and installs through its hydration worker (`internal/proactivesync/announcement_hydration.go:308–334`), and held-state promotion and normal ref application are separate (`internal/proactivesync/hydration.go:320–332,502–507`). Remaining failures at this stage or in `PREvent2Generated`/maintainer/recursive/head descendants are fixture failures, not exercised feature assertions. The audit prints the outer dependency for several, so not every individual fixture failure is attributed to a specific deadline. On an already populated enabled fixture, standalone protocol v0/v2 filtered clones completed and v2 resolved `HEAD` to the pinned owner commit `d6e4b26`; the parity-off post-provisioning clone was empty, not proof of data filtering. The failing suite's `HEAD` and ref-listing errors did not establish a universal filter failure.
- **GRASP-06 mirror destination:** the first enabled all-spec run reached both forward assertions, but the consumer failed with `submission path has a physical alias`. The mapping retained `fixture-ValidRepoSent-*`, while the Gitea repo directory was `fixture-validreposent-*`. `internal/grasp06/mirror.go` now uses the physical lowercase convention only for the hosted destination under its placement fence; contributor identifiers retain exact spelling. The local mirror matrix covers mixed-case mapping names, and an enabled live run after the fix exercised and passed the git-first mirror assertion. The final run below is the full-suite evidence, not a replacement with a selective run.
- **Root CORS:** canonical Git sets CORS in `internal/api/githttp_npub.go` but `rootHandler` delegates `/` to the relay without applying the same headers to ordinary or preflight requests. NIP-11's specialized headers do not cover those probes. These failures reproduce in both modes.
- **State and push semantics:** `purgatory.rs:330–344` submits `abc123` as a signed branch OID; bridge state parsing requires full OIDs (`internal/nostrstate` signed-ref parser). The pending write path offers receive-pack only for eligible signed state (`internal/proactivesync/pending_receive.go` and `repoadmission.PendingGitOffer`); without state, it returns HTTP 404 rather than the ref-level denial expected by the audit. No relaxation of either check was made.
- **Other policy/protocol checks:** all-parity-off follows legacy admission, including immediate announcement visibility and no GRASP-06. The deletion tests are not evidence of enabled lifecycle support; GRASP lifecycle was off in both requested configurations, and some deletion tests failed at repository setup. `close_subscription` in the enabled run waited for an observable closure and timed out; no positive closure receipt was captured. With parity off, it instead failed its hosted fixture setup. This audit records those two failures separately rather than diagnosing both as a relay close fault.

## Security follow-up qualification

```sh
scripts/grasp-audit-local.sh /Users/bizarro/Documents/Dev/ngit-grasp 02,06 24150 >audit-enabled.json
```

Run `isolated-fbe34e01` exited **1**, preserved by the wrapper. Counts (pass/fail/skip): **27/46/1** overall, **19/43/0** GRASP-01, **8/3/1** GRASP-06. The GRASP-01 failures were the same 37 listed under both original runs plus `accept_comment_via_A_tag`, `accept_issue_via_a_tag`, `accept_kind1_via_q_tag`, `accept_valid_repo_announcement`, `create_subscription`, and `test_clone_url_format`; those six failed at `OwnerStateDataPushed` in the enabled follow-up. There were no new failure classes.

The three GRASP-06 mirror cases did not reach their assertions: `prs_push_mirrors_to_announced_repo` and `prs_push_then_pr_event_promotes_and_mirrors` stopped at `OwnerStateDataPushed`; `standard_push_does_not_mirror_to_prs` stopped at `PREvent2GitDataPushed`. `prs_namespace_404_when_grasp06_not_advertised` was skipped because GRASP-06 was enabled. These are distinct from the passing Go matrix, which exercises mirroring under the actual placement fence.

The four Go gates (`go vet ./...`, `go vet -tags full ./...`, `go test -count=1 ./...`, and `go test -tags full -count=1 ./...`) each exited `0`. Interrupting the audit script during Cargo compilation with `SIGTERM` returned `143` and removed its private temporary tree.

## Post-W7 rebase: fixture variance control

Rebased onto `main` at `e9cbb48` (W7 merge `276a025`) before these runs. Main already contained archive mode (W5) and the Nix coordinator (W12), and now also contains the GRASP-08 private service (W7), which touched `internal/api/`, `internal/repoadmission/policy.go` and `service.go`, `cmd/grasp-bridge/`, and `cmd/grasp-pre-receive/`. The runs below used rebased tip `e7fa8f7`, with GRASP-02 and GRASP-06 enabled, and GRASP-08 off. The Rust audit checkout remained at `9807a7a`.

```sh
for p in 24210 24220 24230; do
  scripts/grasp-audit-local.sh /Users/bizarro/Documents/Dev/ngit-grasp 02,06 "$p" >"audit-$p.json"
done
```

| Revision / run | Port base | Exit | GRASP-01 pass/fail/skip | GRASP-06 pass/fail/skip | Total pass/fail/skip |
|---|---:|---:|---:|---:|---:|
| `e7fa8f7` / `isolated-6baa6b71` | 24210 | 1 | 19/43/0 | 8/3/1 | 27/46/1 |
| `e7fa8f7` / `isolated-9685a2d4` | 24220 | 1 | 19/43/0 | 8/3/1 | 27/46/1 |
| `e7fa8f7` / `isolated-ad6ffbc4` | 24230 | 1 | 19/43/0 | 8/3/1 | 27/46/1 |
| `d0ae3d1` control / `isolated-71c38d99` | 24240 | 1 | 19/43/0 | 8/3/1 | 27/46/1 |

Compared the audit JSON by `(spec, check ID)` rather than just totals. **No check changed outcome across the three rebased runs or the same-script `d0ae3d1` control.** For the control, the byte-identical script from `e7fa8f7` was used to build and start `d0ae3d1`, the pre-security branch revision (already on W5/W12, before W7). Against historical `isolated-9e20274a`, the six pass-to-fail changes in `isolated-fbe34e01` are exactly:

```text
accept_comment_via_A_tag
accept_issue_via_a_tag
accept_kind1_via_q_tag
accept_valid_repo_announcement
create_subscription
test_clone_url_format
```

All six stopped at `ValidRepoServed` → `OwnerStateDataPushed`, before the check's own assertion. In particular, the issue, comment and kind-1 events are constructed and sent *after* that fixture (`grasp-audit/src/specs/grasp01/event_acceptance_policy.rs:597–713`); they were not rejected by the contributor-reference change. The announcement, subscription and clone-URL checks also require the fixture before their assertions (`event_acceptance_policy.rs:151–170`, `nip01_smoke.rs:114–129`, `git_clone.rs:173–191`). The exact same failure set before the security patches and before W7 rules those changes out as the cause of the six observed outcome changes. The authenticated profile was never exercised by these public-mode runs.

**Stable pass set** (also passed in the historical enabled run):

```text
GRASP-01
announcement_not_served_before_git_data
bare_repo_exists_for_purgatory_announcement
nip11_curation_field
nip11_document_exists
nip11_repo_acceptance_criteria_field
nip11_supported_grasps_field
reject_invalid_event_id
reject_invalid_signature
reject_orphan_issue
reject_orphan_kind1
reject_repo_announcement_missing_clone_tag
reject_repo_announcement_missing_relays_tag
test_404_for_nonexistent_repo
test_bare_repo_created_on_announcement
test_basic_git_clone
test_filter_capability_advertised
test_sha1_capabilities_advertised
test_webpage_served_for_existing_repo
websocket_connection

GRASP-06
commit_mismatch_deletes_ref_and_blocks_promotion
nip11_advertises_grasp_06_when_enabled
pr_event_accepted_via_relaxation_is_held_in_purgatory
pr_event_accepted_when_clone_tag_names_prs_endpoint
pr_event_rejected_when_clone_tag_does_not_name_prs_endpoint
prs_fetch_unknown_path_serves_empty_repo
prs_push_other_refs_rejected
prs_push_refs_nostr_event_id_accepted
```

**Unstable against the historical enabled run:** the six listed above. The set unstable within this same-script series is empty; repeatability of an early fixture miss is not evidence of a bridge regression when the old revision repeats it too.

**Timing evidence.** After a successful push, `ngit-grasp/grasp-audit/src/fixtures.rs:1508–1534` sleeps 200 ms and calls `is_event_on_relay` once. That is an exact-ID fetch that completes at EOSE (`src/client.rs:273–279,344–357`), not a wait for the held state to appear. Bridge receive-pack verifies and stages the objects, queues hydration, and sends the Git result (`internal/proactivesync/pending_receive.go:221–265`). Provisioning, object install and announcement promotion run in the worker (`announcement_hydration.go:308–334`); state release is a separate hydration step (`hydration.go:316–334,508–512`). A successful push does not say that both relay transitions have finished.

In a separate run on `e7fa8f7` with `RUST_LOG=nostr_sdk::relay::inner=debug` (`isolated-9b503cf0`, port base `24250`, exit `1`, same `27/46/1`), the audit's post-push `CLOSE` and the ledger's visible `repo_feed.recorded_at` were joined by exact signed state ID. `FinishAdmission` writes that timestamp in the same transaction that activates the event and updates its visibility index (`internal/store/repoadmission.go:249–289`). Across 34 fixture states captured by a read-only SQLite snapshot, **all 34 became active after the audit had closed its post-push fetch**, by 24–121 ms (median 43 ms). For example, `b65aa669…` closed at `22:13:21.671395Z` and its visible transition was recorded at `22:13:21.729Z`. This is evidence of a fixture timing miss, not just a matching error string. The existing `TestGRASP02PendingFirstPush` verifies the sequence through admission and a normal clone without requiring a 200 ms deadline. No admission rule, mirror gate, audit sleep, or test assertion was changed. The event-driven fix for the audit fixture is to keep a scoped exact-ID `REQ` open past EOSE until the state arrives, with a failure deadline rather than a fixed sleep; that belongs to the separate audit-conformance work.

The four gates on rebased `e7fa8f7` all exited `0`: `go vet ./...`, `go vet -tags full ./...`, `go test -count=1 ./...`, and `go test -tags full -count=1 ./...`. No disposable audit containers, volumes, or temporary trees remained after the runs.

## Original qualification runs

```sh
r=/Users/bizarro/Library/Caches/grasp-w6-qualification.279nZD
"$r/cargo/debug/grasp-audit" audit --service http://127.0.0.1:24091 --spec all --mode isolated --local --nsec-file "$r/on-rebased/audit-key" --json
"$r/cargo/debug/grasp-audit" audit --service http://127.0.0.1:24101 --spec all --mode isolated --local --nsec-file "$r/off-rebased/audit-key" --json
```

| Mode / run | Exit | GRASP-01 pass/fail/skip | GRASP-06 pass/fail/skip | Total pass/fail/skip |
|---|---:|---:|---:|---:|
| GRASP-02 + GRASP-06, `isolated-9e20274a` | 1 | 25/37/0 | 8/3/1 | 33/40/1 |
| All parity off, `isolated-41d51cef` | 1 | 10/52/0 | 1/0/11 | 11/52/11 |

The enabled run passed the early clone, repository creation, bare-path HTML, SHA-1/filter capability, and pending-empty HTTP cases. Its three GRASP-06 failures were at `OwnerStateDataPushed` for both forward cases and `PREvent2GitDataPushed` for reverse; the corresponding final-run mirror assertions did not execute. An earlier enabled run, `on2`, passed the git-first mirror assertion and is not substituted for the final run.

### GRASP-01 failures in both runs (37)

```text
accept_comment_referenced_in_comment
accept_comment_via_E_tag
accept_issue_quoting_issue_via_q
accept_kind1_referenced_in_issue
accept_kind1_referenced_in_kind1
accept_kind1_via_e_tag
accept_maintainer_discovery_announcement_without_service
announcement_served_after_git_push
close_subscription
cors_allow_headers
cors_allow_methods
cors_allow_origin
cors_options_preflight
deletion_by_coordinate_removes_purgatory_state_event
deletion_by_event_id_removes_purgatory_state_event
pr_event_accepted_into_purgatory
pr_event_in_purgatory_git_push_accepted
pr_event_served_after_git_push
reject_comment_quoting_other_repo
send_receive_event
state_event_accepted_for_purgatory_announcement
state_event_not_served_before_git_data
state_event_served_after_git_push
test_filtered_clone_succeeds
test_filtered_fetch_succeeds
test_head_set_after_git_push_with_required_oids
test_head_set_after_state_event_with_existing_commit
test_pr_event_published_removes_nostr_ref_at_incorrect_commit
test_pr_push_to_nostr_ref_with_wrong_commit_accepted_before_event_received
test_push_authorized_by_confirmed_maintainer_state
test_push_authorized_by_owner_state
test_push_authorized_by_recursive_maintainer_state
test_push_rejected_without_state_event
test_push_rejected_wrong_commit
test_push_to_nostr_ref_with_correct_commit_after_event_received_accepted
test_push_to_nostr_ref_with_invalid_event_id_rejected
test_push_to_nostr_ref_with_wrong_commit_after_event_received_rejected
```

### Additional GRASP-01 failures with parity off (15)

```text
accept_comment_via_A_tag
accept_issue_via_a_tag
accept_kind1_via_q_tag
accept_valid_repo_announcement
announcement_not_served_before_git_data
bare_repo_exists_for_purgatory_announcement
create_subscription
reject_repo_announcement_missing_clone_tag
reject_repo_announcement_missing_relays_tag
test_bare_repo_created_on_announcement
test_basic_git_clone
test_clone_url_format
test_filter_capability_advertised
test_sha1_capabilities_advertised
test_webpage_served_for_existing_repo
```

### GRASP-06 failures and skips

Enabled failures: `prs_push_mirrors_to_announced_repo`, `prs_push_then_pr_event_promotes_and_mirrors`, `standard_push_does_not_mirror_to_prs`. Enabled skip: `prs_namespace_404_when_grasp06_not_advertised` (applicable only when off).

All-parity-off skips (11; capability not advertised):

```text
commit_mismatch_deletes_ref_and_blocks_promotion
nip11_advertises_grasp_06_when_enabled
pr_event_accepted_via_relaxation_is_held_in_purgatory
pr_event_accepted_when_clone_tag_names_prs_endpoint
pr_event_rejected_when_clone_tag_does_not_name_prs_endpoint
prs_fetch_unknown_path_serves_empty_repo
prs_push_mirrors_to_announced_repo
prs_push_other_refs_rejected
prs_push_refs_nostr_event_id_accepted
prs_push_then_pr_event_promotes_and_mirrors
standard_push_does_not_mirror_to_prs
```
