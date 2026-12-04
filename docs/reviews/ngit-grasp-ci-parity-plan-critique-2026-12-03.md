# Critique: grasp-gitea parity plan (ngit-grasp + ngit-ci)

Date: 2026-12-03. Subject: `docs/plans/ngit-grasp-ci-parity-2026-12-03.md` ("the plan"), baseline `prompt-exports/oracle-plan-2026-12-03-215359-plan-grasp-gitea-par-6531.md` (`### Response` onward, "the export").
Paths are relative to the workspace roots `grasp-gitea/`, `ngit-grasp/`, `ngit-ci/` and `grasp/`. grasp-gitea was checked at `cc45159`.

## Scope

This critique covers only the five requested categories. Plan 2.1 is binding and is not reopened. The plan's design and gate text (sections 4.1 to 7) was diffed mechanically against the export's sections 3 to 6, and the current-state table and summary were compared the same way.

**Export fidelity (category 1): nothing missing or weakened.** Sections 3.1 and 4.1 to 7 match the export word for word. There are only two differences:
- The section 5 preamble now names `internal/store/sqlite.go`, `postgres.go` and `loomjobs.go`. All three exist.
- The "Relay admission of NIP-C1 kinds" paragraph is new.

So every finding below is about correctness, about the content added during integration, or about gaps that both documents share.

## Findings (most severe first)

### 1. GRASP-06 must not require a hosted target. The plan contradicts the spec's core MUST.
**Applies to:** 4.3 "Contributor submission", 4.1 step 3, W6, `TestGRASP06SubmissionMatrix`. The same error is in the export.

**Evidence:**
- `grasp/06.md:3`: GRASP-06's purpose is to accept PRs "targeting any repository **without requiring an accepted git repository announcement**".
- `grasp/06.md:19-24`: the server MUST accept a 1618/1619 that GRASP-01 would reject, provided it has an `a` tag of the form `30617:<pubkey>:<identifier>` and a `clone` tag naming `/prs/<signer-npub>/<identifier>.git`.
- `grasp/06.md:11`: the server MUST answer upload-pack for **any well-formed path** as an empty bare repository until a ref is accepted.
- The reference implements this relaxation: `ngit-grasp/src/grasp06/mod.rs:17-19`.
- Plan 4.3 instead says "promotion requires … **a hosted target coordinate**".

**Correction:**
- Admission (4.1 step 3) needs a GRASP-06 branch, active only when `GRASP06_ENABLED` is set. It accepts a 1618/1619 whose `a` is any well-formed 30617 coordinate and whose `clone` equals this service's canonical `/prs/<author-npub>/<identifier>.git`.
- Promotion to a served `refs/nostr/<id>` in the `/prs/` repository requires only that event, the author match and the exact `c`.
- Mirroring into a hosted Gitea repository (D4) is an extra step that runs **only when** the target coordinate is hosted here. It must not gate acceptance.
- Add "unknown/unhosted target accepted and served from `/prs/`" and "upload-pack on a never-pushed path returns an empty advertisement" to `TestGRASP06SubmissionMatrix`.
- CI must not trigger for unhosted targets. `CI_TRIGGER_REPOS` and admitted-state gating already cover this; state it explicitly.

### 2. The relay-admission rule for NIP-C1 kinds is stricter than the reference, depends on arrival order, and puts authorization in the wrong layer.
**Applies to:** the last paragraph of section 4; W10.

**Evidence:**
- The reference admits every kind that has no dedicated policy by **reference only**, with no signer-role checks:
  - `ngit-grasp/src/nostr/builder.rs:1116` dispatches to `handle_related_event`.
  - `ngit-grasp/src/nostr/policy/related.rs:36-57` accepts if the event's `a`/`A`/`q` references an accepted repository, its `e`/`E`/`q` references an accepted event, or an accepted event references it.
- Authorization belongs to the coordinator:
  - `ngit-ci/NIP.md:74-75`: the coordinator "MUST verify the signature and current confirmed maintainership".
  - `ngit-ci/docs/configuration.md:27` (`NGIT_CI_ADDITIONAL_REQUESTERS`) lets **non-maintainers** send valid 9843.
- The plan's three conditions all cause problems:
  - "9840, 9843, 9844, 9846, 9848 from requesters and maintainers": the relay cannot know who counts as a requester. It rejects additional requesters and loses controls whose maintainer announcement hasn't arrived yet. NIP-C1 cancellation is "sent to repository relays watched by that coordinator" (`NIP.md:80`), so an external coordinator watching this relay never sees it.
  - "9841 and 39846 from providers **when they quote an admitted 39842**": this depends on arrival order. A provider result that arrives before the coordinator's 39842 (different signer, different relay) is rejected permanently. The relay also cannot judge whether a provider is trusted.
  - "only events addressed to this bridge's coordinator key are handed to `graspci`" does not say what "addressed" means for results.

**Correction:**
- Admit NIP-C1 kinds by reference to a hosted, visible coordinate or an accepted event, exactly as `related.rs` does. Every NIP-C1 event carries the common `a` tag (`NIP.md:474-485`).
- Keep all signer, role and authority checks in `graspci` (4.6), where they already exist.
- Define the hand-off rule:
  - Controls (9840, 9843, 9844, 9846, 9848, 29846) go to `graspci` when their `p` equals the coordinator pubkey.
  - 9841 and 39846 go to `graspci` when they `q`-quote `39842:<coordinator-pubkey>:…` or a 9845 signed by the coordinator.
- Expiring kinds (39842, 39844, 39846, 19843) must be suppressed when served after their NIP-40 expiration. Add this to the W1 visibility predicate. Neither document says so today.

### 3. Excluding 29846, 9845, 9847 and 9849 contradicts NIP.md and the reference.
**Applies to:** the last paragraph of section 4.

**Evidence:**
- **29846:** `NIP.md:428`: maintainers "publish updates to the **union of relays announced by their repository perspective**" (repository relays), in addition to the secret inbox (`NIP.md:161`, `:399`). The reference accepts ephemeral events live and refuses them only through sync (`ngit-grasp/src/nostr/builder.rs:1120-1125`). "Must never be retained" is correct; "do not admit" is not. If `GRASP_CI_SECRET_INBOX_RELAYS` includes the bridge's own relay, which is the natural choice, the coordinator could never receive updates there.
- **9845/9847/9849:** these carry the common `a` tag, so the reference's related-event policy admits them. `ngit-grasp/src/nostr/blob_retention.rs:392` treats 9845 as a CI event that triggers a rescan. A provider whose advertised allocation inbox (`NIP.md:234-235`) is this relay would never receive allocations from any coordinator, including an external `ngit-ci`.

**Correction:**
- Admit 29846 live only. Never persist it, never put it in the SQLite journal or accepted feed, refuse it from sync, and route it in process to `graspci` when `p` matches.
- For 9845/9847/9849, pick one of two options and record it in 2.2:
  - Admit them by reference, matching the reference. `NIP.md:1065-1067` already allows relays to drop allocations after expiry.
  - Or keep the exclusion and record in 2.3 that this relay can't be a provider inbox (see Q-B).

### 4. Wrong evidence citations in 2.3 and section 4, and a missing owner-identity rule.
**Applies to:** 2.3 bullet 2; section 4 last paragraph ("Confirm … against `related.rs`").

**Evidence:**
- `ngit-grasp/src/nostr/blob_retention.rs:392` sits inside `event_saved` of the Blossom retention module. It clears the CI reference cache after a save; it is not an admission decision.
- `related.rs` contains no kind list. The kind dispatch is at `ngit-grasp/src/nostr/builder.rs:1068-1117`.
- `builder.rs:1100-1115` accepts any event signed by the **relay owner** for kinds without a dedicated policy, "such as `ngit-ci` coordinator advertisements with no repository root tag".
- The plan says 19843/19844/39845 are "not required on the repository relay". Under the plan's rules, the bridge's own 19843 (which has no `a` tag) is rejected if published to its own relay. ngit-grasp accepts it.

**Correction:**
- Re-cite 2.3 to `builder.rs:1068-1117` and `related.rs:36-57`.
- Point the W0 fixture step at `builder.rs`, not `related.rs`.
- Add a rule: events signed by the bridge's own coordinator key or act publisher key are admitted for non-NIP-34 kinds, mirroring the owner exception. They never bypass NIP-34 announcement, state or purgatory policy, and never bypass lifecycle tombstones (`builder.rs:985-993`).

### 5. The coordinator and service identity is undefined.
**Applies to:** 4.7 config table, 4.3 private service, 4.1 step 3, D6.

**Evidence:**
- 4.7 says "Require coordinator signer", but no config key provides one. Only `GRASP_CI_ACT_SIGNER_FILE` exists, and `BRIDGE_NSEC` is at `internal/config/config.go:214`.
- 4.1 step 3 restricts the "bridge-signer exception" to state events and says it confers no CI privilege. If the coordinator key is the bridge signer, those two roles clash.
- GRASP-08 peers derive membership from the **NIP-11 `pubkey`** of referenced services (plan 3.3; `ngit-grasp/src/private/access.rs`). Plan 4.3 sends outbound AUTH "using the service identity". `writeGRASPNIP11` (`cmd/grasp-bridge/embedded_full.go:489-526`) does not set `pubkey` today.

**Correction:**
- Add explicit keys, for example `GRASP_CI_COORDINATOR_SIGNER_FILE` and a service identity for NIP-11, AUTH and NIP-98. State whether each may equal `BRIDGE_NSEC`.
- Require the NIP-11 `pubkey` to equal the key used for outbound AUTH and NIP-98 before GRASP-08 is advertised. Add this to `TestGRASP08PrivateBoundary`.
- See Q-A.

### 6. W10 depends on kind-5 admission that only exists after W8.
**Applies to:** 4.6 (19843/19844/39844 row: "withdraw with kind 5"), W10.

**Evidence:**
- `NIP.md:470`: a coordinator that stops acting SHOULD publish a kind-5 deletion of its 39844 coordinate to the repository relays.
- The current relay rejects kind 5 (`cmd/grasp-bridge/embedded_full.go:341-343`) and has no `DeleteEvent` handler.
- Plan lifecycle handling is W8, gated by `GRASP_LIFECYCLE_ENABLED` (default false). W10 depends only on W0 and W1.

**Correction:** pick one and state it in W10:
- Add W8 as a dependency of the 39844 withdrawal.
- Or rely on the ≤24-hour 39844 expiration together with NIP-40 suppression in the visibility predicate (finding 2), and publish kind 5 only where lifecycle is enabled.

### 7. Repository-relay kinds that both documents leave out of admission.
**Applies to:** 4.1, 4.2, W1/W3/W4.

**Evidence:**
- 4.2 subscribes for "announcements/user GRASP lists", which includes kind 10317, and GRASP-02 layer one includes 10317 (plan 3.3).
- The embedded relay rejects 10317 today (`cmd/grasp-bridge/embedded_full.go:341-343`; the kind list is at `:354-369`). The reference accepts every 10317 (`ngit-grasp/src/nostr/builder.rs:1088-1097`).
- The reference also admits kinds 0 and 10002 through a proactive-identity policy (`builder.rs:1082`), which supports GRASP-03 inbox discovery.

**Correction:**
- Add 10317 admission to W1 (or W3 at the latest), so synced 10317 events aren't rejected.
- Decide in W4 whether kinds 0/10002 for eligible authors are stored locally, as the reference does, or only resolved remotely, and record the decision.

### 8. Section 8 dependency and ownership errors.
**Applies to:** section 8 (W10, W11, W12 and the parallelism statement).

- **W10 and W12 need W2.** Several required behaviours run on W2's session (EVENT/EOSE/CLOSED/AUTH/OK):
  - 39844 "wait for scoped retained replay through EOSE on a current repository relay" (4.6)
  - the provider catalog subscription
  - result subscriptions opened before publishing
  - per-destination OK tracking and exact-byte resend (4.6 step 3)

  The statement that "W10→{W11, W12}" is independent of "W2→W3…" is therefore wrong. Add W2 to W10 and W12.
- **W10's key files miss its own scope.** The title includes "relay admission of CI kinds", but the file list omits `cmd/grasp-bridge/embedded_full.go`, `internal/repoadmission/service.go` and `internal/relay/kinds.go`.
- **W10 can't close `phase1-x6o` as scoped.** That P1 bug is about legacy Hive-CI shared claims (`internal/hiveci/runner.go:562-618`: `markStarted` and `claimCommitStatus`), and `internal/hiveci` isn't in W10.
- **Correction for x6o:** split out a small item, "legacy shared claim (x6o)". It depends only on W0's schema and Postgres, so the P1 bug doesn't wait on the L-sized W1. Alternatively, move the closure to W11 and add `hiveci` to it.

### 9. Visibility and lifecycle sequencing contradicts itself (inherited from the export).
**Applies to:** the section 5 row for `internal/repoadmission`/`repolifecycle` ("Land visibility and lifecycle activation together") versus 7 step 2, W1 and W8 (step 4).

**Correction:**
- W1 lands the visibility predicate with all phases (`suppressed`, `holding`, `parked`, generation) and the schema from W0, but no kind-5/62 enforcement.
- W8 activates enforcement.
- Reword the section 5 row to say this.
- Add missing dependencies to W8:
  - W3, because 4.1 requires "park the view and hydrate before revival".
  - Coordinate with W6, because lifecycle must "stop new CI and mirroring for parked coordinates".

### 10. Incorrect or stale references in 3.2 and 2.3.
These are load-bearing for implementers, especially the 277-338 range, which is quoted three times.

| Plan cites | Actual at `cc45159` |
|---|---|
| `embedded_full.go:277-338` reject policy (3.2, 2.3, §4) | `makeEmbeddedRelayRejectPolicy` `:320-352`; `isEmbeddedRelayCollaborationKind` `:354-369` |
| `embedded_full.go:176-190` `startEmbeddedRelay` | starts `:184` |
| `embedded_full.go:465-516` NIP-11 | `graspNIP11Handler` `:475`, `writeGRASPNIP11` `:489-526` (`supported_grasps` `:516`) |
| "Accepted kinds … (`internal/relay/kinds.go:5-23`)" | `kinds.go` defines constants (including 1985 and Loom kinds). The accepted set is `embedded_full.go:329-340` plus `:354-369`. `kinds.go:3` already imports the cascadia registry (relevant to `phase1-bm6` scope). |
| Loom "cancellation is 5101" (3.2) | Cancel is **5102** (`KindLoomJobCancel`, `kinds.go:20`; `internal/loom/dispatcher.go:416`). 5101 is Job Result. |
| Discovery `runner.go:440-489` | `detectWorkflows` `:523`, `listWorkflowFiles` `:541-560` (`:440` is `cloneURL`) |
| One-shot queries `service.go:453-497, 965-973` | `queryRelayHistory` `:554-594`, `queryRelaySync` `:959`. Also called at `:535` (`fetchPREvents`), not only `:292`/`:476`. |

Verified correct: `config.go:200`, `:206`, `:314`, `:223-248`; `interface.go:30`; `main.go:418-420`, `:502`, `:518-521`, `:839`; `runner.go:235`, `:329`, `:380`; `ngit-grasp/src/http/nip11.rs:81-94`; `src/grasp06/mod.rs:21-22`; `docs/reference/configuration.md:1102-1103`. The Q1 claim (`git show v0.2.2:docs/act-workflows.md:43-45`) and the Q2 claim (`ngit-ci/src/config.rs:190`, default `request-required`) also check out.

### 11. Acceptance (c) has to pin the execution policy on both sides.
**Applies to:** 9(c), W12, Q2.

`ngit-ci` defaults to `request-required` (`src/config.rs:190`). The plan defaults to `automatic`. A side-by-side run with defaults compares different admission behaviour.

**Correction:** the comparison harness sets the same `X` policy on both coordinators, and the 9843 flow is exercised for `request-required`.

## Questions that would change the design or order

- **Q-A. Which key is the coordinator, and is it the relay or service owner?** The answer determines:
  - the owner-exception admission rule (finding 4)
  - the clash with the state-only bridge-signer exception (4.1 step 3)
  - the NIP-11 `pubkey` and GRASP-08 peer membership (finding 5)
  - Postgres ledger binding (Q5)
- **Q-B. Must the embedded relay work as a repository relay for third-party coordinators, as a provider allocation inbox, and as a secret inbox?** If yes, W10 admission must match the reference (findings 2 and 3). If no, record the narrower contract in 2.3 and in NIP-11 `repo_acceptance_criteria`.
- **Q-C. May the P1 bug `phase1-x6o` wait for W1?** If not, split it out per finding 8 and land it right after W0.
- **Q-D. Should kind-5 withdrawal of 39844 work with lifecycle disabled?** The answer decides whether W10 depends on W8 (finding 6).
