# GRASP-01/06 isolated audit qualification

Reference: `ngit-grasp` `9807a7a` (`grasp-audit` 0.3.0), GRASP spec checkout `f35b4f9`; disposable local full-build bridge and Gitea 1.24.6. The reference checkouts were not modified.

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

## Final runs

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
