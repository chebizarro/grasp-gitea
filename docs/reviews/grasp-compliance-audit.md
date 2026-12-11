# GRASP compliance audit

**The release gate is not met.** This page describes the current bridge paths,
not a qualification of the deployed nginx/Gitea stack. See the
[release evidence](parity-release-evidence.md) for exact commands, revisions,
profile scope and outstanding checks.

## GRASP-01 — Core service

The `full` embedded build serves the relay and NIP-11 at `/`, implements
repository and collaboration admission, and serves Git smart HTTP at the
canonical `/<npub>/<identifier>.git` route. The pre-receive hook enforces
signed repository state and validates PR refs. Relevant paths are
`cmd/grasp-bridge/embedded_full.go`, `internal/repoadmission/`,
`internal/api/githttp_npub.go`, `cmd/grasp-pre-receive/` and
`internal/refsnostr/`. The isolated audit with parity enabled still fails
`close_subscription`, which `scripts/grasp-audit-waivers.txt` waives
(`phase1-ub4`); the parity-off audit has additional failures. Neither
run establishes GRASP-01 conformance.

## GRASP-02 — Proactive sync

| Requirement | Current implementation and evidence |
|---|---|
| Historic and live relay sync | `internal/proactivesync/subscriptions.go` follows accepted announcements' `relays` with scoped subscriptions. Client-role negentropy has a REQ/EOSE fallback. The bridge serves [server-role NIP-77](../deploy/grasp-parity.md#negentropy-nip-77-on-the-embedded-relay) itself; khatru's handler stays disabled. |
| At-least-hourly Git reconciliation | `internal/proactivesync/service.go` runs the Git-only reconciliation path; `internal/proactivesync/hydration.go` acquires missing objects from announced clone sources, with bounded scheduling. This is not periodic relay polling. |
| PR/PR-update object availability | The reconciler can fetch PR tips and reconcile `refs/nostr/<event-id>`. GRASP-06 is separate and adds contributor `/prs/` staging and promotion. |

The full embedded bridge advertises GRASP-02 with `GRASP02_ENABLED` and the
sync paths enabled. `TestGRASP02HistoryLiveHydration` is local integration
coverage, not a staging run. `grasp-audit --spec all` does not audit GRASP-02.

## GRASP-05 — Archive

Enable `GRASP05_ENABLED` with GRASP-02 and guarded full-proxy ingress.
Archive admission matches configured repository scopes or service hostnames
(or archive-all); blacklist rules take precedence. Archive data is hydrated
through GRASP-02. Read-only archives use Gitea's native archived flag as well
as proxy and hook checks; archive-only collaborators get read access only.
Removing a clone tag is not an archive trigger. See `internal/repoadmission/`,
`internal/proactivesync/archive_full_test.go` and `internal/policy/policy.go`.

`TestGRASP05ArchiveAdmission` exercises local archive admission. No deployed
nginx/Gitea archive or direct SSH isolation run was performed. Do not infer
that the profile is guarded if clients can bypass the bridge. See the
[operator upgrade guide](../UPGRADING.md#guarded-profiles).
