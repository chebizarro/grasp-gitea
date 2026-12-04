# W8 lifecycle reference coverage

Reference: `ngit-grasp` at `9807a7a`. That checkout contains 16 files under
`tests/lifecycle/`, including `deletion_request_retention.rs`. These are Go
component or embedded-relay fixtures, not results from running the Rust suite.
`Recovery/...` below abbreviates a subtest of `TestRepositoryLifecycleRecovery`.

| Reference file | Go coverage and differences |
|---|---|
| `deletion_request_retention.rs` | `Recovery/request retention`, `TestRequestRetentionDeadlines`, `TestLifecycleGateCreditsOneSufficientRequest`, and `TestLifecycleIntentDeadlinesSurviveRestart`. A driven clock replaces short operator-configured intervals. Persisted disrespector-to-enforcer reclassification is not verified by these tests. |
| `nip09_announcement_cascade.rs` | `Recovery/surviving maintainer path` and the relisting case in `Recovery/park then hydrate`. |
| `nip09_blacklist_ops.rs` | Not applicable to W8's signed-request path. W5 implements blacklist/policy parking, not the reference's destructive startup scans, manual ejection command, or operator metrics. |
| `nip09_cascade_event_types.rs` | `Recovery/surviving maintainer path` exercises an accepted dependant that loses its only path and one with a second path. `TestGRASP06SubmissionLifecycle` covers independent contributor bindings; the complete kind matrix is not exercised here. |
| `nip09_disrespector.rs` | `Recovery/vanish and disrespector`, `TestRequestScope`, and `TestEmbeddedLifecycleNIP11AndWireScope`. |
| `nip09_git_archive_cleanup.rs` | `TestWriteArchiveRecoversInterruptedStaging`, `TestWriteArchiveErrorLeavesNoPublishedData`, and `Recovery/lifecycle-archive`. Reference assertions about deletion of a live bare repository are not applicable: W8 never cascades to physical repository deletion. |
| `nip09_holding_cleanup.rs` | `Recovery/request retention` drives holding expiry independently of gate expiry. `Recovery/park then hydrate` verifies that the revival cutoff survives removal of the archive, held payload, and request, and rejects stale relisting before accepting a fresh signed view. `TestLifecycleRevivalCutoffUpgradesExistingSQLite` covers in-place upgrade and legacy NULL semantics. |
| `nip09_holding_db.rs` | `TestLifecycleIntentSuppressesBeforeBackendEffects`, `TestLifecycleIntentDeadlinesSurviveRestart`, and `Recovery/retained state rollback`. SQLite holding rows replace the separate LMDB holding database. |
| `nip09_multi_maintainer.rs` | `Recovery/surviving maintainer path`; asserts rehoming of signed non-Git dependants and preserves an independently admitted GRASP user list quoted by the deleted announcement. Cross-placement surviving PR Git refs are not verified in this fixture. |
| `nip09_recovery.rs` | `Recovery/park then hydrate`, `Recovery/direct journal boundaries`, and the archive/Git/LMDB interruption cases. `Recovery/archive failure isolates repository` verifies unrelated admission while archive I/O is in progress and restart with an unfinished archive. W8 reconciles a retained Gitea placement; restoring a deleted live bare repository from tar is not applicable. |
| `nip09_state_cascade.rs` | `Recovery/park then hydrate` and `Recovery/retained state rollback`. |
| `nip09_state_multi_maintainer.rs` | `Recovery/surviving maintainer path` covers graph survival, and `Recovery/retained state rollback` covers selection and Git application. A cross-placement state-survival fixture is not covered. |
| `nip09_validation.rs` | `TestExactKnownTargetSelection`, `TestRequestScope`, `Recovery/direct journal boundaries`, and `Recovery/request retention`. |
| `nip62_lifecycle.rs` | `Recovery/vanish and disrespector` and `TestEmbeddedLifecycleNIP11AndWireScope`. |
| `nip62_validation.rs` | `TestRequestScope`, `Recovery/vanish and disrespector`, and the parity-off wire comparison. |
| `replaceable_history.rs` | `TestLifecycleHistoryCapturesBeforeReplacement` and `Recovery/retained state rollback`. Reference metadata-event internals are not applicable to the SQLite journal. |

Cross-cutting tests: `TestLifecycleNegentropyVisibilitySnapshot` covers COUNT,
fresh NEG-OPEN, and REQ after suppression (the existing NEG-OPEN snapshot
contract permits stale IDs). `TestParkedManagedRepositoryCannotReachProxyByPhysicalAlias`
uses W5's bridge-controlled Git and HTTP route matrix. The coordinator fixture
`TestCILiveOnlyAndEarlyJobAttribution` submits its signed 39844 withdrawal to
relay admission, not the former simulated withdrawal seam. `TestGRASP06SubmissionLifecycle` exercises real `/prs/` smart HTTP, signed
parking and revival, retirement of hosted mirror refs, and quota return on
contributor deletion or vanish. Its mirror checks
`(*store.SQLiteStore).IsCoordinateParked` under the placement fence.
`TestLifecyclePendingCloneReturnsNotFound` verifies that an otherwise eligible
empty canonical clone cannot serve a tombstoned or parked coordinate.
