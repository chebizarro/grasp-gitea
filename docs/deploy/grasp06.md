# GRASP-06 contributor submissions

GRASP-06 is opt-in (`GRASP06_ENABLED=true`) in the `full` embedded-relay build. It requires GRASP-02 and the canonical `GRASP_PUBLIC_URL`, and is incompatible with GRASP-08. Route `/prs/` to the bridge, not to Gitea. The route returns 404 until NIP-11 advertises `GRASP-06`.

`git ls-remote <service>/prs/<submitter-npub>/<identifier>.git` returns an empty result for a new path. Push only `refs/nostr/<event-id>` and publish the matching signed kind 1618 or 1619. Its `clone` tag must name the submitter's `/prs/` URL, its `a` tag names the target coordinate with the same identifier, and its `c` tag pins the pushed commit. Either arrival order works. Unmatched pushes are not served and expire after 30 minutes. Accepted submissions do not give contributors access to write to the target or grant CI authority. A separate accepted-feed consumer mirrors only to a locally hosted, writable target.

Keep `GRASP_PRS_ROOT` separate from Gitea, the relay store and the bridge database. The root must be on a trusted filesystem with no symlinked or group/world-writable ancestors. `GRASP_PRS_MAX_PUSH_BYTES`, `GRASP_PRS_MAX_REFS` and `GRASP_PRS_MAX_DISK_BYTES` bound unauthenticated receipt. Back up the submission journal with accepted `/prs/` repositories; abandoned quarantine is scratch and is recovered or cleaned at startup.

## Qualification

Run `go test -tags full -count=1 -run '^TestGRASP06SubmissionMatrix$' ./internal/grasp06` and the pinned `grasp-audit audit --service <disposable-service> --spec grasp06 --mode isolated --json`.

The local matrix covers both arrival orders, Git ref visibility and expiry, rejection paths, quotas, recovery across the SQLite/LMDB boundary, and idempotent forward-only mirroring. The pending canonical path also has a regression test (`TestGRASP02PendingFirstPush`): a current policy-valid held announcement exposes an empty Git view before the signed first push, but neither the announcement nor the staged objects are served. See [the isolated audit qualification](../reviews/grasp06-isolated-audit.md) for the enabled and all-parity-off results. Neither is a full `--spec all` pass.
