# GRASP-06 contributor submissions

GRASP-06 is opt-in (`GRASP06_ENABLED=true`) in the `full` embedded-relay build. It requires GRASP-02 and the canonical `GRASP_PUBLIC_URL`, and is incompatible with GRASP-08. Route `/prs/` to the bridge, not to Gitea. The route returns 404 until NIP-11 advertises `GRASP-06`.

`git ls-remote <service>/prs/<submitter-npub>/<identifier>.git` returns an empty result for a new path. Push only `refs/nostr/<event-id>` and publish the matching signed kind 1618 or 1619. Its `clone` tag must name the submitter's `/prs/` URL, its `a` tag names the target coordinate with the same identifier, and its `c` tag pins the pushed commit. Either arrival order works. Unmatched pushes are not served and expire after 30 minutes. Accepted submissions do not give contributors access to write to the target or grant CI authority. A separate accepted-feed consumer mirrors only to a locally hosted, writable target.

Keep `GRASP_PRS_ROOT` separate from Gitea, the relay store and the bridge database. The root must be on a trusted filesystem with no symlinked or group/world-writable ancestors. `GRASP_PRS_MAX_PUSH_BYTES`, `GRASP_PRS_MAX_REFS` and `GRASP_PRS_MAX_DISK_BYTES` bound unauthenticated receipt. Back up the submission journal with accepted `/prs/` repositories; abandoned quarantine is scratch and is recovered or cleaned at startup.

## Qualification

Run `go test -tags full -count=1 -run '^TestGRASP06SubmissionMatrix$' ./internal/grasp06` and the pinned `grasp-audit audit --service <disposable-service> --spec grasp06 --mode isolated --json`.

The local matrix covers both arrival orders, Git ref visibility and expiry, rejection paths, quotas, recovery across the SQLite/LMDB boundary, and idempotent forward-only mirroring. At `ngit-grasp` `9807a7a`, the isolated live audit still has a fixture blocker: its three mirroring cases clone the standard repository before sending the initial Git objects, while the bridge's pending standard path offers signed receive-pack but not upload-pack. A direct probe of the held fixture returned `404` for upload discovery and `200` for receive discovery. Those three audit failures occur before mirror assertions. The remaining enabled checks passed (eight passed, one off-only skip). The off-mode audit passed its 404 check with eleven enabled-only skips. Do not treat either run as a full enabled audit pass.
