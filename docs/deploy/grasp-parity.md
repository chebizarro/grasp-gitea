# Deploying GRASP parity profiles

## Repository lifecycle ingress

`GRASP_LIFECYCLE_ENABLED` requires GRASP-02 and the guarded full-proxy deployment (`GITEA_FULL_PROXY_ENABLED=true`). Do not send native repository HTTP, LFS, UI, or API traffic directly to Gitea; send it through the full-proxy ingress so parked visibility is enforced. An independent Gitea backend listener must not be reachable by repository clients.

Direct SSH access to Gitea must be closed or routed through a path that honours parked state. The bridge cannot verify SSH exposure. Closing or guarding direct SSH is an operator obligation, not a property established by successful startup.

Guarded W5/W7/W8 ingress serves repository-scoped LFS, raw, archive, release asset and attachment URLs only through the repository visibility check. Global attachment UUIDs, repository-avatar storage URLs, signed Actions preview/pipeline URLs, and standalone package registry downloads cannot be securely reverse-mapped by the bridge and are denied. Do not expose an unguarded fallback for those URLs. User avatars are not repository objects.

A hosted or mirrored PR deletion fences Git reads for its placement until the recovery worker removes the exact PR ref and either confirms that another ref or accepted Git demand independently retains its tip, or finishes a bounded prune. Large, shared, or inaccessible object stores may leave that one view fenced for operator repair. Do not override the fence to expose unpruned objects: protocol v2 can serve an otherwise unreachable SHA even with `uploadpack.allowAnySHA1InWant=false`.

With GRASP-06 on, parking detaches the hosted `refs/nostr/` mirrors without consuming the contributors' signed `/prs/` submissions. They are hidden while the target is parked; an authorized revival republishes surviving bindings to the mirror consumer. A contributor's own signed deletion or vanish retires their submission and staging quota, not the repository or other contributors' submissions. An initially pending canonical clone returns 404 once its announcement is tombstoned or its coordinate is parked; `/prs/` is bridge-owned and is never sent to Gitea.

Before disabling lifecycle, drain its admission intents and allow the worker to clear completed revival write-fence receipts. A disabled process never clears those receipts. If interrupted, restart with lifecycle enabled on guarded ingress to finish recovery before disabling again; do not remove a write-fence marker as a substitute for journal recovery.

## GRASP CI ledger identity

When `GRASP_CI_ENABLED=true`, the bridge binds its selected SQLite (`single`) or Postgres (`shared`) CI ledger to the coordinator, act publisher, and service **public** keys before serving. An unconfigured optional signer is part of that binding too. Every bridge using a shared ledger must use the same actor set. The bridge refuses a mismatched startup rather than replacing the existing binding. With CI disabled, startup does not access the identity record.

To change any of these identities, first drain all parity runs and both delivery outboxes. Stop every bridge using the ledger, back it up, and explicitly clear the singleton record (`DELETE FROM ci_ledger_identity WHERE singleton = 1`) in the selected database. Configure the new actor set on every bridge before restarting with CI enabled. Do not clear this record to work around a mismatched replica or while prior work is still pending.

For ordinary repository secret updates, the owner-only `GRASP_CI_SECRET_STORAGE_KEY_FILE` contains 32 raw bytes or 64 hexadecimal digits. The bridge uses the key only for authenticated frontier storage, not identity signing. Keep the key with protected backups of the ledger. Bunker-bound scopes are fail-closed: this build rejects bunker binding changes and does not decrypt or release values from an existing bound scope.
