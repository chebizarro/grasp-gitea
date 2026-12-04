# Deploying GRASP parity profiles

## Repository lifecycle ingress

`GRASP_LIFECYCLE_ENABLED` requires GRASP-02 and the guarded full-proxy deployment (`GITEA_FULL_PROXY_ENABLED=true`). Do not send native repository HTTP, LFS, UI, or API traffic directly to Gitea; send it through the full-proxy ingress so parked visibility is enforced. An independent Gitea backend listener must not be reachable by repository clients.

Direct SSH access to Gitea must be closed or routed through a path that honours parked state. The bridge cannot verify SSH exposure. Closing or guarding direct SSH is an operator obligation, not a property established by successful startup.

## GRASP CI ledger identity

When `GRASP_CI_ENABLED=true`, the bridge binds its selected SQLite (`single`) or Postgres (`shared`) CI ledger to the coordinator, act publisher, and service **public** keys before serving. An unconfigured optional signer is part of that binding too. Every bridge using a shared ledger must use the same actor set. The bridge refuses a mismatched startup rather than replacing the existing binding. With CI disabled, startup does not access the identity record.

To change any of these identities, first drain all parity runs and both delivery outboxes. Stop every bridge using the ledger, back it up, and explicitly clear the singleton record (`DELETE FROM ci_ledger_identity WHERE singleton = 1`) in the selected database. Configure the new actor set on every bridge before restarting with CI enabled. Do not clear this record to work around a mismatched replica or while prior work is still pending.

For ordinary repository secret updates, the owner-only `GRASP_CI_SECRET_STORAGE_KEY_FILE` contains 32 raw bytes or 64 hexadecimal digits. The bridge uses the key only for authenticated frontier storage, not identity signing. Keep the key with protected backups of the ledger. Bunker-bound scopes are fail-closed: this build rejects bunker binding changes and does not decrypt or release values from an existing bound scope.
