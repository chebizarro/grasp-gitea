# GRASP CI ledger identity

When `GRASP_CI_ENABLED=true`, the bridge binds its selected SQLite (`single`) or Postgres (`shared`) CI ledger to the coordinator, act publisher, and service **public** keys before serving. An unconfigured optional signer is part of that binding too. Every bridge using a shared ledger must use the same actor set. The bridge refuses a mismatched startup rather than replacing the existing binding. With CI disabled, startup does not access the identity record.

To change any of these identities, first drain all parity runs and both delivery outboxes. Stop every bridge using the ledger, back it up, and explicitly clear the singleton record (`DELETE FROM ci_ledger_identity WHERE singleton = 1`) in the selected database. Configure the new actor set on every bridge before restarting with CI enabled. Do not clear this record to work around a mismatched replica or while prior work is still pending.
