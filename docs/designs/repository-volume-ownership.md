# Gitea repository volume ownership

The bridge and Gitea share a repository volume. Run the bridge and all its Git subprocesses as Gitea’s numeric Git UID/GID so that newly created objects, refs, and lockfiles are correct **at creation**, not after a `chown` that can race with Gitea. The hardening overlay supplies the same `USER_UID` and `USER_GID` to both services (default `1000:1000` for the pinned image). For a custom image or existing volume, verify the identity inside Gitea (`id git`) and set both values to match. The entrypoint rejects invalid IDs, root IDs, and non-root invocations with a different identity.

## What this covers

- Hook installation, config and upload-pack capabilities, private/archive hook reconciliation, and migration markers/guards.
- Proactive state sync and GRASP-02 hydration: object fetch, refs and symbolic HEAD, and removal of stale refs.
- GRASP-06 hosted contribution refs, ref reaping, and lifecycle PR ref/object cleanup. The separate `/prs` store is also accessed as the dropped identity; it needs its own writable storage if mounted outside `/data`.
- Reflected PR branches/objects, patch worktrees and their bare-repository metadata.
- Archive and placement changes: the bridge’s local hook/marker writes follow the same identity, while Gitea creates, transfers, renames and deletes its repositories through the API. Git serving and Gitea’s own receive-pack already operate as its Git identity.

The Compose bridge uses a read-only root filesystem. Root setup has only the capabilities needed to prepare `/data`, the dedicated shared hook socket directory, and secrets, then drops privileges with `su-exec` before running any bridge code. The hook binary installer is separate: it writes to the hook binary volume only. `/tmp` and `/run/grasp-secrets` are tmpfs mounts. Both command wrappers read credentials from `/run/grasp-secrets` **after** the drop.

The entrypoint copies only regular, non-symlink mounted secrets (default `/run/secrets/grasp-*`, or the explicit `GRASP_SECRET_FILES` whitelist). It never changes the source mounts. Staging is private throughout: the directory is restricted during copying, copies end up `0400` owned by the bridge identity, and the final directory is `0750 root:USER_GID`. Keep source credentials private as well; for Gitea deployments that use HTTP hook authority, its separate `GRASP_HOOK_ADMIN_TOKEN_FILE` must be readable by its Git identity without making the source world-readable.

## Preflight and maintenance

The bridge checks SQLite-mapped physical repositories before startup recovery and again afterward; it exits on ownership/mode drift or inspection errors. Startup scans tolerate an absent physical path (for example during placement recovery), not a symlink there. Provisioning checks the specific physical repository before hook writes and before marking its hook installed. The full scan runs every five minutes plus jitter and publishes the result as the `repository_ownership` readiness probe and `repository_ownership_drift` metric. The scanner does not mutate files or block on the network.

Directories require owner `rwx`; mutable files (`HEAD`, `config`, `packed-refs`, refs/hooks/logs/worktrees, `objects/info`, migration markers and locks) require owner `rw`. Other files need owner-read, not owner-write: Git normally creates loose objects and packfiles as `0444`. The same applies to exactly the commit-graph files Git writes `0444` under `objects/info` and replaces by rename (`commit-graph`, `commit-graphs/commit-graph-chain`, `commit-graphs/graph-<hash>.graph`, and their lockfiles); every other `objects/info` file stays mutable. All entries must have the expected UID/GID. Symlinks are rejected inside the checked repository. Git alternates are checked for accessibility but never walked or changed.

Do not repair a live volume. Stop **all** bridge and Gitea writers, verify the intended target IDs, inspect the reported physical path and any alternates, and back up the volume. The bridge logs a guarded per-repository command for ownership/mode drift. Both it and the opt-in repair grant owner write only where the preflight requires it, so they leave Git's read-only commit-graph files alone instead of applying a blanket `chmod -R u+rwX` that the next Git maintenance run would undo. To instead use the existing opt-in repair on the whole standard two-level Gitea repository tree, run a one-shot bridge container with `GITEA_REPO_OWNERSHIP_AUTO_REPAIR=true` and a non-writing command such as `true`. That root step rejects symlinks, hard links and special files, validates alternates, and aborts on repair failure. It never follows alternate object directories. Remove the repair override before restarting normal services. Do not clear unexpected symlinks or hard links blindly; investigate how they were created.

For the file set configured in the [full-proxy runbook](../fullproxy-cutover-runbook.md#1-deploy-the-bridge-with-full-proxy-on-tokens-off),
the one-shot command, **after stopping all writers and taking a backup**, is:

```sh
grasp_compose run --rm --no-deps -e GITEA_REPO_OWNERSHIP_AUTO_REPAIR=true grasp-bridge true
```

This overrides the service command, not the entrypoint. Inspect its output
and verify `/ready` after restarting normally without the repair setting.

## Local integration check

With Docker, Compose, and the BuildKit credential file configured:

```sh
GRASP_GIT_CREDENTIALS=/path/to/protected/git-credentials \
  bash scripts/repository-ownership-e2e.sh
```

To use a full bridge image already built from the checkout, set `E2E_USE_EXISTING_BRIDGE_IMAGE=true` and `GRASP_BRIDGE_IMAGE` to its tag. The script creates a disposable Gitea/bridge stack with both overlays, provisions through the bridge, pushes through Gitea HTTP, checks the repository tree and secret copies, and tests an explicit offline repair. It does not publish host ports.
