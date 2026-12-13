# Upgrading

Breaking and behaviour-changing updates, newest first.

---

## Gitea 28.4.0

The hardening and local E2E Compose defaults are now `gitea/gitea:28.4.0`.
The disposable 28.4.0 container matrix and the Go gates passed locally. An
in-place upgrade of an existing Gitea instance was not tested; set
`GITEA_IMAGE` to stay on an earlier version.

The full proxy refuses bridge credentials on `/api/v1/token` (Gitea would act
on the bridge's hidden PAT). Native Gitea credentials still pass through. With
the indirect-repository guard enabled, owner-level project REST APIs,
organization-wide repository deletion, and the Actions v4 Twirp artifact
service return 404; those URLs cannot be checked against a single physical
repository. Repository-scoped project APIs keep the normal repo gate. The
attachment UUID alias restriction stays in place for compatibility with older
Gitea, even though 28.4.0 fixes the linked-attachment check. Issue- and
PR-prefixed UUID downloads are now also refused; list endpoints and release
tag/filename downloads are unchanged.

**Upstream upgrade guidance (not exercised by the disposable fixtures).**
Back up Gitea's database, repositories, and configuration and rehearse the
upgrade on a copy. Restore the matching backup to roll back; changing the
image tag does not undo a database migration. Before starting Gitea 28, review
the breaking changes from the [28.0.0 release](https://github.com/go-gitea/gitea/releases/tag/v28.0.0):

- [Git egress is enforced through an internal proxy](https://github.com/go-gitea/gitea/pull/39426).
  Review mirror/migration rules and translate legacy `[migrations]` domain
  and local-network settings to `ALLOWED_HOST_LIST` / `BLOCKED_HOST_LIST`.
  In default `lax` mode a `[security] ALLOWED_HOST_LIST` does not restrict
  public addresses; use `EGRESS_MODE = strict` for an exclusive allowlist.
  Check startup warnings and test your intended mirror endpoints, including
  their ports and any explicitly permitted private networks.
- [Actions run retention](https://github.com/go-gitea/gitea/pull/38855) now
  defaults to 400 days for completed runs. Set `[actions] RUN_RETENTION_DAYS = 0`
  before upgrading if you must keep all run history; review log and artifact
  retention separately (`0` now means keep forever for those too).
- On a fresh 28.4.0 image, forwarded client IP trust defaults to loopback.
  If you rely on forwarded IPs and your immediate proxy is not on loopback,
  set `[security] REVERSE_PROXY_TRUSTED_PROXIES` to the actual trusted proxies.
  Continue to keep Gitea's port private; that setting does not replace the
  bridge's trusted handoff and identity-header filtering.

See the [route review](reviews/gitea-28.4.0-surface.md) and
[local qualification evidence](reviews/parity-release-evidence.md#2026-12-12--gitea-2840-local-qualification).

---

## Gitea 1.26.2

This release moved the hardening and local E2E Compose defaults to `gitea/gitea:1.26.2`.
`GITEA_IMAGE` remains an override. Back up the Gitea database, repositories,
and configuration before an in-place upgrade. The qualification used fresh
local volumes, not an in-place production migration. Restore the matching
backup if reverting; changing the tag does not revert database migrations.

The full proxy now blocks ambiguous repository-prefixed attachment UUID URLs.
Use release tag/filename downloads for release assets. The global attachment
UUID route remains blocked when the indirect-content guard is enabled. For
managed tenants, use the supported package registry routes rather than native
package REST/web management. RPM's default repository config uses the RPM
read policy, and Terraform state and other unreviewed registry families are
not proxied. Nothing in this upgrade extends OCI token revocation guarantees.
See the [route review](reviews/gitea-1.26.2-surface.md) and
[local qualification evidence](reviews/parity-release-evidence.md#2026-12-12--gitea-1262-local-qualification).

---

## Repository volume ownership and patch proposals

The hardened and full-proxy deployment now uses the image entrypoint. The
bridge no longer runs as root: setup stages secrets and prepares bridge data
and the shared hook socket directory, then drops to Gitea's numeric Git
`USER_UID` and `USER_GID`. The hardening overlay defaults both to `1000`.
Check `id git` inside your Gitea container and use the actual IDs for both
services. For a native install, run the bridge as the corresponding OS user.
Make separately mounted data and signing files accessible to that identity
without relaxing owner-only secret permissions.

Before starting the new image, stop all bridge and Gitea writers and back up
Gitea's repositories and the bridge database. Inspect existing repository
ownership, especially files previously created by a root bridge. Correct
ownership offline using the bridge's logged per-repository instructions or
the [one-shot entrypoint repair](designs/repository-volume-ownership.md#preflight-and-maintenance).
`GITEA_REPO_OWNERSHIP_AUTO_REPAIR` defaults to false; do not leave it enabled
in the normal service. Startup and provisioning check ownership, and the
`repository_ownership` check appears in `/ready`. Do not bypass a failing
check by running the bridge as root.

Remove `GRASP05_ARCHIVE_MODE` from deployment configuration. Enable the
profile with `GRASP05_ENABLED` and choose archive admission and write policy
as described in the [archive guide](deploy/grasp05-archive.md). Do not carry
forward `docker-compose.phase3.override.yml` or
`deploy/fp32-compose.override.yml`; neither is shipped. Use the maintained
[full-proxy cutover recipe](fullproxy-cutover-runbook.md) for that topology.

Store initialization creates `patch_proposals` and `patch_proposal_events`
automatically (SQLite and PostgreSQL schema initialization); do not create
or edit the tables by hand. To materialize an older recorded-only kind
1617 event, submit the original signed JSON to the admin-bearer-protected
[`POST /admin/proposals/retry`](deploy/proposal-retry.md). Update any policy
client that appends data after a JSON value: the policy group PUT now returns
`400` for trailing JSON or other trailing non-whitespace data.

---

## NIP-C1 act and secret sealing

For parity act, configure `GRASP_CI_ACT_EXECUTOR_FILE` with an absolute path
to an owner-only, regular executor manifest. The legacy `HIVE_CI_*` settings
do not configure this executor. Drain legacy jobs first; enabling parity act
is a bridge-wide choice with no fallback to legacy act or remote Loom.
See the [executor deployment guide](deploy/grasp-parity.md#parity-act-executor-manifest).

Bind `WORKFLOW_SECRETS_DECRYPTION_BUNKER` before provisioning secret values.
This is a reserved repository CI secret name, set through a NIP-C1 secret
update for the repository; it is not a bridge environment variable.
Private CI only accepts established connections on the explicit
`GRASP_PRIVATE_CI_BUNKER_RELAYS` allowlist (protected `wss://` GRASP-08 relays);
new pairing in private mode is refused. Binding existing values reseals the
live frontier, not historical storage. Rotate secrets accepted before binding;
old DB copies, WAL, snapshots, PostgreSQL old tuples, replicas and backups are
not erased by the upgrade. PR-bound runs still cannot receive secrets.

---

## GRASP parity upgrade

### Changes even with parity switches off

If `GRASP_CONFIG_PATH` already exists, it keeps overriding `RELAY_URLS`,
`EMBEDDED_RELAY`, `GITEA_FULL_PROXY_ENABLED`, `CI_TRIGGER_REPOS` and the other
seeded policy values listed in the README. Enabling a parity profile that
needs the embedded relay or full proxy on an existing install therefore means
updating the persisted policy (`PUT /admin/policy/embedded_relay`,
`PUT /admin/policy/full_proxy`, or edit the file and send `SIGHUP`), not only
the environment.

With `GRASP02_ENABLED=true` the embedded relay now answers NIP-77 negentropy
itself and lists 77 in NIP-11. Behind a reverse proxy, list the proxy in
`NIP46_TRUSTED_PROXY_CIDRS`, or every client shares one per-client session
limit.

With `GRASP_LIFECYCLE_ENABLED` off, the relay still rejects kind 5 and kind 62
and now advertises neither NIP-09 nor NIP-62. Older releases incorrectly
advertised NIP-09 even though they rejected kind 5. A relay advertises these
NIPs only while it enforces lifecycle requests, not in disrespector mode.

The public relay root now provides wildcard CORS and handles `OPTIONS` with
`204`; preserve the bridge's headers at the edge, rather than injecting a
second set. This does not open cross-origin access to private repository data.

Upgrade the installed `grasp-pre-receive` binary with the bridge. The hook
checks signed state by repository coordinate, not merely by claimed signer;
it rejects wrong tips and unsupported ref namespaces and fails closed on
lookup errors. Guarded profiles use authenticated hook lookups. Keep the hook
endpoint and token internal; never pass an allow-on-error wrapper around it.

### Storage trust profile

Back up the bridge database, relay store and Gitea repositories before the
upgrade. The bridge binds repository state to the public or private profile;
the embedded relay writes a `grasp-trust-profile` marker under
`EMBEDDED_RELAY_DB`. A public boot adopts unmarked existing public storage.
Private mode requires fresh private storage, including an isolated Gitea
backend. Do not toggle profile on populated data, share a database or relay
store across profiles, or edit/delete the marker to force a boot.

### Guarded profiles

Archive (GRASP-05), private (GRASP-08) and lifecycle all require GRASP-02, the
full embedded build (`make build-full`, `EMBEDDED_RELAY=true`),
`GRASP_SERVICE_SIGNER_FILE`, and guarded full-proxy ingress
(`GITEA_FULL_PROXY_ENABLED=true`). The bridge refuses to start without the
setting; it cannot check that nginx and Gitea are actually deployed that way. Follow the
[full-proxy cutover runbook](fullproxy-cutover-runbook.md) and
[parity deployment guide](deploy/grasp-parity.md). Close direct Gitea HTTP/API
and SSH ingress to untrusted clients; the bridge cannot verify SSH exposure.
Upgrade and configure the authenticated hook path with the full-proxy ingress.

- **Archive:** configure a bounded admission scope with `GRASP05_ENABLED`. Read-only archives are marked archived
  in Gitea; proxy and hook checks protect the associated paths too.
- **Private:** use loopback-only `LISTEN` and HTTP `GITEA_URL` with explicit
  ports, an HTTPS origin and matching `GRASP_RELAY_URL`, a dedicated
  `GIT_BACKEND_USER`/`GIT_BACKEND_PASSWORD` distinct from the Gitea admin,
  `GRASP_EDGE_SHARED_SECRET`, `ADMIN_API_TOKEN`, and explicit members.
  Disable GRASP-06, external Blossom retention, remote bridge signing and
  remote executors. Serve only the protected TLS edge to clients.
- **Lifecycle:** ensure every route observes parked-repository visibility
  (including alternate Git paths, LFS and attachments). Disrespector mode is
  not enforcement. Do not enable lifecycle on an ingress that bypasses it.

The deletion-request retention windows use the reference defaults as fixed
values: 30 days served plus 180 days unserved for unused requests, and 270 days
served plus 90 days unserved after last use for used requests. Unlike
`ngit-grasp`, the four windows are not operator-configurable.
`GRASP_HOLDING_RETENTION` only controls held payloads.

---

## Legacy ContextVM CI publisher removed

The bridge no longer publishes `ci/workflow-run` as a ContextVM intent. Those
events were emitted as kind `25910`, but neither Bahia HiveCI (kind `5401`) nor
loom-worker (kind `5100`) consumed them. Remote CI is now produced only by the
Loom dispatcher, which emits exactly one fleet-local kind `5401` workflow run
and one p-tag-targeted kind `5100` worker job for an accepted trigger.

**Action required:** remove `CI_PROTOCOL` and `CI_ENABLED` from deployment
configuration. A non-empty value for either variable now prevents startup and
names the replacement controls. Select execution using `HIVE_CI_ENABLED` and/or
`LOOM_ENABLED` with `LOOM_DISPATCH_MODE`; `CI_TRIGGER_REPOS` remains the shared
repository allowlist. Also remove the retired `enabled` member from the persisted
`ci` policy group; its presence (even when false) prevents startup rather than
silently changing CI behavior.

---

## Nostr authentication for all Gitea surfaces (full-proxy bridge)

This release adds NIP-98-authenticated bridge tokens and makes the bridge
capable of fronting all of Gitea. **Existing deployments keep working without
changes** — every new capability is off by default — but several defaults and
behaviours changed, and one file changed meaning.

### 1. `deploy/nginx/gitea-vhost.conf.example` now means FULL PROXY

**If you re-copy this file during an upgrade, you will cut over to full-proxy
mode unintentionally**, and it will not work until the bridge is configured
for it (the file removes the `gitea_backend` upstream entirely).

- Staying on the current topology: use
  **`deploy/nginx/gitea-vhost.legacy.conf.example`**, which is the previous
  config unchanged apart from added documentation and a `/ready` route.
- Cutting over: follow
  [`docs/fullproxy-cutover-runbook.md`](fullproxy-cutover-runbook.md). Do not
  copy the file without reading it.

### 2. Graceful shutdown now defaults to 5 minutes

Shutdown was previously hardcoded to 5 seconds, which killed in-flight pushes
on every deploy. It is now `SHUTDOWN_GRACE` (default `5m`).

**Action required if you orchestrate the bridge**: your stop timeout must
exceed it, or the supervisor will `SIGKILL` mid-drain. For Compose set
`stop_grace_period` higher than `SHUTDOWN_GRACE` (the full-proxy overlay uses
`6m`); for Kubernetes set `terminationGracePeriodSeconds`. To keep the old
behaviour, set `SHUTDOWN_GRACE=5s` — but expect interrupted pushes.

### 3. Anonymous GRASP access fails closed on non-public repositories

Anonymous requests to canonical `/<npub>/<repo>.git` paths are served with the
bridge's `GIT_BACKEND_USER` service identity. That identity's own Gitea
permissions previously decided the outcome, so a repository that became
private could still be served if the service account could read it.

Anonymous access now requires the repository to be **publicly readable**, and
returns `401` otherwise. This excludes Gitea's *internal* visibility
(`private=false` but owned by a private organization), which still requires an
authenticated user.

**Impact**: if you relied on the service account to expose non-public
repositories over the public GRASP path, those requests now fail. Make the
repository public, or have clients authenticate with a bridge token.

### 4. Mapped repositories are verified before being served

Requests to `/<npub>/<repo>.git` now require that:

- provisioning completed and `grasp-pre-receive` is installed
  (`hook_installed`), and
- the live Gitea repository ID still matches the stored mapping.

A repository that was deleted and recreated at the same path no longer serves
under the original NIP-34 coordinate, because it has no GRASP hook and a push
would bypass Nostr authority enforcement.

**Impact**: mappings left half-provisioned by an interrupted run now return
`404` instead of serving; a mismatched repository returns `502`. Re-run
provisioning (the bridge reconciles hooks at startup) or repair the mapping.

### 5. Stricter configuration validation (fails at startup)

Invalid combinations that were previously accepted now prevent start-up:

| Condition | Requirement |
|---|---|
| `BRIDGE_TOKENS_ENABLED=true` | requires `AUTH_ENABLED=true`, `GITEA_FULL_PROXY_ENABLED=true`, `GRASP_CREDENTIAL_KEYS`, `GITEA_ADMIN_USER`, `BRIDGE_PUBLIC_URL` |
| `GITEA_FULL_PROXY_ENABLED=true` + `AUTH_ENABLED=true` | requires `GRASP_EDGE_SHARED_SECRET` |
| `GRASP_EDGE_SHARED_SECRET` set | at least 43 characters (32 random bytes encoded) |
| `BRIDGE_TOKEN_TTL_*` | default must fall within min/max, min ≤ max |

Tokens cannot be minted without full-proxy mode because their scopes would not
be enforced on surfaces that bypass the bridge.

### 6. Database schema additions

Four tables are added (`bridge_tokens`, `gitea_pat_credentials`,
`nip98_replay_claims`, `auth_audit_events`) plus a `gitea_token_id` column on
`gitea_pat_credentials`. Migrations are additive and idempotent; older binaries
ignore the new tables, so rollback is safe.

### 7. New endpoints

- `GET /ready` — unauthenticated readiness (store, and in full-proxy mode
  Gitea reachability). Point container healthchecks here rather than
  `/health`, which only proves the process is alive.
- `POST /auth/token`, `GET /auth/tokens`, `DELETE /auth/tokens/{id}`,
  `POST /auth/tokens/{id}/rotate` — bridge token management, each requiring a
  fresh single-use NIP-98 proof. Present only when `BRIDGE_TOKENS_ENABLED=true`.

### 8. Forwarded headers in full-proxy mode

The bridge gives Gitea the canonical public `Host` and `X-Forwarded-Host` /
`X-Forwarded-Proto` derived from `BRIDGE_PUBLIC_URL`, rather than the
client-supplied `Host`. `X-Forwarded-For` preserves the chain nginx built and
appends the bridge, but only when the immediate peer is a private address.

**Action**: `BRIDGE_PUBLIC_URL` must be correct before enabling full proxy, or
Gitea will generate wrong URLs.

### 9. Embedders only: Go API changes

- `api.New` no longer takes Gitea backend credentials from config directly;
  it builds a `giteaproxy.Proxy` internally. Inject a fully wired one with
  `Server.SetGiteaProxy`.
- `gitea.NewClient(...).WithAdminUser(login)` is required before the PAT
  lifecycle methods work, because Gitea gates those endpoints behind Basic
  auth.

### Rolling back

Restore `deploy/nginx/gitea-vhost.legacy.conf.example` **and** set both
`GITEA_FULL_PROXY_ENABLED=false` and `BRIDGE_TOKENS_ENABLED=false`. Disabling
only one leaves token scopes unenforced on the surfaces that bypass the
bridge. See the runbook's rollback section for what happens to already-issued
tokens and hidden PATs.
