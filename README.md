# grasp-bridge

A Nostr interoperability bridge for Gitea: repositories are announced and
authorized over NIP-34, and a Nostr identity can authenticate to Gitea over
HTTP without ever holding Gitea credentials.

> **Upgrading?** Read [`docs/UPGRADING.md`](docs/UPGRADING.md) first. In
> particular, `deploy/nginx/gitea-vhost.conf.example` now describes
> **full-proxy** mode; the previous topology moved to
> `deploy/nginx/gitea-vhost.legacy.conf.example`.

> **Protocol note:** this bridge speaks NIP-34 for repository state. Hive-CI/Loom
> turns accepted state into fleet-local kind `5401` workflow runs and kind `5100`
> worker jobs; the retired ContextVM `ci/workflow-run` publisher is not used.

- relay subscriber for NIP-34 repository announcements (kind `30617`)
- automatic Gitea org/repo provisioning for clone URLs matching `CLONE_PREFIX`
- embedded GRASP service in the `full` build, with opt-in sync, archive, contributor and private profiles (see below)
- best-effort repository-state listener in legacy deployments
- user-signed NIP-34 publishing: owner/contributor events are built unsigned, queued, and signed through the user's NIP-46 bunker grant when `SIGNER_MASTER_KEY` is configured
- transition fallback to legacy bridge-signed publishing when the signer subsystem is disabled; unlinked contributor actors are skipped rather than bridge-signed
- SQLite mapping store for `{npub}/{repo-id} -> gitea repo`
- pre-receive companion hook installation into provisioned repositories via Gitea's `hooks/pre-receive.d/` chain
- `grasp-pre-receive` hook binary that validates pushed refs against latest kind `30618`
- cryptographic ID/signature validation for relay events used in provisioning and hook checks
- multi-maintainer state acceptance (maintainers from NIP-34 announcements)
- Nostr authentication for Gitea HTTP surfaces (opt-in, see below):
  - NIP-98-authenticated bridge tokens (`grasp_v1_…`) minted, listed, revoked, and rotated over HTTP
  - a streaming reverse proxy that exchanges `npub + token` for a hidden, encrypted, per-user Gitea PAT
  - private repository clone/push over HTTP with a Nostr identity
- Phase 3 integration assets:
  - gitea config snippet (`deploy/gitea/app.ini.phase3.snippet`)
  - full-proxy nginx vhost (`deploy/nginx/gitea-vhost.conf.example`)
  - pre-cutover / rollback nginx vhost (`deploy/nginx/gitea-vhost.legacy.conf.example`)
  - hardened compose overlay (`deploy/docker-compose.hardening.yml`)
  - full-proxy compose overlay (`deploy/docker-compose.fullproxy.yml`)
- experimental Hive-CI trigger/execution path for owner-authored workflows; the standard image does **not** bundle `act` or a container runtime, so operators must explicitly provide `HIVE_CI_ACT_PATH` and its runtime before enabling it

`GRASP_CI_STATE_MODE=single` (default) supports one executing bridge. Before enabling multiple executing bridges, stop legacy CI admission and drain in-flight work, then configure `GRASP_CI_STATE_MODE=shared` on all of them against the same Postgres database. Do not replay pre-cutover triggers into a fresh shared ledger. Shared claims prevent duplicate starts; they do not make the legacy Loom job, wallet, or Gitea delivery stores shared. Keep those stores with their original bridge. An expired local claim is recovered with its recorded outcome, or reported as unknown if no outcome was retained. A Loom claim with an ambiguous dispatch or payment is not reassigned or retried locally.
- admin API:
  - `GET /health` (liveness only)
  - `GET /ready` (readiness: store, plus Gitea reachability in full-proxy mode; unauthenticated, for healthchecks)
  - `GET /metrics`
  - `GET /mappings`
  - `GET /outbound-events` (admin view of pending/retry/dead-letter user-signed queue items)
  - `POST /signer/authorize` (admin-authorized NIP-46 bunker grant creation)
  - `POST /provision`
- bridge token API (only when `BRIDGE_TOKENS_ENABLED=true`; each call needs a fresh single-use NIP-98 proof):
  - `POST /auth/token`
  - `GET /auth/tokens`
  - `DELETE /auth/tokens/{id}`
  - `POST /auth/tokens/{id}/rotate`

## Quick start

```bash
cp .env.example .env
make build
./bin/grasp-bridge
```

## GRASP profiles and CI

The profiles below are opt-in, boot-time settings. Build with `-tags full`
(and the LMDB build dependencies) and set `EMBEDDED_RELAY=true`. The sidecar
build cannot enforce or advertise these profiles. GRASP-01 is the base
embedded service. Advertisement is not proof of conformance: read the
[release evidence](docs/reviews/parity-release-evidence.md) before enabling a
profile. See [upgrading](docs/UPGRADING.md) for ingress and storage requirements.

| Feature | Enable and configure |
|---|---|
| GRASP-02 proactive sync | `GRASP02_ENABLED=true` and `GRASP_SERVICE_SIGNER_FILE`. The service follows accepted announcements' relay targets, with historical catch-up and live subscriptions, and reconciles missing Git data. Client-role negentropy falls back to REQ/EOSE; server-role NIP-77 is off. |
| GRASP-03 Sync+ | `GRASP03_ENABLED=true` plus GRASP-02. `GRASP03_BOOTSTRAP_RELAYS` defaults to effective `RELAY_URLS`; discovery follows eligible authors' inboxes. |
| GRASP-05 archive | `GRASP05_ENABLED=true` plus GRASP-02 and guarded full proxy. Choose archive sources with `GRASP_ARCHIVE_ALL`, `GRASP_ARCHIVE_WHITELIST`, `GRASP_ARCHIVE_SERVICES`; cap archive-all growth with `GRASP_ARCHIVE_MAX_REPOS` (128) and `GRASP_ARCHIVE_MAX_BYTES` (16 GiB). `GRASP_ARCHIVE_READ_ONLY` defaults to true. Legacy `GRASP05_ARCHIVE_MODE` is inert; it neither enables GRASP-05 nor archives on clone-tag removal. |
| GRASP-06 contributor submissions | `GRASP06_ENABLED=true` plus GRASP-02, never with GRASP-08. `/prs/` stages pushes and promotes matching signed PR events in either arrival order. Set `GRASP_PRS_ROOT` (defaults to `prs` beside `DB_PATH`; separate from Gitea, relay and database storage, no symlinks or writable ancestors) and optionally `GRASP_PRS_MAX_PUSH_BYTES` (128 MiB), `GRASP_PRS_MAX_REFS` (64) and `GRASP_PRS_MAX_DISK_BYTES` (10 GiB). |
| GRASP-08 private service | `GRASP08_ENABLED=true` plus GRASP-02, guarded full proxy, fresh private storage and explicit `GRASP_PRIVATE_MEMBERS`. `GRASP_PRIVATE_PUBLIC_ORIGIN` defaults to `GRASP_PUBLIC_URL` and must be a canonical HTTPS origin. NIP-42 gates relay sessions, NIP-98 gates Git, and the service signer is the NIP-11 owner and outbound authentication identity. |
| Repository lifecycle | `GRASP_LIFECYCLE_ENABLED=true` plus GRASP-02 and guarded full proxy. Enforces NIP-09 and NIP-62; `GRASP_DELETION_DISRESPECTOR=true` accepts requests without enforcement or advertisement. `GRASP_HOLDING_RETENTION` defaults to `2160h` (90 days); request retention windows are separate and fixed. |
| Blossom retention | Set both `GRASP_BLOSSOM_KEEPER_URL` (HTTPS origin) and `GRASP_BLOSSOM_KEEPER_SIGNER_FILE`. `GRASP_BLOSSOM_MEMBER_BYTES` (50 GiB) and `GRASP_BLOSSOM_NONMEMBER_BYTES` (10 GiB) cap retention. This is a keeper, not an upload service; unavailable in private mode. |

Public admission also supports `GRASP_REPO_BLACKLIST` and `GRASP_REPO_WHITELIST`.
Match and denial lists accept `npub`, `npub/identifier`, or identifier; the
blacklist wins. Archive service matches use hostnames. Lists in this section
are comma-separated. Signer files must be absolute, owner-only regular files
containing distinct `nsec` keys; do not reuse `BRIDGE_NSEC`.

**NIP-C1 CI:** set `GRASP_CI_ENABLED=true`, `CI_TRIGGER_REPOS`, and
`GRASP_CI_COORDINATOR_SIGNER_FILE`. `GRASP_CI_EXECUTION_POLICY` is `automatic`
(default) or `request-required`. `GRASP_CI_RELAYS` defaults to effective
`RELAY_URLS` in public mode; private CI requires explicit protected `wss://`
relays. `GRASP_CI_STATE_MODE=shared` requires `POSTGRES_DSN`; keep one relay and
repository-maintenance owner per storage domain. The ledger binds signing
identities at startup; do not replace those keys as an ordinary restart.

`GRASP_CI_NIX_ENABLED=true` requires public CI, discovery relays and
`GRASP_CI_PROVIDER_PUBKEYS`. `GRASP_CI_SECRET_PROVIDER_PUBKEYS` must be a subset
of those providers. Configure `GRASP_CI_SECRET_INBOX_RELAYS` and
`GRASP_CI_SECRET_STORAGE_KEY_FILE` together for secret intake; optional
operator secrets use `GRASP_CI_OPERATOR_SECRETS_FILE`. Private bunker sealing
uses explicitly approved `GRASP_PRIVATE_CI_BUNKER_RELAYS` (`wss://` GRASP-08
relays, with an established client connection; private mode does not pair a
fresh bunker). Bind the scope before provisioning secrets: sealing the live
frontier cannot erase old databases, WAL, snapshots, or backups. PR-bound
runs do not receive secrets.

Parity act uses `GRASP_CI_ACT_EXECUTOR_FILE` (an absolute, owner-only executor
manifest), `GRASP_CI_ACT_SELECTORS` (`act:<label>`) and a separate
`GRASP_CI_ACT_SIGNER_FILE`. It reads `.grasp/act/workflows/` or falls back to
`.ngit/act/workflows/`, alongside supported forge workflow roots. See the
[parity deployment guide](docs/deploy/grasp-parity.md) for executor isolation,
mode selection and limitations. Legacy Loom mode is separate; NIP-C1
remote act through Loom is not implemented.

## Environment

```bash
GITEA_URL=http://gitea:3000
# Prefer the file form in production. The file must be absolute, regular,
# owner-only, and may be atomically replaced before sending SIGHUP.
GITEA_ADMIN_TOKEN_FILE=/run/secrets/gitea-admin-token
# Development-only alternative; do not set both forms.
GITEA_ADMIN_TOKEN=<token>
CLONE_PREFIX=https://git.sharegap.net
RELAY_URLS=ws://gastown-relay:3334
HOOK_RELAY_URL=ws://grasp-bridge:3334
HOOK_BINARY_PATH=/opt/grasp/grasp-pre-receive
GRASP_HOOK_ADMIN_URL=http://grasp-bridge:8090
GRASP_HOOK_ADMIN_TOKEN_FILE=/run/secrets/grasp-admin-api-token
GITEA_REPOSITORIES_PATH=/gitea-data/git/repositories
EMBEDDED_RELAY=false
EMBEDDED_RELAY_PORT=3334
EMBEDDED_RELAY_DB=/data/relay-db
LISTEN=:8090
DB_PATH=./mappings.db
PUBKEY_ALLOWLIST=
PROVISION_RATE_LIMIT=10
ADMIN_API_TOKEN=<admin bearer token>
BRIDGE_PUBLIC_URL=https://bridge.example.com
CHALLENGE_TTL=5m
SIGNET_BUNKER_URL=<Signet/NIP-46 bunker URL>
# Development-only fallback; do not set in production without SIGNET_BUNKER_URL.
BRIDGE_NSEC=<operator nsec>
GITEA_WEBHOOK_SECRET=<webhook HMAC secret>
SIGNER_MASTER_KEY=<32-byte base64 or hex key, optional>
PROACTIVE_SYNC_INTERVAL=1h
GRASP05_ARCHIVE_MODE=false
GRASP_HOOK_TIMEOUT=15s
GRASP_HOOK_MAX_NOSTR_UPDATES=16
GRASP_HOOK_MAX_NOSTR_REFS=256
GRASP_HOOK_MAX_PACK_BYTES=268435456
GRASP_HOOK_MAX_OBJECTS=50000
GRASP_HOOK_MAX_OBJECT_BYTES=536870912
GRASP_HOOK_MAX_SINGLE_OBJECT_BYTES=67108864

# Nostr web login (NIP-07/46/55). Required for the token API.
AUTH_ENABLED=false

# Scoped Gitea service identity used for the unauthenticated public GRASP
# path. Anonymous access is only served when the repository is public.
GIT_BACKEND_USER=
GIT_BACKEND_PASSWORD=

# --- Nostr authentication for all Gitea surfaces (opt-in) ------------------
# Enable in this order: full proxy + nginx cutover first, tokens afterwards.
# See docs/fullproxy-cutover-runbook.md.

# Route ALL Gitea traffic through the bridge. Requires the full-proxy nginx
# config and an unpublished Gitea port.
GITEA_FULL_PROXY_ENABLED=false
# Authenticates the nginx session-handoff continuation. Must be >= 43 chars of
# high-entropy random data: openssl rand -base64 32
GRASP_EDGE_SHARED_SECRET=
# NIP-98-authenticated bridge tokens exchanged for hidden per-user Gitea PATs.
BRIDGE_TOKENS_ENABLED=false
# Login owning GITEA_ADMIN_TOKEN; Gitea's user-token endpoints need Basic auth.
GITEA_ADMIN_USER=
# AES-256-GCM key ring protecting hidden PATs at rest, newest first:
#   current:<base64 32 bytes>[,previous:<base64 32 bytes>]
# BACK THIS UP: losing every key makes stored PATs undecryptable.
GRASP_CREDENTIAL_KEYS=
BRIDGE_TOKEN_TTL_DEFAULT=720h
BRIDGE_TOKEN_TTL_MIN=1h
BRIDGE_TOKEN_TTL_MAX=2160h
AUTH_AUDIT_RETENTION=2160h
# Graceful shutdown. Must outlast in-flight pushes; your orchestrator's stop
# timeout must exceed this (was hardcoded to 5s before this release).
SHUTDOWN_GRACE=5m
```

Mutable bridge and Hive-CI policy is persisted at `GRASP_CONFIG_PATH` (default
`/data/config.json`). Legacy policy environment values seed that file only when
it does not exist; they never override an existing projection. Send `SIGHUP` to
validate and atomically hot-apply an externally edited file. Invalid policy
leaves the current snapshot active.

When `GITEA_ADMIN_TOKEN_FILE` is configured, `SIGHUP` also validates the file's
candidate credential against Gitea and verifies that it belongs to
the administrator named by the required `GITEA_ADMIN_USER` before switching
subsequent API and registry-token probe requests. An unreadable file, unsafe
mode, failed authentication, or identity mismatch leaves the active credential
unchanged. The environment-token form is startup-only and cannot be
hot-reloaded.

Authenticated administrators can inspect the complete effective document with
`GET /admin/policy`, or get/replace one group at
`GET|PUT /admin/policy/{access,ci,provision,relays,profile_sync,full_proxy,embedded_relay,hive_ci,config_fabric}`.
Every successful PUT atomically persists before publishing the live snapshot.

The bridge continuously subscribes to trusted-author kind-30078 desired-state
events at `d=service:grasp-bridge:<policy-name>`. It verifies signatures, exact
target/schema tags, and monotonic per-author versions, atomically persists the
accepted event metadata and policy group, then hot-applies the snapshot. It
publishes signed kind-30900 `cascadia.config.status.v1` applied/rejected events.
`GRASP_CONFIG_TRUSTED_AUTHORS` and `GRASP_CONFIG_SCOPE` seed trust roots and the
instance scope only when the policy file is first created; relay outages never
replace or prevent serving the last valid local projection.

`SIGNER_MASTER_KEY` enables the persistent NIP-46 signer subsystem. With it set, owner and contributor events are unsigned templates until the outbound queue obtains the user's bunker signature. Without it, the bridge intentionally remains in legacy bridge-signed transition mode for bridge-originated owner state; contributor events from unlinked actors are skipped and counted as `unlinked_actor_skipped`.

## Nostr authentication for Gitea HTTP surfaces

Off by default. When enabled, a Nostr identity authenticates to Gitea without
ever holding a Gitea credential.

**How it works.** The user signs a NIP-98 event to `POST /auth/token` and gets
back an opaque `grasp_v1_…` token. They then use it as an ordinary HTTP
credential:

```bash
git clone https://<npub>:<grasp_v1_token>@git.example.com/owner/private-repo.git
```

The bridge authenticates the token at the edge, checks its scopes against the
requested surface, and forwards the request to Gitea using a hidden per-user
Personal Access Token that it provisions and encrypts at rest. The bridge
token itself never reaches Gitea, and the user never sees the PAT.

**Requirements.** This only works when the bridge fronts all of Gitea
(`GITEA_FULL_PROXY_ENABLED=true`) and Gitea is unreachable from outside the
private network. Otherwise a client could bypass the bridge and present
credentials directly, defeating scope enforcement — so the bridge refuses to
start with `BRIDGE_TOKENS_ENABLED=true` unless full-proxy mode is on.

**Scopes.** Tokens carry an explicit closed set of scopes. Currently enabled:
`git:read`, `git:write`, `packages:read`, `packages:write`, `api:read`,
`api:write`, `lfs:read`, and `lfs:write`. The
`packages:*` scopes cover the `/api/packages/` registry family (npm, PyPI,
Cargo, Maven, Composer, NuGet, generic, …) regardless of how the client
presents the token — npm's `Bearer`, PyPI's Basic password, Cargo's raw
`Authorization` value, NuGet's `X-NuGet-ApiKey`, and token-in-username Basic
all work.

Docker/OCI works through the standard token flow: `docker login` with the
npub as username and a bridge token as password exchanges Basic credentials
at the `/v2` token endpoint for Gitea's short-lived registry JWT. The
bridge maps the docker-requested access to bridge scopes (`pull` →
`packages:read`; `push`/`delete` → `packages:write`; unknown actions fail
closed) and rewrites the challenge realm to the public origin. The JWT
itself passes through untouched — its short lifetime is the revocation
bound after a bridge token is revoked. **Caveat:** deployed Gitea versions
may hard-code a long registry-JWT lifetime (24 h observed in production) —
measure it with `scripts/z88-gitea-validate.sh` and treat it as the real
revocation bound before enabling tokens for container traffic.

**Managed tenant package namespaces.** Docker/OCI, npm, and generic packages
may use the tenant's Gitea organization as their owner coordinate. This policy
is disabled by default and uses `explicit` allocation by default: an operator
must allocate each family/name to a tenant pubkey or active SCIM group ID before
publication. A tenant may explicitly opt into `open-allocation`, where the
first authorized tenant member to begin a recognized publish receives a short-lived
pending reservation; it becomes a durable pubkey allocation only after the
upstream publish succeeds (failed or expired reservations are released). Allocations are private by default. Private reads
require `packages:read` and current tenant membership; public reads follow the
allocation/Gitea visibility. Revoked owners and inactive teams leave orphaned
allocations for operator review; names are never automatically freed or
deleted. Suspension or kill denies new publishes and private reads immediately.

Configure the policy with `GET|POST /admin/tenants/<host>/package-policy` and
create/list allocations with `GET|POST
/admin/tenants/<host>/package-allocations`. Docker repository scopes are
checked against these allocations before Gitea PAT/token exchange. This makes
revocation prompt at the bridge token exchange, but does **not** revoke an
already-issued registry JWT; on the deployed Gitea bound it can remain usable
for up to 24 hours. The Docker adapter must not be advertised as promptly
revocable.

The REST API (`/api/v1/`) accepts bridge tokens under `api:read`/`api:write`
by method. `/api/v1/admin` and every credential-management family — user
PATs (`/users/{u}/tokens`), SSH/GPG keys, deploy keys, OAuth applications,
email management — refuse bridge credentials outright: a hidden PAT minting
a durable Gitea credential would escape bridge scoping, expiry, and
revocation entirely. Non-canonical path spellings (dot segments, encoded
separators) also fail closed. Ordinary user credentials pass through these
endpoints untouched. A token used on a surface without an adapter fails
with `403` rather than being forwarded.

**Git LFS** works with the same `npub:token` Basic credential git uses. The
batch API's read-vs-write nature lives in its JSON body, so the bridge
resolves the required scope from the bounded request (`download` →
`lfs:read`, `upload` → `lfs:write`, anything else fails closed); object
transfers stream both directions with the credential exchanged on headers
only. Backend-origin transfer URLs in batch responses are rewritten to the
public origin. Direct NIP-98 is refused on the LFS surface — a
payload-bound signature cannot cover an object stream.

**Direct NIP-98.** On adapter-supported surfaces, a per-request
`Authorization: Nostr` proof is accepted instead of a bridge token for
GET/HEAD and bounded bodies (≤ 1 MiB with a known `Content-Length`;
chunked, unknown-length, and `Expect: 100-continue` requests are refused —
their bytes cannot be payload-bound). Proofs are verified against the
canonical public URL and exact body, are single-use (durable replay
ledger), and require an already-linked identity: a drive-by signature never
provisions an account. A valid signature carries every enabled scope — it
is stronger evidence than any bearer token.

Hidden PAT authority is **demand-driven**: a PAT carries only the Gitea
scopes the user's bridge scopes have actually required — `write:repository`
for git, `+write:package` for packages, and the full non-admin union
(`write:issue`, `write:misc`, `write:notification`, `write:organization`,
`write:package`, `write:repository`, `write:user`; never `write:admin`)
only once `api:*` or a direct REST signature is used. Upgrades are unions
(never downgrades) via create-before-retire rotation; the stale PAT is
deleted from Gitea by the retirement sweep.

**Lifecycle.** Tokens expire (default 30 days, bounded by
`BRIDGE_TOKEN_TTL_MIN`/`MAX`), can be revoked or rotated, and are stored only
as SHA-256 digests. Hidden PATs are retired 24 hours after a user's last token
stops being usable. NIP-98 proofs are single-use and bound to the exact
request URL and body.

**Client tooling.** `cmd/grasp` builds the `grasp` CLI:

```bash
grasp auth login --server https://git.example.com     # mint + store a token
grasp auth list  --server https://git.example.com     # server-side token list
grasp auth status                                     # local credentials (no secrets)
grasp setup npm --host git.example.com --owner myorg  # package client config
```

The signing identity (nsec, hex key, ncryptsec, or NIP-46 `bunker://` URL)
is read from `--signer-file` (0600 enforced), the `GRASP_SIGNER` environment
variable, or a no-echo terminal prompt — never from the command line. Tokens
are stored in the OS keychain when available (explicit `--no-keychain` opts
into the 0600 file instead; a *failing* keychain is an error, never a silent
downgrade). Replacing or rotating a login revokes the prior token on the
bridge; a token that cannot be stored is revoked rather than stranded.

Git integration uses the credential-helper protocol with strict origin
matching (an https credential is never disclosed over http):

```ini
[credential "https://git.example.com"]
    helper =                       # reset inherited helpers (e.g. plaintext store)
    helper = !grasp git-credential
```

See [`docs/fullproxy-cutover-runbook.md`](docs/fullproxy-cutover-runbook.md)
to enable this, and [`docs/UPGRADING.md`](docs/UPGRADING.md) for what changes.

## Nostr profile sync (kind:0 → Gitea)

With `PROFILE_SYNC_ENABLED=true`, the bridge keeps each linked user's Gitea
profile in sync with their Nostr kind:0 (NIP-01/NIP-24) metadata. It fetches
every linked pubkey's latest verified kind:0 on a periodic sweep (and
immediately when an identity resolves via login), deduplicates by the event's
`created_at`, and applies bounded changes:

- `display_name`/`name` → Gitea full name (≤100 runes, control-stripped)
- `about` → description (≤255 runes, newlines kept)
- `website` → website (absolute `http(s)` only; `javascript:` and
  userinfo URLs dropped)
- `picture` → custom avatar (SSRF-safe HTTPS fetch, ≤2 MiB, sniffed
  PNG/JPEG/GIF/WebP); an empty picture clears the avatar

Avatars can't be set through Gitea's admin API, so the bridge mints a
short-lived `write:user` PAT for the user, verifies it authenticates as the
pinned account, sets the avatar, and deletes the PAT immediately — with a
durable cleanup queue so a crash never strands a live credential. The feature
is independent of bridge tokens but requires `GITEA_ADMIN_USER`, and is
**single-node only** for now (no cross-node coordination yet).

## User-signed NIP-34 model

- Repository announcements (`kind:30617`) remain owner-signed and are cached/rebroadcast verbatim.
- Repository state (`kind:30618`) is owner-signed through the owner's NIP-46 grant and the outbound queue; if the signer subsystem is disabled, the bridge-signed fallback remains available for compatibility.
- Contributor-authored webhook events (`1617`, `1618`, `1619`, `1621`, `1630`-`1633`, `1985`, and NIP-22 `1111` comments) are signed by the acting user's linked grant. If the actor has not linked a signer, the event is skipped, not bridge-signed, and `unlinked_actor_skipped` is incremented.
- CI workflow-run events (`kind:5401`) remain operator-signed as executor attestations, using `SIGNET_BUNKER_URL` in production; `BRIDGE_NSEC` is development fallback only.

### Signer and queue admin endpoints

`POST /signer/authorize` creates a persistent signer grant from a NIP-46 bunker URI. It requires the admin bearer token and accepts:

```json
{"bunker_uri":"bunker://..."}
```

The response includes the authorized user pubkey, bridge client pubkey, relays, and grant timestamp. Grants are encrypted at rest with `SIGNER_MASTER_KEY`.

`GET /outbound-events?limit=50` returns the admin queue view for unsigned templates waiting on user signatures, retrying after offline signers, or dead-lettered after repeated failure. See [`docs/user-signed-operations.md`](docs/user-signed-operations.md) for the short operations runbook.

## Compatibility and limitations

- **Anonymous GRASP access now requires the repository to be publicly
  readable.** Private and Gitea-*internal* repositories return `401` on the
  public `/<npub>/<repo>.git` path instead of being served by the backend
  service identity. Authenticated access needs a bridge token.
- **Mapped repositories are verified before being served**: provisioning must
  have completed (hook installed) and the live Gitea repository ID must match
  the mapping, so a deleted-and-recreated repository is not served under the
  original coordinate.
- Bridge tokens are enforced only on surfaces the proxy has an adapter for.
  Phase 1 covers Git; package registries, the REST API, and LFS still pass
  ordinary Gitea credentials through unchanged and reject bridge tokens.
- Scale-out is not supported: session handoffs and NIP-46 bindings are
  in-process and SQLite is local. Run one bridge instance.
- Events emitted before this migration and signed by historical `BRIDGE_NSEC` are not re-signed.
- Unlinked actor events are retained in a bounded pending queue and backfilled when that Gitea user links a NIP-46 signer; rows trimmed by the queue's age/count bounds cannot be recovered.
- Nostr patches/PRs (kind 1617/1618) are reflected as Gitea pull requests, and kind 1619 PR updates move the existing reflected PR head when the root event is known.
- `maintainers` on `30617` is owner-driven; the bridge honors owner announcements and will not add maintainers itself.
- Kind `10317` owner-list cache/rebroadcast is tracked separately (`phase1-kyg`).

## Hook behavior

`grasp-pre-receive`:

- accepts `refs/nostr/<event-id>` only for commit tips within the configured per-push/ref/object/byte quotas
- rejects `refs/heads/pr/*` (must be sent over nostr refs)
- for `refs/heads/*` and `refs/tags/*`, requires exact SHA match with latest NIP-34 state event
- rejects push when no state event exists
- applies one 15-second end-to-end verification deadline and closes relay resources
- deletes stale temporary refs after 20 minutes and runs bounded, grace-period Git cleanup

## Self-contained test container

Run this to execute the bridge test suite in a single container (no live services required):

```bash
make selftest
```

### Go race gate

Run `./scripts/test-race.sh` on a Go race-supported platform with cgo enabled
and a C toolchain available. It runs `go test -race -count=1` over `./...`
in both the default and `full` build modes, even if the first mode fails.
It exits nonzero if either run reports a race or fails for any other reason.

The gate disables Go's `checkptr` instrumentation only for the exact
`fiatjaf.com/nostr` package, not its subpackages or any other package.
Race instrumentation stays enabled, including for `fiatjaf.com/nostr`.
The pinned version stores a string data pointer in a `uintptr` and converts
it back during event serialization (`event.go:196,245`), which Go 1.26
rejects under `checkptr`. The exemption does not fix that invalid conversion
or check other unsafe pointer operations in that package. Remove it when a
compatible pin with the upstream `unsafe.Add` fix is adopted (phase1-36y).

## Build modes

- Sidecar/default build:

```bash
make build-sidecar
```

- Full build with embedded relay:

```bash
make build-full
```

- **Release OCI image (Track B / clean-host)**: requires a BuildKit secret
  for the private `git.sharegap.net/cascadia/*` modules. Full recipe in
  [`docs/deploy/private-module-auth.md`](docs/deploy/private-module-auth.md).

  ```bash
  GRASP_IMAGE_TAG=nip34-live-$(git rev-parse --short HEAD)-full \
    make docker-build-full
  ```

  Repository CI uses the same protected file input for `make selftest`; see
  the linked document for the runner recipe. No credential value is accepted
  through a build argument or environment variable.

- Compose examples:
  - Sidecar mode: `docker-compose.phase1.yml`
  - Embedded relay mode (Mode A): `docker-compose.mode-a.yml`
  - Security/hook/session overlay: `deploy/docker-compose.hardening.yml`
  - Full-proxy cutover overlay: `deploy/docker-compose.fullproxy.yml` (adds the
    credential key ring and edge secret; apply only during the cutover)

The hardened overlay installs `grasp-pre-receive` into an executable volume mounted read-only in the Gitea container and mounts the same admin-token secret used by the bridge. Hook relay/admin URLs use container-network addresses, not `localhost` or the public edge.

## Nostr web login

The canonical deployment supports real Gitea sessions after NIP-07 or NIP-46 verification. The bridge returns a 30-second, audience-bound, single-use handoff tied to an HttpOnly SameSite cookie; nginx consumes it internally and forwards the trusted `X-Grasp-Auth-User` for exactly one request. In full-proxy mode that continuation goes through the bridge and is authenticated with `GRASP_EDGE_SHARED_SECRET`, so only the edge can assert an identity. Gitea then writes its ordinary session cookie. Keep bridge auth and Gitea on the same HTTPS origin, keep Gitea private, and clear the reverse-auth header on every other proxy route as shown in the canonical nginx example. Redirect targets are normalized same-origin absolute paths only. The Android button fetches the NIP-55 challenge and launches the returned `nostrsigner:` URI.

## Phase 3 notes

- Ensure Gitea `ROOT_URL` equals the canonical single-host origin.
- Ensure proxy forwards `Host` and `X-Forwarded-Proto` headers.
- Follow `docs/phase3-e2e-checklist.md` to validate ngit init + push accept/reject behavior.
- Use the automation helper:

```bash
GITEA_PUBLIC_URL=https://git.sharegap.net \
BRIDGE_ADMIN_URL=http://localhost:8090 \
NPUB=npub1... \
REPO_ID=myrepo \
make phase3-e2e
```

- Save results to `docs/phase3-e2e-report.md`.
