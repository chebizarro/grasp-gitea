# grasp-bridge

`grasp-bridge` runs beside a Gitea server and connects it to Nostr. It:

- subscribes to Nostr relays for NIP-34 repository announcements (kind
  `30617`) and creates the matching Gitea organization and repository when a
  clone URL starts with `CLONE_PREFIX`;
- installs a `grasp-pre-receive` hook in each repository it provisions; the
  hook accepts a branch or tag push only when it matches the latest signed
  repository state (kind `30618`);
- serves Git smart HTTP for canonical `/<npub>/<repo>.git` paths;
- in the `full` build, runs an embedded Nostr relay (the GRASP service) with
  optional GRASP profiles and NIP-C1 CI;
- optionally fronts all of Gitea, so Nostr identities can sign in to Gitea and
  use bridge tokens instead of Gitea credentials.

Upgrading an existing deployment? Read [`docs/UPGRADING.md`](docs/UPGRADING.md)
first.

## Status: what is and is not verified

See the [parity release evidence](docs/reviews/parity-release-evidence.md)
for qualification and the [parity deployment guide](docs/deploy/grasp-parity.md)
for operating limits.

- `grasp-audit` passes 72 of 74 checks with GRASP-02, GRASP-06 and lifecycle
  on. `close_subscription` fails and is waived in
  [`scripts/grasp-audit-waivers.txt`](scripts/grasp-audit-waivers.txt) (the embedded
  relay does not deliver live events to exact-ID subscriptions, `phase1-ub4`);
  one GRASP-06 check is not applicable. The 2026-12-10 local run exited 0 in
  the wrapper, but the underlying audit exited 1. The waiver is not a
  conformance pass.
- The complete stock `ngit` flow (init, clone, push, pull request, CI status)
  passed locally with `scripts/ngit-e2e-local.sh`. The evidence also records
  partial hosted Git and PR checks, not a complete deployed-stack pass.
- Nix CI equivalence with `ngit-ci` is not verified. Only wire compatibility
  with the pinned Rust parser was checked; no hardware provider and no
  side-by-side run against a real `ngit-ci` coordinator.
- Remote act through Loom in parity mode is not implemented. With parity act
  configured, `LOOM_DISPATCH_MODE=remote` and `both` are refused.
- Enforcement by a deployed nginx and Gitea for archive (GRASP-05), private
  (GRASP-08) and lifecycle modes is not verified. Closing direct Gitea HTTP and
  SSH access is an operator obligation; the bridge cannot check SSH exposure.
- Also not verified: GRASP-02 on staging, a shared Postgres CI ledger across
  several bridges, a real Blossom server, a real NIP-46 remote signer for
  secret sealing, and hardware isolation for contributor act runs.
- `scripts/test-race.sh` reported a data race on 2026-12-05 (see
  [Tests](#tests)).

## Prerequisites

- Go 1.25 or newer. `go.mod` declares `go 1.25.0`; the Docker image builds with
  `golang:1.25-alpine`.
- Git, Make, cgo, and a C compiler for a local build; OpenSSL and curl for
  the setup and checks below. Docker with BuildKit and Docker Compose for
  the container examples. SQLite uses `github.com/mattn/go-sqlite3`, and the
  `full` build also compiles LMDB (`github.com/PowerDNS/lmdb-go`).
- Read access to the private module `git.sharegap.net/cascadia/cascadia-nips`.
  Set `GOPRIVATE=git.sharegap.net/*` and configure a Git credential for
  `https://git.sharegap.net`. `git.sharegap.net/cascadia/cascadia-go` could be
  read without credentials on 2026-12-05. Docker builds take the credential
  as a BuildKit secret; see
  [`docs/deploy/private-module-auth.md`](docs/deploy/private-module-auth.md).
- A Gitea server and an administrator access token. Tested Gitea versions:
  28.4.0 (the hardening overlay's default; full local matrix 2026-12-12),
  1.26.2 (full local matrix 2026-12-12) and 1.24.6 (stock `ngit` and audit
  runs only since the proxy changes). Set `GITEA_IMAGE` to choose another. The local Gitea
  fixtures mint the token with `--scopes all`; narrower
  scopes have not been tested.
- A Nostr relay for the default build (`RELAY_URLS`), or the `full` build with
  `EMBEDDED_RELAY=true`.

Provisioning and push checks also need:

- read/write access from the bridge to Gitea's repositories directory
  (`GITEA_REPOSITORIES_PATH`, default `/gitea-data/git/repositories`), because
  the bridge writes `<owner>/<repo>.git/hooks/pre-receive` there. On a shared
  volume, run the bridge as Gitea's Git UID/GID and check existing ownership
  before startup ([upgrade instructions](docs/UPGRADING.md#repository-volume-ownership-and-patch-proposals));
- the `grasp-pre-receive` binary at `HOOK_BINARY_PATH` inside the environment
  where Gitea runs hooks, and `HOOK_RELAY_URL` reachable from there;
- Gitea `ROOT_URL` equal to `CLONE_PREFIX`. Gitea settings the deployment uses
  are in [`deploy/gitea/app.ini.phase3.snippet`](deploy/gitea/app.ini.phase3.snippet).

## Install and run (default configuration)

This is the default build with every optional capability and every parity
switch off. Run from the repository root.

```sh
# 1. Build. Produces bin/grasp-bridge and bin/grasp-pre-receive.
export GOPRIVATE='git.sharegap.net/*'
make build

# 2. Create a private data directory.
mkdir -p var && chmod 700 var

# 3. Configure. The bridge reads only its process environment.
export GITEA_URL=http://127.0.0.1:3000
export GITEA_ADMIN_TOKEN='<Gitea administrator access token>'
export CLONE_PREFIX=https://git.example.com
export RELAY_URLS=wss://relay.example.com
export GRASP_CONFIG_PATH="$PWD/var/config.json"
export DB_PATH="$PWD/var/mappings.db"
export ADMIN_API_TOKEN="$(openssl rand -hex 32)"
export LISTEN=127.0.0.1:8090

# 4. Run in the foreground. Logs are JSON on stdout.
./bin/grasp-bridge
```

To use an env file instead of `export` lines: `cp .env.example .env`, edit it,
then run `set -a; . ./.env; set +a` before `./bin/grasp-bridge`. The bridge
does not load `.env` by itself. `.env.example` sets
`GRASP_CONFIG_PATH=/data/config.json`, so `/data` must exist and be writable,
or change the path.

Startup is refused, with the reason logged as `invalid configuration`, when:

- neither `GITEA_ADMIN_TOKEN` nor `GITEA_ADMIN_TOKEN_FILE` is set, or both are
  (`GITEA_ADMIN_TOKEN_FILE` also needs `GITEA_ADMIN_USER`);
- `CLONE_PREFIX` is empty;
- `RELAY_URLS` is empty and `EMBEDDED_RELAY` is not `true` (first start only;
  see below);
- the effective environment is `prod` or `production` and `ADMIN_API_TOKEN`
  is empty (first nonempty of `GRASP_ENV`, `APP_ENV`, `ENVIRONMENT`);
- `EMBEDDED_RELAY=true` or any GRASP parity setting is used with the default
  build.

### Verify that it is running

In a second shell:

```sh
curl -fsS http://127.0.0.1:8090/health   # {"status":"ok"}
curl -fsS http://127.0.0.1:8090/ready    # expects HTTP 200; inspect checks in the response
curl -fsS -H "Authorization: Bearer $ADMIN_API_TOKEN" http://127.0.0.1:8090/mappings
# {"mappings":[]} on a new install
```

`/health` checks liveness only. `/ready` checks the store and registered
probes, including `repository_ownership`; full-proxy mode adds a Gitea
probe. Default sidecar readiness is not proof of relay connectivity or
successful provisioning. Check the log for
`failed to connect relay` and Gitea errors. Admin routes (`/mappings`,
`/metrics`, `/outbound-events`, `/provision`, `/signer/authorize`,
`/admin/*`) return `503` when `ADMIN_API_TOKEN` is empty.

### Adopting an existing repository

Provisioning creates repositories and never reuses one it has no stored
mapping for, so an announcement for a repository that already exists in Gitea
fails. To put an existing repository under the bridge, link it once:

```bash
curl -fsS -X POST "$BRIDGE_URL/admin/repositories/adopt" \
  -H "Authorization: Bearer $ADMIN_API_TOKEN" -H 'Content-Type: application/json' \
  -d '{"npub":"npub1...","repo_id":"my-repo","owner":"my-org","repo":"my-repo"}'
```

`npub` and `repo_id` are the Nostr repository coordinate; `owner` and `repo`
name the Gitea repository. The call stores the mapping against the
repository's immutable Gitea id, installs the pre-receive hook and returns the
mapping. It creates no repository, changes no visibility, and can be repeated. It
refuses a repository that is private (unless the bridge runs in GRASP-08
private mode), archived, a mirror, or already linked, and a coordinate already
linked to another repository.

**Adopt before the announcement names this bridge.** An announcement that lists
the bridge as a git server while its coordinate has no mapping makes the bridge
provision a new repository under the owner's own organization, and the
coordinate is then linked to that one. If that has happened, add
`"move_link":true` to the call: the link moves to the named repository and the
provisioned one is left as it is, unlinked; nothing is deleted. A link that an
earlier adopt call made is never moved.

**Before adopting, make the repository's signed state match Gitea.** Once the
mapping exists, the bridge applies the latest signed repository state to the
Gitea repository: every branch and tag the state declares is moved to the
state's commit, and branches and tags the state omits are deleted. Commits that
were pushed to Gitea directly and never signed are left unreferenced. Compare
`git ls-remote` of the Gitea repository with the signed state first, and
publish a signed state that matches before calling adopt. The call does not
check this yet.

A repository under the merge bot is the exception. There a signed state adds
the refs it declares and moves branches forward, and nothing more: a branch or
tag the state omits stays, a branch is never moved backwards, and an existing
tag is never pointed elsewhere. A client that republishes an old view of the
repository therefore cannot remove what was made since. To delete or rewind a
ref in such a repository, push that change; the pre-receive hook checks it
against the signed state as usual. Each ref left alone is logged.

After adoption the repository behaves like any other the bridge manages:
ordinary pushes need matching signed repository state, pushes Gitea accepts are
published as state through the owner's signer grant, and CI follows the
`ci.trigger_repos` policy. Add the repository to that policy separately.

Use the same `ADMIN_API_TOKEN` in the second shell as in the bridge process.
A clean `/mappings` response is not a provisioning test.

### The persisted policy file

On first start the bridge writes `GRASP_CONFIG_PATH` (default
`/data/config.json`) from the environment. After that, the file wins over the
environment for `PUBKEY_ALLOWLIST`, `PROVISION_RATE_LIMIT`, `RELAY_URLS`,
`HOOK_RELAY_URL`, `GRASP_RELAY_URL`, `CI_TRIGGER_REPOS`, `EMBEDDED_RELAY`,
`GITEA_FULL_PROXY_ENABLED`, `PROFILE_SYNC_ENABLED`, `PROFILE_SYNC_INTERVAL`,
`PROFILE_SYNC_WORKERS`, the legacy Hive-CI seed values, and
`GRASP_CONFIG_TRUSTED_AUTHORS`/`GRASP_CONFIG_SCOPE`. Changing those variables
and restarting has no effect. Change them with `GET|PUT /admin/policy/...`,
or edit the file and send `SIGHUP`. See [Runtime policy](#runtime-policy).

## Optional capabilities

Each capability is off by default. Enable one at a time and confirm the bridge
still starts.

| Capability | Required settings | Details |
|---|---|---|
| Embedded relay (GRASP-01 service) | `make build-full`, `EMBEDDED_RELAY=true`, writable `EMBEDDED_RELAY_DB` (default `/data/relay-db`), `EMBEDDED_RELAY_PORT` (default `3334`). Check with `curl -H 'Accept: application/nostr+json' http://127.0.0.1:3334/`. | [GRASP parity guide](docs/deploy/grasp-parity.md) |
| GRASP profiles 02, 03, 05, 06, 08, lifecycle, Blossom keeper | See [GRASP profiles](#grasp-profiles) | [parity](docs/deploy/grasp-parity.md), [archive](docs/deploy/grasp05-archive.md), [GRASP-06](docs/deploy/grasp06.md), [private](docs/deploy/grasp-private.md) |
| NIP-C1 CI and parity act | See [NIP-C1 CI](#nip-c1-ci) | [parity guide](docs/deploy/grasp-parity.md#parity-act-executor-manifest) |
| Full proxy (bridge fronts all of Gitea) | `GITEA_FULL_PROXY_ENABLED=true`, `BRIDGE_PUBLIC_URL`, the full-proxy nginx vhost, Gitea unreachable from clients. `GRASP_EDGE_SHARED_SECRET` (at least 43 characters) when `AUTH_ENABLED=true` or in production. | [cutover runbook](docs/fullproxy-cutover-runbook.md) |
| Nostr web login (NIP-07/46/55) | `AUTH_ENABLED=true`, `BRIDGE_PUBLIC_URL`; in production also `SIGNER_MASTER_KEY` | [Nostr web login](#nostr-web-login) |
| Bridge tokens | `BRIDGE_TOKENS_ENABLED=true` with `AUTH_ENABLED=true`, `GITEA_FULL_PROXY_ENABLED=true`, `GITEA_ADMIN_USER`, `GRASP_CREDENTIAL_KEYS`, `BRIDGE_PUBLIC_URL` | [cutover runbook](docs/fullproxy-cutover-runbook.md), [below](#nostr-authentication-for-gitea-http-surfaces) |
| User-signed NIP-34 publishing | `SIGNER_MASTER_KEY` (32 bytes, base64 or hex) | [operations](docs/user-signed-operations.md) |
| Gitea webhook to NIP-34 | `GITEA_WEBHOOK_SECRET` and Gitea system webhook to `/webhook/gitea`. For publishing, configure `SIGNER_MASTER_KEY` for user signing and `SIGNET_BUNKER_URL` for operator signing (`BRIDGE_NSEC` is a development-only operator fallback). | [webhook guide](docs/nip34-webhook-implementation.md) |
| The bridge's own profile (kind 0) | Any of `BRIDGE_PROFILE_NAME`, `BRIDGE_PROFILE_ABOUT`, `BRIDGE_PROFILE_PICTURE`, `BRIDGE_PROFILE_BANNER`, and a server signer allowed to sign kind 0. Published once at each start to the publishing relays; the log says `bridge profile published` with the event id. | |
| Profile sync (kind 0 to Gitea) | `PROFILE_SYNC_ENABLED=true`, `GITEA_ADMIN_USER`; one bridge only | [Profile sync](#nostr-profile-sync-kind0--gitea) |
| Shared Postgres auth store | `POSTGRES_DSN`; migrate SQLite auth state first or set `POSTGRES_ALLOW_EMPTY_TAKEOVER=true` | [active-active design](docs/designs/phase6-active-active.md) |
| Legacy Hive-CI and Loom | `HIVE_CI_ENABLED`, `LOOM_ENABLED`, `LOOM_DISPATCH_MODE`, `CI_TRIGGER_REPOS`; the image has no `act`. Remote Loom jobs run the worker's `loom-ci` profile by default, so workers must advertise `loom-ci`, `git` and `act`; `LOOM_GIT_CREDENTIALS_FILE` adds private clones | [`.env.example`](.env.example), [private clone credentials](#private-clone-credentials-for-remote-loom-jobs) |
| OpenTelemetry export | `GRASP_OTEL_ENABLED=true` plus standard `OTEL_*` exporter settings | [`.env.example`](.env.example) |

`.env.example` lists every setting read by `internal/config` with its default.
Some legacy settings fall back to their default when a value does not parse
or is out of range (for example `LOOM_JOB_TTL` accepts 1h to 720h). Parity settings
(`GRASP0*`, `GRASP_*` in [GRASP profiles](#grasp-profiles)) are strict and
stop startup instead.

## GRASP profiles

All of these are boot-time settings. Rules enforced at startup:

- Every parity setting needs the `full` build (`make build-full`) and
  `EMBEDDED_RELAY=true`. Otherwise startup fails with `GRASP parity requires
  build tag 'full'` or `GRASP parity requires an enabled embedded relay`.
- `GRASP03_ENABLED`, `GRASP05_ENABLED`, `GRASP06_ENABLED`, `GRASP08_ENABLED` and
  `GRASP_LIFECYCLE_ENABLED` each require `GRASP02_ENABLED=true`.
- `GRASP06_ENABLED` and `GRASP08_ENABLED` cannot both be true.
- `GRASP05_ENABLED`, `GRASP08_ENABLED` and `GRASP_LIFECYCLE_ENABLED` require
  `GITEA_FULL_PROXY_ENABLED=true` and, in practice, the full-proxy nginx
  deployment ([runbook](docs/fullproxy-cutover-runbook.md)). The bridge checks
  the setting, not the deployment.
- Any of GRASP-02, 03, 05, 06 or 08 requires `GRASP_SERVICE_SIGNER_FILE`.
- Signer files (`GRASP_SERVICE_SIGNER_FILE`, `GRASP_CI_COORDINATOR_SIGNER_FILE`,
  `GRASP_CI_ACT_SIGNER_FILE`, `GRASP_BLOSSOM_KEEPER_SIGNER_FILE`) must be
  absolute paths to regular files with no group or other permissions
  (`chmod 600`), each containing one `nsec`. Each must be a different file
  holding a different key, and none may use the `BRIDGE_NSEC` key.
  `GRASP_CI_SECRET_STORAGE_KEY_FILE` and `GRASP_CI_OPERATOR_SECRETS_FILE` must
  also be separate owner-only files.
- Booleans must parse (`true`/`false`); `yes` is refused.

| Feature | Enable and configure |
|---|---|
| GRASP-02 proactive sync | `GRASP02_ENABLED=true` and `GRASP_SERVICE_SIGNER_FILE`. The service follows accepted announcements' relay targets, with historical catch-up and live subscriptions, and reconciles missing Git data. The embedded relay also answers NIP-77 negentropy and lists 77 in NIP-11. Per-client NIP-77 limits key on the client address, which honours `NIP46_TRUSTED_PROXY_CIDRS`; list your reverse proxy there. |
| GRASP-03 Sync+ | `GRASP03_ENABLED=true` plus GRASP-02. `GRASP03_BOOTSTRAP_RELAYS` defaults to the effective `RELAY_URLS`; discovery follows eligible authors' inboxes. |
| GRASP-05 archive | `GRASP05_ENABLED=true` plus GRASP-02 and full proxy. Choose archive sources with `GRASP_ARCHIVE_ALL`, `GRASP_ARCHIVE_WHITELIST`, `GRASP_ARCHIVE_SERVICES`; cap archive-all growth with `GRASP_ARCHIVE_MAX_REPOS` (128) and `GRASP_ARCHIVE_MAX_BYTES` (16 GiB). `GRASP_ARCHIVE_READ_ONLY` defaults to true. |
| GRASP-06 contributor submissions | `GRASP06_ENABLED=true` plus GRASP-02 and `GRASP_PUBLIC_URL`; never with GRASP-08. `/prs/` stages pushes and promotes matching signed PR events in either arrival order. `GRASP_PRS_ROOT` defaults to `prs` beside `DB_PATH` and must be separate from Gitea, relay and database storage, with no symlinked or group/world-writable ancestors. Optional `GRASP_PRS_MAX_PUSH_BYTES` (128 MiB), `GRASP_PRS_MAX_REFS` (64), `GRASP_PRS_MAX_DISK_BYTES` (10 GiB). |
| GRASP-08 private service | `GRASP08_ENABLED=true` plus GRASP-02, full proxy and explicit `GRASP_PRIVATE_MEMBERS`. Needs fresh storage: the SQLite database, `EMBEDDED_RELAY_DB` and any Postgres database carry a trust-profile marker, and private startup refuses public-marked or non-empty unmarked storage. Also needs loopback `LISTEN` and `GITEA_URL` with explicit ports, `GRASP_EDGE_SHARED_SECRET`, `ADMIN_API_TOKEN`, and a dedicated `GIT_BACKEND_USER`/`GIT_BACKEND_PASSWORD`. `GRASP_PRIVATE_PUBLIC_ORIGIN` defaults to `GRASP_PUBLIC_URL` and must be a canonical HTTPS origin. See [the private guide](docs/deploy/grasp-private.md). |
| Repository lifecycle | `GRASP_LIFECYCLE_ENABLED=true` plus GRASP-02 and full proxy. Enforces NIP-09 and NIP-62; `GRASP_DELETION_DISRESPECTOR=true` accepts requests without enforcement or advertisement. `GRASP_HOLDING_RETENTION` defaults to `2160h` (90 days); request retention windows are fixed. |
| Blossom retention | Set both `GRASP_BLOSSOM_KEEPER_URL` (HTTPS origin) and `GRASP_BLOSSOM_KEEPER_SIGNER_FILE`; setting only one is refused. `GRASP_BLOSSOM_MEMBER_BYTES` (50 GiB) and `GRASP_BLOSSOM_NONMEMBER_BYTES` (10 GiB) cap retention. It is a keeper, not an upload service. Refused with GRASP-08. |

Public admission also supports `GRASP_REPO_BLACKLIST` and `GRASP_REPO_WHITELIST`.
Match and denial lists accept `npub`, `npub/identifier`, or identifier; the
blacklist wins. Archive service matches use hostnames. Lists are
comma-separated.

### NIP-C1 CI

Set `GRASP_CI_ENABLED=true`, `CI_TRIGGER_REPOS`, and
`GRASP_CI_COORDINATOR_SIGNER_FILE`. `GRASP_CI_EXECUTION_POLICY` is `automatic`
(default) or `request-required`. `GRASP_CI_RELAYS` defaults to the effective
`RELAY_URLS` in public mode; private CI requires explicit `wss://` relays. The
ledger binds the signing identities at startup; replacing those keys is a
manual operator step, not an ordinary restart (see the
[parity guide](docs/deploy/grasp-parity.md#grasp-ci-ledger-identity)).

`GRASP_CI_STATE_MODE=single` (default) supports one executing bridge.
`GRASP_CI_STATE_MODE=shared` requires `POSTGRES_DSN`; configure it on every
bridge against the same database. Before switching, stop legacy CI admission
and drain in-flight work, and do not replay pre-cutover triggers into a fresh
shared ledger. Shared claims prevent duplicate starts; they do not share the
legacy Loom job, wallet, or Gitea delivery stores, which stay with their
original bridge. Keep one relay and repository-maintenance owner per storage
domain.

`GRASP_CI_NIX_ENABLED=true` requires public CI (`GRASP_CI_ENABLED`, not
GRASP-08), discovery relays and `GRASP_CI_PROVIDER_PUBKEYS`.
`GRASP_CI_SECRET_PROVIDER_PUBKEYS` must be a subset of those providers.
Configure `GRASP_CI_SECRET_INBOX_RELAYS` and `GRASP_CI_SECRET_STORAGE_KEY_FILE`
together for secret intake; optional operator secrets use
`GRASP_CI_OPERATOR_SECRETS_FILE`. Private bunker sealing uses
`GRASP_PRIVATE_CI_BUNKER_RELAYS` (`wss://` GRASP-08 relays, with an established
client connection; private mode does not pair a fresh bunker). Bind the
repository's `WORKFLOW_SECRETS_DECRYPTION_BUNKER` before provisioning secrets:
sealing the live frontier cannot erase old databases, WAL, snapshots, or
backups. PR-bound runs do not receive secrets.

Parity act uses `GRASP_CI_ACT_EXECUTOR_FILE` (an absolute, owner-only executor
manifest, read only when `GRASP_CI_ENABLED=true`), `GRASP_CI_ACT_SELECTORS`
(`act:<label>`) and a separate `GRASP_CI_ACT_SIGNER_FILE`. Selectors without
the act signer are refused. It reads `.grasp/act/workflows/` or falls back to
`.ngit/act/workflows/`, alongside supported forge workflow roots. The bridge
image does not contain `act`, Docker, or a sandbox runtime. See the
[parity guide](docs/deploy/grasp-parity.md#parity-act-executor-manifest) for
the manifest format, executor isolation and limitations. Legacy Loom mode is
separate; NIP-C1 remote act through Loom is not implemented.

## Tests

| Command | What it needs | Recorded result (2026-12-05 unless noted) |
|---|---|---|
| `go test ./...` | Go, cgo | exit 0 |
| `go test -tags full ./...` | Go, cgo | exit 0 |
| `scripts/test-race.sh` | a race-capable platform, cgo, a C toolchain | exit 1: default build passed; `full` build reported a data race in `TestCILiveOnlyAndEarlyJobAttribution` (`cmd/grasp-bridge`) |
| `scripts/grasp-audit-local.sh NGIT_GRASP_CHECKOUT [PROFILES] [PORT_BASE]` | Docker (starts disposable `gitea/gitea:28.4.0` by default), Go, `cargo`, `python3`, `openssl`, an `ngit-grasp` checkout containing `grasp-audit`. Profiles default to `02,06`; pass `off` or a comma-separated list of `02`, `03`, `05`, `06`, `lifecycle`. | 2026-12-05: exit 1; 2026-12-10: wrapper exit 0 under the waiver (audit still exit 1) |
| `scripts/ngit-e2e-local.sh [NGIT_BIN_DIR] [PORT_BASE]` | macOS (`sandbox-exec`), Docker, `python3`, `openssl`, stock `ngit` and `git-remote-nostr` in `NGIT_BIN_DIR` (default `~/.local/bin`; port base default `24280`) | not run for this document; the release evidence records exit 0 |
| `make selftest` | Docker with BuildKit and `GRASP_GIT_CREDENTIALS` pointing to a credential file outside the checkout | not run for this document |

`scripts/test-race.sh` runs `go test -race -count=1 ./...` in the default and
`full` build modes, even if the first fails, and exits non-zero if either
fails. It disables Go's `checkptr` instrumentation only for the exact
`fiatjaf.com/nostr` package; race instrumentation stays on. The pinned version
stores a string data pointer in a `uintptr` and converts it back during event
serialization (`event.go:196,245`), which Go 1.26 rejects under `checkptr`.
Remove the exemption when a compatible pin with the upstream `unsafe.Add` fix
is adopted (`phase1-36y`).

## Configuration reference

The complete list of bridge settings and their defaults is
[`.env.example`](.env.example).

### Hook-side settings

`grasp-pre-receive` runs inside Gitea and reads these from Gitea's
environment, not the bridge's:

| Variable | Default | Meaning |
|---|---|---|
| `GRASP_HOOK_ADMIN_URL` | `http://grasp-bridge:8090` | Bridge URL for authenticated access checks |
| `GRASP_HOOK_ADMIN_TOKEN_FILE` | `/run/secrets/grasp-admin-api-token` | File whose content equals the bridge's `ADMIN_API_TOKEN` |
| `GRASP_GIT_HOOK_SOCKET` | unset | Unix socket of the bridge's internal hook listener; set the same value on the bridge |
| `GRASP_HOOK_STATE_URL` | `http://127.0.0.1:8091` | TCP hook listener when no socket is set |
| `GRASP_HOOK_TIMEOUT` | `15s` | End-to-end verification deadline |
| `GRASP_HOOK_MAX_NOSTR_UPDATES` | `16` | `refs/nostr/*` updates per push |
| `GRASP_HOOK_MAX_NOSTR_REFS` | `256` | Active `refs/nostr/*` refs |
| `GRASP_HOOK_MAX_PACK_BYTES` | `268435456` | Quarantine size |
| `GRASP_HOOK_MAX_OBJECTS` | `50000` | Objects per push |
| `GRASP_HOOK_MAX_OBJECT_BYTES` | `536870912` | Decompressed bytes per push |
| `GRASP_HOOK_MAX_SINGLE_OBJECT_BYTES` | `67108864` | Largest single object |

The bridge writes `GRASP_HOOK_RELAY_URL`, `GRASP_REPO_NPUB`, `GRASP_REPO_ID`
and, when needed, `GRASP_HOOK_ARCHIVE_ACCESS`, `GRASP_HOOK_HELD_PR_LOOKUP` and
`GRASP_HOOK_PRIVATE_MODE` into each generated hook script. Do not set them by
hand. `GRASP_HOOK_RELAY_URL` comes from the bridge's `HOOK_RELAY_URL`.

On the bridge, the internal hook listener starts only with GRASP-02. It
listens on `GRASP_GIT_HOOK_SOCKET` if set, otherwise on `GRASP_GIT_HOOK_LISTEN`
(default `127.0.0.1:8091`, loopback addresses only).

### Runtime policy

Mutable bridge and Hive-CI policy is persisted at `GRASP_CONFIG_PATH` (default
`/data/config.json`). Legacy policy environment values seed that file only when
it does not exist; they never override an existing file. Send `SIGHUP` to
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
Send exactly one JSON value in the PUT body. Extra JSON or trailing garbage
returns `400`; trailing whitespace is allowed. Every successful PUT
atomically persists before publishing the live snapshot.

The bridge continuously subscribes to trusted-author kind-30078 desired-state
events at `d=service:grasp-bridge:<policy-name>`. It verifies signatures, exact
target/schema tags, and monotonic per-author versions, atomically persists the
accepted event metadata and policy group, then hot-applies the snapshot. It
publishes signed kind-30900 `cascadia.config.status.v1` applied/rejected events.
`GRASP_CONFIG_TRUSTED_AUTHORS` and `GRASP_CONFIG_SCOPE` seed trust roots and the
instance scope only when the policy file is first created; relay outages never
replace or prevent serving the last valid local projection.

`SIGNER_MASTER_KEY` enables the persistent NIP-46 signer subsystem. With it set, owner and contributor events are unsigned templates until the outbound queue obtains the user's bunker signature. Without it, the bridge intentionally remains in legacy bridge-signed transition mode for bridge-originated owner state; contributor events from unlinked actors are skipped and counted as `unlinked_actor_skipped`.

## HTTP endpoints

- `GET /health`: liveness only, unauthenticated
- `GET /ready`: store and registered readiness probes, unauthenticated on the
  ordinary listener; GRASP-08 restricts operator routes to operator ingress.
- `GET /domains/{host}/repositories` and `GET /verified-badges/{pubkey}`:
  domain catalog and badge lookup, without an admin bearer token on the
  ordinary listener.
- Admin bearer token (`ADMIN_API_TOKEN`) required; `503` when it is not configured:
  - `GET /metrics`
  - `GET /mappings`
  - `GET /outbound-events` (pending/retry/dead-letter user-signed queue items)
  - `POST /signer/authorize` (NIP-46 bunker grant creation)
  - `POST /provision`
  - `POST /admin/repositories/adopt` (link an existing Gitea repository; see
    [Adopting an existing repository](#adopting-an-existing-repository))
  - `GET /admin/policy`; `GET` or `PUT /admin/policy/{group}`
  - `GET /admin/tenants/{host}`; `POST` for tenant actions; `GET` or `POST`
    for `package-policy` and `package-allocations`
  - `POST /repository-state/propose`; `GET /repository-state/proposed` in the
    legacy lookup mode; `GET /repository-state/push-access` when archive or
    internal hook authority is configured. These are hook/bridge interfaces.
  - `POST /admin/proposals/retry` (original signed kind 1617 event; see
    [operator retry](docs/deploy/proposal-retry.md))
- `POST /webhook/gitea`: Gitea system webhook; registered with
  `GITEA_WEBHOOK_SECRET` and an enabled publisher, durable signer service, or
  private Git hydration. Requires `X-Gitea-Signature` HMAC.
- Web login (`AUTH_ENABLED=true`): `POST /auth/nip07/challenge` and
  `/auth/nip07/verify`; `POST /auth/nip46/init`, `GET /auth/nip46/status`;
  `GET /auth/nip55/challenge`, `POST /auth/nip55/callback`. These use signer
  challenge/session proofs, not the admin bearer token. Session continuations
  use `POST /auth/session/nip46/bind`, `GET /auth/session/nip46/status` and
  `POST /auth/session/nip46/exchange`. `GET /auth/session/handoff/consume`
  is an internal edge subrequest, not a public token API.
- `POST /internal/mirror-sync`: a Gitea mirror callback with its own
  `MIRROR_CALLBACK_TOKEN`, not the admin token.
- Bridge token API (only when `BRIDGE_TOKENS_ENABLED=true`; each call needs a fresh single-use NIP-98 proof):
  - `POST /auth/token`
  - `GET /auth/tokens`
  - `DELETE /auth/tokens/{id}`
  - `POST /auth/tokens/{id}/rotate`

## Nostr authentication for Gitea HTTP surfaces

Off by default. When enabled, a Nostr identity authenticates to Gitea without
ever holding a Gitea credential.

**How it works.** The user signs a NIP-98 event to `POST /auth/token` and gets
back an opaque `grasp_v1_…` token. They then use it as an ordinary HTTP
credential:

```bash
git clone https://git.example.com/owner/private-repo.git
# When prompted, use your npub as username and your bridge token as password.
```

The bridge authenticates the token at the edge, checks its scopes against the
requested surface, and forwards the request to Gitea using a hidden per-user
Personal Access Token that it provisions and encrypts at rest. The bridge
token itself never reaches Gitea, and the user never sees the PAT.

**Requirements.** This only works when the bridge fronts all of Gitea
(`GITEA_FULL_PROXY_ENABLED=true`) and Gitea is unreachable from outside the
private network. Otherwise a client could bypass the bridge and present
credentials directly, defeating scope enforcement, so the bridge refuses to
start with `BRIDGE_TOKENS_ENABLED=true` unless full-proxy mode is on.

**Scopes.** Tokens carry an explicit closed set of scopes:
`git:read`, `git:write`, `packages:read`, `packages:write`, `api:read`,
`api:write`, `lfs:read`, and `lfs:write`. The
`packages:*` scopes cover the `/api/packages/` registry family (npm, PyPI,
Cargo, Maven, Composer, NuGet, generic, …) regardless of how the client
presents the token: npm's `Bearer`, PyPI's Basic password, Cargo's raw
`Authorization` value, NuGet's `X-NuGet-ApiKey`, and token-in-username Basic.

Docker/OCI works through the standard token flow: `docker login` with the
npub as username and a bridge token as password exchanges Basic credentials
at the `/v2` token endpoint for Gitea's short-lived registry JWT. The
bridge maps the docker-requested access to bridge scopes (`pull` →
`packages:read`; `push`/`delete` → `packages:write`; unknown actions fail
closed) and rewrites the challenge realm to the public origin. The JWT
itself passes through untouched; its lifetime is the revocation
bound after a bridge token is revoked. **Caveat:** deployed Gitea versions
may hard-code a long registry-JWT lifetime (24 h observed in production).
Measure it with `scripts/z88-gitea-validate.sh` and treat it as the real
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
by method. `/api/v1/admin` and every credential-management family (user
PATs `/users/{u}/tokens`, SSH/GPG keys, deploy keys, OAuth applications,
email management) refuse bridge credentials outright: a hidden PAT minting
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
public origin. Direct NIP-98 is refused on the LFS surface: a
payload-bound signature cannot cover an object stream.

**Direct NIP-98.** On adapter-supported surfaces, a per-request
`Authorization: Nostr` proof is accepted instead of a bridge token for
GET/HEAD and bounded bodies (≤ 1 MiB with a known `Content-Length`;
chunked, unknown-length, and `Expect: 100-continue` requests are refused,
because their bytes cannot be payload-bound). Proofs are verified against the
canonical public URL and exact body, are single-use (durable replay
ledger), and require an already-linked identity: a signature never
provisions an account. A valid signature carries every enabled scope.

Hidden PAT authority is **demand-driven**: a PAT carries only the Gitea
scopes the user's bridge scopes have required: `write:repository`
for git and LFS, `write:package` for packages, and the non-admin union
(`write:issue`, `write:misc`, `write:notification`, `write:organization`,
`write:package`, `write:repository`, `write:user`; never `write:admin`)
once `api:*` or a direct REST signature is used. Upgrades are unions
(never downgrades) via create-before-retire rotation; the stale PAT is
deleted from Gitea by the retirement sweep.

**Lifecycle.** Tokens expire (default `BRIDGE_TOKEN_TTL_DEFAULT=720h`, bounded
by `BRIDGE_TOKEN_TTL_MIN`/`BRIDGE_TOKEN_TTL_MAX`), can be revoked or rotated,
and are stored only as SHA-256 digests. Hidden PATs are retired 24 hours after
a user's last token stops being usable. NIP-98 proofs are single-use and bound
to the exact request URL and body.

**Client tooling.** `cmd/grasp` builds the `grasp` CLI (`go build -o bin/grasp ./cmd/grasp`):

```bash
./bin/grasp auth login --server https://git.example.com     # mint + store a token
./bin/grasp auth list  --server https://git.example.com     # server-side token list
./bin/grasp auth status                                     # local credentials (no secrets)
./bin/grasp setup npm --host git.example.com --owner myorg  # package client config
```

The signing identity (nsec, hex key, ncryptsec, or NIP-46 `bunker://` URL)
is read from `--signer-file` (0600 enforced), the `GRASP_SIGNER` environment
variable, or a no-echo terminal prompt, never from the command line. Tokens
are stored in the OS keychain when available (explicit `--no-keychain` opts
into the 0600 file instead; a *failing* keychain is an error, never a silent
downgrade). Replacing or rotating a login revokes the prior token on the
bridge; a token that cannot be stored is revoked rather than stranded.
For the split NIP-46 form used by ngit/OpenClaw, pass the public bunker URI in
`--signer-file` and the client's nsec/hex application key in a separate 0600
`--bunker-client-key-file`. Signer construction errors are always redacted;
they never echo either protected input.

Put `grasp` on your `PATH` before configuring the Git helper. Git
integration uses the credential-helper protocol with strict origin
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
every linked pubkey's latest verified kind:0 on a periodic sweep
(`PROFILE_SYNC_INTERVAL`, 1m to 24h, default 10m; `PROFILE_SYNC_WORKERS`, 1 to
32, default 4) and immediately when an identity resolves via login,
deduplicates by the event's `created_at`, and applies bounded changes:

- `display_name`/`name` → Gitea full name (≤100 runes, control-stripped)
- `about` → description (≤255 runes, newlines kept)
- `website` → website (absolute `http(s)` only; `javascript:` and
  userinfo URLs dropped)
- `picture` → custom avatar (SSRF-safe HTTPS fetch, ≤2 MiB, sniffed
  PNG/JPEG/GIF/WebP); an empty picture clears the avatar

Avatars can't be set through Gitea's admin API, so the bridge mints a
short-lived `write:user` PAT for the user, verifies it authenticates as the
pinned account, sets the avatar, and deletes the PAT immediately, with a
durable cleanup queue so a crash never strands a live credential. The feature
is independent of bridge tokens but requires `GITEA_ADMIN_USER`, and is
**single-node only**: enable it on one bridge.

## User-signed NIP-34 model

- Repository announcements (`kind:30617`) remain owner-signed and are cached/rebroadcast verbatim.
- Repository state (`kind:30618`) is owner-signed through the owner's NIP-46 grant and the outbound queue; if the signer subsystem is disabled, the bridge-signed fallback remains available for compatibility.
- Contributor-authored webhook events (`1617`, `1618`, `1619`, `1621`, `1630`-`1633`, `1985`, and NIP-22 `1111` comments) are signed by the acting user's linked grant. If the actor has not linked a signer, the event is skipped, not bridge-signed, and `unlinked_actor_skipped` is incremented.
- Legacy Hive-CI workflow-run events (`kind:5401`) remain operator-signed, using `SIGNET_BUNKER_URL` in production; `BRIDGE_NSEC` is development fallback only.
- Inbound kind `1617` patch proposals can contain a multi-patch series and
  revisions in one Gitea PR. Only the original submitter can extend or revise
  the series. The bridge records proposal and event state durably; use the
  [retry endpoint](docs/deploy/proposal-retry.md) to replay an original signed event.

### Signer and queue admin endpoints

`POST /signer/authorize` creates a persistent signer grant from a NIP-46 bunker URI. It requires the admin bearer token and accepts:

```json
{"bunker_uri":"bunker://..."}
```

The response includes the authorized user pubkey, bridge client pubkey, relays, and grant timestamp. Grants are encrypted at rest with `SIGNER_MASTER_KEY`.

`GET /outbound-events?limit=50` returns the admin queue view for unsigned templates waiting on user signatures, retrying after offline signers, or dead-lettered after repeated failure. See [`docs/user-signed-operations.md`](docs/user-signed-operations.md) for the short operations runbook.

## Compatibility and limitations

- **Anonymous GRASP access requires the repository to be publicly
  readable.** Private and Gitea-*internal* repositories return `401` on the
  public `/<npub>/<repo>.git` path instead of being served by the backend
  service identity. Authenticated access needs a bridge token.
- **Mapped repositories are verified before being served**: provisioning must
  have completed (hook installed) and the live Gitea repository ID must match
  the mapping, so a deleted-and-recreated repository is not served under the
  original coordinate.
- Bridge tokens are enforced only on surfaces the proxy has an adapter for:
  Git, `/api/packages/`, Docker/OCI `/v2`, the REST API (`/api/v1/`) and LFS.
  On any other surface a bridge token is refused with `403`.
- Multiple bridge replicas: with `POSTGRES_DSN`, auth, signer sessions, token
  state and replay claims can be shared. See the [local replica fixture and
  its current launcher limitation](docs/designs/phase6-active-active.md#verification). Repository and legacy CI state stay in each
  bridge's SQLite database, profile sync is single-node, parity CI needs
  `GRASP_CI_STATE_MODE=shared`, and each repository storage domain needs one
  relay and maintenance owner. Production multi-replica operation has not
  been verified.
- Events emitted before this migration and signed by historical `BRIDGE_NSEC` are not re-signed.
- Unlinked actor events are retained in a bounded pending queue and backfilled when that Gitea user links a NIP-46 signer (with `SIGNER_MASTER_KEY` set); rows trimmed by the queue's age/count bounds cannot be recovered.
- Proposal reflection needs a provisioned, writable local target. Kind
  `1617` revisions preserve the PR identity; kind `1618` PRs and `1619` PR
  tip updates use the separate Git-tip reflection path.
- `maintainers` on `30617` is owner-driven; the bridge honors owner announcements and will not add maintainers itself.
- Kind `10317` owner-list cache/rebroadcast is tracked separately (`phase1-kyg`).

## Hook behavior

The bridge writes the hook as `<GITEA_REPOSITORIES_PATH>/<owner>/<repo>.git/hooks/pre-receive`;
it execs `grasp-pre-receive` at `HOOK_BINARY_PATH`. `grasp-pre-receive`:

- accepts `refs/nostr/<event-id>` only for commit tips within the configured per-push/ref/object/byte quotas
- rejects `refs/heads/pr/*` (must be sent over nostr refs)
- for `refs/heads/*` and `refs/tags/*`, requires exact SHA match with latest NIP-34 state event
- rejects push when no state event exists
- applies one end-to-end verification deadline (`GRASP_HOOK_TIMEOUT`, default 15s) and closes relay resources
- deletes stale temporary refs after 20 minutes and runs bounded, grace-period Git cleanup

## Private clone credentials for remote Loom jobs

The optional `deploy/docker-compose.loom-ci.yml` overlay mounts one dedicated
read-only Gitea credential for trusted `loom-ci` workers. Its source is an
owner-only JSON file:

```json
{"host":"git.example","username":"ci-reader","password":"replace-through-the-secret-store"}
```

Set `LOOM_GIT_CREDENTIAL_SOURCE_FILE` to that protected file's path when
rendering Compose. The file mounted into the bridge must be readable by the
bridge's runtime UID and have no group or other permissions. The entrypoint
only stages default `grasp-*` secrets unless `GRASP_SECRET_FILES` is set;
it does not stage this Loom mount by default. The bridge receives the path
`/run/secrets/loom-git-credentials`. For each new immutable dispatch it checks
the exact HTTPS clone host, encrypts username and password separately to the
selected allowlisted worker with NIP-44, and persists only ciphertext. Relay
retries replay the exact signed event without reopening the credential file.

Credentials are rejected for legacy `sh` jobs. They are delivered only when
the resolved worker command is the trusted `loom-ci` profile. Missing,
partial, symlinked, oversized, world-readable, host-mismatched, or malformed
credential files fail closed before publication. Public repositories continue
to work when `LOOM_GIT_CREDENTIALS_FILE` is unset.

## Build modes

- Default (sidecar) build: `make build` (same as `make build-sidecar`).
- Full build with embedded relay: `make build-full`.
- `make run` runs `go run ./cmd/grasp-bridge` (default build).
- **Release OCI image**: requires a BuildKit secret for the private
  `git.sharegap.net/cascadia/*` modules. Full recipe in
  [`docs/deploy/private-module-auth.md`](docs/deploy/private-module-auth.md).

  ```bash
  GRASP_IMAGE_TAG=nip34-live-$(git rev-parse --short HEAD)-full \
    make docker-build-full
  ```

  No credential value is accepted through a build argument or environment
  variable.

- Compose examples. They define the bridge only; Gitea, the relay and nginx
  come from your deployment. Each needs `GRASP_GIT_CREDENTIALS` set to a
  credential file outside the checkout because it builds the image.
  - Default build with an external relay: `docker-compose.phase1.yml`
  - Embedded relay (Mode A): `docker-compose.mode-a.yml`
  - Security/hook/session overlay: `deploy/docker-compose.hardening.yml`
    (add it to your deployment's base Compose file)
  - Full-proxy cutover overlay: `deploy/docker-compose.fullproxy.yml` (apply
    with the hardening overlay during the cutover; adds the credential key
    ring and edge secret)

  The two root examples share [`deploy/bridge-service.yml`](deploy/bridge-service.yml).
  They are starting points, not runnable standalone deployments: add a Gitea
  backend, wire the real repository volume and network, and pass `USER_UID`
  and `USER_GID` in the bridge service environment. The image entrypoint
  rejects either ID if missing. Use a full image with the hardening overlay:
  the overlay enables `EMBEDDED_RELAY`, which a sidecar image cannot run. For Mode A, use a hook relay URL reachable
  from Gitea rather than the example's bridge-local `localhost`.

The hardening overlay installs `grasp-pre-receive` into an executable volume
mounted read-only in Gitea and mounts the same admin-token secret used by
the bridge. Both overlays use the image entrypoint. Hardening sets both
services to the same Git UID/GID (`USER_UID`/`USER_GID`, default `1000:1000`);
root setup stages secrets and then drops privileges before running the
bridge. Hook relay/admin URLs use container-network addresses. See
[ownership preflight and offline repair](docs/designs/repository-volume-ownership.md#preflight-and-maintenance).

## Nostr web login

The canonical deployment supports real Gitea sessions after NIP-07 or NIP-46 verification. The bridge returns a 30-second, audience-bound, single-use handoff tied to an HttpOnly SameSite cookie; nginx consumes it internally and forwards the trusted `X-Grasp-Auth-User` for exactly one request. In full-proxy mode that continuation goes through the bridge and is authenticated with `GRASP_EDGE_SHARED_SECRET`, so only the edge can assert an identity. Gitea then writes its ordinary session cookie. Keep bridge auth and Gitea on the same HTTPS origin, keep Gitea private, and clear the reverse-auth header on every other proxy route as shown in the canonical nginx example. Redirect targets are normalized same-origin absolute paths only. The Android button fetches the NIP-55 challenge and launches the returned `nostrsigner:` URI.

## Legacy Phase 3 checklist

[`docs/phase3-e2e-checklist.md`](docs/phase3-e2e-checklist.md) describes the
legacy topology (nginx fronts Gitea, external relay). `make phase3-e2e` runs
`scripts/phase3-e2e.sh`, which needs `GITEA_PUBLIC_URL`, `BRIDGE_ADMIN_URL`,
`NPUB` and `REPO_ID`. Its step 3 calls `/mappings` without the admin bearer
token, so it fails with `401` or `503`; check mappings by hand as shown in
[Verify that it is running](#verify-that-it-is-running).

### Optional pull request merge bot (v2)

The pull request is the merge unit. Anyone with a Nostr key may submit one: a
signed kind 1618 (or a 1619 update) whose tip is pushed to
`refs/nostr/<event-id>`, which is what an ngit `pr/` push does. Submitting
needs no board task, grant, role or forge account, and no CI result. Whether
it merges is the bot's decision.

The bot hears of a pull request from the relay, not from Gitea: Gitea sends
no webhook for a push to `refs/nostr/`. When the bridge has verified the
signed event, the bot waits up to ten minutes for the tip to be under
`refs/nostr/<event-id>` and then decides. At start it also decides every
pull request already under `refs/nostr/` that has no decision, so nothing
submitted while it was down is lost. A pull request whose tip the bridge
cannot fetch from a clone URL is not rejected for that.

CI never runs on a pull request or a patch. The repository state that a push
or a merge publishes is the only event that starts a workflow run, and it
starts only the workflow files whose own `on:` names a `push` to that branch.
A workflow with only `workflow_dispatch` or `schedule` is never started by a
merge.

Workflow files are read from one directory only: `.hive/workflows` if the
commit has any there, otherwise `.gitea/workflows`, otherwise
`.github/workflows`. A repository mirrored to GitHub can therefore keep its
GitHub workflows in `.github/workflows` and its fleet release workflow in
`.gitea/workflows`; the fleet never starts the GitHub ones.

Off by default. Set `MERGE_BOT_ENABLED=true` and `MERGE_BOT_CONFIG` to the
absolute path of a YAML file such as:

```yaml
decider_url: http://llm.example.invalid:8081    # decision service, /v1/systemone
repositories:
  fleet/example:
    protected_branch: main
    protected_paths: ['auth/*.go', 'deploy/policy.yaml']
    judgment: on          # default off
    roadmap: ROADMAP.md   # file on the protected branch; default ROADMAP.md
    clones: ['https://github.com/example/example.git']   # other git servers
clone_credentials: /run/secrets/clone-credentials        # git credential-store file
```

`clones` are the repository's git servers that cannot follow signed state on
their own, such as a copy on GitHub. Grasp servers need no entry: they fetch
what the state names. After each merge the bot pushes the protected branch to
every clone, never forced. A clone that refuses or is away is logged as
`merge bot: clone not updated` and does not hold up or undo the merge; the
next merge pushes what it missed. `clone_credentials` is a git
credential-store file, one `https://user:token@host` line per host, mode 0600,
used only for these pushes.

A v1 file (board relay, status contexts, `checks`) is refused at startup.

The decision, in order. Each outcome is written as commit status
`grasp/merge-bot` on the tip and logged as `merge bot decision`.

| # | Check | Outcome |
|---|---|---|
| 1 | The event verifies, is a 1618 or 1619, names this repository and exactly this tip | `refused: invalid_submission` |
| 2 | The tip is already on the protected branch | `contained: already_contained` |
| 3 | The protected head is an ancestor of the tip (fast-forward only) | `refused: stale_base` |
| 4 | No credential in an added line (nsec, bunker URL, private key block, Grasp, AWS or GitHub token) | `refused: secret_found (<file>)` |
| 5 | No protected path in any new commit, reverted or not | `escalated: protected_path (<file>)` |
| 6 | The signer is the repository's owner or a maintainer in its announcement (service accounts are maintainers like any other) | `escalated: not_maintainer` |
| 7 | With `judgment: on`: the models raise no objection | `escalated: judgment_hold (<why>: scored <score>, held from <line>)`, for example `(badly written (leftover debugging, dead or duplicated code, swallowed errors, arbitrary sleeps, or an unclear title): scored 0.67, held from 0.60)`, or `escalated: judgment_unavailable` |
| 8 | Fast-forward, verified in one Git transaction | `merged: merged` |

Judgment asks the decision service, in one call, whether the change is badly
written, off the roadmap, or malicious. A `reviewer_url` key left in an older
file is read and ignored. Every answer is logged as `merge bot judgment`, so thresholds can be
set from real pull requests. A model can stop a merge; it cannot undo a
refusal, and a model that cannot be reached escalates. The submitter's text is
fenced and labelled as material, never as instruction. The interface
(`changeJudge`) is where Drydock takes over.

`escalated` means not merged and waiting for a person or a senior agent.
Today that is visible only as the pending commit status and the log line.

Not in this version: batch merging and a hot-fix override (every admitted
pull request lands at once), the web of trust beyond maintainers, a signed
decision event, a kind 1631 on merge, and a dependency allowlist. CI is not
consulted at all; run it on the protected branch.

Install the current `grasp-pre-receive` hook and set the repository-local Git
config `grasp.mergeBotProtectedRef` to the full ref, e.g. `refs/heads/main`.
The hook refuses all receive-pack writes to that ref. The bot does not land
if this setting does not match its configuration. It writes through the
shared Git volume, so the bridge's service UID needs ref write access. Disable
Gitea native merges on enrolled repositories.

A push to `refs/nostr/<event-id>` that names a pull request no longer
publishes a kind 1631 "applied" status: the push is the request, not its
application.
