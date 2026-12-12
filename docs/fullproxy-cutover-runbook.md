# Full-proxy cutover runbook

How to switch grasp-gitea from "nginx fronts Gitea" to "the bridge fronts
Gitea", which is what makes Nostr authentication work on Gitea surfaces beyond
the public GRASP npub paths.

**This is the highest-risk change in the project.** After it, the bridge is on
the critical path for every Gitea request. Read the whole document before
starting, and do it during a maintenance window.

## What changes

Before:

```
client -> nginx -+-> grasp-bridge   (GRASP npub paths, /auth/*, admin APIs)
                 `-> gitea          (UI, REST, packages, LFS, conventional git)
```

After:

```
client -> nginx -> grasp-bridge -> gitea      (everything)
                `-> grasp-bridge:3334         (relay WebSocket at "/")
```

The bridge can then authenticate `npub + grasp_v1_ token` on any surface it
has an adapter for, exchanging it for a hidden per-user Gitea PAT. Git, the
`/api/packages/` registry family (npm Bearer, PyPI/Maven/Composer/generic
Basic, Cargo raw token, NuGet `X-NuGet-ApiKey`), and Docker/OCI `/v2` (Basic
bridge credentials at the token endpoint, scope-mapped from the requested
docker access; the registry JWT passes through), the REST API
(`/api/v1`, method-mapped `api:*`, with admin and credential-management
endpoints refused), and Git LFS (`lfs:*`, batch operation resolved from the
request body, object streams, transfer-URL rewriting) all have adapters. **Delayed-revocation caveat**: once Gitea issues a registry
JWT, revoking the originating bridge token cannot invalidate it — the JWT
remains usable until its own expiry. Validate on the deployed image that the
registry token lifetime is short (target ≤ ~5 minutes); that lifetime is the
revocation bound for container access. Hidden PATs carry only the Gitea
scopes a user's bridge scopes need (`write:repository` for Git and LFS,
`write:package` for packages, a non-admin union for `api:*`); a PAT is
rotated to a wider union when a new scope is first used.

A 24-hour lifetime was observed in deployment. Do not assume the Gitea
image you run has a short or configurable lifetime. Managed tenant Docker
scopes are checked against live tenant state,
membership, enabled-family policy, and explicit name allocation before this
exchange. That promptly blocks issuance of a new JWT after suspension or
revocation, but an already-issued JWT remains usable for up to the deployed
expiry; never advertise the Docker adapter as promptly revocable. Leave
`BRIDGE_TOKENS_ENABLED=false` unless the measured lifetime satisfies your
revocation policy or container traffic is excluded by your deployment.

## Prerequisites

1. **Gitea must be unreachable from outside the private network.** Remove any
   published port. If a client can reach Gitea directly, it can present a
   hidden PAT's full authority and bypass every bridge scope check. This is
   the single most important precondition.

   Compose merges `ports` additively, so an overlay cannot remove a
   publication declared in the base file — delete it there. Inspect the
   `gitea` service's `ports` in the fully merged `docker compose config`
   output using the same file list as for deployment.

   Then confirm from a host **outside** the deployment network that the port
   is closed. Checking from inside proves nothing.

2. **Validate the deployed Gitea image** (issue `phase1-z88`). Run
   `scripts/z88-gitea-validate.sh` from a host that reaches Gitea directly —
   it automates every HTTP-probeable check below and prints the manual
   remainder:

   ```bash
   GITEA_URL=http://127.0.0.1:3000 \
   GITEA_ADMIN_USER="$gitea_admin_login" GITEA_ADMIN_PAT="$gitea_admin_pat" \
   TEST_USER="$test_login" TEST_PRIVATE_REPO="$test_owner_repo" \
   PUBLIC_URL=https://git.example.com \
   bash scripts/z88-gitea-validate.sh
   ```

   First set the four shell variables in the example to your administrator
   login, admin PAT, non-admin test login and test private `owner/repo`.
   Confirm against the exact image you run:
   - `POST /api/v1/users/{username}/tokens` works with **Basic** auth using
     the admin login + admin PAT. The `Authorization: token` header does not
     work: Gitea gates this route behind `reqBasicOrRevProxyAuth`.
   - The PAT scope string `write:repository` is accepted by
     `AccessTokenScope.Normalize`.
   - Git smart HTTP accepts a PAT as the Basic password.
   - `[service] ENABLE_REVERSE_PROXY_AUTHENTICATION = true` and
     `[security] REVERSE_PROXY_AUTHENTICATION_USER = X-Grasp-Auth-User` are set
     (`deploy/gitea/app.ini.phase3.snippet`).
   - `ROOT_URL` equals the canonical public origin.

3. **Generate the edge shared secret.** It authorizes arbitrary
   `X-Grasp-Auth-User` impersonation, so it must be high-entropy:

   ```bash
   openssl rand -base64 32
   ```

   Set it as `GRASP_EDGE_SHARED_SECRET` on the bridge and in the nginx
   `/auth/session/handoff` location. The bridge rejects anything shorter than
   43 characters.

4. **Generate the credential key ring** protecting hidden PATs at rest:

   ```bash
   echo "current:$(openssl rand -base64 32)"
   ```

   Set as `GRASP_CREDENTIAL_KEYS`. Back it up: losing every key makes existing
   hidden PATs undecryptable, and they must then be deleted from Gitea and
   re-provisioned.

## Cutover

Do these in order. Steps 1–3 are reversible with no user impact.

### 1. Deploy the bridge with full proxy on, tokens off

Apply the full-proxy overlay, which carries the new secrets and settings.
`docker-compose.yml` below is your deployment's own base Compose file (with
the Gitea and bridge services); this repository does not contain one. Use a
full bridge image with the embedded relay and the current image entrypoint.
Set `GRASP_BRIDGE_IMAGE` to the same tag as the bridge so the hook installer
copies the matching binary. Export `GITEA_ADMIN_USER` and set
`GRASP_ADMIN_TOKEN_FILE` to the host file holding the bridge's admin API
token (not the Gitea PAT). Both overlays use the image entrypoint; the
hardening overlay sets `USER_UID`/`USER_GID` on both services. Check existing
volume ownership and secret access before the cutover; see
[upgrade instructions](UPGRADING.md#repository-volume-ownership-and-patch-proposals).

Check resolved bind-mount sources in `grasp_compose config` before starting.
Compose resolves overlay paths relative to the first file. If your base file
is in the repository root, `./gitea/custom` in the hardening overlay does
not point at the shipped [`deploy/gitea/custom`](../deploy/gitea/custom)
assets. Set the mounts in your deployment to the real paths. Ensure the
bridge and Gitea use the same repository volume and that the external
`gitea-data` volume refers to your existing data, not a new empty volume.

If the bridge has run before, `GRASP_CONFIG_PATH` already exists and its
`full_proxy.enabled` value wins over `GITEA_FULL_PROXY_ENABLED`. Check it with
`GET /admin/policy/full_proxy` and change it with `PUT /admin/policy/full_proxy`
or by editing the file and sending `SIGHUP`.

```bash
umask 077
mkdir -p ./secrets
echo "current:$(openssl rand -base64 32)" > ./secrets/grasp-credential-keys
openssl rand -base64 32 > ./secrets/grasp-edge-shared-secret
chmod 600 ./secrets/grasp-credential-keys ./secrets/grasp-edge-shared-secret

grasp_compose() {
  docker compose \
    -f docker-compose.yml \
    -f deploy/docker-compose.hardening.yml \
    -f deploy/docker-compose.fullproxy.yml "$@"
}
grasp_compose config --quiet
grasp_compose up -d grasp-bridge
```

The overlay defaults to `GITEA_FULL_PROXY_ENABLED=true` and
`BRIDGE_TOKENS_ENABLED=false`, which is exactly this step. It is a separate
file because Compose fails when a declared secret file is missing, so the base
hardening overlay keeps working for deployments that have not cut over.

nginx is still on the legacy config, so the new fallback carries no traffic
yet. Confirm the bridge starts and reports ready — `/ready` now includes an
upstream reachability probe as well as repository ownership:

```bash
grasp_compose exec grasp-bridge wget -qO- http://127.0.0.1:8090/ready
```

Query it on the bridge directly rather than through the public origin: until
the cutover, the public `/ready` may not be routed to the bridge.

### 2. Switch nginx

```bash
cp deploy/nginx/gitea-vhost.conf.example /etc/nginx/conf.d/gitea.conf
# Set both upstream blocks to your actual services (for one bridge,
# replace the grasp-bridge-a/b entries with a single grasp-bridge entry).
# Edit every YOUR_DOMAIN occurrence, the certificate paths, and
# REPLACE_WITH_GRASP_EDGE_SHARED_SECRET (must match ./secrets/grasp-edge-shared-secret).
# YOUR_DOMAIN appears in the redirect and handoff audience on purpose: those
# must not be derived from the client-supplied Host header.
nginx -t && nginx -s reload
```

`nginx -t` must pass before reloading. A failed reload leaves the old config
running, which is safe.

### 3. Verify

```bash
PUBLIC_URL=https://git.example.com \
NPUB=npub1... REPO_ID=myrepo \
./scripts/fullproxy-cutover-verify.sh
```

Then work through the manual checks the script prints — especially a **large**
clone and push, which is what proves nothing buffers the pack. Watch bridge
and nginx memory during it.

### 4. Enable bridge tokens

Only after step 3 is clean:

```
BRIDGE_TOKENS_ENABLED=true
AUTH_ENABLED=true
GITEA_ADMIN_USER=<admin login owning GITEA_ADMIN_TOKEN>
```

Keep the key ring in the mounted credential-keys file from step 1. Set
`BRIDGE_PUBLIC_URL` to the public HTTPS origin and `SIGNER_MASTER_KEY` for
durable signing in production. Pass these values and `AUTH_ENABLED` into
the bridge service in your base deployment; merely setting a Compose
interpolation variable does not pass it through. Recreate the bridge using
the same file list from step 1.

The bridge refuses to start with tokens enabled unless full proxy, auth, the
key ring, the admin user, and the public URL are all configured — minting
tokens without downstream isolation would let their scopes be bypassed.

Mint one token and re-run the verification script with `BRIDGE_TOKEN` and
`TOKEN_NPUB` set.

## Rollback

If anything is wrong, roll back immediately; do not debug in production.

```bash
cp deploy/nginx/gitea-vhost.legacy.conf.example /etc/nginx/conf.d/gitea.conf
# edit YOUR_DOMAIN and certificate paths
nginx -t && nginx -s reload
```

Disable `BRIDGE_TOKENS_ENABLED` in the bridge environment and disable full
proxy in the persisted policy (`PUT /admin/policy/full_proxy` or edit the
file and send `SIGHUP`); also set `GITEA_FULL_PROXY_ENABLED=false` for future
bootstraps. Restart with the updated environment. **Both features must be off.** In the legacy topology, conventional git, package, and
API requests bypass the bridge, so bridge-token scopes are not enforced on
those surfaces.

After rolling back:

- Bridge tokens stop working as soon as the bridge restarts with the token
  service disabled: the proxy still recognizes the `grasp_v1_` prefix and
  rejects it locally rather than forwarding it. Clients using them will get
  401s until they switch back to ordinary Gitea credentials.
- Token rows and hidden PATs are not deleted. Hidden PATs remain valid inside
  Gitea until revoked there. The token maintenance sweep is not started
  with bridge tokens disabled. If rollback was security-motivated, revoke
  the affected Gitea tokens immediately.

## Operating notes

**Availability.** The bridge is now a single point of failure for all of
Gitea. Supervise it with automatic restart, wire the container healthcheck to
`/ready` (not `/health`, which only proves the process is alive), and keep
`SHUTDOWN_GRACE` long enough for in-flight pushes — 5 minutes is a reasonable
default. A shorter grace kills active uploads on every deploy.

**Timeouts.** The streaming locations use one-hour read/send timeouts because
large clones legitimately take that long. The bridge deliberately has no
whole-request timeout for the same reason.

**Scaling out.** With `POSTGRES_DSN` set, auth state, session handoffs,
replay claims and token state can be shared between bridge replicas. See
[the local fixture and its current launcher limitation](designs/phase6-active-active.md#verification).
Repository state stays in each
bridge's SQLite database, profile sync is single-node, and production
multi-replica operation has not been verified.

**Logs.** Token-bearing routes (`/auth/token`, `/auth/tokens*`,
`/auth/session/nip46/status`) have `access_log off` because their credentials
appear in headers or query strings. Verify no token, PAT, or `Authorization`
value appears in nginx or bridge logs after cutover.
