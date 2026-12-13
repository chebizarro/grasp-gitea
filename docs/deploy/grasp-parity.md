# Deploying GRASP parity profiles

Start with the [README](../../README.md#grasp-profiles): it lists the startup
rules (the `full` build and `EMBEDDED_RELAY=true`; GRASP-02 for 03, 05, 06, 08
and lifecycle; 06 and 08 mutually exclusive; full proxy for 05, 08 and
lifecycle; separate signer files) and what is not verified. This guide covers
operating detail.

## Repository sync and admission

- Only the full embedded relay enforces parity profiles; external-relay sidecars retain legacy subscription and Gitea features without advertising those profiles.
- The service signer is the NIP-11 owner and signs outbound NIP-42 and NIP-98. The configured bridge signer exception is state-only and grants no CI authority.
- Historic sync uses NIP-77 with paginated REQ/EOSE fallback; live subscriptions overlap catch-up and deduplicate by event ID. Only Git reconciliation runs on the hourly schedule.
- Sync allows eight concurrent dials with 250 ms between starts, and eight concurrent history passes, one per peer. Reconnect backoff runs from 5 seconds to 1 hour; rate limiting imposes at least 65 seconds. A saturated timestamp is not skipped to mark history complete.
- Git hydration gives direct submissions 3 minutes of push grace and debounces sync imports by 500 ms. Retry backoff doubles from 20 to 120 seconds. State and PR holds expire after 30 minutes; an announcement can retain its event for up to another 24 hours after soft expiry for eligible revival.
- Git hydration allows five concurrent passes and 60 commands per domain per minute, at most two speculative commands per pass and six per domain per minute. Speculation stops at half the ordinary command budget; a stalled pass can hedge to one other domain after 30 seconds. Capture caps are 16 MiB for advertisements, 1 MiB for ordinary stdout and 4 MiB for stderr. Five minutes of inactivity triggers process-group termination.
- GRASP-02 admits unlisted maintainer discovery announcements without granting hosting, CI authority, membership or mailbox eligibility. Revoking an invitation prevents further admission under it but does not proactively retract the old discovery event.
- An authorized hosted push completes admission before acknowledgement; the hook resolves the exact repository coordinate over a private socket.
- Parity hooks exempt Gitea's native internal writes of `refs/pull/<n>/head` from signed-state checks, not ordinary pushes. Permanent reflection refusals are recorded and skipped.
- Parity SQLite writes acquire the writer slot up front (`BEGIN IMMEDIATE`); exhausting the busy wait is retryable contention, not an admission rejection.
- GRASP-06 keeps separate bare object stores under `GRASP_PRS_ROOT/<submitter-hex>/<identifier>.git`. Unsigned candidates bind submitter, identifier, event ID and commit; contributor provenance cannot anchor ordinary events or seed ordinary hydration. A target need not be hosted to accept a submission. The 30-minute staging limit follows the reference and audit rather than GRASP-06's 20-minute recommendation.
- Archive read-only is enforced by Gitea's archived flag as well as by proxy and hook checks. Archive-only collaborators receive read access only.
- Public startup adopts unmarked storage as public. Private mode gates the websocket before handing authenticated sessions to khatru and provisions private Gitea repositories using a dedicated backend identity.
- Blossom retention is separate from Loom log fetching and CI artifact publication. Full pools refuse new blobs rather than evicting. The keeper deletes a blob only when its journal proves it stored the blob and the accepted feed is past the last reference.

## Negentropy (NIP-77) on the embedded relay

With `GRASP02_ENABLED=true` the embedded relay answers NIP-77 `NEG-OPEN`, `NEG-MSG` and `NEG-CLOSE` and lists 77 in its NIP-11 `supported_nips`; with GRASP-02 off it does neither, and the NIP-11 document is unchanged. The bridge answers these frames itself (`internal/negserver`); khatru's own handler stays off, and startup fails if it is ever switched on. In private mode (`GRASP08_ENABLED`) `NEG-OPEN` requires NIP-42 authentication exactly like `REQ`, and a revoked member's sessions end with the connection.

What a session reconciles: the events a `REQ` with the same filter could return (lifecycle, blacklist, archive and NIP-40 expiry apply; held events are never included), captured when the session opens. A later `NEG-MSG` can still list an id that has since been hidden, but its content is not retrievable through `REQ`. A positive filter `limit` is **ignored**: the whole matching set is reconciled, because reconciling a truncated set reports events as missing. `"limit": 0` and `search` filters are refused.

Limits, fixed in code (`negserver.DefaultLimits`), and what a client sees when it reaches them. Every refusal is a three-element `["NEG-ERR", <id>, <reason>]` and closes that session:

| Limit | Value | Refusal reason |
| --- | --- | --- |
| NEG-* frame size | 512,000 bytes (khatru's message limit) | `blocked: negentropy message exceeds 512000 bytes`; a message that keeps going past 2,048,000 bytes closes the connection with 1009 |
| Sessions per connection | 4 | `blocked: at most 4 negentropy sessions per connection` |
| Sessions per client | 8 (client address in public mode, member in private mode) | `blocked: at most 8 negentropy sessions per client` |
| Sessions on the relay | 128 | `blocked: relay negentropy capacity reached, try again later` |
| NEG-OPEN rate | 32 per second per connection | `rate-limited: at most 32 NEG-OPEN per second per connection` |
| Concurrent set reads | 8 on the relay, 2 per client (one per connection) | `rate-limited: relay is busy reading negentropy sets, try again later` or `rate-limited: too many negentropy set reads in progress for this client` |
| Set size | 10,000 events | `blocked: this query is too big (more than 10000 events)` |
| Set read time | 30 s | `error: could not read stored events` |
| Idle session | 2 min without `NEG-MSG` | `closed: negentropy session timed out` |
| Session lifetime | 10 min from `NEG-OPEN` | `closed: negentropy session timed out` |
| Queued frames | 4 per connection | `blocked: too many pending negentropy messages`; beyond one more the connection is closed |

Malformed input is refused with `invalid:` (bad hex or message structure, wrong arity, unknown session for `NEG-MSG` gives `closed:`). A subscription id that is empty or longer than 64 characters gets a `NOTICE` and is not echoed. A frame whose label is padded past 256 bytes, or follows more than 1 KiB of empty fragments, is not recognized as NIP-77 and khatru answers it with `NOTICE`.

**Client address behind a proxy.** The per-client cap keys public clients by the same client address as NIP-46 login admission: the TCP peer, or, when the peer is in `NIP46_TRUSTED_PROXY_CIDRS`, the nearest untrusted address in `X-Forwarded-For`. If the embedded relay is behind a reverse proxy, list the proxy in `NIP46_TRUSTED_PROXY_CIDRS`; otherwise every client is counted as the proxy and shares 8 sessions. Never list a range that clients can connect from directly.

## Repository lifecycle ingress

`GRASP_LIFECYCLE_ENABLED` requires GRASP-02 and the guarded full-proxy deployment (`GITEA_FULL_PROXY_ENABLED=true`). Do not send native repository HTTP, LFS, UI, or API traffic directly to Gitea; send it through the full-proxy ingress so parked visibility is enforced. An independent Gitea backend listener must not be reachable by repository clients.

Direct SSH access to Gitea must be closed or routed through a path that honours parked state. The bridge cannot verify SSH exposure. Closing or guarding direct SSH is an operator obligation, not a property established by successful startup.

Guarded W5/W7/W8 ingress serves repository-scoped LFS, raw, archive, release asset and attachment URLs only through the repository visibility check. Global attachment UUIDs, repository-avatar storage URLs, signed Actions preview/pipeline URLs, and standalone package registry downloads cannot be securely reverse-mapped by the bridge and are denied. Do not expose an unguarded fallback for those URLs. User avatars are not repository objects.

A hosted or mirrored PR deletion fences Git reads for its placement until the recovery worker removes the exact PR ref and either confirms that another ref or accepted Git demand independently retains its tip, or finishes a bounded prune. Large, shared, or inaccessible object stores may leave that one view fenced for operator repair. Do not override the fence to expose unpruned objects: protocol v2 can serve an otherwise unreachable SHA even with `uploadpack.allowAnySHA1InWant=false`.

With GRASP-06 on, parking detaches the hosted `refs/nostr/` mirrors without consuming the contributors' signed `/prs/` submissions. They are hidden while the target is parked; an authorized revival republishes surviving bindings to the mirror consumer. A contributor's own signed deletion or vanish retires their submission and staging quota, not the repository or other contributors' submissions. An initially pending canonical clone returns 404 once its announcement is tombstoned or its coordinate is parked; `/prs/` is bridge-owned and is never sent to Gitea.

The fixed deletion request windows are 30 days served plus 180 days gated for unused requests, and 270 days served plus 90 days gated after last use for used requests. They do not follow `GRASP_HOLDING_RETENTION`. The coordinate revival cutoff survives expiry of the request, held payload and archive; a non-owner deletion cannot park the owner’s repository. A submission can be replayed after its tombstone permanently expires, subject to current admission and revival checks.

Before disabling lifecycle, drain its admission intents and allow the worker to clear completed revival write-fence receipts. A disabled process never clears those receipts. If interrupted, restart with lifecycle enabled on guarded ingress to finish recovery before disabling again; do not remove a write-fence marker as a substitute for journal recovery.

When rolling back private or lifecycle enforcement, keep public ingress closed until a compatible enforcing binary is running or a consistent pre-feature snapshot is restored. Back up SQLite/Postgres, LMDB and Git data together before destructive lifecycle rollout. Privacy cannot recall content already published elsewhere.

In a hardened deployment on Gitea 1.26.2 (not rechecked on 28.4.0), removing a user from their last team also removes their organization membership. Check per-unit access in `units_map`: a code-read team can report top-level `permission: none` and still have `repo.code: read`.

## GRASP CI ledger identity

When `GRASP_CI_ENABLED=true`, the bridge binds its selected SQLite (`single`) or Postgres (`shared`) CI ledger to the coordinator, act publisher, and service **public** keys before serving. An unconfigured optional signer is part of that binding too. Every bridge using a shared ledger must use the same actor set. The bridge refuses a mismatched startup rather than replacing the existing binding. With CI disabled, startup does not access the identity record.

To change any of these identities, first drain all parity runs and both delivery outboxes. Stop every bridge using the ledger, back it up, and explicitly clear the singleton record (`DELETE FROM ci_ledger_identity WHERE singleton = 1`) in the selected database. Configure the new actor set on every bridge before restarting with CI enabled. Do not clear this record to work around a mismatched replica or while prior work is still pending.

CI maintainer authority requires reciprocal confirmation; one-way listings do not suffice. A manual replay or replay of a PR-only commit cannot turn PR-bound work into a secret-bearing run. Nix uses the Go coordinator with unchanged external ngit-ci providers, not a Go Nix runner or coordinator sidecar. Nix selects `.grasp/nix/workflows/` if present, otherwise `.ngit/nix/workflows/`, never both. Private mode does not use external Nix or Loom execution.

Before rolling back CI, stop admission and flush or park its outboxes. Keep additive tables and prior Loom, status and Cashu rows until delivery and settlement complete; do not synthesize historical NIP-C1 events or roll an active shared cluster back to independent SQLite claimants.

For repository secret updates, the owner-only `GRASP_CI_SECRET_STORAGE_KEY_FILE` contains 32 raw bytes or 64 hexadecimal digits. The bridge uses it only for authenticated frontier storage, not identity signing. It must differ from all signing identities, including the active bridge's NIP-46 user and persisted client keys. Protect the storage key and all database copies.

Set the repository CI secret `WORKFLOW_SECRETS_DECRYPTION_BUNKER` (a reserved secret name in the repository's NIP-C1 secret updates, not a bridge environment variable) **before provisioning values**. Public mode uses the relay URLs supplied by the maintainer in the pairing URL or established `nbunksec`, through guarded outbound dials; it does not add the bridge's signer relays or discovery relays. A fresh `bunker://` pairing uses a dedicated client key and stores only the sanitized established connection. Keep that connection restricted to `get_public_key` and `nip44_decrypt`. A relay acknowledgment is not proof of enrollment.

Private mode requires an explicit comma-separated `GRASP_PRIVATE_CI_BUNKER_RELAYS` allowlist. The bridge only dials listed `wss://` endpoints that advertise GRASP-08. **Fresh pairing is rejected in private mode:** provision a dedicated NIP-46 client out of band, approve its client public key as a member at the private relay(s), establish it with the bunker, then submit the sanitized `nbunksec` for that client. The bunker also needs whatever membership the relay requires for its own access. Do not enroll a bridge, coordinator, act, or keeper signing key as a bunker client.

**Retroactive sealing is not historical erasure.** Treat every value accepted before binding as exposed to anyone with the storage key and an old database copy. If you could not bind before provisioning, rotate those credentials after binding. SQLite uses secure deletion for superseded live rows, then requests a truncating WAL checkpoint after resealing commits and again at CI secret startup. Readers may block truncation, and a crash between commit and checkpoint can leave old WAL frames. Investigate a truncation error; stop readers and checkpoint the live database before treating it as scrubbed. Neither step removes old copies, prior backups, filesystem snapshots, nor old data in pages freed before secure deletion was enabled. On PostgreSQL the transaction replaces the live frontier but does not erase old MVCC tuples, WAL, replicas, snapshots, or backups; apply the same credential-rotation rule.

## Parity act executor manifest

`GRASP_CI_ACT_EXECUTOR_FILE=/etc/grasp/act-executor.json` is parity-only. The bridge does not open it when `GRASP_CI_ENABLED` is off. The path must be absolute and the manifest must be a regular, non-symlink file owned by root or the bridge account, with no group or other permissions (for example, mode `0600`). Put no credentials or secret values in it. Use a protected parent directory. The legacy `HIVE_CI_*` settings do not configure a parity executor.

Example for `GRASP_CI_ACT_SELECTORS=act:linux-amd64` (replace the example digest with the approved, preloaded image's actual digest):

```json
{
  "schema_version": 1,
  "contributor_lane": "act:linux-amd64",
  "lanes": {
    "act:linux-amd64": {
      "runtime_endpoint": "unix:///run/grasp-act/linux-amd64.sock",
      "image": "registry.example.org/ci/act-linux@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "act_binary": "/usr/local/bin/act",
      "act_version": "0.2.99",
      "isolation": "hardware-vm",
      "resources": {
        "cpu_quota_millis": 1000,
        "memory_mib": 512,
        "scratch_mib": 512,
        "output_bytes": 1048576,
        "pids": 128,
        "timeout_seconds": 300
      }
    }
  }
}
```

The executor requires an operator-installed Docker CLI, a dedicated Docker-compatible engine exposed through an approved Unix socket under `/run/grasp-act/`, and an image containing the pinned act binary, `/bin/sh`, `/bin/bash`, `/usr/bin/timeout`, `/usr/bin/setpriv`, `/usr/bin/setsid`, `tar`, and `env`. The bridge image does not supply these. Operators preload the digest from their approved registry; the bridge does not pull images or load registry credentials. Image-declared volumes are refused. The isolation class `container` uses the dedicated engine's container runtime; `hardware-vm` requires its `kata` runtime. The optional `contributor_lane` must name one manifest lane of class `hardware-vm` which is also enabled and ready. An ordinary contributor PR can use only that lane; its declared runner label, including matrix cells, must match. Unset `contributor_lane` to refuse all ordinary contributor PR jobs. Workflow fields and events cannot select an alternative lane.

Readiness compares known socket identities, rejects the default engine ID when reachable and inventories with identifiable bridge/Gitea container names, and runs a harmless generated job with the production preparation, bounds, isolation and evidence path. A probe or launch-time readiness failure can withdraw the selector. These checks do not detect every daemon proxy or renamed service, prove that a `kata` runtime really supplies a fresh hardware VM, or independently audit daemon policy and enforcement. The operator attests that the endpoint is dedicated, not forwarded to a shared engine, and enforces the declared isolation and limits. Run neither the bridge nor unrelated workloads on that engine.

With parity act configured (CI enabled, executor manifest present, and at least one selector enabled), the coordinator owns all new act admission on that bridge. This is a boot-wide choice, not a fallback: an out-of-scope repository, unsupported workflow, or unready lane does not go to legacy Hive-CI or Loom. Parity act rejects `LOOM_DISPATCH_MODE=remote` and `both` at startup, before Loom dispatch or payment starts. Parity-mode remote act through Loom is not implemented; it requires attested per-job evidence from a compatible worker. Without parity act selected, legacy Hive-CI and Loom mode selection, existing dispatch rows, cancellation, Cashu settlement, and Gitea status delivery are unchanged. Use the same execution mode on all bridges sharing a repository ledger, and drain legacy execution and status delivery before switching modes. A configured selector absent from the manifest, or whose probe fails, cannot execute.

Act selects `.grasp/act/workflows/` by directory presence, otherwise `.ngit/act/workflows/`, and unions the selected tree with Gitea, GitHub and Hive roots in that precedence order. Same-path collisions keep the highest-precedence file; identical bytes across roots are deduplicated. The bridge uses one pinned act invocation per job or matrix cell, not a fork or whole-workflow outcomes. The dedicated act signer signs local kind 9841 results; the coordinator signs 39842/9842. Local act issues no 9845 allocation or 39845 offering.

The isolated act executor uses `--no-cache-server` because the cache listener can fail to start without networking. Act v0.2.99 can exit zero for a missing matrix cell without emitting a terminal job record; exit status alone is not execution evidence.

The local adapter supports shell `run` steps, dependency ordering through `needs`, literal job conditions and `success()`, `failure()`, or `always()`, static string matrix axes, and literal job-level `continue-on-error`. It refuses action `uses` steps and reusable workflows, repository `.actrc`, job images and services, cross-job outputs and artifacts, dynamic conditions and runner expressions other than a single matrix label, matrix `include`/`exclude`, negated branch/tag filters, and unsupported execution-affecting YAML fields. This refusal is act-only; it does not change Nix filter matching. Non-fail-fast matrices continue after a timed-out cell. The supported execution shells are `sh` and `bash`. The in-sandbox act controller owns the evidence channel; workload steps run as an unprivileged UID in a separate terminal session with their output discarded and no writable act command files. Workflow log excerpts, `GITHUB_ENV`/`GITHUB_PATH` writes and workflow commands via stdout are not supported.

Manual replay uses the exact committed path and hash. A formerly admitted, still trusted signed repository state can establish the historical ref after it advances; a PR-only Git object cannot establish non-PR provenance. Act receives a minimal event payload derived from that admitted state or trigger, with the frozen commit as `GITHUB_SHA` and verified ref as `GITHUB_REF`. This is not a full GitHub webhook payload. Queued plans from an older bridge can use a ref already present in their binding; an older PR plan without a verified ref is refused and must be retriggered. The adapter does not implement either job-scoped or whole-workflow `U` restart. For an authorized, valid restart with a retained source, the coordinator publishes a signed kind 9841 diagnostic with `conclusion=startup_failure` and `exec-termination=not_started`, referenced by a signed kind 9842 result carrying `U`. It does not start a replacement workflow or emit a queued execution marker.

Secret references are supported only as exact step-environment `${{ secrets.NAME }}` values. The coordinator preflights every named input before starting any job. Within the run, jobs reuse the same in-memory scope key, unwrap it at most once, and receive only their requested values. An unlock failure ends the run as `startup_failure` before launch. The coordinator persists the staged sandbox identity before creation. A one-shot reservation and current lease fence are checked through the daemon's trusted stdin acknowledgement; a frontier change committed first invalidates the grant. Recovery verifies the original engine and sandbox ownership, removes the sandbox and records an interrupted attempt without inferring an exit or rerunning it. If a create request lost its response, a negative inspect is not proof of teardown: the bridge retains the receipt for reconciliation rather than forgetting a possibly late create. Keep the original dedicated engine reachable during recovery. PR-bound runs never receive secrets, and the release path refuses operator overrides in bunker-bound scopes. The executor sends secret values on stdin into per-container scratch, not as command-line arguments or persisted logs. Secrets containing quotes, backslashes, line breaks, or NUL are refused during preflight.

Real-act qualification commands (each test reports the missing variable when not configured):

```sh
go test -c -buildvcs=false -ldflags='-linkmode=external -extldflags=-static' -o /out/test ./internal/graspci
W11_TEST_LINUX_ACT=/fixtures/act W11_TEST_ACT_DOCKER_HOST=unix:///run/grasp-act/lab.sock /fixtures/test -test.v -test.run '^TestActNIPC1JobEvidence$' -test.timeout 80s
W11_TEST_EXECUTOR_FILE=/tmp/w11.json /fixtures/test -test.v -test.run '^TestActProductionLauncher$' -test.timeout 80s
```

The build was run in a Linux Go builder. `/out/test` was then mounted as `/fixtures/test` in the disposable Docker 28.5.2 engine fixture, where both tests were run against the lane Unix socket with the pinned Linux act binary. `/tmp/w11.json` was a mode-0600 manifest with one `act:lab` lane and its own Unix socket; the engine contained the digest-pinned Debian runner built with act 0.2.99. On a Linux bridge host with that manifest and socket instead use `W11_TEST_EXECUTOR_FILE=/tmp/w11.json go test -count=1 -v ./internal/graspci -run '^TestActProductionLauncher$'`. Production qualification checks that cancellation removes the sandbox before the coordinator signs job evidence. It does not certify a hardware-VM lane.
