# User-Signed NIP-34 Operations

## Mode selection

Set `SIGNER_MASTER_KEY` to enable persistent user signing. The value must decode to exactly 32 bytes from base64 or hex and is used to encrypt the reusable NIP-46 client credentials and bunker URI at rest.

If `SIGNER_MASTER_KEY` is empty, the signer subsystem is disabled and the bridge stays in legacy bridge-signed transition mode where implemented. This compatibility fallback is intentional.

## Authorizing signers

Use the admin endpoint to create a reusable NIP-46 bunker grant. Admin routes need `ADMIN_API_TOKEN`; without it they return `503`.


```http
POST /signer/authorize
Authorization: Bearer <ADMIN_API_TOKEN>
Content-Type: application/json
```

```json
{"bunker_uri":"bunker://..."}
```

Owners need a grant for owner-authored repository state (`30618`). Contributors link their own grants through NIP-46 login/linking before Gitea-authored PR, issue, comment, status, patch, or label events can publish under their pubkey.

## Queue operations

Inspect pending, retrying, published, or dead-lettered user-signed items with:

```http
GET /outbound-events?limit=50
Authorization: Bearer <ADMIN_API_TOKEN>
```

Queue entries include the template, attempt count, next retry time, last error and published event ID when available. Watch these metrics:

- `outbox_queue_depth`
- `outbox_published`
- `outbox_retried`
- `outbox_dead_lettered`
- `bridge_signed_fallback`
- `unlinked_actor_skipped`

## Compatibility notes

- `30617` announcements remain owner-signed and are rebroadcast verbatim.
- `30618` state is owner-signed through the queue when user-signing is enabled.
- CI `5401` events remain operator-signed via `SIGNET_BUNKER_URL`; `BRIDGE_NSEC` is development fallback only.
- Contributor events from unlinked actors are skipped and counted as `unlinked_actor_skipped`; they are not bridge-signed. They are kept in a bounded pending queue and backfilled when the actor links a NIP-46 signer; rows trimmed by the queue's age or count bounds are lost.
- Historical `BRIDGE_NSEC`-signed events are not re-signed.
- Inbound kind 1617 patch series and submitter revisions materialize as one
  Gitea pull request. Use [operator retry](deploy/proposal-retry.md) for a
  stuck or older recorded-only proposal. Kind 1618 PRs use Git tip reflection;
  kind 1619 updates move the reflected PR head when the root event is known.
  Issue, comment and status reflection is also supported.
- `maintainers` on `30617` is owner-driven; the bridge will not add it.
- Kind `10317` owner-list cache/rebroadcast is tracked separately (`phase1-kyg`).
