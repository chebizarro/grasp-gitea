# Retrying a NIP-34 patch proposal

Use the bridge's admin API with the **original signed kind 1617 event**, as
a JSON object (not a relay message envelope). Save it as `signed-patch.json`.
Set `bridge_url` in your shell to the trusted bridge admin origin and use
its configured `ADMIN_API_TOKEN`. Do not edit, re-sign, or delete database
rows.

```sh
curl --fail-with-body "$bridge_url/admin/proposals/retry" \
  -H "Authorization: Bearer $ADMIN_API_TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'X-Grasp-Operator: on-call' \
  --data-binary @signed-patch.json
```

Replay reuses the proposal's durable event and PR identity. It also works
for an older recorded-only kind 1617 event that was marked processed before
proposal materialization existed. In parity mode, the event must still be
admitted, and the repository must be provisioned and writable. The operator
header is an audit label, not an authentication credential.

- `applied`: the event is already applied or was applied by this request.
  A materialized proposal returns `pr_number` and `head_sha`. A cover
  letter can be applied before there is a PR.
- `pending`: the bridge is still waiting on a predecessor, repository
  access, or placement. Deliver the missing signed events; do not poll.
- `discarded`: the event is invalid, unauthorized, or does not extend the
  active series. Retrying does not override these decisions.
- HTTP 422: materialization failed; check the bridge log for the event ID
  and correct the underlying issue before retrying. An absent PR does not
  prove that Gitea did not receive the create request. Replay checks the
  original creation intent before adopting an existing PR.

A series uses the immediate predecessor named in each NIP-10 `e` reply.
A `root-revision` replies to the original root and starts a replacement
series on the current base branch. Only the original submitter can
extend or revise the series. Applied commits use the bridge's committer
identity; the optional author-local `commit` and `parent-commit` tags are
not enforced as Git object identities.
