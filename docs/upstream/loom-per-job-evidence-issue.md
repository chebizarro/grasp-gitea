<!--
Draft upstream issue for the Loom project, prepared for grasp-gitea beads issue
phase1-b33.18. Not filed. Paste everything below the horizontal rule into the
Loom tracker. Sources were read on 2026-12-05:
  loom-protocol SPECIFICATION.md (Version 1.0.0, last updated 2025-12-01)
  hive-ci-protocol SPECIFICATION.md (header says 0.2.0, footer says 0.1.0)
  loom-worker: upstream origin/main e189e18, Cascadia fork a2c7f99 (profile behaviour below)
    and e4278cb (the `loom-ci` command, added in ca4c39f on 2026-09-19)
  ngit-ci NIP.md at 8b2b769
  nektos/act v0.2.99 (9ae6f10) as investigated in docs/analysis/act-structured-evidence-spike.md
-->

---

# Per-job evidence for CI dispatches: a signed result record per job and matrix cell, bound to the dispatch

## Summary

A coordinator that publishes CI results per workflow job needs, for each job and matrix cell a Loom worker runs, a truthful outcome with timing, optional step records and hash-addressed logs and artifacts. The coordinator also needs to know which dispatch, commit and workflow file the record belongs to, and that the worker signed it. Loom's Job Result (kind 5101) reports one exit status for the whole command, and running a whole workflow with `act` misreports individual job outcomes, so a coordinator cannot derive per-job results from it. This issue proposes an opt-in worker capability: one signed record per executed unit, an index of those records in the existing 5101, and per-unit progress on the existing 30100.

## Problem

### Who is asking

grasp-gitea is a Gitea bridge for Nostr Git (NIP-34). It implements the coordinator side of a CI protocol, NIP-C1, used by ngit-ci (the specification is `NIP.md` in the ngit-ci repository). A NIP-C1 coordinator publishes one signed Job Result per declared workflow job, then a workflow-level aggregate. Today grasp-gitea runs those jobs locally. It would like to run them on Loom workers as well, but cannot do so honestly with the results Loom returns today.

The requirement is not specific to NIP-C1. A CI client that shows per-job status, gates on one job, or runs dependent work after one job succeeds needs the same facts.

### What a coordinator needs per job

For every job declared in the workflow file, and for each cell of a matrix job:

- the job identifier as declared in the file, and the matrix values for the cell;
- a conclusion from a fixed set: success, failure, cancelled, timed out, skipped (and why), or not started;
- when it started and when it ended;
- optionally, which steps ran, with their offsets, durations and outcomes;
- the full log and any artifacts, as content-addressed references;
- evidence that the record describes this dispatch, at this commit, with this exact workflow file, and that the party who ran it signed it.

NIP-C1 also asks for progress while a job is running. Its Job Result must be "signed by the compute provider that executed the job" (`NIP.md`, "Job Result").

### What Loom and Hive-CI define today

`loom-protocol/SPECIFICATION.md`, "4. Job Result (Kind 5101)", requires exactly one outcome for the whole command:

> `["success", "true|false"]` - Whether job completed successfully
> `["exit_code", "<code>"]` - Process exit code
> `["duration", "<seconds>"]` - Job execution duration in seconds
> `["stdout", "<blossom_url>"]` / `["stderr", "<blossom_url>"]`

"3. Job Status Update (Kind 30100)" is one replaceable status per job request (`d` = request id), with the values `queued`, `running`, `completed`, `failed`, `cancelled`, `timeout` and the current log output as content. "1. Worker Advertisement (Kind 10100)" advertises software with `["S", "<software>", "<version>", "<path>"]` and has no way to advertise a protocol feature. "2. Job Request (Kind 5100)" says what to run through `cmd`, `args`, `env` and `secret`. Nothing in the specification describes a sub-unit of a job, a step, structured output or attestation.

`hive-ci-protocol/SPECIFICATION.md`, "Kind 5402: Workflow Result", also returns one result per workflow, with a single `log_url` and:

> **Status Values**: `success` - Workflow completed successfully (exit code 0); `failure` - Workflow failed (non-zero exit code)

The note that follows says timeout and cancellation produce no 5402. The result is identified only by its process exit code. The Hive-CI architecture diagram shows the worker running `nektos/act` over the whole workflow.

Loom already has some of what is needed, so this request is limited to the rest:

- The dispatch identity exists: every status and result carries `["e", "<job_request_event_id>"]`, and the request id is unique per dispatch.
- Content addressing exists: "Security Considerations, 4. File Handling" says "Stdout/stderr MUST be uploaded to Blossom with SHA-256 verification".
- Cancellation exists (kind 5102), progress exists (kind 30100) and the worker has its own signing key (it signs 10100, 30100 and 5101).
- Software advertisement through `S` tags exists, and is how a coordinator can find a worker that has a given runner installed.

What does not exist is any record below the level of the whole command.

### Why a whole-workflow result cannot be split per job

A 5101 for a workflow command has one exit code. A non-zero exit says that something failed, but not which job, which matrix cell, or whether a failure was tolerated. A coordinator that turned that exit code into per-job results would be inventing them.

Parsing `act` output does not fix this. grasp-gitea tested `nektos/act` v0.2.99 (commit `9ae6f10002ba61c3af7112d2a2df1458e22d872a`) with `--json` on whole-workflow runs (`docs/analysis/act-structured-evidence-spike.md` in grasp-gitea). act's structured log has real job ids and matrix values, but it reported three outcomes wrongly:

1. **Matrix cell.** In a `fail-fast: false` matrix with cells `bad` and `good`, act logged `jobResult=failure` for the `good` cell even though its command succeeded. act's job executor seeds the cell's result from the shared job result (`pkg/runner/job_executor.go:159-182` at that commit).
2. **Job-level `continue-on-error`.** A job with `continue-on-error: true` whose step exited 7 was logged as `jobResult=failure` and act exited 1. The tolerated failure was not honoured at workflow level.
3. **Cancellation.** After SIGINT to a running job, act logged `jobResult=failure`. There is no distinct cancelled result, and no evidence that the job's processes were cleaned up.

A worker that returns act's whole-workflow exit code, or its whole-workflow JSON log, passes these errors on.

### The Loom CI runner as we found it

- Upstream loom-worker (`origin/main`, `e189e18`) has no CI profile.
- A Cascadia fork (`cascadia/main`, `a2c7f99`, `docs/hive-ci-profile.md`) adds a `ci/workflow-run` profile. It accepts `repo`, `ref`, `workflow`, `job`, `event`, `actor` and `input`, runs `git clone --depth=1 --branch <ref>` and then `act <event> -W <workflow> -j <job>`, and reports through the ordinary 30100 and 5101. Its `job` option selects a job but not a single matrix cell, and the outcome is still act's exit code. `git clone --branch` takes a branch or tag name, not a commit id, so we do not think this profile can run an exact commit.
- The fork now exposes that profile as a spec-shaped command (`ca4c39f`, `src/ci/loom-ci.ts`): the worker advertises `["S", "loom-ci", "<version>", "loom-ci"]` and accepts `cmd=loom-ci` with `args=[run, --repo, <clone-url>, --ref, <commit>, --workflow, <path>, --event, <event>, --actor, <pubkey>]`, reading the run id from the request's `e` tag. grasp-gitea sends exactly this form by default. The older `ci/workflow-run` selector is still accepted until every requester has migrated. The proposal below attaches to `loom-ci`.

## Proposal

The proposal has two layers. The generic Loom part is a worker-signed result record for each named unit of one dispatch, an index of those records, and per-unit progress. Loom does not need to know what a unit is. The CI part, for the Hive-CI profile, defines a unit as one job and matrix cell of one workflow file at one commit. Nothing here asks Loom to emit NIP-C1 event kinds. grasp-gitea would translate the records.

### Only a trusted runner can attest

The record has evidential value only if the party that observes the outcome is not the party under test. For an arbitrary `cmd` such as `bash -c ...`, the command is the untrusted workload. Anything it reports about itself is a self-report, and the worker should not sign it as evidence. The capability therefore applies only when `cmd` is a runner the operator installed and advertised (for example `loom-ci`). That runner isolates the workflow code and reports outcomes on a channel the workload cannot write to (see "Security considerations").

### 1. Advertisement

A worker that supports the capability adds one tag to its 10100 advertisement, naming the advertised runner that implements it:

```json
["feature", "unit-results/1", "loom-ci"]
```

It also advertises the runner and the act it drives as ordinary software, because outcome correctness depends on the act version:

```json
["S", "loom-ci", "<version>", "<path>"],
["S", "act", "0.2.99", "/usr/local/bin/act"]
```

A coordinator selects only workers that have both the feature tag and a runner version it has qualified. The Cascadia fork already advertises a `capabilities.features` list inside the 10100 `content` JSON. That list is not in the specification. Whether to standardise that object or a tag is an open question (below). We suggest a tag because the specification already puts every other capability in tags.

### 2. Request

The requester opts in on the 5100 and states what it expects to be executed:

```json
["evidence", "unit-results/1"],
["commit", "<full commit id>"],
["workflow", "<path in repository>", "<sha256 of the workflow file bytes>"]
```

`cmd` and `args` stay as they are. The worker core, not only the subprocess, reads these tags because it signs the records. If the runner observes a different commit or workflow hash, the worker reports `startup_failure` for the dispatch and runs nothing.

### 3. Representation: three options

**A. A new regular event kind, one per unit (recommended).** For example, kind 5103 "Job Unit Result", signed by the worker, with `e` referencing the 5100. The worker publishes each record when its unit ends. The final 5101 lists them.

- For: one signed record per unit, which matches one result per job. Each record is published when the unit ends, so finished units survive a later worker crash or a lost 5101. Clients can filter by `#e` and `authors`, dedupe by event id, and verify each record without fetching anything else.
- Against: it needs a kind number and adds N events per dispatch. Completeness needs the index in 5101 (section 7).

**B. Repeated tags on the existing 5101.**

- For: no new kind, one signature, atomic.
- Against: nothing is available until the end. A crash loses all units. Event size grows with jobs × cells × (steps + artifacts) and will meet relay size limits on large matrices. It also mixes whole-command and per-unit meanings in one event.

**C. A manifest on Blossom, committed by hash from the 5101** (`["unit-manifest", "<blossom-url>", "<sha256>"]`).

- For: no new kind and no size limit. The 5101 signature covers the manifest through its hash. Blossom is already required.
- Against: nothing is available until the end, and a crash loses everything. Consumers must fetch from Blossom before they can see anything. It defines a second, non-Nostr document format.

We recommend A. Partial evidence that survives a crash is a correctness property for CI, not a convenience. A coordinator must never report a job it cannot prove finished, and with B and C a single lost 5101 removes the proof for every job. The record size per unit is bounded in the same way as one NIP-C1 Job Result, which is already a single event with step and artifact tags.

### 4. The unit record (option A)

Kind 5103 is a placeholder. `content` is optional and holds a short log tail.

| Tag | Required | Meaning |
|---|---|---|
| `["e", "<5100 id>"]` | yes | the dispatch |
| `["p", "<requester pubkey>"]` | yes | the requester, as on 5101 |
| `["commit", "<full commit id>"]` | yes (CI profile) | the commit the runner actually checked out (observed, not copied from the request) |
| `["workflow", "<path>", "<sha256>"]` | yes (CI profile) | the workflow file the runner actually executed |
| `["unit", "<job id>", "<matrix JSON>"]` | yes | the job id as declared in the file. The matrix value is canonical JSON: an object with string values and keys sorted bytewise, no whitespace, and `{}` for a job without a matrix |
| `["name", "<display name>"]` | no | the job's `name:` |
| `["conclusion", "<value>"]` | yes | one of `success`, `failure`, `cancelled`, `timed_out`, `skipped`, `startup_failure`, `unknown` |
| `["termination", "not_started\|forced\|timed_out"]` | no | omitted for an ordinary exit. `not_started` means no process of this unit ran |
| `["cancellation", "ordinary\|forced"]` | no | present when a 5102 was received while this unit was pending or running |
| `["skip_reason", "condition\|dependency"]` | with `skipped` | `condition`: the job's `if:` was false. `dependency`: a `needs` prerequisite did not succeed |
| `["continue_on_error", "true"]` | no | the job declared tolerated failure, and the worker applied it when it scheduled dependants |
| `["started_at", "<unix seconds>"]` | when the unit ran | start of execution |
| `["ended_at", "<unix seconds>"]` | when the unit ran | end of execution, before log and artifact upload |
| `["step", "<id>", "<label>", "<start-ms>", "<duration-ms>", "<outcome>"]` | no | offset from `started_at`. An unknown timing is an empty string, never `0` |
| `["exit_code", "<code>"]` | no | exit code of the unit's last step process, if observed |
| `["log", "<blossom url>", "<sha256>", "<bytes>"]` | no | the full log for this unit |
| `["log_status", "partial\|unavailable"]` | no | omitted when the log was captured in full |
| `["artifact", "<blossom url>", "<sha256>", "<filename>", "<name>"]` | no, repeatable | a file the unit produced |
| `["runner", "<runs-on label>"]` | no | the runner label the unit executed under |

`unknown` means execution ended without an observed outcome, for example because the evidence channel was lost. It must never be read as success or as cancellation. `startup_failure` covers a unit that could not be prepared, such as an image that failed to pull. Clone and workflow-hash failures apply to the whole dispatch and are reported once (section 7).

### 5. Binding and replay

- The `e` tag binds the record to one 5100. A request id is a hash over the requester's signed event, so the record cannot be presented for a different dispatch. A coordinator accepts a record only if `e` is its own request id and the author is the worker it selected. grasp-gitea already applies this check to 5101 and 30100 (`internal/loom/service.go`).
- `commit` and `workflow` are the runner's observations: the checked-out commit and the SHA-256 of the file it executed. The worker refuses to run if they differ from the request's tags. A coordinator rejects a record whose values differ from what it dispatched.
- The runner must check out the exact commit, by fetching it and verifying `HEAD`, not by branch name.

### 6. Signer

The worker signs every unit record with its advertised 10100 key, the same key that signs 30100 and 5101. Two keys must not be used:

- No key supplied by the requester. Hive-CI's 5402 is signed by an ephemeral key that the requester generates and sends to the worker as the `HIVE_CI_NSEC` secret ("Hive CI Loom Job Request (Kind 5100)" and "Security Considerations, 2. Ephemeral Keys"). The requester holds that key, so a 5402 is not evidence from the worker.
- No key the workload can reach. Loom passes decrypted secrets to the command as environment variables ("Subprocess Execution Model"). A signing key must never be passed that way to a process that runs workflow code.

### 7. Completeness, redelivery and dispatch-level failures

- The 5101 for an opted-in dispatch carries `["evidence", "unit-results/1"]`, a `["unit_result", "<5103 event id>"]` tag for every unit record, and `["units", "<count>"]`. A coordinator treats the set as complete only when it holds every listed record and the 5101. If the 5101 lacks the `evidence` tag, the worker did not honour the capability, and the coordinator must not derive per-unit results from that dispatch.
- The unit set is every job and cell the workflow declares, whether or not it ran. Units that never ran get a record with `termination=not_started`, so a missing unit is distinguishable from a lost record. The coordinator compares this set with its own parse of the workflow file at that commit. A missing or extra unit invalidates the evidence.
- A failure before any unit could run (clone, commit mismatch, workflow-hash mismatch, unparseable or unsupported workflow) is a 5101 with `success=false`, an `["error", ...]` reason, the `evidence` tag, and no unit records.
- Exactly one unit record per (dispatch, unit). The worker persists each signed record before publishing and retries the exact bytes, keeping the same event id, until relays reply `OK true`. A websocket send is not delivery. A second, different record for the same unit and dispatch is a protocol violation. Coordinators keep the first valid one and flag the worker. Within one dispatch, a unit is never re-run.

### 8. Progress

The existing 30100 is replaceable per dispatch and already cumulative, so per-unit state can go there with one repeatable tag:

```json
["unit_status", "<job id>", "<matrix JSON>", "pending|running|<terminal conclusion>", "<started_at or empty>"]
```

Each revision carries every unit. The first `running` revision lists all units as `pending`, which lets a coordinator compare the worker's plan with its own early. Progress is informational. Only a unit record establishes an outcome. Step-level progress is out of scope unless the maintainers want it.

### 9. Cancellation, timeout and interruption

- **5102 received.** The worker stops starting units. It stops the running unit and reaps it (processes and containers gone) before signing that unit's record as `cancelled` with `cancellation=ordinary`, plus `termination=forced` if it had to kill. Pending units get `cancelled` with `termination=not_started`. Then the 5101 follows.
- **Paid time exhausted.** This includes `max_duration`. Handled as for 5102, but with `timed_out`, and `termination=timed_out` for the unit that was running.
- **Worker restart mid-dispatch.** Records already published remain valid. If the worker persisted the dispatch, it publishes `unknown` for the unit that was running, `not_started` records for the rest, and the 5101. It does not re-run the unit. If it did not persist the dispatch, nothing more arrives, and the coordinator must report the missing units as unknown or interrupted, never as failed or passed.
- Loom's cancellation text says "Workers publish a Job Result event with status `cancelled`", but 5101 has no `status` tag. We would like that clarified (open question 3).

### 10. Payment

No change to pricing or the payment tags. Settlement stays per dispatch: the 5101 carries `change`, and unit records never carry payment. Partial completion does not alter the bill. The requester paid for execution time, whatever the unit outcomes. A coordinator must size the prepayment for the whole workflow, because the payment determines the timeout ("Payment Flow, 2"), and running out produces `timed_out` and `not_started` records rather than a refund per unit. Finalization after termination (signing and publishing the remaining records, uploading logs, publishing the 5101) must happen even when the budget is exhausted. Whether that time is billable is open question 4.

### Field mapping to the NIP-C1 Job Result (kind 9841)

This shows that each proposed field is generic per-job evidence. NIP-C1-only fields are produced by the coordinator, not by Loom.

| Proposed field | NIP-C1 Job Result field |
|---|---|
| `e` (5100 id), author | none. grasp-gitea uses them to find its own run, then adds the 9841 `q` quote of its Workflow Progress |
| `commit` | first `c` common tag (must equal the dispatched commit) |
| `workflow` path, sha256 | `w` common tag (path and SHA-256) |
| `unit` job id | `job` |
| `unit` matrix | none. NIP-C1 has one result per declared job. The coordinator combines cells into one conclusion |
| `name` | `name` |
| `conclusion` | `conclusion` (after combining cells. `unknown` has no NIP-C1 conclusion and is handled by the coordinator) |
| `termination` | `exec-termination` (`not_started`, `forced`, `timed_out`) |
| `cancellation` | `exec-cancellation` |
| `skip_reason` | `skip-reason` (NIP-C1 defines only `condition`) |
| `continue_on_error` | none. The coordinator uses it for the workflow aggregate |
| `started_at` | `started_at` |
| `ended_at` | none directly. NIP-C1's `created_at` is the completion time |
| `step` | `step` (same offset convention) |
| `exit_code` | `exit_code` |
| `log`, `log_status` | `logs`, `exec-logs`. The 9841 `content` tail is taken from the verified log |
| `artifact` | `artifact` (Blossom URL, filename, name) |
| `runner` | `runs_on` |

NIP-C1 fields with no Loom counterpart, produced or omitted by the coordinator: the Workflow Progress `q` quote, `x` and `f` (Nix allocations only), `output`/`output-omitted`, and `queued_at`.

## What the worker must do to produce truthful outcomes

Running act over the whole workflow, or passing `-j <job>`, and reading its exit code or JSON log is not enough (see Problem). A runner that claims this capability needs to do the following, or something equivalent such as a corrected act:

1. **Run each unit separately.** Plan the workflow itself. For each job and each matrix cell, generate a workflow file that contains only that job with a singleton matrix, and invoke a pinned act on it. One invocation then has exactly one outcome.
2. **Schedule in the runner.** Evaluate `needs`, `if:`, `fail-fast` and job-level `continue-on-error` in the runner, not in act, and record a `skipped` unit with its reason when a job does not run.
3. **Cross-check the observation.** For each invocation, accept act's single terminal record for that job and cell only if it agrees with the invocation's exit status. If they disagree, or there is no record, the result is `unknown`, not a guess.
4. **Take cancellation and timeout from the supervisor.** A unit is `cancelled` or `timed_out` because the runner stopped it and confirmed teardown, not because act printed `failure` after a signal.
5. **Keep the evidence channel apart.** Run workflow steps as a different, unprivileged user in a separate session. They must not be able to write to the stream or files the runner reads outcomes from. In particular, a step that prints JSON shaped like act's log must not be able to create a record.
6. **Refuse what it cannot observe.** Report workflow features the runner cannot execute and observe correctly as `startup_failure` for the dispatch, rather than running them and guessing.

grasp-gitea does this today for local execution. The code is in https://github.com/chebizarro/grasp-gitea:

- `internal/graspci/workflow/act_plan.go`: `ActCell.Manifest` and `IsolatedManifest` generate the one-job, one-cell workflow, with steps run under a separate UID and session and their output discarded.
- `internal/graspci/act_schedule.go`: `executeActPlan` handles `needs`, conditions, fail-fast, tolerated failure and combining cells.
- `internal/graspci/act_evidence.go`: `ParseActInvocationEvidence` requires exactly one terminal record for the expected job and cell, agreeing with the exit code.
- `internal/graspci/act_executor.go`: `runUnit` derives cancellation and timeout from the sandbox supervisor.
- `docs/deploy/grasp-parity.md`, section "Parity act executor manifest", lists the supported and refused workflow features.
- `docs/analysis/act-structured-evidence-spike.md` records the act findings.

The adapter supports only shell `run` steps, static string matrices and literal conditions. It refuses `uses:` actions, among other features. A Loom runner may support more, provided it can still observe each unit.

## Compatibility

- **Old coordinators and other clients.** They never send `["evidence", ...]`, so a capable worker behaves exactly as today. Unknown tags on 10100, 30100 and 5101 and an unknown kind are ignored. The Loom specification does not say so explicitly, but it is the usual Nostr convention and how grasp-gitea's own parser behaves.
- **Workers without the capability.** They do not advertise the feature, so a new coordinator does not select them. If one is sent an opted-in request anyway, it ignores the tags and returns an ordinary 5101 without `["evidence", ...]`. The coordinator then treats the dispatch as having no per-unit evidence and must not invent any.
- **5101 meaning is unchanged.** `success`, `exit_code`, `duration`, `stdout`/`stderr` and `change` keep their meaning for the whole command. For an opted-in dispatch, `success=true` means every unit concluded `success`, `skipped`, or `failure` under `continue_on_error`.
- **Hive-CI 5401/5402 are unchanged.** A worker may still publish 5402 for clients that use it.

## Security considerations

- **Forgery by workflow code.** Workflow code is untrusted and runs on the worker. The runner that observes outcomes must sit outside the workload's trust boundary: separate user, separate session, no write access to the evidence channel, no access to the worker key or to secrets the worker core holds. Workload stdout and stderr are logs and are never parsed for evidence.
- **Who vouches.** A unit record is a claim by the worker key. It is not hardware attestation. A coordinator should trust it only as far as it trusts that worker: grasp-gitea uses an explicit allowlist of worker keys, and might in future also require a declared isolation class for untrusted contributors' code. The requester never holds the signing key, unlike Hive-CI's `HIVE_CI_NSEC`.
- **Binding and replay.** Records are bound to one dispatch by `e`, and to what the runner observed by `commit` and `workflow`. Records from another dispatch, another worker, another commit or another workflow file are rejected. Event ids make redelivery idempotent.
- **What a coordinator must verify:**
  - signature, and that the author is the selected worker;
  - `e` and `p` equal its own dispatch;
  - `commit` and `workflow` equal what it dispatched;
  - the unit set equals its own parse of the workflow at that commit;
  - conclusions are from the defined set and consistent with timings: `not_started` has none, and `started_at` ≤ `ended_at` ≤ `created_at`, with `started_at` after the 5100;
  - a unit whose prerequisite failed is not reported as having run successfully, unless the prerequisite tolerated its failure;
  - the SHA-256 of every log and artifact it fetches;
  - the 5101 index before treating the dispatch as complete.
- **What a coordinator cannot verify:** that the commands really ran as claimed inside the worker. That remains trust in the operator.
- **Secrets.** The existing rule stands: decrypted secrets must not appear in logs, status content, or unit records.

## Open questions for the maintainers

1. Does a per-unit result belong in core Loom (generic `unit`, with the CI meaning defined in Hive-CI), or entirely in the Hive-CI profile? We have proposed the first, because the shape (sub-units of one dispatch, each with a conclusion, timing and content-addressed output) is not CI-specific.
2. Is kind 5103 acceptable, or is there a preferred number? Loom's existing 5101 and 5102 are not requests, although NIP-90 reserves 5000-5999 for job requests.
3. What does a cancelled job's 5101 carry? The cancellation section mentions a `status` of `cancelled` on the Job Result, but 5101 defines only `success`. Should cancellation be `success=false` with `["error", "cancelled"]`, or a new tag?
4. Is time spent after termination, publishing the remaining records and uploading logs, billable? It affects whether a requester can rely on records for units cut off by the timeout.
5. Capability advertisement: should the specification adopt a `feature` tag, or the `capabilities` object that the Cascadia fork puts in 10100 `content`?
6. Should the capability attach only to the `loom-ci` command, or also to the legacy `ci/workflow-run` selector while it is still accepted?

## The other half of this change (grasp-gitea)

Once Loom workers can provide this, grasp-gitea will move its parity Loom dispatch records and Cashu settlement receipts from per-bridge SQLite into the shared Postgres CI ledger, so a replacement bridge can recover them. It will bind one Loom dispatch key to one NIP-C1 run in a durable record written before any payment or publication. It will then accept remote act only from workers that advertise the capability, verify each unit record as above, and derive its NIP-C1 job results from those records, refusing rather than fabricating results when the evidence is missing.
