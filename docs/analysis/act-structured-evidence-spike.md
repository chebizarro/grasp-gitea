# Q3: act structured job evidence

**Finding:** Do not advertise NIP-C1 act on the strength of stock act's JSON logs. `nektos/act` **v0.2.99**, commit `9ae6f10002ba61c3af7112d2a2df1458e22d872a`, exposes real job IDs, matrix values, and some outcomes, but it did not reliably distinguish matrix outcomes, honor job-level tolerated failure, or identify cancelled execution. W0 pins this as the **investigated** release, not an approved executor. W11 still needs a verified structured interface and cleanup evidence; no executor change lands in W0.

## Setup

Used the [upstream v0.2.99 release](https://github.com/nektos/act/releases/tag/v0.2.99), Darwin arm64 artifact SHA-256 `53e650238211e6af86458c252e896dac30497eb16fecf08dd7fef4d9ce6eec5b`, verified before extraction. `act --version` returned `act version 0.2.99`. Ran trivial workflows in a disposable Git repository with a clean HOME and a restricted environment. These were real host-mode steps (`-P w0-host=-self-hosted`), not dry runs or Docker/VM qualification. No third-party actions, production inputs, or credentials. The CLI command was:

```sh
act push -W .github/workflows/outcomes.yml -P w0-host=-self-hosted --json -v --rm
```

```yaml
name: w0-outcomes
on: push
jobs:
  matrix-probe:
    strategy:
      fail-fast: false
      max-parallel: 1
      matrix:
        cell: [bad, good]
    runs-on: w0-host
    steps:
      - run: test "${{ matrix.cell }}" = good
  condition-skip:
    if: ${{ false }}
    runs-on: w0-host
    steps:
      - run: exit 99
  tolerated:
    continue-on-error: true
    runs-on: w0-host
    steps:
      - run: exit 7
```

Ran the same file with `-j tolerated` to isolate job-level tolerance. For cancellation, ran a separate push workflow with one `interrupt-probe` job on `w0-host` and one step `echo W0_READY; exec /bin/sleep 120`. A supervisor sent SIGINT to act when it received the structured raw-output record for `W0_READY` from that job. A bounded watchdog was only for failure, not the cancellation trigger.

## Observations

Selected structured fields below omit formatting and timestamps. Exit codes are from `act`, not the logging wrapper.

| Probe | Structured evidence | Exit | Assessment |
|---|---|---:|---|
| Matrix | `jobID=matrix-probe, matrix={cell:bad}, jobResult=failure`; then `jobID=matrix-probe, matrix={cell:good}, jobResult=failure` even though the good cell's command succeeded | 1 | Real identity, wrong second outcome |
| Conditional skip | `jobID=condition-skip, matrix={}, level=debug, jobResult=skipped`; exit-99 step did not execute | 1 (same workflow) | Structured skip available with `-v` |
| Job-level tolerance alone | `jobID=tolerated, matrix={}, jobResult=failure` following step exit 7 | 1 | Real failure, but CLI did not tolerate it at workflow level |
| SIGINT after start | `raw_output=true, jobID=interrupt-probe, msg="W0_READY\n"`, followed by `jobResult=failure` | 1 | Failure record is not a cancelled outcome or proof of cleanup |

The source explains the distinction between logs and an outcome interface. [`cmd/root.go:390`](https://github.com/nektos/act/blob/9ae6f10002ba61c3af7112d2a2df1458e22d872a/cmd/root.go#L390) installs a JSON log formatter. [`pkg/runner/job_executor.go:159–182`](https://github.com/nektos/act/blob/9ae6f10002ba61c3af7112d2a2df1458e22d872a/pkg/runner/job_executor.go#L159-L182) seeds the matrix result from the shared job result, then uses that same value in its final record. The path emits `success`/`failure` rather than a distinct cancellation result. [`pkg/runner/run_context.go:878`](https://github.com/nektos/act/blob/9ae6f10002ba61c3af7112d2a2df1458e22d872a/pkg/runner/run_context.go#L878) logs `skipped` at debug level on a false job condition.

The historical `ngit-ci` guide (`66d5db182658f133c64090b042c02ebd73ad4dbf:docs/act-workflows.md`, lines 235–260, 362–366, 541–546) describes static matrices, optional structured step summaries, per-cell artifact attribution and a separate timeout diagnostic. Those are historical implementation claims, not proof that v0.2.99 can supply correct terminal job evidence. NIP-C1 requires a declared job ID and real Job Result conclusion; tolerating a failure affects the aggregate, not the published job conclusion. Do not infer either a successful matrix cell or a cancelled job from the workflow exit code. The spike establishes a blocker for this release's stock CLI, not the impossibility of a corrected runner or instrumented adapter.
