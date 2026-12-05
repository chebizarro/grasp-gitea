# W11: act v0.2.99 single-job observations

These are executor probes, not NIP-C1 or Loom qualification. No repository workflows, production credentials, relays, or third-party actions were used. The [upstream v0.2.99 release](https://github.com/nektos/act/releases/tag/v0.2.99), commit `9ae6f10002ba61c3af7112d2a2df1458e22d872a`, supplied both binaries. Verified release archive SHA-256: Darwin arm64 `53e650238211e6af86458c252e896dac30497eb16fecf08dd7fef4d9ce6eec5b`; Linux arm64 `e7544abd0d74a06fd63a158a45c0f935c54a3f8759bf4c615034b1eb66d3a950`.

## Host-mode command-line probes

Used a temporary Git repository, a clean HOME, restricted PATH, a nonexistent Docker endpoint, and `act push -W .github/workflows/p.yml -P lab=-self-hosted --json -v --rm -j <job>` on Darwin arm64. Inspected top-level JSON `jobID`, `matrix`, `jobResult` and `raw_output` plus the CLI exit code.

| Probe | CLI exit | Terminal evidence |
| --- | ---: | --- |
| Static matrix `cell: [bad, good]`, select `--matrix cell:good`; step tests `matrix.cell == good` | 0 | `matrix`, `{cell:good}`, `success` |
| Same, select `--matrix cell:bad` | 1 | `matrix`, `{cell:bad}`, `failure` |
| Same, select absent cell | 0 | No job terminal record |
| Job `output` writes `answer=42` to `$GITHUB_OUTPUT` | 0 | `output`, `success` |
| `-j dependent`, with `needs: output` and a step checking `needs.output.outputs.answer == 42` | 0 | **Both** `output` and `dependent` ran and reported success |
| Job with `services: {redis: {image: redis}}` and no service check | 0 | Job success did not establish Redis was provisioned |
| Step prints JSON shaped like a job record | 0 | Output was nested in `msg` with `raw_output:true`; the actual terminal record was separate |

Selecting a job in the original DAG does not establish a single invocation boundary. The adapter must generate a manifest with exactly one eligible execution unit. CLI exit alone is insufficient even for a matrix-filtered invocation. A job result must match the invocation's identity/cell and its exit, not merely be the last structured line.

## Disposable Linux container probes

Ran the Linux arm64 act binary with Docker Desktop engine 29.8.2 and `debian:trixie-slim`; each probe started a distinct unprivileged container (UID/GID 65534, all capabilities dropped, no-new-privileges, no network, one CPU, 256 MiB RAM, 64 pids, read-only root and read-only fixture mount, 32 MiB tmpfs). Nothing mounted the repository, host credentials, bridge sockets or the Docker socket. The fixed command ran from `/tmp` with a clean HOME and `env -i HOME=/tmp/home PATH=/usr/bin:/bin`, passing `-P lab=-self-hosted --container-daemon-socket=- --no-cache-server --json -v --rm -j single` to act. `--no-cache-server` is significant: with it omitted, the no-network container failed before any job with `listen tcp: lookup <nil>: no such host`.

| Isolated manifest | Exit | Evidence |
| --- | ---: | --- |
| Step asserts a synthetic host environment variable is absent and the Docker socket does not exist | 0 | `single/success` |
| Step exits 7 | 1 | `single/failure` |
| Same, job-level `continue-on-error: true` | 1 | `single/failure`; tolerance must be applied outside act |
| Job `if: ${{ false }}`, with an exit-99 step | 0 | `single/skipped` |
| Step reads former prerequisite `needs.output.outputs.answer` in a manifest without that prerequisite | 1 | `single/failure`; value did not survive invocation boundary |
| Step requires nonempty Actions artifact runtime URL/token with no artifact server configured | 1 | `single/failure`; no default artifact endpoint in this configuration |
| Service declaration and step checking `job.services.redis.id` | 1 | `single/failure`; no usable service context |
| Job-level local reusable workflow, one inner `hidden` job | 0 | The reported ID was `hidden`, not the declared caller `single` |
| Step emits `W11_READY` then blocks; supervisor removes the exact container on observing that structured raw output | 137 | Docker removal exited 0; cancellation comes from the supervisor and cleanup receipt, not act's exit code |

Job outputs/`needs` expressions, cross-job artifacts, services, and reusable workflows are not established for a split executor. They need an explicit refusal unless a supported configuration has separately validated bindings and evidence. The test boundary is one invocation, not one whole workflow; job-level skips and tolerated-failure policy still belong to the adapter. This experiment does not establish adversarial log provenance, process-loss recovery, hardware isolation for ordinary contributor PRs, a working installed executor, or a Loom adapter. Temporary probe directories and containers were removed; no volumes were created.

## Automated component test

Set `W11_TEST_LINUX_ACT` to the absolute path of the verified Linux act binary, preload `debian:trixie-slim` for the corresponding architecture on a disposable Docker host, and run `go test -count=1 -v ./internal/graspci -run '^TestActNIPC1JobEvidence$'`. The test uses real act invocations, checks adapter-owned skip and tolerance, obtains cancellation from a named container's removal after observed readiness, and verifies signed Job Results offline. Without the binary or runtime prerequisites the test reports a skip. `W11_TEST_LINUX_ACT` is a test input, not a bridge setting.

This checkpoint does not install a production executor. The standard bridge image supplies neither act nor a runtime. An operator lane needs a pinned binary and runner image, a way to enforce resource limits and obtain exact cleanup evidence, and separate hardware isolation before admitting ordinary contributor PRs. The test does not exercise coordinator dispatch, relay publication, restart, or Loom ownership.
