# W0 conformance data

`manifest.json` freezes the reference revisions and compatibility decisions. `nip-c1.jsonl` is a set of source-derived signed examples, not a trace from a live relay. No bridge codecs run at W0. The integrity test verifies the envelopes and manifest; W1 and W10 own policy and codec assertions, and the pinned Rust runtime interoperability tests are later gates.

- All keys are public fixture material only: the 32-byte big-endian scalars 1–9 denote owner, coordinator, provider, act, other author, allocation recipient, secret sender, secret recipient, and the unprivileged admission probe signer. Do not configure the probe signer as a relay owner. Only the fixture-only secret ciphertext needs those test keys at decode time. All network hints use reserved `.example` domains; do not contact them.
- `requires` names contextual events to make available (recursively). For admission-only cases, they are the visible accepted snapshot; `held` names separately supplied, invisible events. `observed_relay` is explicit when relevant. Run the cases independently at their recorded timestamps; they are not a single mutable relay history. Context such as the Git commit, authority and placement is supplied by the future harness; the data does not attest to live eligibility.
- Negative examples are also correctly signed. They exercise field grammar, binding or admission rather than merely invalid signatures. Treat `layer: relay-admission-only` as a relay assertion, not CI validation. For the pooled-author regression, the first quote names author A's desired `d`; the second adds author B to the kind's lookup with a different, nonexistent `d`. Only B's event at the desired `d` is available. The single-quote companion is rejected by both implementations because upstream does scope the initial query to the referenced authors.

## Profile gate matrix (not executed by these fixtures)

| Capability | Gate | Coverage to retain |
|---|---|---|
| Legacy GRASP-01, sidecar, Loom, tenant | `go test ./...` and `go test -tags full ./...`; GRASP-01 audit separately | Legacy admission, Git serving, mode defaults, relay feature boundary, dispatch, identity and placement |
| GRASP-02 | `TestGRASP02HistoryLiveHydration` | Negentropy and EOSE fallback, same-second frontier, reconnection, out-of-order Git hydration and restart |
| GRASP-03 | `TestGRASP03InboxTopology` | Scoped history/live, eligibility loss, inbox roles |
| GRASP-05 | `TestGRASP05ArchiveAdmission` | Blacklist precedence, archive match forms, write isolation and legacy archive behavior |
| GRASP-06 | `TestGRASP06SubmissionMatrix` and `grasp-audit` GRASP-06 | Event-first, Git-first, unknown target, exact binding, quotas and restart, idempotent mirroring |
| GRASP-08 | `TestGRASP08PrivateBoundary` | Authenticated two-peer relay/Git, revoked members, alternate ingress denial, profile exclusion |
| Lifecycle and Blossom | `TestRepositoryLifecycleRecovery`, `TestBlossomKeeperRetention` | Tombstones, fallback and recovery, shared digest claims, quota, verification |
| NIP-C1 and shared claims | `TestNIPC1GoldenEvents`, `TestCIServiceControlOrdering`, `TestCISecretFrontier`, `TestCISharedClaimAndRecovery`, `TestCIStatusMonotonic` | Exact event and attempt bindings, durable recovery and monotonic delivery |
| act / Loom and Nix | `TestActDiscoveryPrecedence`, `TestActNIPC1JobEvidence`, `TestLoomParityOwnership`, `TestNixProviderWireInterop`, `TestNixProviderRestartAndCancellation` | Real structured results, ownership, unchanged external providers |

The `act` pin is an investigated release, not conformance evidence. See the [Q3 spike](../../../docs/analysis/act-structured-evidence-spike.md).
