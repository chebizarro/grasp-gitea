#!/bin/sh
# Usage: sh internal/graspci/nixprovider/check-rust-wire.sh /path/to/pinned/ngit-ci
set -eu
pin=8b2b76914e343b316f608989e3e334065f6961b2
root=$(CDPATH='' cd -- "$(dirname "$0")/../../.." && pwd -P)
ref=$(CDPATH='' cd -- "${1:?pass the pinned ngit-ci checkout}" && pwd -P)
[ "$(git -C "$ref" rev-parse HEAD)" = "$pin" ] && git -C "$ref" diff --quiet HEAD || {
    echo "expected a clean tracked ngit-ci checkout at $pin" >&2; exit 1;
}
scratch=$(mktemp -d "${TMPDIR:-/tmp}/w12-rust-wire.XXXXXX")
trap 'rm -r -- "$scratch"' EXIT
mkdir "$scratch/src"
python3 - "$scratch" "$ref" <<'PY'
import json, pathlib, sys
scratch, reference = map(pathlib.Path, sys.argv[1:])
(scratch / 'Cargo.toml').write_text('''[package]
name = "w12-wire-check"
version = "0.1.0"
edition = "2021"
[dependencies]
anyhow = "1"
nostr = "=0.45.7"
serde_json = "1"
ngit-ci-nix-provider-protocol = { path = ''' + json.dumps(str(reference / 'crates/nix-provider-protocol')) + ' }\n')
PY
cp "$ref/Cargo.lock" "$scratch/Cargo.lock"
cat > "$scratch/src/main.rs" <<'RS'
use ngit_ci_nix_provider_protocol::{AllocationCancellation, JobAllocation, JobProgress, JobResult};
use nostr::prelude::Event;
fn main() -> anyhow::Result<()> {
    let data: serde_json::Value = serde_json::from_reader(std::io::stdin().lock())?;
    let ad: Event = serde_json::from_value(data["advertisement"].clone())?;
    let alloc: Event = serde_json::from_value(data["allocation"].clone())?;
    let parsed = JobAllocation::parse(&alloc, &ad)?;
    if let Some(event) = data.get("result") {
        JobResult::parse(&serde_json::from_value(event.clone())?, &alloc, &ad)?;
    }
    if let Some(event) = data.get("progress") {
        JobProgress::parse(&serde_json::from_value(event.clone())?, &parsed)?;
    }
    if let Some(event) = data.get("cancellation") {
        AllocationCancellation::parse(&serde_json::from_value(event.clone())?, &ad)?;
    }
    Ok(())
}
RS
cargo +"${W12_RUST_TOOLCHAIN:-1.97.1}" build --manifest-path "$scratch/Cargo.toml" --target-dir "$scratch/target"
cd "$root"
NGIT_CI_WIRE_CHECKER="$scratch/target/debug/w12-wire-check" go test -count=1 -v ./internal/graspci/nixprovider -run '^TestNixProvider(WireInterop|RestartAndCancellation)$'
