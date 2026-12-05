#!/bin/sh
# Usage: sh internal/graspci/check-bunker-rust-wire.sh /path/to/pinned/ngit-ci
set -eu
pin=8b2b76914e343b316f608989e3e334065f6961b2
root=$(CDPATH='' cd -- "$(dirname "$0")/../.." && pwd -P)
ref=$(CDPATH='' cd -- "${1:?pass the pinned ngit-ci checkout}" && pwd -P)
[ "$(git -C "$ref" rev-parse HEAD)" = "$pin" ] &&
    git -C "$ref" diff --quiet HEAD -- Cargo.lock src/secret_sealing.rs || {
    echo "expected a clean sealing source and lock at $pin" >&2
    exit 1
}
scratch=$(mktemp -d "${TMPDIR:-/tmp}/ci-bunker-wire.XXXXXX")
trap 'rm -r -- "$scratch"' EXIT
mkdir "$scratch/src"
cp "$ref/Cargo.lock" "$scratch/Cargo.lock"
cp "$ref/src/secret_sealing.rs" "$scratch/src/secret_sealing.rs"
cat >"$scratch/Cargo.toml" <<'TOML'
[package]
name = "ci-bunker-wire"
version = "0.1.0"
edition = "2024"
[dependencies]
anyhow = "=1.0.104"
bech32 = "=0.12.0"
nostr = { version = "=0.45.7", features = ["nip44", "nip46"] }
nostr-sdk = "=0.45.6"
nostr-connect = "=0.45.3"
sha2 = "=0.10.9"
tokio = { version = "=1.54.1", features = ["full"] }
zeroize = "=1.9.1"
serde_json = "1"
TOML
cat >"$scratch/src/main.rs" <<'RS'
#[allow(dead_code)]
mod secret_sealing;
use nostr::prelude::*;
use serde_json::{Value, json};
use std::collections::HashSet;

fn main() -> anyhow::Result<()> {
    let go: Value = serde_json::from_reader(std::io::stdin().lock())?;
    let input = &go["scope"];
    let nb = go["nbunksec"].as_str().unwrap();
    secret_sealing::validate_nbunksec(nb)?;
    assert_eq!(secret_sealing::sanitize_nbunksec(nb)?, nb);
    let user = SecretKey::parse(&format!("{:064x}", 1))?;
    let public = Keys::new(user.clone()).public_key();
    let wrap_from = input["ephemeral_pubkey"].as_str().unwrap();
    let wrap = input["ciphertext"].as_str().unwrap();
    let scope = SecretKey::parse(&nip44::decrypt(&user, &PublicKey::parse(wrap_from)?, wrap)?)?;
    assert_eq!(Keys::new(scope.clone()).public_key().to_hex(), input["scope_pubkey"]);
    assert_eq!(public.to_hex(), input["bunker_user_pubkey"]);
    let mut seen = HashSet::from([wrap_from]);
    let values = go["values"].as_array().unwrap();
    assert_eq!(values.len(), 2);
    for (value, want) in values.iter().zip(["Go sealed one", "Go sealed two"]) {
        let from = value["ephemeral"].as_str().unwrap();
        anyhow::ensure!(seen.insert(from), "reused test-envelope ephemeral key");
        assert_eq!(nip44::decrypt(&scope, &PublicKey::parse(from)?, value["ciphertext"].as_str().unwrap())?, want);
    }
    let (scope, wrapped) = secret_sealing::generate_scope_key(&public)?;
    let mut result = Vec::new();
    let mut seen = HashSet::from([wrapped.ephemeral_pubkey]);
    for plaintext in ["Rust sealed one", "Rust sealed two"] {
        let value = secret_sealing::seal_value(&scope, &wrapped, plaintext)?;
        assert!(seen.insert(value.ephemeral_pubkey));
        result.push(json!({"ephemeral":value.ephemeral_pubkey.to_hex(),"ciphertext":value.ciphertext}));
    }
    println!("{}", json!({"nbunksec":secret_sealing::sanitize_nbunksec(nb)?,"scope":{
        "scope_pubkey":scope.to_hex(), "bunker_user_pubkey":wrapped.user_pubkey.to_hex(),
        "ephemeral_pubkey":wrapped.ephemeral_pubkey.to_hex(), "ciphertext":wrapped.ciphertext
    }, "values":result}));
    Ok(())
}
RS
cargo +"${W12_RUST_TOOLCHAIN:-1.97.1}" build --manifest-path "$scratch/Cargo.toml" --target-dir "$scratch/target" --quiet
cd "$root"
GRASP_BUNKER_WIRE_CHECKER="$scratch/target/debug/ci-bunker-wire" go test -count=1 -v ./internal/graspci -run '^Test(CIBunkerPinnedRustWire|CISecretPlaintextRejectsExtraField)$'
