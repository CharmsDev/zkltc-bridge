---
title: Check a bridge upgrade against the previous release's wasm on a local icp network
date: 2026-12-26
category: developer-experience
module: bridge canister upgrades
problem_type: developer_experience
component: development_workflow
severity: medium
applies_when:
  - A change adds a version to a stored record, a stable memory region, or a cached value that the old code never wrote
  - A change replaces a threshold ECDSA call with a key the canister derives itself
symptoms:
  - "`icp canister call aaaaa-aa ecdsa_public_key` fails with `canister_not_found` for a canister that exists"
  - The management canister's reply prints fields as hashes such as `881_350_601` instead of `public_key`
retire_when: "icp-cli routes management-canister calls that the IC accepts only from canisters without `--proxy`. Check by running the `ecdsa_public_key` call below without `--proxy` against a local network."
tags: [icp-cli, upgrade, stable-memory, threshold-ecdsa, management-canister, proxy-canister, pocket-ic]
---

# Check a bridge upgrade against the previous release's wasm on a local icp network

## Context

The PocketIC upgrade tests in `pocket-tests/tests/pocket_ic/upgrade.rs` upgrade the head wasm to itself. The record fixtures under `canister/src` decode bytes that the head's copies of the old types wrote, such as `RouteV1` and `ControlsV1`. Neither test runs the code that is actually deployed. [PR #5](https://github.com/CharmsDev/zkltc-bridge/pull/5) changed stored routes, controls and config, and it replaced fetched wallet keys with keys derived from a cached root. So it was checked once by installing the `main` wasm, giving it state, and upgrading it in place to the branch.

## Guidance

Build the base commit in its own worktree and target directory, as in [the shared target directory learning](../test-failures/shared-cargo-target-dir-across-worktrees.md):

```bash
git worktree add --detach /tmp/old-bridge <base-sha>
(cd /tmp/old-bridge && unset CARGO_TARGET_DIR && cargo build --locked --release --target wasm32-unknown-unknown -p zkltc_bridge)
cargo build --locked --release --target wasm32-unknown-unknown -p zkltc_bridge
```

From the repository root, start the local network with `icp network start -d`. Create a canister that no project entry owns, install the old wasm with the old init args, and call it through the old Candid file:

```bash
id=$(icp canister create --detached -q | tail -1)
icp canister install "$id" --wasm /tmp/old-bridge/target/wasm32-unknown-unknown/release/zkltc_bridge.wasm --mode install --args "$OLD_INIT"
icp canister call "$id" open_route '(variant { Ethereum = "0x22…22" })' --candid /tmp/old-bridge/canister/zkltc_bridge.did
```

Record what the old code returns, including the keys from `controls` and each `deposit_key`. Then upgrade with the head wasm and `--args "()"`, and read the same state back through `canister/zkltc_bridge.did`.

To check a key that the canister derives itself, ask the management canister for the same key. With icp-cli 1.11.0, a direct call to `ecdsa_public_key` fails, and the call works through the local network's proxy canister. Set `canister_id` to the bridge. A hand-written Candid file names the reply's fields:

```bash
proxy=$(icp network status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["proxy_canister_principal"])')
cat >/tmp/mgmt.did <<'EOF'
type ecdsa_curve = variant { secp256k1 };
service : { ecdsa_public_key : (record { canister_id : opt principal; derivation_path : vec blob; key_id : record { curve : ecdsa_curve; name : text } }) -> (record { public_key : blob; chain_code : blob }) }
EOF
icp canister call aaaaa-aa ecdsa_public_key \
  "(record { canister_id = opt principal \"$id\"; derivation_path = vec { $PATH_BLOBS }; key_id = record { curve = variant { secp256k1 }; name = \"dfx_test_key\" } })" \
  --candid /tmp/mgmt.did --proxy "$proxy"
```

For a deposit route, `$PATH_BLOBS` holds the four elements that `DerivationPath::deposit` in `canister/src/ecdsa.rs` builds: `zkltc-bridge/v1`, `deposit`, the tag `\01` for an Ethereum destination or `\02` for a Litecoin one, and the destination bytes.

## Why This Matters

This check is the only one that runs the deployed code's writes. For PR #5, it showed that a route the `main` wasm stored still reads, with its deposit key, and that the audit log survives the upgrade. It showed that a V2 config loses its implementation pin, and that V1 controls load with no root key. It showed that `open_route` waits until a relayer call caches the root key. After that cache, the derived gas wallet and treasury keys equal the keys the old code fetched, and a new route's derived key equals the management canister's.

Without `--proxy`, the call fails with `canister_not_found: The specified canister does not exist`. That reads as a wrong canister id, but the bridge exists. Without `--candid`, icp prints the reply's fields as hashes. So a script that matches `public_key =` finds nothing.

## When to Apply

- Before a release that changes a stored record, a memory region, or how a key is obtained. A head-to-head upgrade cannot show what the deployed code wrote.

## Examples

The PR #5 run used a Python script that wrapped these commands. Its 12 checks are in the [verification comment on PR #5](https://github.com/CharmsDev/zkltc-bridge/pull/5). The detached canister and the local network stay up until `icp network stop`.

## Related

- [A shared CARGO_TARGET_DIR across git worktrees runs another worktree's test binary](../test-failures/shared-cargo-target-dir-across-worktrees.md)
