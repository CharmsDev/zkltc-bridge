---
title: Drive the local bridge canister from a quote to an open order without Litecoin or Ethereum
date: 2026-12-26
category: developer-experience
module: Local icp network for the bridge and UI
problem_type: developer_experience
component: development_workflow
severity: medium
applies_when:
  - Testing the UI or a client against the real bridge canister on a local icp network
  - A check needs a quote, a held deposit, or an open order, and no Litecoin node or Ethereum light client is running
symptoms:
  - "`open_route` returns `Waiting` with `the root key is not cached yet`"
  - "`open_route` returns a deposit address but no quote"
  - "`credit_ltc` fails because the configured `finality_litecoin` canister does not exist locally"
  - Credited deposits stay held and no order opens
  - "Setting `v16_falcon_pubkey` to arbitrary bytes fails with `InvalidFalconPubkey`"
tags: [icp, local-network, bridge-canister, mock-finality, write-once-pins, ui-testing]
---

# Drive the local bridge canister from a quote to an open order without Litecoin or Ethereum

## Context

`icp deploy` on a local network installs the bridge with the init args in `icp.yaml`. That gets a deposit address and nothing else. A UI check that wants a minimum, a held deposit, or an order's progress runs into these gaps, found while verifying the bridge UI in [PR #4](https://github.com/CharmsDev/zkltc-bridge/pull/4) and the canister changes in [PR #5](https://github.com/CharmsDev/zkltc-bridge/pull/5):

1. `open_route` returns `Waiting` until a controller or relayer call caches the canister's root key. Once the key is cached, `open_route` returns no quote until the canister has fee bounds and fresh fee inputs.
2. The local init args name the mainnet `finality_litecoin` principal, `jgsgy-rqaaa-aaaay-aagka-cai`. It does not exist on a local network, so `credit_ltc` cannot certify a deposit.
3. Credits are held, and no order opens, until all three write-once pins are set: `zkltc_identity`, `spell_vk` and `v16_falcon_pubkey`. `config()` shows them.
4. `v16_falcon_pubkey` must parse as a 1,793-byte Falcon-1024 verifying key (`canister/src/config.rs`, `falcon_pubkey`), so placeholder bytes are rejected.

## Guidance

Run these from the repo root after `icp network start -d && icp deploy --yes`.

**Root key.** `credit_ltc` caches the root key before it reads the transaction's outputs. So one call as the deploying identity, a controller, warms the cache. The transaction can be any one that pays no bridge address:

```bash
icp canister call bridge credit_ltc '(record { tx = blob "\02\00\00\00\01\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\00\00\00\00\00\ff\ff\ff\ff\01\e8\03\00\00\00\00\00\00\00\00\00\00\00";
  tx_index = 0 : nat32; block_hash = blob "<32 zero bytes>"; merkle_branch = vec {} }, null, vec {})'
```

It credits nothing and needs no finality canister.

**Quote.** Call `set_fee_bounds` with a `FeeBounds` record, then `post_fee_inputs` with values inside the bounds. A small `quote_ttl_secs`, such as 20, lets a test watch quotes expire and refresh. Posting a different `ltc_feerate_kvb` moves the minimum.

**Finality.** Build `mock_finality_litecoin`, which CI builds too. Install it on a new canister. Then reinstall the bridge with the `icp.yaml` init args, with `finality_litecoin` swapped for the mock's id:

```bash
cargo build --locked --release --target wasm32-unknown-unknown -p mock_finality_litecoin
mock=$(icp canister create --detached -q)
icp canister install "$mock" --wasm target/wasm32-unknown-unknown/release/mock_finality_litecoin.wasm
args=$(sed -n '/init_args: |/,/})/p' icp.yaml | sed '1d' |
  sed "s/finality_litecoin = principal \"[a-z0-9-]*\"/finality_litecoin = principal \"$mock\"/")
icp canister install bridge --mode reinstall --yes --args "$args"
```

**Deposit.** Build a Litecoin transaction with one output that pays the route's deposit `scriptPubKey`. `open_route` returns it as `route.deposit`. Mark its txid final on the mock, then credit it. The mock certifies any marked txid and checks no block, so a zero block hash and an empty Merkle branch work:

```bash
icp canister call "$mock" mark_final '(blob "<txid escapes>", 100 : nat64)' \
  --candid mocks/finality_litecoin/finality_litecoin.did
icp canister call bridge credit_ltc '(record { tx = blob "<tx escapes>"; tx_index = 0 : nat32;
  block_hash = blob "<32 zero bytes>"; merkle_branch = vec {} }, null, vec { "<0x destination>" })'
```

The third argument names the route's Ethereum destination. `open_route` stores nothing, so the first credit to a deposit address stores its route. The txid is the double SHA-256 of the raw transaction, in internal byte order. A deposit below the route's minimum, or any deposit before launch, shows up in `held`.

**Launch.** Set the pins with an upgrade. The Falcon key must be real. Print the fixture key from the `fixtures` feature of `zkltc_bridge` with `hex::encode(&zkltc_bridge::ltc::fixtures::falcon_keypair().1)`, in a scratch crate that depends on `canister/` with `features = ["fixtures"]`. Then:

```bash
icp canister install bridge --mode upgrade --args '(opt record {
  zkltc_identity = opt blob "<32 bytes>"; spell_vk = opt blob "<32 bytes>";
  v16_falcon_pubkey = opt blob "<1,793-byte key>" })'
```

The next credit that reaches the minimum opens an order. Deposits held from before launch wait for `open_order` with their route id (`no_placeholder_opens_before_the_spell_pins` in `canister/src/orders/tests/to_eth.rs`). In PR #4's run, crediting 1.5 LTC opened order 0 at the `Placeholder` step, with gross 150,000,000, fee 750,000 and net 149,250,000 litoshis.

**Reset.** The pins are write-once, and an upgrade cannot clear them. To get back to the not-live state, reinstall the bridge with the mock init args again and re-run the fee calls. A reinstall drops every route, deposit and order.

## Why This Matters

Without these steps, a local check can show only a deposit address. The minimum, the held-deposit message, the launch notice and order progress each need canister state that no local chain produces. Every gap above fails quietly or with a terse error, so each one costs its own investigation.

## When to Apply

- Use this for end-to-end checks of the UI or any client of the bridge's public API on a local network.
- It does not exercise the relayer, Ethereum proofs or signing. Orders stop at their first step because nothing advances them.

## Examples

`icp canister call` prints Candid text only. `--output` takes `auto`, `candid`, `text` or `hex`, not JSON. To pass bytes back in, convert hex to Candid blob escapes, for example `sed 's/../\\&/g'`. To read a blob out, strip the `\` escapes from the Candid text.

## Related

- [PR #4](https://github.com/CharmsDev/zkltc-bridge/pull/4), the bridge UI, used this setup for its browser checks. It is open as of this writing.
- `mocks/finality_litecoin/finality_litecoin.did` documents `mark_final`.
