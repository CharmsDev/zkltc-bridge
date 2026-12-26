# zkLTC bridge design

This document explains how the bridge moves Litecoin to Ethereum as zkLTC and back. Later pull requests implement the canister, relayer, and UI logic it describes. The last section lists what PR #1 builds.

## Summary

- The user sends only LTC or only zkLTC. The bridge pays every network fee and takes one fee out of the bridged amount.
- The ICP canister `bridge` owns all authoritative state and all keys. It signs a transaction only after it checks the transaction itself.
- The Cloudflare Worker relayer is stateless. It moves data between the canister, the chains, and teeVM. It cannot move funds.
- zkLTC is the v2 [CharmsDev/zkltc](https://github.com/CharmsDev/zkltc) app at `0695a990`, a strict 1:1 peg. Locking LTC in a scroll mints the same amount of zkLTC. Burning zkLTC unlocks the same amount. The bridge adds custody of in-flight deposits, fee collection, and cross-chain delivery on top of that peg.
- Charms v16 at [CharmsDev/charms `78edd763`](https://github.com/CharmsDev/charms/commit/78edd763) moves zkLTC between Litecoin and Ethereum by beaming.

## Pinned dependencies

| Name | Value |
| --- | --- |
| zkLTC app | `t/<identity>/<vk>` (token) and `s/<identity>/<vk>` (scroll) |
| zkLTC vk | `1cc52ae3ced5413dc0aed252a68f0b7f707cfbd8ab739b0bfba4f883013927c3` |
| zkLTC identity | Unset until the v16 mainnet deploy and the zkLTC deploy finish. An init argument. |
| `finality_litecoin` | `jgsgy-rqaaa-aaaay-aagka-cai` |
| `scrolls_ethereum` | `j2w4j-gqaaa-aaaay-aagia-cai` |
| teeVM | `tacke-5iaaa-aaaay-aae4q-cai` |
| Charms proxy, Ethereum mainnet | `0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0` |
| Header relayer | <https://headers.charms.dev>, keeps `finality_litecoin` fresh |

One zkLTC unit is one litoshi. All amounts in this document are litoshis.

## User flow

The inspected repositories do not define a user flow, so this design defines these four steps.

1. Choose a direction and enter the destination address. LTC to zkLTC takes an Ethereum address. zkLTC to LTC takes a Litecoin address.
2. Get a quote and a deposit address. The quote shows the fee rule, the minimum amount, and an expiry time.
3. Send LTC, or send zkLTC with an ERC-20 `transfer`, to the deposit address from any wallet.
4. Track the status until the bridge delivers zkLTC or LTC to the destination.

Each destination has exactly one deposit address, and that address never changes. A user can send to it again later.

## LTC to zkLTC

1. The UI calls `open_route` with the Ethereum destination. The canister derives the Litecoin deposit address for that destination and returns it with a quote.
2. The user sends LTC to the deposit address.
3. When the deposit transaction has 24 blocks on top, the relayer submits its `FinalityProof` (raw transaction, index, block hash, Merkle branch). The canister calls `finality_litecoin.certify_final` and credits each output that pays a deposit address.
4. When the route's credited balance reaches the minimum, the canister opens an order. The order fixes `gross`, `fee`, and `net`, and reserves those deposit outputs.
5. Placeholder. The canister builds and signs an Ethereum `transact` with no inputs and one empty output owned by the gas wallet. Its salt is `SHA-256("zkltc-bridge/v1/placeholder" || order_id)`. The placeholder id is `keccak256("charms/ethereum/tx/v1" || chainid || proxy || keccak256(abi.encode(gas_wallet, salt)) || spell_cbor)`, so the canister knows it and its beam hash before the transaction lands. The relayer broadcasts the transaction.
6. Lock. After the placeholder is included, the relayer builds the Litecoin lock spell and proves it through teeVM. Output 0 carries `net` zkLTC, beams to the placeholder, and pays its dust to the treasury. Output 1 is a scroll that holds `net` litoshis. One more output pays the treasury. The canister checks the transaction and signs each deposit input. The relayer broadcasts it.
7. Lock finality. After 24 blocks the relayer submits the lock's `FinalityProof`. The canister calls `certify_final`. The relayer keeps the certificate, because the claim proof needs it.
8. Claim. The relayer proves the Ethereum claim spell. It spends the placeholder, takes the beamed lock output as that input's beam source, and creates one output owned by the destination with `net` zkLTC. The canister checks the calldata and signs it from the gas wallet. The relayer broadcasts it.
9. Delivered. The canister confirms that the claim output exists and is owned by the destination. The user sees the zkLTC ERC-20 balance. Wallets see that balance only after someone calls `ensureToken` once for the zkLTC app, which deploys its ERC-20 clone.

The canister locks the user's LTC only after the placeholder exists. If the Ethereum side cannot proceed, the LTC stays in the deposit outputs, and only the canister can spend them.

## zkLTC to LTC

1. The UI calls `open_route` with the Litecoin destination. The canister derives the Ethereum deposit address `D` for that destination and returns it with a quote.
2. The user calls `transfer(D, amount)` on the zkLTC ERC-20. The Charms ledger creates a zkLTC UTXO owned by `D`.
3. The relayer reads `utxosOf(zkltc_app_key, D)` at the `finalized` block tag and submits each UTXO with its opening. The canister credits them.
4. When the route's credited balance reaches the minimum, the canister opens an order. It reserves one treasury Litecoin UTXO as the beam anchor. The beam hash is `SHA-256(UtxoId::to_bytes(anchor))`.
5. Beam-out. The canister builds the Ethereum spell itself. The inputs are the order's UTXOs at `D`. Output 0 has owner `address(0)`, carries `gross` zkLTC, and is listed in `beamedOuts` with the anchor's hash. This is a native spell, so it needs no proof. The canister signs EIP-712 `Spend(txId)` with the key of `D` and signs the transaction from the gas wallet, so `D` needs no ETH. The relayer broadcasts it.
6. Beam-out finality. The canister calls `scrolls_ethereum.certify_final` for the beam-out id. That canister checks `beamSourceAt` at the finalized beacon header.
7. Unlock. The relayer builds and proves the Litecoin spell. Input 0 is the anchor, with the beamed `gross` zkLTC as its beam source. The next inputs are scrolls that hold at least `gross` litoshis. The spell burns `gross` zkLTC, pays `net` litoshis to the destination, returns any rest to a new scroll, and pays the remainder to the treasury. teeVM signs the scroll inputs. The canister checks the transaction and signs the anchor input. The relayer broadcasts it.
8. Delivered. After 24 blocks the canister certifies the unlock with `finality_litecoin`.

Any zkLTC holder can redeem any scroll, so another redemption can spend a chosen scroll first. The relayer then builds a new unlock with other scrolls. Every unlock variant spends the same anchor, so at most one variant confirms.

## Canister data model

The core shape, in Rust terms. Every collection lives in stable memory.

```rust
enum Destination { Ethereum(EthAddress), Litecoin(LtcScript) } // canonical bytes, parsed once
struct RouteId([u8; 32]);                                     // SHA-256 of the destination tag and bytes
struct Route { dest: Destination, deposit: DepositAddress, quote: Option<Quote> }
enum DepositAddress { Litecoin(P2wpkh), Ethereum(EthAddress) }

enum DepositId { Ltc(OutPoint), Eth(EthUtxoRef) }
struct Deposit { route: RouteId, amount: Litoshis, state: DepositState }
enum DepositState { Held, Committed(OrderId), Settled(OrderId) }

struct Order { route: RouteId, deposits: Vec<DepositId>, gross: Litoshis, fee: Litoshis, net: Litoshis, step: Step }
enum Step { ToEth(ToEthStep), ToLtc(ToLtcStep) }
enum ToEthStep {
	Placeholder { salt: [u8; 32], tx: EthTxRef },
	Lock { placeholder: EthUtxoRef, tx: Option<LtcSigned> },
	Claim { lock: LtcFinal, tx: Option<EthTxRef> },
	Delivered { claim: EthUtxoRef },
}
enum ToLtcStep {
	BeamOut { anchor: OutPoint, tx: EthTxRef },
	Unlock { beam: EthFinal, tx: Option<LtcSigned> },
	Delivered { unlock: LtcFinal },
}

struct LtcUtxo { value: Litoshis, owner: LtcKey, state: UtxoState } // keyed by OutPoint
enum LtcKey { Deposit(RouteId), Treasury }
enum UtxoState { Available, Reserved(OrderId), Spent(Txid) }

struct EthTxRef { nonce: u64, max_fee_per_gas: u128, raw: Vec<u8> }   // gas wallet nonce ledger entry
struct Quote { inputs: FeeInputs, total_cost: Litoshis, fee_floor: Litoshis, min_amount: Litoshis, expires_at: u64 }
struct AuditEntry { seq: u64, time: u64, caller: Principal, event: AuditEvent }
```

A step holds only the data that is valid in that step, so an order cannot be both locked and unlocked. A deposit belongs to one order at most. A canister-owned UTXO is reserved by one order at most.

Each order moves forward only:

```text
to Ethereum:  Placeholder -> Lock -> Claim -> Delivered
to Litecoin:  BeamOut -> Unlock -> Delivered
```

A step that waits on a chain stays in place and retries. A failure never moves an order backward and never releases funds to anyone except the route's destination.

### Stable memory

The canister uses `ic-stable-structures` with one `MemoryManager`. Upgrades keep the data in place, so there is no `pre_upgrade` serialization. Each value is a versioned encoding, so a new canister version reads old records.

| `MemoryId` | Structure | Content |
| --- | --- | --- |
| 0 | `StableCell<Config>` | Pins and init arguments. In the PR #1 stub. |
| 1 | `StableBTreeMap<RouteId, Route>` | Routes and deposit addresses |
| 2 | `StableBTreeMap<DepositId, Deposit>` | Deposits |
| 3 | `StableBTreeMap<OrderId, Order>` | Orders and their steps |
| 4 | `StableBTreeMap<OutPoint, LtcUtxo>` | Canister-owned Litecoin UTXOs |
| 5 | `StableBTreeMap<u64, EthTxRef>` | Gas wallet nonce ledger |
| 6 | `StableCell<FeeState>` | Current fee inputs, bounds, and fee totals |
| 7, 8 | `StableLog<AuditEntry>` | Append-only audit log, index and data |

### Fee accounting

Each order records the fee it charged and every network fee the canister authorized for it. `FeeState` keeps the totals. The treasury balance is the sum of available treasury UTXOs.

### Audit log

The canister appends an entry for each route opened, deposit credited, order opened, signature requested, signature returned, step finalized, fee input accepted, and controller action. The `SignRequested` entry records the message digest before the canister calls the threshold signer. A paginated query exposes the log.

## Custody

The canister holds every key through threshold ECDSA (`key_1` on mainnet). It derives each key from a path.

| Key | Derivation path | Use |
| --- | --- | --- |
| Litecoin deposit | `["zkltc-bridge/v1", "deposit", 0x01, eth_address]` | P2WPKH address for one Ethereum destination |
| Ethereum deposit | `["zkltc-bridge/v1", "deposit", 0x02, ltc_script]` | Ethereum address for one Litecoin destination |
| Gas wallet | `["zkltc-bridge/v1", "eth-gas"]` | Sends every Ethereum transaction and owns placeholders |
| Treasury | `["zkltc-bridge/v1", "ltc-treasury"]` | Receives fees and holds beam anchors |

The destination bytes are canonical. An Ethereum destination is its 20 bytes. A Litecoin destination is its `scriptPubKey`, so two encodings of one address map to one key. The canister computes each route's keys once and caches them in the route.

The canister controllers can upgrade the code, so they can do anything the code can do. The controller set is the root of trust.

## Security invariants

The relayer is untrusted for custody. Each relayer input is either evidence that the canister checks or a hint whose worst effect is a reverted transaction or a stall. Before it signs, the canister enforces these rules.

1. **Destination binding.** A route's funds go only to that route's destination. That means the claim output owner for LTC to zkLTC and the payout `scriptPubKey` for zkLTC to LTC. No method, including a controller method, redirects them.
2. **Finality first.** The canister signs a lock only for deposits that `finality_litecoin` certified. It signs a claim only after `finality_litecoin` certified the lock. It signs an unlock only after `scrolls_ethereum` certified the beam-out.
3. **Exact amounts.** For LTC to zkLTC, minted zkLTC and scroll litoshis both equal `net`. For zkLTC to LTC, burned zkLTC equals `gross` and the payout equals `net`. The canister takes every input amount from the raw creating transaction and checks that its hash equals the outpoint's txid. It never takes an amount from the relayer.
4. **Fee bounds.** `fee >= fee_floor` and `gross >= min_amount`. The network fees the canister authorizes for one order never exceed that order's fee.
5. **No replay or double spend.** Each order reserves its canister-owned inputs, including the beam anchor, and every variant the canister signs for that order spends those same inputs. Only scroll inputs may change between variants, when another redemption spends a scroll first. Each placeholder salt comes from the order id, and the Charms contract rejects a reused anchor with `AnchorUsed`. A `Spend(txId)` signature binds one `ethTxId`, which commits to the chain id and the proxy.
6. **Fixed transaction shapes.** The canister signs five shapes only: the Litecoin lock, the Litecoin unlock, the placeholder, the claim, and the beam-out. A controller can also withdraw treasury LTC to a configured cold address. Gas wallet transactions always call `transact` on the proxy with `value = 0` and the pinned chain id.
7. **Valid spells.** The canister verifies the v16 Falcon-1024 proof of every Litecoin spell it co-signs. The spell's apps are exactly the pinned zkLTC `t` and `s` pair. Every scroll output is in `tx.scrolls` and not in `beamed_outs`. In a lock, `beamed_outs` names only the order's placeholder.
8. **Litecoin host.** Input 0 of every Litecoin spell is a Litecoin-created UTXO, which zkLTC's `hosted_on_litecoin` rule requires.
9. **Reserved outputs stay reserved.** A placeholder or a beam anchor is spent only by its own order's claim or unlock.
10. **Intent before await.** A signing step stores the exact message digest and its audit entry before it calls the threshold signer. A retry of the same variant signs the same digest.
11. **Write-once pins.** The zkLTC identity and vk, the proxy, the chain id, the finality canisters, and the key name never change in place. A change means a new canister with new keys.
12. **Certified answers.** `open_route` is an update call, so a deposit address reaches the UI with a certified response.

## Fees

The user pays one fee, taken from the bridged amount. The fee covers the Litecoin transaction fees, the Ethereum gas, and teeVM proving and signing for the order.

```text
total_cost  = ltc_fees + eth_gas + proving       (litoshis, for one order)
fee_floor   = 5 * total_cost                      (cost is 20% of the floor: 80% gross margin)
min_amount  = fee_floor / 0.005 = 1000 * total_cost
fee(amount) = max(fee_floor, ceil(amount * 5 / 1000))   for amount >= min_amount
net         = amount - fee
```

- `ltc_fees` is the miner fee of the bridge's Litecoin transaction for the order, plus the dust the lock leaves on the beamed output. It grows with the number of inputs.
- `eth_gas` is the gas of the order's Ethereum transactions times `max_fee_per_gas`, converted at the LTC/ETH rate. LTC to zkLTC pays for the placeholder and the claim. zkLTC to LTC pays for the beam-out.
- `proving` is the teeVM charge for the order's runs, plus the cycles the canister spends on threshold signatures and finality certificates (`certify_final` charges 5,000,000,000 cycles).
- Above the minimum, `amount * 0.005 >= fee_floor`, so the fee is 0.5% of the amount. The `max` keeps `fee >= fee_floor` under rounding.
- The math is integer math in `u128` with ceiling division.

An example with assumed inputs: if `total_cost` is 20,000 litoshis, then `fee_floor` is 100,000 litoshis and `min_amount` is 20,000,000 litoshis (0.2 LTC). A 1 LTC deposit pays 500,000 litoshis and receives 99,500,000.

A quote freezes the fee inputs until `expires_at`. An order that opens before its route's quote expires uses that quote. A later order uses the current inputs. The relayer posts fee inputs. The canister clamps each input to controller-set bounds and rejects stale inputs. If gas rises above an order's budget, the order waits.

## Under-minimum deposits

The canister holds a deposit below the minimum. It never refunds one automatically, and it never burns one.

- A credited deposit stays `Held` on its route while the route's held balance is below `min_amount`.
- When the held balance reaches `min_amount`, all held deposits on the route settle as one order. The canister checks again when a deposit is credited and when the fee inputs change, because the minimum can fall.
- The UI shows the held balance and the amount still needed.
- The canister spends a held deposit only in an order for its own route.
- A refund needs proof that the requester controls the destination, because the sender of a Litecoin transaction or an ERC-20 transfer can be an exchange or a contract. A refund path that requires a signature from the destination key is a follow-up.

## Relayer

The relayer is a Rust Cloudflare Worker, in the style of `scrolls/header-relayer`. It keeps no bridge state: no KV, D1, Durable Objects, or caches. Each cron tick reads the canister's work list and does one round of work.

- Watch deposit addresses on Litecoin (Esplora) and on Ethereum (`utxosOf` at `finalized`), and submit the evidence.
- Build and prove lock, claim, and unlock spells with the `charms` library, which calls teeVM with the relayer's ICP identity. Submit the result for the canister to check and sign.
- Broadcast every signed transaction the canister returns. Rebroadcast from the work list after a failure.
- Submit finality proofs for deposits, locks, unlocks, and beam-outs.
- Post fee inputs from public sources.

Every canister method the relayer calls is idempotent, so two relayers can run at once. Cycle-spending methods accept only allow-listed relayer principals. The relayer verifies IC response certificates as `header-relayer` does. Its secrets are the ICP identity and RPC credentials. A leak costs teeVM credit or liveness, not funds. `GET /health` reports the relayer configuration.

## UI

The UI is a static Vite and TypeScript app on the `ui` canister. The `@dfinity/static-site` recipe deploys it to a `dfinity/certified-assets` canister, so the HTTP gateway serves certified responses. The UI talks only to the `bridge` canister. It does not depend on the relayer and needs no wallet connection.

## Open questions

These are real protocol or security gaps. Each has the default this design uses until someone decides otherwise.

1. **Where proving runs.** The design runs the `charms` library in the Worker. At `78edd763`, `cargo check -p charms --no-default-features --target wasm32-unknown-unknown` passes, but the library's teeVM session transport compiles only for WASI p3. The relayer must implement `TeeVmTransport` (`public_keys`, `run_sealed`) over the IC HTTP API. Bundle size and Worker CPU limits are unmeasured. The fallback is the canister calling teeVM itself, which needs HPKE sealing in the canister.
2. **Spell verification in the canister.** Invariant 7 needs `charms-client` spell verification inside the canister. At `78edd763`, `cargo check -p charms-client --no-default-features --target wasm32-unknown-unknown` passes, and the crate exposes `extract_and_verify_op_return_spell_with_pins`. Wasm size and instruction cost in a canister are unmeasured. Without this check, a bad lock proof leaves LTC at a scroll address with no `s` charm. The Scrolls guest signs any valid spell that spends such an output, so anyone could take it (inferred from the Scrolls guest rules).
3. **Host chain authentication.** The zkLTC README says not to lock mainnet LTC until Charms authenticates the host chain. Charms `78edd763` (#321) commits `host_chain` in spell proofs, so the spell checker, not the app, closes the gap. Mainnet deposits stay off until the deployed `SPELL_VK` includes #321. zkLTC still pins `charms-sdk` `344654d`, from before #321. A rebuild on a newer `charms-sdk` changes the zkLTC vk, which is why the vk is an init argument.
4. **Shared scroll pool.** Any zkLTC holder can redeem any scroll, so the bridge cannot reserve scrolls. The inspected repositories have no scroll indexer. The bridge knows only the scrolls it created. A partial unlock must leave at least 3,300 litoshis in the new scroll.
5. **Ethereum reads.** No Charms canister certifies Ethereum transactions other than beam-outs. Placeholder inclusion, claim inclusion, and the gas wallet nonce need another source. The default is the ICP EVM RPC canister with agreement between providers at the `finalized` tag.
6. **Fee input trust.** The inspected repositories have no authenticated source for the Litecoin fee rate, Ethereum gas price, LTC/ETH rate, or teeVM prices. `teevm prices` is a CLI command, and its canister interface was not inspected. The default is relayer-posted inputs inside controller bounds, with the per-order spend cap limiting the loss.
7. **Beamed output dust.** The lock's output 0 keeps its litoshis on Litecoin after its charms beam away. The repositories do not say whether a plain spend of that output is safe for Charms indexers. The design counts the dust as spent.
8. **Gas wallet funding.** Fees arrive as LTC, and gas is paid in ETH. An operator refills the gas wallet outside the canister. An empty gas wallet stalls new LTC to zkLTC orders before the lock and stalls zkLTC to LTC orders before the beam-out.
9. **Proxy upgrades.** The Charms proxy admin can upgrade the contract. `scrolls_ethereum` pins the implementation address, so an upgrade pauses zkLTC to LTC until `scrolls_ethereum` is reconfigured.
10. **External liveness.** Locked LTC depends on teeVM signing for Scrolls keys, which upstream accepts as a risk. `certify_final` needs a header tip less than 2 hours old, which depends on the header relayer.
11. **Latency.** LTC to zkLTC waits 24 blocks twice, about 2 hours. Lock finality already implies deposit finality, so a later version could sign the lock after 1 confirmation and accept wasted placeholder gas on a reorg.
12. **Unsupported destinations and assets.** Litecoin MWEB addresses cannot receive a normal output, so `open_route` rejects them. The zero Ethereum address is rejected. ETH or other tokens sent to an Ethereum deposit address are not credited, and no recovery path exists yet.
13. **Controller trust.** Controllers can replace the code. The design does not yet choose a controller arrangement such as a multisig or an SNS.
14. **Display decimals.** The zkLTC ERC-20 reports 0 decimals until CHIP-0420 metadata is published. The UI shows amounts in LTC with 8 decimals.

## PR #1 scope

PR #1 adds this document, the workspace, and CI. The `bridge` canister stub stores its validated `Config` in stable memory and exposes `config`. The relayer stub serves `GET /health` and does nothing on its cron tick. The UI stub shows the four steps. None of them moves funds.
