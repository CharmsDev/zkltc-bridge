# zkLTC bridge design

This document explains how the bridge moves Litecoin to Ethereum as zkLTC and back. The canister, relayer, and UI in this repository implement it. The README names the live mainnet deployment. The last sections list what the early pull requests built.

## Summary

- The user sends only LTC or only zkLTC. The bridge pays every network fee and takes one fee out of the bridged amount.
- The ICP canister `bridge` owns all authoritative state and all keys. It signs a transaction only after it checks the transaction itself.
- The Cloudflare Worker relayer is stateless. It moves data between the canister, the chains, and teeVM. It cannot move funds.
- zkLTC is the v2 [CharmsDev/zkltc](https://github.com/CharmsDev/zkltc) app at `0695a990`, a strict 1:1 peg. Locking LTC in a scroll mints the same amount of zkLTC. Burning zkLTC unlocks the same amount. The bridge adds custody of in-flight deposits, fee collection, and cross-chain delivery on top of that peg.
- Charms v16 at [CharmsDev/charms `004a827`](https://github.com/CharmsDev/charms/commit/004a82749b2d664294fc86adf75fc71f53f706ac) moves zkLTC between Litecoin and Ethereum by beaming. The relayer and the guest spell checker use that same revision.

## Pinned dependencies

| Name | Value |
| --- | --- |
| zkLTC app | `t/<identity>/<vk>` (token) and `s/<identity>/<vk>` (scroll) |
| zkLTC vk | `1cc52ae3ced5413dc0aed252a68f0b7f707cfbd8ab739b0bfba4f883013927c3`, the SHA-256 of the zkLTC wasm |
| zkLTC identity | `aa7fb464aca7d20ebf1edd5f6a5f0a0f17ce447cea851d3a09ff9cb1817f79e6`, the SHA-256 of the ASCII string `zkLTC` with no trailing newline. Write-once pin. The live canister has it set. `icp.yaml` still leaves the init argument null. |
| `finality_litecoin` | `jgsgy-rqaaa-aaaay-aagka-cai` |
| `scrolls_ethereum` | `j2w4j-gqaaa-aaaay-aagia-cai` |
| teeVM | `tacke-5iaaa-aaaay-aae4q-cai` |
| Charms proxy, Ethereum mainnet | `0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0` |
| Charms implementation | Live pin `0x823b48DDCbC05bcE4D173Bd1F58764101BE48d84`, with its `APPLY().ETH_VERIFIER_PUBKEY()`, which must be nonzero (see Proof support). Controllers can change the pair. |
| Spell vk | Live pin `24b4bc9285031c655b0eb2f24c7869a7c833b78cabed73888ce26b85ff0dc672`. Write-once config. |
| v16 Falcon public key | Pinned on the live canister. `config` returns the 1,793-byte key. Write-once config. |
| Header relayer | <https://headers.charms.dev>, keeps `finality_litecoin` fresh |

One zkLTC unit is one litoshi. All amounts in this document are litoshis.

## User flow

The UI walks these four steps.

1. Choose a direction and enter the destination address. LTC to zkLTC takes an Ethereum address. zkLTC to LTC takes a Litecoin address.
2. Get a quote and a deposit address. The quote shows the fee tiers at the current fee inputs, and when to ask again.
3. Send LTC, or send zkLTC with an ERC-20 `transfer`, to the deposit address from any wallet.
4. Track the status until the bridge delivers zkLTC or LTC to the destination.

Each destination has exactly one deposit address, and that address never changes. A user can send to it again later.

## LTC to zkLTC

1. The UI calls `open_route` with the Ethereum destination. The canister derives the Litecoin deposit address for that destination and returns it with a quote, and writes nothing. The UI sends the destination to the relayer.
2. The user sends LTC to the deposit address.
3. When the deposit transaction has at least one confirmation, the relayer submits its raw transaction with the Ethereum destinations it holds for the transaction's outputs. The allow-listed relayer is trusted to wait for that confirmation, so a 0-conf RBF replacement cannot open an order. The canister credits each output that pays a deposit address and carries no charms. It checks the raw bytes, the output amounts, and the deposit scripts, and it does not call `finality_litecoin.certify_final` on the deposit. Treasury outputs of the same transaction still wait for `certify_final`, so a beam-out cannot reserve an unfinalized anchor. A deposit address is a stored route's, or the one the canister derives for a destination the relayer passed. The canister stores that route when it credits the route's first deposit. To find charms, it verifies any spell in the transaction. An output with charms stays at the address uncredited. A lock that spent it would have to list that charm's app (`check_input_apps_are_referenced` in `charms-client`), which Invariant 7 forbids. If a credited deposit later leaves the canonical chain, the relayer calls `drop_ltc_credit`. The canister removes the reorged deposits, returns the order's other deposits to Held, and moves the order to Abandoned, unless a lock variant already holds an input signature or its assembled transaction. A signed lock stays in place while every deposit can still return. If at least one deposit is gone and at least one remains confirmed, the relayer calls `sign_lock_recovery` with the surviving outpoints, even when the placeholder is not yet proved. Recover keeps the placeholder salt, nonce, and sign budget so that placeholder can still land. If that lock certifies first, the canister clears the unused sweeps and returns the order to Lock with the certified lock, until the placeholder proof arrives. The canister builds and signs a sweep that spends those survivors back to the same deposit address. The sweep's miner fee stays within the order's remaining fee, the same bound as the lock, so a lock that still confirms can still pay for Claim. A later call may replace the sweep when the current fee rate rises, or when the survivor set changes and the new sweep still spends an input of every earlier sweep, so at most one sweep can confirm. If a later reorg leaves a survivor set that shares no input with a signed sweep, that replacement is refused and `drop_ltc_credit` still refuses the Recover order. A controller then calls `reset_recovery_sweeps`. The call keeps the recorded sweeps and their pending txids, so a sweep that confirms later can still be proved and `credit_ltc` still ignores it until then. After the reset, the next sweep may spend a disjoint survivor set. Sweeps signed after the reset still conflict with each other. The next sweep's miner fee plus the highest fee of each earlier generation must stay within the remaining order fee, and `authorized.ltc_miner` records that combined amount. If a pre-reset sweep and a post-reset sweep both confirm, the first proved sweep abandons the order and credits its output. The other sweep still pays the same deposit address. The sweep fee also leaves the lock's dust and the claim's gas reserved. The order moves to Recover, records the inputs of each sweep, and keeps the signed lock variants, so a lock that still confirms can still reach Claim. If that lock wins, the canister restores `authorized.ltc_miner` to the lock's miner fee, because the unused sweep never paid. The canister does not credit the sweep at one confirmation. After 24 blocks the relayer submits the sweep's `FinalityProof` to `prove_lock_recovery`. The canister checks that sweep against the inputs recorded for it, not against the newest survivor list. `certify_final` then proves the old lock can no longer spend those inputs. The canister abandons the order, marks the swept deposits Settled, drops the missing deposits, and credits the sweep output as Held. An Abandoned order keeps its placeholder nonce until that nonce confirms, and the relayer cancels that nonce. Wasted placeholder gas on a rare reorg is accepted. If every deposit of a signed lock is gone, recovery cannot spend anything, and the order stays in Lock until a deposit returns or a later change can prove the inputs are permanently unspendable.
4. When the route's held deposits can fill an order (see Order selection), the canister opens one. The order fixes `gross`, `fee`, and `net`, and reserves the selected deposit outputs.
5. Placeholder and Lock, together. The canister builds and signs an Ethereum `transact` with no inputs and one empty output owned by the gas wallet. Its salt is `SHA-256("zkltc-bridge/v1/placeholder" || order_id)`, with `order_id` as 8 big-endian bytes. The placeholder id is `keccak256("charms/ethereum/tx/v1" || chainid || proxy || keccak256(abi.encode(gas_wallet, salt)) || spell_cbor)`, so the canister knows it and its beam hash before the transaction lands. The relayer broadcasts the transaction. Once Ethereum accepts that broadcast, and in the same window if it does, the relayer builds the Litecoin lock spell and proves it through teeVM. Output 0 carries `net` zkLTC, beams to the placeholder, and pays its dust to the treasury. Output 1 is a scroll that holds `net` litoshis. One more output pays the treasury the exact amount Invariant 4 fixes. The canister checks the transaction and signs each deposit input. The relayer broadcasts it. The lock does not wait for Ethereum placeholder finality.
6. Placeholder proof. The canister proves that the placeholder output exists (see below) while the lock gathers Litecoin confirmations. If the lock certifies first, the order stays in Lock until that proof arrives.
7. Lock finality. After 24 blocks the relayer submits the lock's `FinalityProof`. The canister calls `certify_final`. The relayer keeps the certificate, because the claim proof needs it.
8. Claim. The relayer proves the Ethereum claim spell. It spends the placeholder, takes the beamed lock output as that input's beam source, and creates one output owned by the destination with `net` zkLTC. The canister checks the proof as the pinned implementation will: the spell vk, the BIP-340 signature under the pinned `ETH_VERIFIER_PUBKEY`, and the Falcon-1024 proof. It then signs the calldata from the gas wallet. The relayer broadcasts it. The proof stays fixed while the claim holds a nonce. If the nonce passes without the claim, the relayer can send a new proof with the next signature. Before a stored proof takes a new nonce, the canister checks its BIP-340 part again under the key pinned then, so a re-pin since the proof arrived asks for a new proof instead of signing a claim that reverts.
9. Delivered. Once any signed claim variant has a successful receipt in a block, the relayer calls `report_delivered` with that transaction's hash. The canister accepts the report only when the hash is a claim signed at the order's current claim nonce, and moves the order to Delivered. A hash from a nonce the claim already cleared is refused. From then on it signs no replacement for that claim. Delivered keeps the lock and the claim nonce. If a finalized proof shows the placeholder still live and that nonce already passed, the order returns to Claim and can sign again. If a reorg drops the included claim, the relayer rebroadcasts the reported claim bytes and does not resend a saved cancel. Settlement stays finality-gated: the canister proves that `head` for the placeholder's output 0 is deleted at a finalized block later than the block where it proved the placeholder exists. A Claim whose placeholder is already deleted at such a block moves straight to settled Delivered, without waiting for the report. A controller can call `reset_delivery` on an unsettled Delivered order to return it to Claim at the same nonce, so a replacement can be signed after a reorg. The user sees the zkLTC ERC-20 balance. Wallets see that balance only after someone calls `ensureToken` once for the zkLTC app, which deploys its ERC-20 clone. Publish the token metadata before that call. Etherscan caches name, symbol, and decimals at creation.

The canister proves delivery from the placeholder, not from the claim output. `CharmsApply._spendInputs` deletes the `head` of every output a transaction spends. If the user moved the zkLTC before the next finalized epoch, a proof of the claim output would find nothing, and the order would stay in Claim. The placeholder has no such race. Only the gas wallet owns it, Invariant 9 lets only this order's claim spend it, and `AnchorUsed` stops anyone from creating it again. So once its `head` is deleted, it stays deleted, and the only transaction that can have deleted it is this order's claim, which paid `net` zkLTC to the destination.

The canister records `proven_at` only after it proves that, at a finalized block, `head` for the placeholder's output 0 has the gas wallet as owner and kind `Empty`. The lock beams its zkLTC to that output, and the claim must spend it. Claim signs only after `proven_at` is set, so a claim cannot spend a missing placeholder. A reverted placeholder leaves its anchor unused, so the canister sends it again with the same salt. The proof also confirms that the canister computed the placeholder id correctly. The canister signs a lock only while the pinned implementation accepts proofs, because the claim is a proved spell (see Proof support). Until the lock is signed, the LTC stays in the deposit outputs, and only the canister can spend them.

## zkLTC to LTC

1. The UI calls `open_route` with the Litecoin destination. The canister derives the Ethereum deposit address `D` for that destination and returns it with a quote, and writes nothing. The UI sends the destination to the relayer.
2. The user calls `transfer(D, amount)` on the zkLTC ERC-20. The Charms ledger creates a zkLTC UTXO owned by `D`.
3. The relayer lists the zkLTC UTXOs at `D` with `utxosOf(zkltc_app_key, D)` at the `finalized` block tag. For each one it submits an `eth_getProof` storage proof of the UTXO's `head` record. The canister checks the proof against a finalized state root from its light client (see Ethereum proofs). It credits the UTXO only if `owner == D`, the kind is Plain, and `link` is the zkLTC app key, and it takes the amount from the proof. Until the route is stored, the relayer also passes the Litecoin destination it holds for `D`, and the canister stores the route when it credits this first deposit. It never credits a Bundle UTXO. As a beam-out input, a Bundle makes the spell non-native, and `applySpell` reverts with `ProofRequired`.
4. When the route's held deposits can fill an order (see Order selection), the canister opens one. It reserves one treasury Litecoin UTXO as the beam anchor. The beam hash is `SHA-256(UtxoId::to_bytes(anchor))`.
5. Beam-out. The canister builds the Ethereum spell itself. The inputs are the order's UTXOs at `D`. Output 0 has owner `address(0)`, carries `gross` zkLTC, and is listed in `beamedOuts` with the anchor's hash. This is a native spell, so it needs no proof. Before it signs, the canister proves that the proxy still runs the pinned implementation (see Proof support). The canister signs EIP-712 `Spend(txId)` with the key of `D` and signs the transaction from the gas wallet, so `D` needs no ETH. The relayer broadcasts it.
6. Beam-out finality. The canister calls `scrolls_ethereum.certify_final` for the beam-out id. That canister checks `beamSourceAt` at the finalized beacon header.
7. Unlock. The relayer builds and proves the Litecoin spell. Input 0 is the anchor, with the beamed `gross` zkLTC as its beam source. The next inputs are scrolls that hold at least `gross` litoshis. The spell burns `gross` zkLTC, pays `net` litoshis to the destination, returns any rest to a new scroll, and pays the treasury the exact amount Invariant 4 fixes. teeVM signs the scroll inputs. The canister checks the transaction and signs the anchor input. The relayer broadcasts it.
8. Delivered. Once any signed unlock variant has one confirmation, the relayer calls `report_delivered` with that txid. The canister accepts the report only when the txid is an unlock it signed for this order, and moves the order to Delivered. From then on it signs no new unlock variant. If a reorg drops the included unlock, the relayer rebroadcasts the same signed bytes. After 24 blocks the canister certifies whichever signed unlock variant is final with `finality_litecoin`, spends the anchor, and credits the treasury. Every unlock variant pays the same destination, so Delivered still holds whichever variant ends up final. The unlock's rest scroll is offered to later orders only after that unlock has settled, so a reorg that swaps the parent variant cannot strand a child that spent the unconfirmed rest. A controller can call `reset_delivery` on an unsettled Delivered order to return it to Unlock with the same signed variants. A later variant still spends the same anchor. If a scroll of the dropped unlock was spent, the new variant may use other scrolls, which is the existing Unlock rule.

Any zkLTC holder can redeem any scroll, so another redemption can spend a chosen scroll first. The relayer then builds a new unlock with other scrolls. Every unlock variant spends the same anchor, so at most one variant confirms. Re-signing is bounded (see Signatures).

## Canister data model

The core shape, in Rust terms. Every collection lives in stable memory.

```rust
enum Destination { Ethereum(EthAddress), Litecoin(LtcScript) } // canonical bytes, parsed once
struct RouteId([u8; 32]);                                     // SHA-256 of the destination tag and bytes
struct Route { dest: Destination, deposit: DepositAddress, deposit_key: PublicKey } // stored at its first credit
enum DepositAddress { Litecoin(P2wpkh), Ethereum(EthAddress) }

enum DepositId { Ltc(LtcOutPoint), Eth(EthUtxoRef) }
struct Deposit { route: RouteId, amount: Litoshis, state: DepositState }
enum DepositState { Held, Committed(OrderId), Settled(OrderId) }

struct Order {
	route: RouteId, deposits: Vec<DepositId>, gross: Litoshis, fee: Litoshis, net: Litoshis,
	step: Step, signs: SignBudget, authorized: Authorized, inputs: FeeInputs, opened_at: u64,
}
struct SignBudget { variants: u8, last_signed_at: u64 }           // resets when the step advances
struct Authorized { ltc_miner: Litoshis, dust: Litoshis, eth_litoshis: Litoshis } // fee_remaining = fee - their sum
enum Step { ToEth(ToEthStep), ToLtc(ToLtcStep) }
enum ToEthStep {
	Lock { placeholder: EthUtxoRef, salt: [u8; 32], nonce: Option<u64>, proven_at: Option<u64>, variants: Vec<LtcSigned>, lock: Option<LtcFinal>, placeholder_signs: SignBudget },
	Recover { placeholder: EthUtxoRef, proven_at: u64, variants: Vec<LtcSigned>, survivors: Vec<LtcOutPoint>, sweeps: Vec<LtcSigned>, sweep_inputs: Vec<Vec<LtcOutPoint>> },
	Claim { placeholder: EthUtxoRef, proven_at: u64, lock: LtcFinal, proof: Option<Vec<u8>>, nonce: Option<u64> },
	Delivered { placeholder: EthUtxoRef, claim: EthUtxoRef, lock: LtcFinal, nonce: Option<u64>, proof: Option<Vec<u8>>, proven_at: u64, tx_hash: [u8; 32], settled_at: Option<u64> },
}
enum ToLtcStep {
	BeamOut { anchor: LtcOutPoint, tx_id: [u8; 32], spend_sig: Option<SpendSignature>, nonce: Option<u64> },
	Unlock { anchor: LtcOutPoint, beam: EthFinal, variants: Vec<LtcSigned> },
	Delivered { unlock: [u8; 32], anchor: LtcOutPoint, variants: Vec<LtcSigned>, beam: EthFinal, settled: Option<LtcFinal> },
}
struct LtcSigned { txid, raw: Option<Vec<u8>>, inputs: Vec<LtcInputSig>, miner_fee, vsize_bound, scroll_inputs: Vec<LtcOutPoint>, signed_at }
struct LtcInputSig { index: u32, digest: [u8; 32], signature: Option<[u8; 64]> }

struct LtcUtxo { value: Litoshis, state: UtxoState }              // treasury UTXOs only, keyed by LtcOutPoint
enum UtxoState { Available, Reserved(OrderId), Spent(Txid), Withdrawn(Txid) }
struct Withdrawal { to: LtcScript }                               // the cold script a signed withdrawal pays, keyed by its txid

struct EthTxRef { order: OrderId, call: Vec<u8>, gas_limit: u64, variants: Vec<EthVariant>, cancels: Vec<EthVariant> } // keyed by nonce
struct EthVariant { fees: EthFees, digest: [u8; 32], raw: Option<Vec<u8>>, signed_at: u64 }
struct Quote { inputs: FeeInputs, pricing: Pricing, expires_at: u64 } // Pricing { total_cost, fee_floor, tier1_threshold, tier2_threshold }, never stored
struct Controls { relayers: Vec<Principal>, cold: Option<LtcScript>, root_key: Option<RootKey> }
struct RootKey { public_key: PublicKey, chain_code: [u8; 32] }   // the threshold key at the empty path
struct Implementation { address: EthAddress, eth_verifier_pubkey: [u8; 32] } // the config's one controller-set value
struct AuditEntry { seq: u64, time: u64, caller: Principal, event: AuditEvent }
```

A step holds only the data that is valid in that step, so an order cannot be both locked and unlocked. A deposit belongs to one order at most, and its record alone says whether it is spent. A treasury UTXO is reserved by one order at most. A `raw: None` variant means the canister recorded its digests and some threshold signatures are outstanding (Invariant 10). Each input keeps its signature once the signer returns it, and `raw` is set once every input has one. A retry signs only the inputs still missing a signature, over the same digests. Apart from those signatures and `raw`, a step's variants never change once recorded.

Each order moves forward only:

```text
to Ethereum:  Lock (placeholder in parallel) -> Claim -> Delivered
                         \-> Recover -> Abandoned
to Litecoin:  BeamOut -> Unlock -> Delivered
```

A step that waits on a chain stays in place and retries. A failure never moves an order backward and never releases funds to anyone except the route's destination.

### Stable memory

The canister uses `ic-stable-structures` with one `MemoryManager`. Upgrades keep the data in place, so there is no `pre_upgrade` serialization. Each value is a versioned encoding, so a new canister version reads old records. `post_upgrade` decodes the config and every record cell (fee state, controls, Ethereum state, light client), so a cell the new version cannot read rolls the upgrade back instead of trapping every later call that touches it. `Route` V2 drops V1's quote. `Controls` V2 replaces V1's cached gas wallet and treasury keys with the root key, which the next relayer or controller call that needs a key fetches again. Until then `open_route` returns `Waiting`. `Order` V2 stores ToEth orders at Lock from the moment they open. A V1 Placeholder record reads as Lock with `proven_at` unset, so an in-flight order can start its lock after the upgrade. `Order` V3 reads V1 and V2 Delivered records as already settled: a ToEth order keeps its claim and `spent_at`, and a ToLtc order keeps its `LtcFinal`. In-flight Claim and Unlock orders keep every signed variant, so a 1-conf report can name any of them.

| `MemoryId` | Structure | Content |
| --- | --- | --- |
| 0 | `StableCell<Config>` | Pins and init arguments |
| 1 | `StableBTreeMap<RouteId, Route>` | Routes and deposit addresses, each stored at its first credit |
| 2 | `StableBTreeMap<DepositId, Deposit>` | Deposits |
| 3 | `StableBTreeMap<OrderId, Order>` | Orders and their steps |
| 4 | `StableBTreeMap<LtcOutPoint, LtcUtxo>` | Treasury UTXOs |
| 5 | `StableBTreeMap<u64, EthTxRef>` | Gas wallet nonce ledger |
| 6 | `StableCell<FeeState>` | Fee bounds, the last posted fee inputs, and fee totals |
| 7, 8 | `StableLog<AuditEntry>` | Append-only audit log, index and data |
| 9 | `StableCell<LightClient>` | Beacon light client store: sync committees and the last 256 finalized execution headers. Versioned CBOR, because Helios headers are untagged enums that Candid cannot carry. |
| 10 | `StableCell<Controls>` | Relayer allow-list, cold address, and the cached root key and chain code |
| 11 | `StableCell<EthState>` | Confirmed gas wallet nonce and its block, and the latest implementation proof |
| 12 | `StableBTreeMap<DepositAddress, RouteId>` | Deposit address to route |
| 13 | `StableBTreeMap<(RouteId, u64, DepositId), ()>` | Held deposits per route, keyed by `u64::MAX - amount` so the largest come first |
| 14 | `StableBTreeMap<(Litoshis, LtcOutPoint), ()>` | Available treasury UTXOs by value, for anchor selection |
| 15 | `StableCell<Litoshis>` | Available treasury balance |
| 16 | `StableBTreeMap<Txid, Withdrawal>` | The cold script each signed treasury withdrawal pays |
| 17 | `StableBTreeMap<Txid, ()>` | Recovery sweep txids that are not yet final |
| 18 | `StableBTreeMap<OrderId, RecoveryReset>` | Conflict index and miner fees of earlier recovery generations |

Regions 12 to 15, 17, and 18 are indexes. The single write path for each primary record updates its indexes in the same message, so they cannot drift.

Spell verification (Invariant 7) passes `spell_vk` and `v16_falcon_pubkey` to `charms-client`. They are write-once pins in `StoredConfig::V3`, with `zkltc_identity`. The live canister has all three set. The canister still reads V1 and V2 records. An install argument or a `post_upgrade` argument sets each pin once, repeating its value changes nothing, and a different value fails the upgrade. Until all three are set, the canister opens no orders. V3 also holds the pinned Charms implementation and its BIP-340 x-only `ETH_VERIFIER_PUBKEY`. The pair is the one config value that controllers can change, and the audited `set_implementation` sets both at once. An install argument sets both or neither. A V2 record's implementation has no key to check claims under, so it reads as unpinned, and locks and beam-outs pause until a controller pins both.

### Fee accounting

Each order records the fee it charged and every network fee the canister authorized for it. `FeeState` keeps the totals. The treasury balance is the sum of available treasury UTXOs, kept as a running total.

Each signing step reserves what later steps need. A step gets a nonce, a replacement, or a new Litecoin variant only if its cost plus the reserve fits the order's remaining fee. The placeholder reserves the lock's miner fee, the dust, and the claim's gas. The lock reserves the claim's gas, and while the placeholder is unproven it also reserves one more placeholder attempt. A cancelled or reverted placeholder keeps the gas it already charged, so that second reserve is what keeps a lock signed while a nonce is live from spending the next placeholder attempt. The beam-out reserves the unlock's miner fee. Without the reserves, replacements could spend the fee a later step needs and strand the order mid-flow. Gas costs convert at the order's frozen `litoshis_per_eth`, and so does every cancel at the order's nonce, which is charged to the treasury.

### Audit log

The canister appends an entry for each route stored at its first credit, deposit credited, order opened, signature requested, signature returned, step finalized, fee input accepted, and controller action, and for each withdrawal a replacement redirects to another cold script. The `SignRequested` entry records the message digest before the canister calls the threshold signer. A paginated query exposes the log.

### Canister interface

`canister/zkltc_bridge.did` is the full interface. Methods by caller:

- **Anyone.** `open_route` is an update, so the deposit address it returns is certified by consensus (Invariant 12). It writes nothing. It derives the address from the cached root key and returns `Waiting` until a relayer or controller call has cached it. `route` and `routes` show stored routes only, and `controls` shows the root key with the gas wallet and treasury keys derived from it. The queries `config`, `route`, `routes`, `held`, `order`, `orders`, `fee_state`, `eth_state`, `gas_ledger`, `treasury`, `controls`, and `audit_log` page every collection at 100 entries.
- **Allow-listed relayers or controllers.** Evidence: `credit_ltc` and `credit_eth`, which also take the destinations the relayer holds hints for, `drop_ltc_credit`, `prove_eth`, `prove_implementation`, `prove_ltc_final`, `prove_lock_recovery`, `certify_beam_out`, `report_delivered`, `submit_eth_updates`, `post_fee_inputs`. Signing: `sign_eth`, `sign_lock`, `sign_lock_recovery`, `sign_unlock`, `cancel_eth`. Selection: `open_order`. These spend cycles on certify calls and threshold signatures.
- **Controllers.** `set_relayers`, `set_fee_bounds`, `set_eth_checkpoint`, `set_implementation`, `set_cold_address`, `withdraw_treasury`, `reset_sign_budget`, `reset_recovery_sweeps`, `reset_delivery`. Each is audited, and none can change a destination or an order's amounts. `reset_delivery` moves an unsettled Delivered order back to Claim or Unlock. It keeps the signed variants, the claim nonce, and the lock, so a variant that later confirms is still the only delivery. A new unlock variant still spends the same anchor and may change scrolls under the existing Unlock rule.

Each update loads state, checks the evidence, and computes the next state before its first await. A per-order guard rejects a second concurrent call for the same order with `Busy`, and ic-cdk releases it when a callback traps. After an await, the method reloads and commits, so a failure leaves the order where its last commit put it.

## Custody

The canister holds every key through threshold ECDSA (`key_1` on mainnet). It derives each key from a path.

| Key | Derivation path | Use |
| --- | --- | --- |
| Litecoin deposit | `["zkltc-bridge/v1", "deposit", 0x01, eth_address]` | P2WPKH address for one Ethereum destination |
| Ethereum deposit | `["zkltc-bridge/v1", "deposit", 0x02, ltc_script]` | Ethereum address for one Litecoin destination |
| Gas wallet | `["zkltc-bridge/v1", "eth-gas"]` | Sends every Ethereum transaction and owns placeholders |
| Treasury | `["zkltc-bridge/v1", "ltc-treasury"]` | Receives fees and holds beam anchors |

The destination bytes are canonical. An Ethereum destination is its 20 bytes. A Litecoin destination is its `scriptPubKey`, so two encodings of one address map to one key. The canister fetches its root key, the public key and chain code at the empty path, once, together with the gas wallet key. It caches the root only if deriving the gas wallet path from it gives the key the management canister returned, which checks the canister's derivation against the real key. It derives every other public key from the root with DFINITY's `ic-secp256k1`, as the management canister does, so a route costs no call. A stored route keeps its deposit key.

The canister controllers can upgrade the code, so they can do anything the code can do. The controller set is the root of trust.

### Signatures

The canister computes every digest it signs. It never signs a digest that the relayer supplies.

- Litecoin: the BIP-143 `SIGHASH_ALL` digest of each input it signs, with the input amount taken from the verified creating transaction. It normalizes `s` to low-S, DER-encodes the signature, and appends the sighash byte `0x01`. It requests at most 8 signatures at once, batch after batch, since the key's signing queue holds 20 requests for every canister on the signing subnet. A withdrawal keeps no partial signatures: nothing is marked withdrawn until every input is signed, and a controller retries with the same or fewer outpoints. `withdraw_treasury` takes UTXOs that are `Available` or `Withdrawn`, and marks each input `Withdrawn` with the new withdrawal's txid. A withdrawn UTXO can be re-signed only into another withdrawal to the cold address, so a controller replaces a stuck withdrawal at the current fee rate and at most one of them spends it on chain. The canister records the cold script each withdrawal pays. A replacement signed after `set_cold_address` changed the cold address pays the new script while the withdrawal it replaces still pays the old one, and the audit log gets a `WithdrawalRedirected` entry for each replaced withdrawal whose recorded script differs or predates the record. Both spend the same inputs, and either can confirm until one does. The canister does not require the replacement's fee rate to beat the old one's, and whoever holds the old cold key can push the old withdrawal with a child-pays-for-parent spend. So the controller must outbid the old transaction's package fee rate and treat the funds as at risk until the replacement confirms. Every input of a lock, unlock, or withdrawal has sequence `0xfffffffd`, which signals replacement, so a later variant can replace an earlier one in the mempool.
- Ethereum: the EIP-1559 signing hash and the EIP-712 `Spend(txId)` digest. It normalizes `s` to low-S and picks the recovery id `v` that recovers the address of the cached public key. The proxy checks `Spend` with OpenZeppelin 5.7.0 `SignatureChecker`, whose `ECDSA` accepts only 65-byte `(r, s, v)` signatures with low `s`.
- Re-signing is bounded. One order step signs at most 8 variants, at least 10 minutes apart. Each new variant must change its set of scroll inputs or raise its fee rate. A variant whose set matches any earlier variant's must raise its rate above all of them, since any of them can be the one a mempool holds. Past the cap, the step waits until a controller resets its count, and the audit log records the reset. Cancels have their own bound.

### Gas wallet nonces

One gas wallet sends every Ethereum transaction, so a stuck nonce blocks every later one.

- The canister gives an order a nonce only when it signs that order's transaction, and only if the order's gas budget covers the current clamped fee inputs. An order whose budget falls short waits without a nonce.
- At most 4 nonces are signed and unconfirmed at once. The canister reads the confirmed nonce from a light client proof of the gas wallet account.
- A replacement at the same nonce supersedes the earlier transaction. Only one of them can confirm, so the order's gas authorization is the highest variant, not the sum. Any transaction signed at the nonce, variant or cancel, can be the one a mempool holds, so a replacement must clear the replacement rule against each fee's maximum over all of them.
- After a nonce stays unconfirmed for 30 minutes, the canister can sign a cancel for it: `to` is the gas wallet, `value = 0`, `data = 0x`, and `gas_limit = 21_000`. Its fees are within the clamped fee inputs and at least 10% above that same maximum, as mempool replacement requires. The canister signs at most 3 cancels per nonce, 30 minutes apart, and only for a nonce its order's step still holds. A controller can sign more, under the same spacing and fee rules, and each is audited, so three failed cancels in a long fee spike cannot block every later nonce. `FeeState` charges cancels to the treasury, not to an order.
- When the nonce confirms, the canister checks at a finalized block whether the order's transaction took effect. If it did not, the canister signs the same calldata again at a new nonce. The `ethTxId` does not depend on the gas wallet nonce, and a cancelled spell leaves its anchor unused, so the spell, the salt, and the `Spend` signature stay valid.
- A cleared nonce keeps its gas authorization, even when a cancel was signed for it. A proof shows the gas wallet's nonce and the proxy's storage, not which transaction took the nonce, and the light client keeps no receipts. The order's own transaction may have confirmed and reverted, and the gas wallet paid for it. So an order's `authorized.eth_litoshis` only grows, and each new nonce or variant needs its cost plus the reserve within the remaining fee. The gas wallet spends at most `authorized.eth_litoshis` on an order's own transactions, which is at most its fee minus what its Litecoin transactions authorized. `FeeState`'s gas total, which only signing adds to, bounds that spend across orders, and cancels stay on the cancel total.
- The cost is that an order whose nonce a cancel took pays for gas that no transaction of its own used. An order whose remaining fee no longer covers its next transaction waits without a nonce. That is rare. The fee floor is five times the order's priced cost, so the fee covers several more rounds of gas, and the sign budget caps how many variants a step signs before a controller looks. The canister also checks a claim proof's BIP-340 part before it signs, which removes the main cause of a reverted claim.
- A step leaves its nonce only after that nonce confirms. Only the gas wallet can create or spend a placeholder, so the placeholder and claim steps advance only once their own transaction is mined. Anyone can execute a beam-out with its public `Spend` signature, so `certify_beam_out` waits while the step's nonce is unconfirmed. The relayer can still replace the gas wallet's copy, which then reverts and frees the nonce.

## Security invariants

The relayer is untrusted for custody. Each relayer input is either evidence that the canister checks or a hint whose worst effect is a reverted transaction or a stall. Before it signs, the canister enforces these rules.

1. **Destination binding.** A route's funds go only to that route's destination. That means the claim output owner for LTC to zkLTC and the payout `scriptPubKey` for zkLTC to LTC. No method, including a controller method, redirects them.
2. **Finality first.** The canister credits a Litecoin deposit from the raw transaction the allow-listed relayer submits after one confirmation. Minting still waits for finality: a claim signs only after `finality_litecoin` certified the lock and after the canister proved the placeholder. It credits an Ethereum deposit only after it checks a proof of the deposit's `head` record against a finalized state root. It signs a lock as soon as the order opens, because the placeholder id is known then, and an unlock only after `scrolls_ethereum` certified the beam-out.
3. **Exact amounts.** For LTC to zkLTC, minted zkLTC and scroll litoshis both equal `net`. For zkLTC to LTC, burned zkLTC equals `gross` and the payout equals `net`. The canister takes every input amount from the raw creating transaction and checks that its hash equals the outpoint's txid. It never takes an amount from the relayer.
4. **Fee bounds.** `fee >= fee_floor` and `fee <= gross`. A Litecoin transaction's miner fee is at most `min(fee_remaining, ceil(vsize * ltc_feerate))`. `fee_remaining` is the order's fee minus the network fees already authorized for it. `vsize` is the canister's upper bound on the signed transaction's virtual size. `ltc_feerate` is the clamped fee input. The treasury output is exact: `fee - dust - miner_fee` in a lock and `anchor_value + fee - miner_fee` in an unlock, so the miner fee never draws on the anchor. The transaction has no outputs besides the ones its flow names. An Ethereum transaction's `max_fee_per_gas` and `gas_limit` are at most the clamped fee inputs, and a same-nonce replacement counts once. A cleared nonce keeps its gas, so an order's Ethereum gas never passes its fee.
5. **No replay or double spend.** Each order reserves its canister-owned inputs, including the beam anchor, and every variant the canister signs for that order spends those same inputs. Only scroll inputs may change between variants, when another redemption spends a scroll first. Each placeholder salt comes from the order id, and the Charms contract rejects a reused anchor with `AnchorUsed`. A `Spend(txId)` signature binds one `ethTxId`, which commits to the chain id and the proxy.
6. **Fixed transaction shapes.** The canister signs seven shapes only: the Litecoin lock, the Litecoin recovery sweep, the Litecoin unlock, the placeholder, the claim, the beam-out, and the gas wallet cancel. A recovery sweep spends surviving deposit outputs of a signed lock and pays the same deposit address. A controller can also withdraw treasury LTC to a configured cold address. Gas wallet transactions call `transact` on the proxy with `value = 0` and the pinned chain id. The one exception is the cancel, a 0-value transfer to the gas wallet itself with empty data and 21,000 gas, signed only for a nonce stuck past its timeout.
7. **Valid spells.** The canister verifies the v16 Falcon-1024 proof of every Litecoin spell it co-signs, with the pinned spell vk and Falcon public key. The spell's apps are exactly the pinned zkLTC `t` and `s` pair. Every scroll output is in `tx.scrolls` and not in `beamed_outs`. In a lock, `beamed_outs` names only the order's placeholder. A claim signs only with a proof whose BIP-340 and Falcon-1024 parts verify under the pinned keys.
8. **Litecoin host.** Input 0 of every Litecoin spell is a Litecoin-created UTXO, which zkLTC's `hosted_on_litecoin` rule requires.
9. **Reserved outputs stay reserved.** A placeholder or a beam anchor is spent only by its own order's claim or unlock.
10. **Intent before await.** A signing step computes the message digest itself and stores it with its audit entry before it calls the threshold signer. A retry of the same variant signs the same digest.
11. **Write-once pins.** The zkLTC identity and vk, the proxy, the chain id, the finality canisters, the spell vk, the v16 Falcon public key, and the key name never change in place. A change means a new canister with new keys.
12. **Certified answers.** `open_route` is an update call, so a deposit address reaches the UI with a certified response. The canister derives the address from a root key it checked against the management canister, and a credit derives it again from the destination, so a relayer hint cannot point a deposit at another route.

## Fees

The user pays one fee, taken from the bridged amount. The fee covers the Litecoin transaction fees, the Ethereum gas, and teeVM proving and signing for the order.

```text
total_cost       = ltc_fees + eth_gas + proving       (litoshis, for one order)
fee_floor        = 5 * total_cost                      (cost is 20% of the floor: 80% gross margin)
tier1_threshold  = 1000 * total_cost
tier2_threshold  = 2000 * total_cost
fee(amount)      = fee_floor                                          if amount < tier1_threshold
                 = ceil(amount * 5 / 1000)                            if tier1_threshold <= amount <= tier2_threshold
                 = 2 * fee_floor + ceil((amount - tier2_threshold) * 25 / 10000)  if amount > tier2_threshold
net              = amount - fee
```

- `ltc_fees` is the miner fee of the bridge's Litecoin transaction for the order, plus the dust the lock leaves on the beamed output. It grows with the number of inputs, so the canister computes it for the inputs an order selects.
- `eth_gas` is the gas of the order's Ethereum transactions times `max_fee_per_gas`, converted at the LTC/ETH rate. LTC to zkLTC pays for the placeholder and the claim. zkLTC to LTC pays for the beam-out.
- `proving` is the teeVM charge for the order's runs, plus the cycles the canister spends on threshold signatures and finality certificates (`certify_final` charges 5,000,000,000 cycles).
- There is no minimum amount. An order opens when `amount` pays the fee and `net` reaches the dust of the output that pays it.
- The schedule is continuous at both breakpoints and non-decreasing in `amount`. Every accepted fee is at least `fee_floor`, so the gross margin stays at least 80%.
- The math is integer math in `u128` with ceiling division and saturating products.

An example with assumed inputs: if `total_cost` is 20,000 litoshis, then `fee_floor` is 100,000 litoshis, `tier1_threshold` is 20,000,000 litoshis (0.2 LTC), and `tier2_threshold` is 40,000,000 litoshis (0.4 LTC). A 1 LTC deposit is above the second breakpoint, pays 350,000 litoshis, and receives 99,650,000.

A quote shows what one deposit pays at the current fee inputs, and `expires_at` says when to ask again. It binds nothing. An order uses the inputs current when it opens, so inputs posted after a quote change what the deposit pays. A route stores no quote, which keeps `open_route` free of writes.

The relayer posts fee inputs. For the Litecoin feerate it reads `<esplora>/v1/fees/recommended` and picks `fastestFee`, `halfHourFee`, `hourFee`, or `economyFee` from `ltc_confirm_blocks` (default 3, which is `halfHourFee`). Recommended fees are sat/vB. The relayer multiplies by 1,000 to convert sat/vB to per-kvB. A 404 on that path falls back to `/fee-estimates`. Any other failure, including 5xx and a non-finite, negative, or overflowing value, fails closed and posts nothing.

The relayer clamps every fee input to the controller-set bounds before `post_fee_inputs`. The canister clamps again on every read of the posted inputs. Live `ltc_feerate_kvb` bounds are 1,000 to 100,000 litoshis per kvB. Live `proving` bounds are 0 to 1,000,000 litoshis. Read them with `icp canister call qg3zf-4qaaa-aaaao-qqq6q-cai fee_state '()' --query -n ic`. `PROVING_FEE` is the relayer env var for the `proving` input. It defaults to 0 until the teeVM charge is measured. Live posted `proving` is 0.

The canister rejects stale inputs. It refuses bounds whose minimum Litecoin fee rate, `max_fee_per_gas`, or LTC/ETH rate is zero, and gas limits of zero, because a zero would price a network fee at nothing. If gas rises above an order's budget, the order waits without taking a gas wallet nonce.

Live gas bounds are placeholder 250,000, claim 470,000 (a claim reverted at 300,000), `beam_out_base` 179,032, and `beam_out_per_input` 44,758. The beam-out figures are the measured 172,146 gas of a one-input beam-out, times 1.3. A failed Ethereum step is retried at the current bound after its block finalizes.

## Order selection

An order spends at most 32 deposits. That cap keeps a beam-out under the `MAX_ITEMS = 64` input limit in `CharmsApply._checkShape`, with room for gas, and keeps a lock far below Litecoin's 100 kvB standard transaction size.

- The canister indexes a route's held deposits largest first and reads only the first 32, so dust sent to a deposit address cannot raise the cost of crediting or opening. It skips any Litecoin output worth no more than the fee to spend it, `68 vB * ltc_feerate`. A skipped output stays at the address. Skipped outputs are the smallest, so the first 32 hold every deposit a full read would select.
- `total_cost`, `fee_floor`, and the two thresholds depend on the input count. The canister opens an order with the longest largest-first prefix, up to 32 deposits, whose sum pays that prefix's fee and leaves at least the dust of the output that pays `net`. A quote shows the tiers for one deposit.
- The dust limit is the lock's P2TR scroll (3,300 litoshis) or the unlock's payout to the destination script. The lock and unlock checks refuse a dust scroll or payout too.
- Deposits outside the order stay held for a later order.

So spam deposits cannot raise a route's fee past its gross or push an order past a size limit. The largest deposits fill an order first, and a smaller deposit joins only if the longer prefix still pays its own fee and clears dust.

## Held deposits

The canister holds a deposit that cannot yet fill a valid order. It never refunds one automatically, and it never burns one.

- A credited deposit stays `Held` on its route until an order selects it.
- The canister runs order selection again when a deposit is credited and when the fee inputs change, because the fee can fall and a skipped output can become worth spending.
- The UI shows the held balance and the amount still needed.
- The canister spends a held deposit only in an order for its own route.
- A refund needs proof that the requester controls the destination, because the sender of a Litecoin transaction or an ERC-20 transfer can be an exchange or a contract. A refund path that requires a signature from the destination key is a follow-up.

## Ethereum proofs

`scrolls_ethereum` certifies beam-outs only. Its `certify_final` accepts storage proofs only for the `beamSources` key and the ERC-1967 implementation slot, and its interface exposes no finalized state root. The bridge needs more facts from Ethereum, so the canister runs its own beacon light client. It builds the client the way `scrolls_ethereum` does: sync committee checks from `helios-consensus-core` and Merkle Patricia proofs from `alloy-trie`. Controllers set its checkpoint, as they do for `scrolls_ethereum`. The relayer submits light client updates and `eth_getProof` results. The canister checks the sync committee signatures and the proofs, so the relayer cannot forge a finalized fact.

The canister proves these facts against the finalized execution state root.

| Fact | Proof |
| --- | --- |
| An Ethereum deposit | `head[utxoKey]` in the proxy's storage: owner `D`, kind Plain, `link` equal to the zkLTC app key, and the amount |
| The placeholder exists | `head` of the placeholder's output 0: owner the gas wallet, kind `Empty` |
| The claim landed | `head` of the placeholder's output 0 is deleted (its first word is zero) at a finalized block later than the one that proved the placeholder exists. A storage proof of an unset slot proves the zero. This settles a Delivered order, and it also settles a Claim that finalized before `report_delivered`. |
| The gas wallet nonce | The gas wallet's account proof |
| The proxy's implementation | The proxy's ERC-1967 implementation slot |

`head` is slot 4 of the frozen storage layout, and `utxoKey = keccak256(abi.encodePacked(txId, uint32 index))`. The first word of a `Head` packs the owner (bits 0 to 159), the kind (160 to 167), the index (168 to 175), and the Plain amount (176 to 239). The third word is `link`. A new implementation could change this layout, which is one reason the canister pins the implementation. `credit_eth` and `prove_eth` read heads and the gas wallet nonce only from proofs that also show the implementation slot holding the pin, as `scrolls_ethereum` does. Any other proof pauses the call.

### Proof support

`CharmsApply.applySpell` reverts a spell with `beamedOuts` (`BeamingUnsupported`) and any proved spell (`ProofsUnsupported`) while `ETH_VERIFIER_PUBKEY` is zero. The beam-out has `beamedOuts` and the claim is a proved spell, so both directions need an implementation with a nonzero key. The key is an immutable in the implementation's bytecode, so a storage proof cannot read it. Controllers read `APPLY().ETH_VERIFIER_PUBKEY()` from an implementation and pin the two together, and the audit log records each pin. The canister accepts only a key that `Bip340.isValidPubkey` accepts, a curve point's x coordinate below the group order. It checks a claim proof's `r || s` as `CharmsApply._verifyProof` does: a BIP-340 signature under the pinned key over `keccak256(abi.encode(domain, chain id, proxy, public values, keccak256(falcon proof)))`, with the official BIP-340 vectors as tests. Before it signs a lock or a beam-out, the canister proves that the ERC-1967 slot holds the pinned implementation. A mismatch pauses new locks and beam-outs. So does a proof whose block the light client no longer holds, or whose block is more than 96 blocks behind the newest one or more than 96 slots (19.2 minutes) before the canister's clock. A stalled light client then pauses signing instead of keeping an old proof fresh.

## Relayer

The relayer is a Rust Cloudflare Worker, in the style of `scrolls/header-relayer`. Its only state is in Workers KV: a hint per deposit address, the unsigned bytes of each Litecoin variant it builds, cached Charms records, and the next block of a bounded log scan. Losing any of those only delays work. After `open_route`, the UI sends the destination to the relayer, which keeps `deposit address -> destination` until the canister stores the route at its first credit, and passes hinted destinations to `credit_ltc` and `credit_eth`. The hint is untrusted. The canister derives the address from the destination again, so a wrong hint can only fail to credit, never redirect funds. A lost hint delays the credit until the UI sends the destination again, since the address is a pure function of the destination. The relayer keeps no D1 or Durable Objects. Each cron tick reads the canister's work list and does one round of work.

The Ethereum RPC must answer `eth_getLogs` under a 10-block range. The relayer never asks for an unbounded range. A beam-out record comes from `eth_getTransactionReceipt` of the gas wallet transaction whose hash is `keccak256` of the signed bytes in the gas ledger. A receipt of `null` means that variant is not mined, so the relayer tries the next hash. A deposit record, whose Ethereum hash the relayer does not hold, comes from `eth_getLogs` in windows of at most 10 blocks, walking back from the light client's newest block. Each tick walks at most 100 windows for one missing record and saves the cursor. A found record is cached, so a later unlock does not read the gas ledger again. The scan cursor is written once per tick, because Workers KV allows one write per second to a key.

- Watch the deposit addresses of stored routes and hinted ones on Litecoin (Esplora) and on Ethereum (`utxosOf` at `finalized`), and submit the evidence.
- Build and prove lock, claim, and unlock spells with the `charms` library, which calls teeVM with the relayer's ICP identity. Submit the result for the canister to check and sign.
- Broadcast every signed transaction the canister returns. Rebroadcast from the work list after a failure.
- Submit finality proofs for deposits, locks, unlocks, and beam-outs.
- Submit beacon light client updates and `eth_getProof` results for the facts in Ethereum proofs.
- Post fee inputs from public sources. The Litecoin feerate comes from `<esplora>/v1/fees/recommended`, converted from sat/vB to per-kvB, with `/fee-estimates` only after a 404.
- An unlock spends at most 16 scrolls, and each lock creates one. Scroll consolidation is not implemented. A large redemption waits in Unlock until the pool has scrolls big enough.

Every canister method the relayer calls is idempotent, so two relayers can run at once. Cycle-spending methods accept only allow-listed relayer principals. The relayer verifies IC response certificates as `header-relayer` does. Its secrets are the ICP identity and RPC credentials. A leak costs teeVM credit or liveness, not funds. `GET /health` reports the relayer configuration.

### Destination hints

The UI sends `POST /destinations` after each `open_route`, and again whenever it shows a deposit address that has not been credited yet. Sending it again is safe: it renews the hint for 30 days. The relayer calls `open_route` with the same argument and stores the route's destination under its deposit address. The response is not certified, so the UI shows the deposit address from its own `open_route` call.

| | |
| --- | --- |
| Request | `POST /destinations`, `Content-Type: application/json`, at most 1,024 bytes: `{"Ethereum": "0x…"}` or `{"Litecoin": "ltc1…"}`, the `DestinationArg` the UI passed to `open_route` |
| `200` | `{"deposit_address": "…", "destination": "…"}`, as `open_route` prints them |
| `400` | The body is not one of the two shapes, or `open_route` returned `Rejected` |
| `405` | Another method, with `Allow: POST, OPTIONS` |
| `413` | The body is over 1,024 bytes |
| `500` | The relayer's configuration is broken |
| `502` | The `open_route` call or the hint store failed. Send again. |
| `503` | `open_route` returned `Waiting`, or the relayer has no bridge configured. `Retry-After: 60`. |

Every error body is `{"error": "…"}`. Every response from the path carries `Access-Control-Allow-Origin: *`, because the hint is untrusted and the endpoint needs no credentials. `OPTIONS /destinations` answers `204` with `Access-Control-Allow-Methods: POST, OPTIONS`, `Access-Control-Allow-Headers: Content-Type`, and `Access-Control-Max-Age: 86400`.

Each tick handles hints last, after the orders and the gas wallet, so a flood of hints delays only first credits. Hint keys start with `hint:`. A tick takes the next 1,000 hints, continuing the Workers KV listing of that prefix where the last tick stopped. The list cursor is kept in the same namespace under `cursor`, and a lost cursor only starts the listing again. Once the listing reaches the last hint, the next tick starts again from the first, so every hint is visited within one tick per 1,000 hints. Of the batch, the tick removes up to 100 hints whose route the canister now stores. For each of the others, it watches the deposit address and credits the final deposits with the hinted destination before it moves to the next hint. It starts the batch at a point that a hash of the tick's minute picks. A tick that runs out of subrequests before the end of its batch therefore leaves out a different part of that batch on each pass. Orders those credits open are driven the next tick. A KV write can take 60 seconds to reach other locations, so the first credit can wait one more tick. Anyone can send hints, and each costs the canister an `open_route` update, so the deployment puts a Cloudflare rate limiting rule on the path.

The relayer also keeps the unsigned bytes of each Litecoin variant it builds in the same namespace, under `tx:` and the txid, for 30 days. The canister records a variant before it signs the inputs in batches, so a tick can end with the newest variant partly signed. The next tick sends the same bytes again, and the canister signs only the inputs still missing. If the entry is lost, the variant is replaced once the sign budget admits a new one.

## UI

The UI is a static Vite and TypeScript app on the `ui` canister. The `@dfinity/static-site` recipe deploys it to a `dfinity/certified-assets` canister, so the HTTP gateway serves certified responses. The UI calls the `bridge` canister, and sends the relayer each destination it opens a route to. It needs no wallet connection. The LitVM logo and the zkLTC Bridge title in the header are one link to `/`. That load drops any `chain` and `address` query and shows the choose view.

The HTML head names the custom domain in Open Graph and Twitter tags. `og:image` is `https://ltc-eth.charms.dev/og.png`, a 1200×630 dark PNG in `ui/public/og.png`. The card uses the official LitVM logo in its dark-background variant. The favicon set is the official LitVM icon: `favicon.ico`, `favicon-32.png`, `litvm-icon.svg`, `litvm-icon-light.svg`, and `apple-touch-icon.png`.

The live UI is also at `https://ltc-eth.charms.dev`, a custom domain on canister `qb27r-riaaa-aaaao-qqq6a-cai`. Cloudflare holds three DNS-only records for that hostname:

- CNAME `ltc-eth` to `ltc-eth.charms.dev.icp1.io`
- TXT `_canister-id.ltc-eth` to `qb27r-riaaa-aaaao-qqq6a-cai`
- CNAME `_acme-challenge.ltc-eth` to `_acme-challenge.ltc-eth.charms.dev.icp2.io`

The canister serves `/.well-known/ic-domains` as uploaded. The source file is `ui/public/.well-known/ic-domains` and contains the single line `ltc-eth.charms.dev`. Vite copies `ui/public/` into `ui/dist`. A UI sync from a clean checkout keeps the custom domain only if that file stays in the build. No `.ic-assets.json5` is required. The relayer needs no CORS change for this origin. It returns `Access-Control-Allow-Origin: *`.

The zkLTC ERC-20 metadata on Ethereum uses `https://ltc-eth.charms.dev/litecoin.png` as its image, with imageHash `346df2d7dde34e046dc1e7579cd48cc18bf9cb767e3e467f130e35c10358bd79`. The source file is `ui/public/litecoin.png`. This file must not change. Later UI deploys must keep serving those same bytes at `/litecoin.png`.

The relayer downloads the zkLTC app from the UI canister at `/zkltc.wasm`. The source file is `ui/public/zkltc.wasm`. Vite copies `ui/public/` into `ui/dist`. The bytes are the CharmsDev/zkltc build at `0695a990`. Their SHA-256 is `1cc52ae3ced5413dc0aed252a68f0b7f707cfbd8ab739b0bfba4f883013927c3`, the same value as `zkltc_vk`. `npm run build` in `ui/` fails if `ui/dist/zkltc.wasm` is missing or hashes to a different value. A UI sync from a clean checkout without that file drops `/zkltc.wasm`, and proving stops.

A production UI build reads `VITE_RELAYER_ORIGIN` and writes that origin into the JS and into `connect-src` in `ui/dist/_headers`. `npm run build` fails unless the value is `https://` plus a DNS hostname of letters, digits, and hyphens, with an optional numeric port, and with no path, query, or userinfo. The postbuild check `ui/check-relayer-origin.mjs` applies the same origin rule, then fails if the built JS or `connect-src` does not contain that origin. `icp.yaml` runs `npm run build`, so `icp deploy ui` fails without the variable. A local build without a relayer uses `vite build --mode development`.

## Open questions

These are real protocol or security gaps. Each has the default this design uses until someone decides otherwise.

1. **Where proving runs.** The relayer runs the `charms` library in the Worker and implements `TeeVmTransport` (`public_keys`, `run_sealed`) over the IC HTTP API, because the library's own teeVM session transport compiles only for WASI p3. The release bundle is 7.9 MB, 2.9 MB gzipped, under the Workers Paid limit of 10 MB. Worker CPU per proof is unmeasured, so cron invocations get the 5 minute maximum. The fallback is the canister calling teeVM itself, which needs HPKE sealing in the canister.
2. **Spell verification in the canister.** The canister verifies Litecoin spells with `extract_and_verify_op_return_spell_with_pins`. Instruction cost on mainnet is still unmeasured.
3. **Host chain authentication.** Charms `004a827` commits `host_chain` in spell proofs, so the spell checker, not the app, closes the gap. The live canister pins `spell_vk`. A rebuild of zkLTC on a newer `charms-sdk` changes the zkLTC vk, which is why the vk is an init argument.
4. **Shared scroll pool.** Any zkLTC holder can redeem any scroll, so the bridge cannot reserve scrolls. The inspected repositories have no scroll indexer. The bridge knows only the scrolls it created. A partial unlock must leave at least 3,300 litoshis in the new scroll. The zkLTC contract also lets anyone move a scroll with no burn, so a third party can spend an unlock variant's scrolls at the cost of a miner fee. Each loss uses one of the step's signed variants, and a controller's `reset_sign_budget` restores them.
5. **A second light client.** The bridge runs a beacon light client next to the one in `scrolls_ethereum`. It costs cycles and trusts a controller-set checkpoint. If `scrolls_ethereum` gained a method that returns its finalized execution state root, or one that checks a caller's storage proof, the bridge could drop its own client. That is a Charms change.
6. **Fee input trust.** The inspected repositories have no authenticated source for the Litecoin fee rate, Ethereum gas price, LTC/ETH rate, or teeVM prices. `teevm prices` is a CLI command, and its canister interface was not inspected. The default is relayer-posted inputs inside controller bounds, with the per-order spend cap limiting the loss.
7. **Beamed output dust.** The lock's output 0 keeps its litoshis on Litecoin after its charms beam away. The repositories do not say whether a plain spend of that output is safe for Charms indexers. The design counts the dust as spent.
8. **Gas wallet funding.** Fees arrive as LTC, and gas is paid in ETH. An operator refills the gas wallet outside the canister. An empty gas wallet stalls new LTC to zkLTC orders before the lock and stalls zkLTC to LTC orders before the beam-out.
9. **Proxy upgrades.** The Charms proxy admin can upgrade the contract. `scrolls_ethereum` and the bridge both pin the implementation address. After an upgrade, call the bridge `set_implementation` and upgrade `scrolls_ethereum` with the new implementation in its `DeployConfig` (same wasm, `--mode upgrade`). Until both are reconfigured, the bridge signs no new locks or beam-outs and `scrolls_ethereum` certifies no beam-outs. The canister cannot read `ETH_VERIFIER_PUBKEY` itself, so it trusts the key the controllers pin with each implementation.
10. **External liveness.** Locked LTC depends on teeVM signing for Scrolls keys, which upstream accepts as a risk. `certify_final` needs a header tip less than 2 hours old, which depends on the header relayer.
11. **Latency.** LTC to zkLTC credits a deposit after 1 confirmation and still waits 24 blocks for lock finality before the claim, about 1 hour. Placeholder signing, broadcast, and proof run during that window. Deposit crediting trusts the allow-listed relayer. A 1-block reorg can waste placeholder gas. A signed lock whose deposits partly leave the chain recovers the survivors after a 24-block `certify_final` of the recovery sweep. Minting safety stays on the 24-block `certify_final` of the lock and on `proven_at` of the placeholder.
12. **Unsupported destinations and assets.** Litecoin MWEB addresses cannot receive a normal output, so `open_route` rejects them. The zero Ethereum address is rejected. ETH or other tokens sent to an Ethereum deposit address are not credited, and neither are Bundle UTXOs or Litecoin outputs with charms. No recovery path exists for them yet.
13. **Controller trust.** Controllers can replace the code. The design does not yet choose a controller arrangement such as a multisig or an SNS.
14. **Display decimals.** The zkLTC ERC-20 reports 0 decimals until CHIP-0420 metadata is published. The UI shows amounts in LTC with 8 decimals.

## PR #1 scope

PR #1 adds this document, the workspace, and CI. The `bridge` canister stub stores its validated `Config` in stable memory and exposes `config`. The relayer stub serves `GET /health` and does nothing on its cron tick. The UI stub shows the four steps. None of them moves funds.

## PR #2 scope

PR #2 implements the `bridge` canister: both flows, the data model and stable memory above, the beacon light client, threshold ECDSA custody, and the 12 invariants. Mock `finality_litecoin` and `scrolls_ethereum` canisters with the upstream Candid let PocketIC tests drive both directions end to end with real threshold ECDSA. The relayer and the UI stay stubs.

## PR #5 scope

PR #5 fixes four findings of a pre-mainnet review of the `bridge` canister. The relayer and the UI stay stubs.

- **Cleared nonces keep their gas (Low).** A cleared nonce no longer refunds its gas when a cancel was signed, because a proof cannot show which transaction took the nonce. An order's Ethereum gas stays within its fee (Gas wallet nonces). The upgrade restores no gas the old code refunded. The refund ran only after a light-client proof that the mainnet gas wallet used a cancelled nonce, and the bridge had not launched on mainnet at that review.
- **Withdrawal redirects (Info).** The canister records the cold script each treasury withdrawal pays and audits a replacement that pays another one (Signatures).
- **Claim proof signatures (Medium).** Controllers pin each implementation with its `ETH_VERIFIER_PUBKEY`, and the canister checks a claim proof's BIP-340 signature under it before the claim takes a nonce (Proof support).
- **Route spam (Medium).** `open_route` derives the deposit address from a cached root key and writes nothing. The first credit stores the route, with the destination the relayer passes (Custody, Relayer).

The review's note on embedded leaves in the Merkle Patricia proof check is not addressed. The canister refuses a storage proof that ends in a leaf embedded in its parent branch. That costs liveness, not funds. For 32-byte `keccak256` storage keys it needs at least 14 shared leading nibbles, about a 2^-56 chance.

## PR #9 scope

PR #9 implements the relayer against the canister API that PR #5 merged. One cron tick credits deposits, drives both flows, proves spells on teeVM, publishes them to `charms_blobs`, and keeps the gas wallet's nonces moving. `POST /destinations` takes the destination the UI opened a route to and keeps its hint in Workers KV, and the tick passes hinted destinations to the first credit of their route. Engine tests run whole ticks against fakes that apply the canister's rules, and PocketIC tests run the engine against the real canister through both flows, from the hint to delivery. Not in this PR: the UI call to `POST /destinations`, scroll consolidation, and fee bumps for a Litecoin variant stuck in the mempool.
