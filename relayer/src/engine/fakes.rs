//! In-memory fakes of every port, for tests of whole ticks. One `World` holds what the bridge and
//! the chains show; each call reads or changes it, and every effect lands in `World::calls`. The
//! fake bridge models the canister's steps coarsely and checks what the relayer sends with the
//! canister's own rules, recording each breach in `World::violations`.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, VecDeque},
    rc::Rc,
};

use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime, consensus, hashes::Hash, transaction::Version,
};
use candid::{CandidType, Principal, utils::ArgumentDecoder};
use charms_client::{
    NormalizedCharms, NormalizedSpell, utxo_id_hash,
    utxo_tx::{spell_commitment_hash, spell_commitment_op_return},
};
use charms_data::{Data, TxId, UtxoId, util};
use serde_bytes::ByteBuf;
use zkltc_bridge::{budget, eth, gas, ltc};

use crate::{
    beacon::{Beacon, FinalityUpdate},
    blobs::SpellStore,
    bridge::{BridgeClient, types::*},
    ethereum::{self, EthRecord, Ethereum, ProofRequest},
    fees::Prices,
    finality::{FINAL_DEPTH, TipInfo},
    hints::{self, Hint, Hints},
    ic::{Canister, IcError},
    litecoin::{self, Litecoin, ScriptUtxo, TxStatus, display_hex},
    prover::{ClaimPlan, LockPlan, LtcTx as PrevTx, Prover, SpellTx, UnlockPlan},
    records::Records,
    unsigned::{Unsigned, UnsignedTx},
};

use super::{Ports, Report, TickConfig, rules, tick};

/// The Charms proxy's storage keys from the canister's own code, which the fake bridge checks
/// the relayer's `ethereum::slots` proofs against.
pub mod slots {
    use zkltc_bridge::eth;

    use crate::bridge::types::EthUtxoRef;

    pub fn head_slots(utxo: &EthUtxoRef) -> [[u8; 32]; 3] {
        eth::head_slots(&eth::utxo_key(&utxo.tx_id, utxo.index))
    }

    pub fn beam_source_slot(tx_id: &[u8; 32]) -> [u8; 32] {
        eth::beam_source_slot(tx_id)
    }

    pub fn eth_address(compressed: &[u8; 33]) -> [u8; 20] {
        eth::address_of(compressed)
            .expect("a valid compressed key")
            .bytes()
    }
}

pub const BRIDGE: Principal = Principal::from_slice(&[1]);
pub const FINALITY: Principal = Principal::from_slice(&[2]);
pub const PROXY: &str = "0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0";
pub const CHAIN_ID: u64 = 1;
/// Unix seconds at the start of every test.
pub const NOW: u64 = 1_800_000_000;
pub const LTC_TIP: u64 = 1_000;
/// The block the light client and the implementation proof start at.
pub const ETH_BLOCK: u64 = 100;
/// Every order's fee, in litoshis.
pub const ORDER_FEE: u64 = 3_000_000;
pub const TO_ETH: RouteId = RouteId([1; 32]);
pub const TO_LTC: RouteId = RouteId([2; 32]);
/// The Ethereum address `TO_LTC` takes deposits at.
pub const ETH_DEPOSIT: EthAddress = EthAddress([0xe0; 20]);
const GAS_WALLET_SECRET: [u8; 32] = [0x33; 32];
const PAYOUT_SECRET: [u8; 32] = [0x44; 32];

/// Where a Litecoin transaction is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    Mempool,
    Confirmed(u64),
    /// Neither confirmed nor in the mempool.
    Dropped,
}

#[derive(Clone, Debug)]
pub struct LtcTx {
    pub raw: Vec<u8>,
    pub seen: Seen,
}

/// What the prover built for one transaction, as the canister's checks would find it.
#[derive(Clone, Debug)]
pub struct Built {
    pub miner_fee: u64,
    pub vsize: u64,
    pub scrolls: Vec<LtcOutPoint>,
}

pub struct World {
    pub now: u64,
    /// Every effect, in order: bridge updates by method name, then chain, prover, and store
    /// calls with a `ltc.`, `eth.`, `beacon.`, `prover.`, `spells.`, `hints.`, or `unsigned.`
    /// prefix.
    pub calls: Vec<String>,
    /// Calls the canister refuses for breaking one of its rules.
    pub violations: Vec<String>,

    pub config: InitArgs,
    pub controls: ControlsView,
    pub eth: EthStateView,
    pub fees: FeeState,
    /// Stored routes.
    pub routes: Vec<RouteView>,
    /// Routes `open_route` derives and the first credit naming their destination stores.
    pub unstored: Vec<RouteView>,
    /// The relayer's destination hints.
    pub hints: BTreeMap<DepositAddress, String>,
    /// The error every hint store call fails with.
    pub hints_down: Option<String>,
    /// The key of the last hint `Hints::next` returned, while hints after it remain.
    pub hints_cursor: Option<String>,
    /// The relayer's unsigned variants, by txid.
    pub unsigned: BTreeMap<[u8; 32], UnsignedTx>,
    /// Cached Charms records, by Charms tx id.
    pub records: BTreeMap<[u8; 32], EthRecord>,
    /// Next `to` block of a bounded log scan, by Charms tx id.
    pub scan_cursors: BTreeMap<[u8; 32], u64>,
    /// How many times a scan cursor was written.
    pub cursor_writes: u32,
    /// Cached gas-wallet hashes of each order, with the nonce they were read through.
    pub order_hashes: BTreeMap<OrderId, (u64, Vec<[u8; 32]>)>,
    pub orders: BTreeMap<OrderId, OrderView>,
    pub treasury: Vec<TreasuryEntry>,
    pub held: BTreeMap<RouteId, Vec<HeldDeposit>>,
    pub gas: BTreeMap<u64, EthTxRef>,
    pub next_nonce: u64,
    pub next_order: OrderId,
    /// The step of each order `open_order` opens, in turn.
    pub open_steps: VecDeque<Step>,
    /// Errors `sign_lock` and `sign_unlock` return, in turn, before they sign.
    pub sign_errors: VecDeque<BridgeError>,
    /// `sign_lock` and `sign_unlock` calls, in turn, that record the variant, then fail with a
    /// signer error before its last input is signed.
    pub partial_signs: u32,
    /// The beam-out each `Unlock` order certified.
    pub beam_outs: BTreeMap<OrderId, [u8; 32]>,

    pub ltc_tip: u64,
    pub ltc: BTreeMap<[u8; 32], LtcTx>,
    /// Transactions the Litecoin node refuses to relay.
    pub ltc_refused: BTreeSet<[u8; 32]>,
    pub ltc_feerate: u64,
    /// The error every Litecoin read fails with.
    pub ltc_down: Option<String>,
    /// How many more `order` reads succeed before each one fails.
    pub order_reads_left: Option<u32>,
    /// How many more script reads succeed before each one fails as over the subrequest limit.
    pub script_reads_left: Option<u32>,

    pub eth_utxos: BTreeMap<EthAddress, Vec<(EthUtxoRef, u64)>>,
    /// Raw Ethereum transactions the node refuses to relay.
    pub eth_refused: BTreeSet<Vec<u8>>,
    /// Ethereum transaction ids whose effect the proxy's storage shows.
    pub eth_landed: BTreeSet<[u8; 32]>,
    /// Ethereum hashes whose receipt is missing, as a replaced variant that never mined.
    pub missing_receipts: BTreeSet<[u8; 32]>,
    /// Charms ids the Ethereum fake does not show, so a scan has to walk.
    pub hidden_records: BTreeSet<[u8; 32]>,
    /// Orders whose claim spent their placeholder.
    pub claimed: BTreeSet<OrderId>,
    /// Raw Ethereum transactions the fake node accepted.
    pub eth_broadcast: BTreeSet<Vec<u8>>,
    /// The gas wallet's account nonce.
    pub eth_nonce: u64,
    pub eth_fees: EthFees,
    pub finality: FinalityUpdate,
    pub price: u64,

    pub built: BTreeMap<Vec<u8>, Built>,
    pub spells: BTreeMap<[u8; 32], Vec<u8>>,
}

impl World {
    /// A bridge with a Litecoin-to-Ethereum route and an Ethereum-to-Litecoin route, fresh fee
    /// inputs, and a light client and implementation proof at `ETH_BLOCK`.
    pub fn new() -> Self {
        let inputs = FeeInputs {
            ltc_feerate_kvb: 10_000,
            eth_max_fee_per_gas: 1_000_000_000,
            eth_priority_fee_per_gas: 100_000_000,
            litoshis_per_eth: 2_000_000_000,
            proving: 0,
        };
        let bounds = FeeBounds {
            min: FeeInputs {
                ltc_feerate_kvb: 1_000,
                eth_max_fee_per_gas: 1,
                eth_priority_fee_per_gas: 1,
                litoshis_per_eth: 1,
                proving: 0,
            },
            max: FeeInputs {
                ltc_feerate_kvb: 1_000_000,
                eth_max_fee_per_gas: 1_000_000_000_000,
                eth_priority_fee_per_gas: 1_000_000_000_000,
                litoshis_per_eth: 1_000_000_000_000,
                proving: 1_000_000,
            },
            gas: GasLimits {
                placeholder: 200_000,
                claim: 300_000,
                beam_out_base: 200_000,
                beam_out_per_input: 50_000,
            },
            max_age_secs: 3_600,
            quote_ttl_secs: 600,
        };
        let route = |id: RouteId, dest: Destination, deposit: DepositAddress| RouteView {
            id,
            destination: String::new(),
            deposit_address: String::new(),
            route: Route {
                dest,
                deposit,
                deposit_key: PublicKey(ltc::fixtures::public_key(&ltc::fixtures::DEPOSIT_KEY)),
            },
            quote: None,
        };
        Self {
            now: NOW,
            calls: Vec::new(),
            violations: Vec::new(),
            config: InitArgs {
                ecdsa_key_name: "test".to_string(),
                litecoin_network: Network::Regtest,
                ethereum_chain_id: CHAIN_ID,
                charms_proxy: PROXY.to_string(),
                implementation: None,
                eth_verifier_pubkey: None,
                finality_litecoin: FINALITY,
                scrolls_ethereum: Principal::from_slice(&[3]),
                zkltc_identity: Some(ltc::fixtures::ZKLTC_IDENTITY.to_vec()),
                zkltc_vk: ltc::fixtures::ZKLTC_VK.to_vec(),
                spell_vk: None,
                v16_falcon_pubkey: None,
            },
            controls: ControlsView {
                relayers: Vec::new(),
                cold: None,
                root_key: None,
                gas_wallet_key: Some(PublicKey(ltc::fixtures::public_key(&GAS_WALLET_SECRET))),
                treasury_key: Some(PublicKey(ltc::fixtures::public_key(
                    &ltc::fixtures::TREASURY_KEY,
                ))),
            },
            eth: EthStateView {
                state: EthState {
                    implementation: Some(ImplementationProof {
                        slot: [9; 32],
                        block: ETH_BLOCK,
                    }),
                    confirmed_nonce: 0,
                    confirmed_block: ETH_BLOCK,
                },
                latest_block: Some(ETH_BLOCK),
                update_period: Some(10),
            },
            fees: FeeState {
                bounds: Some(bounds),
                posted: Some(Posted { inputs, at: NOW }),
                totals: FeeTotals::default(),
            },
            routes: vec![
                route(
                    TO_ETH,
                    Destination::Ethereum(EthAddress([0xd0; 20])),
                    DepositAddress::Litecoin(deposit_script()),
                ),
                route(
                    TO_LTC,
                    Destination::Litecoin(payout_script()),
                    DepositAddress::Ethereum(ETH_DEPOSIT),
                ),
            ],
            unstored: Vec::new(),
            hints: BTreeMap::new(),
            hints_down: None,
            hints_cursor: None,
            unsigned: BTreeMap::new(),
            records: BTreeMap::new(),
            scan_cursors: BTreeMap::new(),
            cursor_writes: 0,
            order_hashes: BTreeMap::new(),
            orders: BTreeMap::new(),
            treasury: Vec::new(),
            held: BTreeMap::new(),
            gas: BTreeMap::new(),
            next_nonce: 0,
            next_order: 1,
            open_steps: VecDeque::new(),
            sign_errors: VecDeque::new(),
            partial_signs: 0,
            beam_outs: BTreeMap::new(),
            ltc_tip: LTC_TIP,
            ltc: BTreeMap::new(),
            ltc_refused: BTreeSet::new(),
            ltc_feerate: inputs.ltc_feerate_kvb,
            ltc_down: None,
            order_reads_left: None,
            script_reads_left: None,
            eth_utxos: BTreeMap::new(),
            eth_refused: BTreeSet::new(),
            eth_landed: BTreeSet::new(),
            missing_receipts: BTreeSet::new(),
            hidden_records: BTreeSet::new(),
            claimed: BTreeSet::new(),
            eth_broadcast: BTreeSet::new(),
            eth_nonce: 0,
            eth_fees: EthFees {
                max_fee_per_gas: inputs.eth_max_fee_per_gas,
                max_priority_fee_per_gas: inputs.eth_priority_fee_per_gas,
            },
            finality: FinalityUpdate {
                ssz: b"finality".to_vec(),
                period: 10,
                execution_block: ETH_BLOCK,
            },
            price: inputs.litoshis_per_eth,
            built: BTreeMap::new(),
            spells: BTreeMap::new(),
        }
    }

    pub fn calls_to(&self, prefix: &str) -> Vec<&str> {
        self.calls
            .iter()
            .map(String::as_str)
            .filter(|call| call.starts_with(prefix))
            .collect()
    }

    /// Makes the stored route `id` one the canister derives but has not stored, as before its
    /// first credit, with `destination` as its printed destination.
    pub fn unstore(&mut self, id: RouteId, destination: &str) -> RouteView {
        let at = self
            .routes
            .iter()
            .position(|route| route.id == id)
            .expect("a stored route");
        let mut route = self.routes.remove(at);
        route.destination = destination.to_string();
        self.unstored.push(route.clone());
        route
    }

    pub fn stores(&self, id: RouteId) -> bool {
        self.routes.iter().any(|route| route.id == id)
    }

    pub fn step(&self, id: OrderId) -> &Step {
        &self.orders[&id].order.step
    }

    /// Adds a transaction paying `outputs` from an outpoint of its own, and returns its txid.
    pub fn pay(&mut self, seed: u8, outputs: &[(Vec<u8>, u64)], seen: Seen) -> [u8; 32] {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![input(&LtcOutPoint {
                txid: [seed; 32],
                vout: 0,
            })],
            output: outputs
                .iter()
                .map(|(script, value)| output(script, *value))
                .collect(),
        };
        let raw = consensus::serialize(&tx);
        let txid = txid_of(&raw);
        self.ltc.insert(txid, LtcTx { raw, seen });
        txid
    }

    /// Adds a transaction spending `outpoints` to a payout address, and returns its txid.
    pub fn spend(&mut self, outpoints: &[LtcOutPoint], seen: Seen) -> [u8; 32] {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: outpoints.iter().map(input).collect(),
            output: vec![output(&payout_script(), 1_000)],
        };
        let raw = consensus::serialize(&tx);
        let txid = txid_of(&raw);
        self.ltc.insert(txid, LtcTx { raw, seen });
        txid
    }

    pub fn set_seen(&mut self, txid: &[u8; 32], seen: Seen) {
        self.ltc.get_mut(txid).expect("a known transaction").seen = seen;
    }

    pub fn add_order(
        &mut self,
        route: RouteId,
        deposits: &[(DepositId, u64)],
        step: Step,
    ) -> OrderId {
        let id = self.next_order;
        self.next_order += 1;
        let gross: u64 = deposits.iter().map(|(_, amount)| amount).sum();
        let fee = ORDER_FEE.min(gross);
        let order = Order {
            route,
            deposits: deposits.iter().map(|(deposit, _)| *deposit).collect(),
            gross,
            fee,
            net: gross - fee,
            step,
            signs: SignBudget::default(),
            authorized: Authorized {
                ltc_miner: 0,
                dust: 0,
                eth_litoshis: 400_000,
            },
            inputs: self.fees.posted.expect("posted fee inputs").inputs,
            opened_at: self.now,
        };
        let deposits = deposits
            .iter()
            .map(|(deposit, amount)| DepositEntry {
                id: *deposit,
                deposit: Deposit {
                    route,
                    amount: *amount,
                    state: DepositState::Committed(id),
                },
            })
            .collect();
        self.orders.insert(
            id,
            OrderView {
                id,
                order,
                deposits,
            },
        );
        id
    }

    pub fn add_treasury(&mut self, outpoint: LtcOutPoint, value: u64, state: UtxoState) {
        self.treasury.push(TreasuryEntry {
            outpoint,
            utxo: LtcUtxo { value, state },
        });
        self.treasury.sort_by_key(|entry| entry.outpoint);
    }

    /// A gas ledger entry for `order` at `nonce` with one signed variant.
    pub fn add_gas(&mut self, nonce: u64, order: OrderId, fees: EthFees, signed_at: u64) {
        self.gas.insert(
            nonce,
            EthTxRef {
                order,
                call: b"call".to_vec(),
                gas_limit: 300_000,
                variants: vec![EthVariant {
                    fees,
                    digest: [0; 32],
                    raw: Some(format!("tx {nonce}.0").into_bytes()),
                    signed_at,
                }],
                cancels: Vec::new(),
            },
        );
        self.next_nonce = self.next_nonce.max(nonce + 1);
    }

    /// A finality update for a newer block, which the next tick submits and proves the
    /// implementation at.
    pub fn finalize_eth(&mut self, block: u64) {
        self.finality.execution_block = block;
    }

    pub fn gas_wallet(&self) -> [u8; 20] {
        slots::eth_address(&self.controls.gas_wallet_key.expect("a gas wallet key").0)
    }

    /// Whether `txs` holds the creator of each of `outpoints`, with the stored spell it commits
    /// to, if any.
    fn creates<'t, 'o>(
        &self,
        txs: impl IntoIterator<Item = &'t PrevTx> + Clone,
        outpoints: impl IntoIterator<Item = &'o LtcOutPoint>,
    ) -> bool {
        outpoints.into_iter().all(|outpoint| {
            txs.clone().into_iter().any(|tx| {
                let decoded = decode(&tx.raw);
                decoded.compute_txid().to_byte_array() == outpoint.txid
                    && match (spell_commitment_hash(&decoded), &tx.spell) {
                        (None, None) => true,
                        (Some(hash), Some(spell)) => self.spells.get(&hash) == Some(spell),
                        _ => false,
                    }
            })
        })
    }

    pub fn current_eth_fees(&self) -> EthFees {
        let inputs = self.fees.posted.expect("posted fee inputs").inputs;
        EthFees {
            max_fee_per_gas: inputs.eth_max_fee_per_gas,
            max_priority_fee_per_gas: inputs.eth_priority_fee_per_gas,
        }
    }

    fn violation(&mut self, what: String) -> BridgeError {
        self.violations.push(what.clone());
        BridgeError::Rejected(what)
    }

    fn visible(&self) -> impl Iterator<Item = ([u8; 32], Transaction, Seen)> + '_ {
        self.ltc
            .iter()
            .filter(|(_, tx)| tx.seen != Seen::Dropped)
            .map(|(txid, tx)| (*txid, decode(&tx.raw), tx.seen))
    }

    fn spender_of(&self, outpoint: &LtcOutPoint) -> Option<[u8; 32]> {
        self.visible()
            .find(|(_, tx, _)| {
                tx.input
                    .iter()
                    .any(|input| outpoint_of(&input.previous_output) == *outpoint)
            })
            .map(|(txid, _, _)| txid)
    }

    fn confirmed_height(&mut self, txid: &[u8; 32], method: &str) -> Result<u64, BridgeError> {
        match self.ltc.get(txid).map(|tx| tx.seen) {
            Some(Seen::Confirmed(height)) if self.ltc_tip >= height => Ok(height),
            _ => {
                self.violations.push(format!(
                    "{method} before {} was confirmed",
                    display_hex(txid)
                ));
                Err(BridgeError::Waiting("not confirmed".to_string()))
            }
        }
    }

    fn final_height(&mut self, txid: &[u8; 32], method: &str) -> Result<u64, BridgeError> {
        match self.ltc.get(txid).map(|tx| tx.seen) {
            Some(Seen::Confirmed(height)) if self.ltc_tip >= height + FINAL_DEPTH => Ok(height),
            _ => {
                self.violations
                    .push(format!("{method} before {} was final", display_hex(txid)));
                Err(BridgeError::Waiting("not final".to_string()))
            }
        }
    }

    fn proves(&self, proofs: &EthProofs, slots: &[[u8; 32]]) -> bool {
        let proxy = proxy();
        slots.iter().chain([&eth::IMPLEMENTATION_SLOT]).all(|slot| {
            proofs
                .storage
                .iter()
                .any(|proof| proof.address == proxy && proof.slot == *slot)
        })
    }

    fn proves_gas_wallet(&self, proofs: &EthProofs) -> bool {
        let wallet = self.gas_wallet();
        proofs.accounts.iter().any(|proof| proof.address == wallet)
    }

    fn knows_deposit(&self, id: &DepositId) -> bool {
        self.held.values().flatten().any(|held| held.id == *id)
            || self
                .orders
                .values()
                .any(|view| view.order.deposits.contains(id))
    }

    fn budget(&self, id: OrderId) -> budget::SignBudget {
        let signs = self.orders[&id].order.signs;
        budget::SignBudget {
            variants: signs.variants,
            last_signed_at: signs.last_signed_at,
        }
    }

    fn set_budget(&mut self, id: OrderId, signs: budget::SignBudget) {
        self.orders.get_mut(&id).expect("an order").order.signs = SignBudget {
            variants: signs.variants,
            last_signed_at: signs.last_signed_at,
        };
    }

    fn eth_budget(&self, id: OrderId) -> budget::SignBudget {
        match &self.orders[&id].order.step {
            Step::ToEth(
                ToEthStep::Lock {
                    proven_at: None,
                    placeholder_signs,
                    ..
                }
                | ToEthStep::Recover {
                    proven_at: None,
                    placeholder_signs,
                    ..
                },
            ) => budget::SignBudget {
                variants: placeholder_signs.variants,
                last_signed_at: placeholder_signs.last_signed_at,
            },
            _ => self.budget(id),
        }
    }

    fn set_eth_budget(&mut self, id: OrderId, signs: budget::SignBudget) {
        let order = &mut self.orders.get_mut(&id).expect("an order").order;
        if let Step::ToEth(
            ToEthStep::Lock {
                proven_at: None,
                placeholder_signs,
                ..
            }
            | ToEthStep::Recover {
                proven_at: None,
                placeholder_signs,
                ..
            },
        ) = &mut order.step
        {
            *placeholder_signs = SignBudget {
                variants: signs.variants,
                last_signed_at: signs.last_signed_at,
            };
        } else {
            order.signs = SignBudget {
                variants: signs.variants,
                last_signed_at: signs.last_signed_at,
            };
        }
    }

    fn set_step(&mut self, id: OrderId, step: Step) {
        self.orders.get_mut(&id).expect("an order").order.step = step;
    }

    fn order(&self, id: OrderId) -> Result<Order, BridgeError> {
        self.orders
            .get(&id)
            .map(|view| view.order.clone())
            .ok_or_else(|| BridgeError::NotFound(format!("order {id}")))
    }

    fn bridge(&mut self, method: &str, arg: &[u8]) -> Vec<u8> {
        match method {
            "config" => encode(&self.config),
            "controls" => encode(&self.controls),
            "eth_state" => encode(&self.eth),
            "fee_state" => encode(&self.fees),
            "gas_ledger" => {
                let (start, limit): (u64, u64) = args(arg);
                let entries: Vec<GasEntry> = self
                    .gas
                    .range(start..)
                    .take(limit.min(100) as usize)
                    .map(|(nonce, tx)| GasEntry {
                        nonce: *nonce,
                        tx: tx.clone(),
                    })
                    .collect();
                encode(&entries)
            }
            "held" => {
                let (route, start, limit): (ByteBuf, Option<HeldDeposit>, u64) = args(arg);
                let held = self
                    .held
                    .get(&route_id(&route))
                    .cloned()
                    .unwrap_or_default();
                let from = start
                    .and_then(|start| held.iter().position(|held| *held == start))
                    .unwrap_or(0);
                encode(&held[from..].iter().take(limit as usize).collect::<Vec<_>>())
            }
            "order" => {
                let (id,): (OrderId,) = args(arg);
                encode(&self.orders.get(&id))
            }
            "orders" => {
                let (start, limit): (OrderId, u64) = args(arg);
                let orders: Vec<&OrderView> = self
                    .orders
                    .range(start..)
                    .take(limit as usize)
                    .map(|(_, view)| view)
                    .collect();
                encode(&orders)
            }
            "routes" => {
                let (start, limit): (Option<ByteBuf>, u64) = args(arg);
                let start = start.map(|start| route_id(&start));
                let mut routes: Vec<&RouteView> = self
                    .routes
                    .iter()
                    .filter(|route| start.is_none_or(|start| route.id >= start))
                    .collect();
                routes.sort_by_key(|route| route.id);
                routes.truncate(limit as usize);
                encode(&routes)
            }
            "treasury" => {
                let (start, limit): (Option<LtcOutPoint>, u64) = args(arg);
                let utxos: Vec<TreasuryEntry> = self
                    .treasury
                    .iter()
                    .filter(|entry| start.is_none_or(|start| entry.outpoint >= start))
                    .take(limit as usize)
                    .cloned()
                    .collect();
                encode(&TreasuryView {
                    balance: self.treasury.iter().map(|entry| entry.utxo.value).sum(),
                    utxos,
                })
            }
            "submit_eth_updates" => {
                let (updates, _finality): (Vec<ByteBuf>, ByteBuf) = args(arg);
                self.calls
                    .push(format!("submit_eth_updates {}", updates.len()));
                let block = self.finality.execution_block;
                self.eth.latest_block = Some(block);
                self.eth.update_period = Some(self.finality.period);
                encode(&Ok::<u64, BridgeError>(block))
            }
            "prove_implementation" => {
                let (proofs,): (EthProofs,) = args(arg);
                self.calls
                    .push(format!("prove_implementation {}", proofs.block_number));
                encode(&self.prove_implementation(&proofs))
            }
            "post_fee_inputs" => {
                let (inputs,): (FeeInputs,) = args(arg);
                self.calls.push("post_fee_inputs".to_string());
                self.fees.posted = Some(Posted {
                    inputs,
                    at: self.now,
                });
                encode(&Ok::<(), BridgeError>(()))
            }
            "open_route" => {
                let (dest,): (DestinationArg,) = args(arg);
                self.calls.push("open_route".to_string());
                encode(&self.open_route(&dest))
            }
            "credit_ltc" => {
                let (proof, _spell, destinations): (FinalityProof, Option<ByteBuf>, Vec<String>) =
                    args(arg);
                let txid = txid_of(&proof.tx);
                self.calls.push(format!(
                    "credit_ltc {}{}",
                    display_hex(&txid),
                    named(&destinations)
                ));
                encode(&self.credit_ltc(&proof, &destinations))
            }
            "drop_ltc_credit" => {
                let (txid,): (Vec<u8>,) = args(arg);
                let txid: [u8; 32] = txid.try_into().expect("32-byte txid");
                self.calls
                    .push(format!("drop_ltc_credit {}", display_hex(&txid)));
                encode(&self.drop_ltc_credit(txid))
            }
            "credit_eth" => {
                let (utxo, proofs, destination): (EthUtxoRef, EthProofs, Option<String>) =
                    args(arg);
                self.calls.push(format!(
                    "credit_eth {}{}",
                    hex::encode(utxo.tx_id),
                    named(destination.as_slice())
                ));
                encode(&self.credit_eth(utxo, &proofs, destination.as_deref()))
            }
            "open_order" => {
                let (route,): (ByteBuf,) = args(arg);
                self.calls.push("open_order".to_string());
                encode(&Ok::<Vec<OrderId>, BridgeError>(
                    self.open_orders(route_id(&route)),
                ))
            }
            "sign_eth" => {
                let (id, proof): (OrderId, Option<ByteBuf>) = args(arg);
                self.calls.push(format!("sign_eth {id}"));
                encode(&self.sign_eth(id, proof.map(ByteBuf::into_vec)))
            }
            "cancel_eth" => {
                let (nonce,): (u64,) = args(arg);
                self.calls.push(format!("cancel_eth {nonce}"));
                encode(&self.cancel_eth(nonce))
            }
            "prove_eth" => {
                let (id, proofs): (OrderId, EthProofs) = args(arg);
                self.calls.push(format!("prove_eth {id}"));
                encode(&self.prove_eth(id, &proofs))
            }
            "report_delivered" => {
                let (id, tx): (OrderId, ByteBuf) = args(arg);
                self.calls.push(format!("report_delivered {id}"));
                encode(&self.report_delivered(id, &tx))
            }
            "certify_beam_out" => {
                let (id, _proofs): (OrderId, Option<CertifyProofs>) = args(arg);
                self.calls.push(format!("certify_beam_out {id}"));
                encode(&self.certify_beam_out(id))
            }
            "sign_lock" => {
                let (id, tx, spell): (OrderId, ByteBuf, ByteBuf) = args(arg);
                self.calls.push(format!("sign_lock {id}"));
                encode(&self.sign_ltc(id, tx.into_vec(), &spell, &[]))
            }
            "sign_unlock" => {
                let (id, tx, spell, scroll_txs): (OrderId, ByteBuf, ByteBuf, Vec<ByteBuf>) =
                    args(arg);
                self.calls.push(format!("sign_unlock {id}"));
                let scroll_txs: Vec<Vec<u8>> =
                    scroll_txs.into_iter().map(ByteBuf::into_vec).collect();
                encode(&self.sign_ltc(id, tx.into_vec(), &spell, &scroll_txs))
            }
            "prove_ltc_final" => {
                let (id, proof): (OrderId, FinalityProof) = args(arg);
                self.calls.push(format!("prove_ltc_final {id}"));
                encode(&self.prove_ltc_final(id, &proof))
            }
            "sign_lock_recovery" => {
                let (id, survivors): (OrderId, Vec<LtcOutPoint>) = args(arg);
                self.calls.push(format!("sign_lock_recovery {id}"));
                encode(&self.sign_lock_recovery(id, survivors))
            }
            "prove_lock_recovery" => {
                let (id, proof): (OrderId, FinalityProof) = args(arg);
                self.calls.push(format!("prove_lock_recovery {id}"));
                encode(&self.prove_lock_recovery(id, &proof))
            }
            other => panic!("the fake bridge has no method {other}"),
        }
    }

    fn prove_implementation(&mut self, proofs: &EthProofs) -> Result<EthState, BridgeError> {
        if !self.proves(proofs, &[]) || !self.proves_gas_wallet(proofs) {
            return Err(self.violation("prove_implementation without its proofs".to_string()));
        }
        self.eth.state = EthState {
            implementation: Some(ImplementationProof {
                slot: [9; 32],
                block: proofs.block_number,
            }),
            confirmed_nonce: self.eth_nonce,
            confirmed_block: proofs.block_number,
        };
        Ok(self.eth.state.clone())
    }

    /// The stored route or the unstored one whose destination is `dest`.
    fn open_route(&self, dest: &DestinationArg) -> Result<RouteView, BridgeError> {
        let (DestinationArg::Ethereum(text) | DestinationArg::Litecoin(text)) = dest;
        self.routes
            .iter()
            .chain(&self.unstored)
            .find(|route| route.destination == *text)
            .cloned()
            .ok_or_else(|| BridgeError::Rejected(format!("{text} is not an address")))
    }

    /// Stores the unstored route paying `deposit`, as its first credit does.
    fn store_route(&mut self, deposit: &DepositAddress) -> Option<RouteId> {
        let at = self
            .unstored
            .iter()
            .position(|route| route.route.deposit == *deposit)?;
        let route = self.unstored.remove(at);
        let id = route.id;
        self.routes.push(route);
        Some(id)
    }

    /// The route a credit `destination` names, stored or not. A destination that is no route's
    /// is a relayer bug, so it is a violation here though the canister ignores it.
    fn named_route(&mut self, method: &str, destination: &str) -> Option<RouteView> {
        let route = self
            .routes
            .iter()
            .chain(&self.unstored)
            .find(|route| route.destination == destination)
            .cloned();
        if route.is_none() {
            self.violations
                .push(format!("{method} names {destination}, which is no route's"));
        }
        route
    }

    fn credit_ltc(
        &mut self,
        proof: &FinalityProof,
        destinations: &[String],
    ) -> Result<Credited, BridgeError> {
        let txid = txid_of(&proof.tx);
        if self.orders.values().any(|view| {
            matches!(
                &view.order.step,
                Step::ToEth(ToEthStep::Recover { sweeps, .. })
                    if sweeps.iter().any(|sweep| sweep.txid == txid)
            )
        }) {
            return Ok(Credited::default());
        }
        self.confirmed_height(&txid, "credit_ltc")?;
        let treasury_final = matches!(
            self.ltc.get(&txid).map(|tx| tx.seen),
            Some(Seen::Confirmed(height)) if self.ltc_tip >= height + FINAL_DEPTH
        );
        let tx = decode(&proof.tx);
        if destinations.len() > tx.output.len() {
            return Err(self.violation(format!(
                "credit_ltc {} names more destinations than outputs",
                display_hex(&txid)
            )));
        }
        let mut named = Vec::new();
        for destination in destinations {
            let Some(route) = self.named_route("credit_ltc", destination) else {
                continue;
            };
            let paid = tx.output.iter().any(|out| {
                route.route.deposit == DepositAddress::Litecoin(out.script_pubkey.to_bytes())
            });
            if !paid {
                self.violations.push(format!(
                    "credit_ltc {} names {destination}, whose deposit address it does not pay",
                    display_hex(&txid)
                ));
            }
            named.push(route.route.deposit);
        }
        let treasury_script = treasury_script();
        let mut credited = Credited::default();
        let mut routes = Vec::new();
        for (vout, out) in (0u32..).zip(&tx.output) {
            let outpoint = LtcOutPoint { txid, vout };
            let script = out.script_pubkey.as_bytes();
            let value = out.value.to_sat();
            if script == treasury_script.as_slice() {
                if treasury_final && self.treasury.iter().all(|entry| entry.outpoint != outpoint) {
                    self.add_treasury(outpoint, value, UtxoState::Available);
                    credited.treasury.push(outpoint);
                }
                continue;
            }
            let deposit = DepositAddress::Litecoin(script.to_vec());
            let stored = self
                .routes
                .iter()
                .find(|route| route.route.deposit == deposit)
                .map(|route| route.id);
            let route = match stored {
                Some(route) => Some(route),
                None if named.contains(&deposit) => self.store_route(&deposit),
                None => None,
            };
            if let Some(route) = route {
                let id = DepositId::Ltc(outpoint);
                if !self.knows_deposit(&id) {
                    self.held
                        .entry(route)
                        .or_default()
                        .push(HeldDeposit { id, amount: value });
                    credited.deposits.push(id);
                    routes.push(route);
                }
            }
        }
        if credited.deposits.is_empty() && credited.treasury.is_empty() {
            return Err(
                self.violation(format!("credit_ltc {} credits nothing", display_hex(&txid)))
            );
        }
        routes.dedup();
        for route in routes {
            credited.orders.extend(self.open_orders(route));
        }
        Ok(credited)
    }

    fn drop_ltc_credit(&mut self, txid: [u8; 32]) -> Result<Dropped, BridgeError> {
        if let Some(Seen::Confirmed(_)) = self.ltc.get(&txid).map(|tx| tx.seen) {
            return Err(self.violation(format!(
                "drop_ltc_credit {} while it is confirmed",
                display_hex(&txid)
            )));
        }
        let mut dropped = Dropped::default();
        let mut orders = Vec::new();
        self.held.retain(|_, deposits| {
            deposits.retain(|deposit| {
                let DepositId::Ltc(outpoint) = deposit.id else {
                    return true;
                };
                if outpoint.txid == txid {
                    dropped.deposits.push(deposit.id);
                    false
                } else {
                    true
                }
            });
            !deposits.is_empty()
        });
        for (id, view) in &self.orders {
            if matches!(view.order.step, Step::ToEth(ToEthStep::Abandoned { .. })) {
                continue;
            }
            if view
                .order
                .deposits
                .iter()
                .any(|deposit| matches!(deposit, DepositId::Ltc(outpoint) if outpoint.txid == txid))
            {
                orders.push(*id);
            }
        }
        for id in orders {
            let step = self.orders[&id].order.step.clone();
            let nonce = match step {
                Step::ToEth(ToEthStep::Lock {
                    nonce,
                    lock: None,
                    ref variants,
                    ..
                }) if variants.iter().all(|variant| {
                    variant.raw.is_none()
                        && variant.inputs.iter().all(|input| input.signature.is_none())
                }) =>
                {
                    nonce
                }
                Step::ToEth(ToEthStep::Lock { lock: None, .. } | ToEthStep::Recover { .. }) => {
                    return Err(BridgeError::Waiting("signed lock".to_string()));
                }
                _ => {
                    return Err(self.violation(format!(
                        "drop_ltc_credit {} after order {id} certified its lock",
                        display_hex(&txid)
                    )));
                }
            };
            let entries = self.orders[&id].deposits.clone();
            let route = self.orders[&id].order.route;
            for entry in entries {
                let DepositId::Ltc(outpoint) = entry.id else {
                    continue;
                };
                if outpoint.txid == txid {
                    dropped.deposits.push(entry.id);
                } else {
                    self.held.entry(route).or_default().push(HeldDeposit {
                        id: entry.id,
                        amount: entry.deposit.amount,
                    });
                }
            }
            self.set_step(id, Step::ToEth(ToEthStep::Abandoned { nonce }));
            dropped.orders.push(id);
        }
        self.treasury.retain(|entry| {
            if entry.outpoint.txid == txid && entry.utxo.state == UtxoState::Available {
                dropped.treasury.push(entry.outpoint);
                false
            } else {
                true
            }
        });
        dropped.deposits.sort();
        dropped.deposits.dedup();
        Ok(dropped)
    }

    fn credit_eth(
        &mut self,
        utxo: EthUtxoRef,
        proofs: &EthProofs,
        destination: Option<&str>,
    ) -> Result<Credited, BridgeError> {
        if !self.proves(proofs, &slots::head_slots(&utxo)) {
            return Err(self.violation("credit_eth without the head proof".to_string()));
        }
        let id = DepositId::Eth(utxo);
        let found = self.eth_utxos.iter().find_map(|(owner, utxos)| {
            utxos
                .iter()
                .find(|(held, _)| *held == utxo)
                .map(|(_, amount)| (*owner, *amount))
        });
        let Some((owner, amount)) = found else {
            return Err(self.violation("credit_eth of a UTXO no route holds".to_string()));
        };
        if self.knows_deposit(&id) {
            self.violations
                .push("credit_eth of a known deposit".to_string());
            return Ok(Credited::default());
        }
        let deposit = DepositAddress::Ethereum(owner);
        let stored = self
            .routes
            .iter()
            .find(|route| route.route.deposit == deposit)
            .map(|route| route.id);
        let named = destination
            .and_then(|destination| self.named_route("credit_eth", destination))
            .filter(|route| route.route.deposit == deposit);
        let route = match (stored, named) {
            (Some(route), _) => route,
            (None, Some(_)) => self.store_route(&deposit).expect("an unstored route"),
            (None, None) => {
                return Err(self.violation(format!(
                    "credit_eth of 0x{} names no route for its owner",
                    hex::encode(owner.0)
                )));
            }
        };
        self.held
            .entry(route)
            .or_default()
            .push(HeldDeposit { id, amount });
        Ok(Credited {
            orders: self.open_orders(route),
            deposits: vec![id],
            treasury: Vec::new(),
        })
    }

    /// Opens one order from all of the route's held deposits, at the next scripted step. With
    /// no step scripted, the deposits stay held.
    fn open_orders(&mut self, route: RouteId) -> Vec<OrderId> {
        let Some(step) = self.open_steps.pop_front() else {
            return Vec::new();
        };
        let deposits = self.held.remove(&route).unwrap_or_default();
        if deposits.is_empty() {
            self.open_steps.push_front(step);
            return Vec::new();
        }
        let deposits: Vec<(DepositId, u64)> = deposits
            .iter()
            .map(|deposit| (deposit.id, deposit.amount))
            .collect();
        vec![self.add_order(route, &deposits, step)]
    }

    fn sign_eth(&mut self, id: OrderId, proof: Option<Vec<u8>>) -> Result<SignedEth, BridgeError> {
        let order = self.order(id)?;
        let held = match &order.step {
            Step::ToEth(
                ToEthStep::Lock {
                    nonce,
                    proven_at: None,
                    ..
                }
                | ToEthStep::Recover {
                    nonce,
                    proven_at: None,
                    ..
                }
                | ToEthStep::Claim { nonce, .. },
            )
            | Step::ToLtc(ToLtcStep::BeamOut { nonce, .. }) => *nonce,
            Step::ToEth(
                ToEthStep::Lock { .. }
                | ToEthStep::Recover { .. }
                | ToEthStep::Delivered { .. }
                | ToEthStep::Abandoned { .. },
            )
            | Step::ToLtc(ToLtcStep::Unlock { .. } | ToLtcStep::Delivered { .. }) => {
                return Err(BridgeError::WrongStep(
                    "no Ethereum transaction".to_string(),
                ));
            }
        };
        let (now, fees, confirmed) = (
            self.now,
            self.current_eth_fees(),
            self.eth.state.confirmed_nonce,
        );
        let mut signs = self.eth_budget(id);
        let Some(nonce) = held else {
            signs
                .admit(now)
                .map_err(|err| BridgeError::Waiting(err.to_string()))?;
            if self.gas.range(confirmed..).count() >= 4 {
                return Err(BridgeError::Waiting("no free nonce".to_string()));
            }
            let mut step = order.step.clone();
            let call = match &mut step {
                Step::ToEth(ToEthStep::Claim {
                    proof: stored,
                    nonce,
                    ..
                }) => {
                    if proof.is_some() {
                        *stored = proof;
                    }
                    *nonce = Some(self.next_nonce);
                    stored.clone().ok_or_else(|| {
                        self.violation("sign_eth of a claim without a proof".to_string())
                    })?
                }
                Step::ToEth(
                    ToEthStep::Lock {
                        nonce,
                        proven_at: None,
                        ..
                    }
                    | ToEthStep::Recover {
                        nonce,
                        proven_at: None,
                        ..
                    },
                )
                | Step::ToLtc(ToLtcStep::BeamOut { nonce, .. }) => {
                    *nonce = Some(self.next_nonce);
                    b"call".to_vec()
                }
                Step::ToEth(
                    ToEthStep::Lock { .. }
                    | ToEthStep::Recover { .. }
                    | ToEthStep::Delivered { .. }
                    | ToEthStep::Abandoned { .. },
                )
                | Step::ToLtc(ToLtcStep::Unlock { .. } | ToLtcStep::Delivered { .. }) => {
                    unreachable!("checked above")
                }
            };
            let nonce = self.next_nonce;
            self.next_nonce += 1;
            self.add_gas(nonce, id, fees, now);
            self.gas.get_mut(&nonce).expect("the new entry").call = call;
            let gas = self.fees.bounds.expect("fee bounds").gas;
            let gas_limit = match &order.step {
                Step::ToEth(ToEthStep::Lock { .. } | ToEthStep::Recover { .. }) => gas.placeholder,
                Step::ToEth(ToEthStep::Claim { .. }) => gas.claim,
                Step::ToLtc(ToLtcStep::BeamOut { .. }) => gas.beam_out_base.saturating_add(
                    gas.beam_out_per_input
                        .saturating_mul(order.deposits.len() as u64),
                ),
                Step::ToEth(ToEthStep::Delivered { .. } | ToEthStep::Abandoned { .. })
                | Step::ToLtc(ToLtcStep::Unlock { .. } | ToLtcStep::Delivered { .. }) => 0,
            };
            let cost = gas::authorized(
                gas_limit,
                &[canister_fees(&fees)],
                order.inputs.litoshis_per_eth,
            );
            self.set_step(id, step);
            let stored = &mut self.orders.get_mut(&id).expect("an order").order;
            stored.authorized.eth_litoshis = stored.authorized.eth_litoshis.saturating_add(cost);
            signs.record(now);
            self.set_eth_budget(id, signs);
            return Ok(SignedEth {
                raw: format!("tx {nonce}.0").into_bytes(),
                nonce,
            });
        };
        if nonce < confirmed {
            return Err(BridgeError::Waiting("the nonce confirmed".to_string()));
        }
        let entry = self
            .gas
            .get_mut(&nonce)
            .expect("a gas entry for a held nonce");
        let stuck = gas::highest(
            entry
                .variants
                .iter()
                .chain(&entry.cancels)
                .map(|variant| canister_fees(&variant.fees)),
        )
        .expect("a variant");
        if gas::replacement_ok(&stuck, &canister_fees(&fees)) && signs.admit(now).is_ok() {
            let raw = format!("tx {nonce}.{}", entry.variants.len()).into_bytes();
            entry.variants.push(EthVariant {
                fees,
                digest: [0; 32],
                raw: Some(raw.clone()),
                signed_at: now,
            });
            signs.record(now);
            self.set_eth_budget(id, signs);
            return Ok(SignedEth { raw, nonce });
        }
        let raw = entry
            .variants
            .last()
            .and_then(|variant| variant.raw.clone())
            .expect("a signed variant");
        Ok(SignedEth { raw, nonce })
    }

    fn cancel_eth(&mut self, nonce: u64) -> Result<SignedEth, BridgeError> {
        if nonce < self.eth.state.confirmed_nonce {
            return Err(BridgeError::Waiting("the nonce confirmed".to_string()));
        }
        let (now, fees) = (self.now, self.current_eth_fees());
        let entry = self.gas.get(&nonce).expect("a gas entry").clone();
        let stuck = gas::highest(
            entry
                .variants
                .iter()
                .chain(&entry.cancels)
                .map(|variant| canister_fees(&variant.fees)),
        )
        .expect("a variant");
        let cancels_at: Vec<u64> = entry
            .cancels
            .iter()
            .map(|cancel| cancel.signed_at)
            .collect();
        let first = entry.variants.first().expect("a variant").signed_at;
        if gas::cancel_allowed(first, &cancels_at, now, false).is_err()
            || !gas::replacement_ok(&stuck, &canister_fees(&fees))
        {
            return Err(self.violation(format!("cancel_eth {nonce} too soon or too cheap")));
        }
        let raw = format!("cancel {nonce}.{}", entry.cancels.len()).into_bytes();
        self.gas
            .get_mut(&nonce)
            .expect("a gas entry")
            .cancels
            .push(EthVariant {
                fees,
                digest: [0; 32],
                raw: Some(raw.clone()),
                signed_at: now,
            });
        Ok(SignedEth { raw, nonce })
    }

    fn prove_eth(&mut self, id: OrderId, proofs: &EthProofs) -> Result<Order, BridgeError> {
        let order = self.order(id)?;
        let confirmed = self.eth.state.confirmed_nonce;
        let clears =
            |world: &Self, nonce: u64| nonce < confirmed && world.proves_gas_wallet(proofs);
        let next = match order.step.clone() {
            Step::ToEth(ToEthStep::Lock {
                placeholder,
                salt,
                nonce: Some(nonce),
                proven_at: None,
                variants,
                lock,
                placeholder_signs,
            }) => {
                if self.proves(proofs, &slots::head_slots(&placeholder))
                    && self.eth_landed.contains(&placeholder.tx_id)
                {
                    if let Some(done) = lock {
                        Step::ToEth(ToEthStep::Claim {
                            placeholder,
                            proven_at: proofs.block_number,
                            lock: done,
                            proof: None,
                            nonce: None,
                        })
                    } else {
                        Step::ToEth(ToEthStep::Lock {
                            placeholder,
                            salt,
                            nonce: None,
                            proven_at: Some(proofs.block_number),
                            variants,
                            lock: None,
                            placeholder_signs,
                        })
                    }
                } else if clears(self, nonce) {
                    Step::ToEth(ToEthStep::Lock {
                        placeholder,
                        salt,
                        nonce: None,
                        proven_at: None,
                        variants,
                        lock,
                        placeholder_signs,
                    })
                } else {
                    return Err(BridgeError::Waiting("no effect yet".to_string()));
                }
            }
            Step::ToEth(ToEthStep::Recover {
                placeholder,
                salt,
                nonce: Some(nonce),
                proven_at: None,
                variants,
                placeholder_signs,
                survivors,
                sweeps,
                sweep_inputs,
            }) => {
                if self.proves(proofs, &slots::head_slots(&placeholder))
                    && self.eth_landed.contains(&placeholder.tx_id)
                {
                    Step::ToEth(ToEthStep::Recover {
                        placeholder,
                        salt,
                        nonce: None,
                        proven_at: Some(proofs.block_number),
                        variants,
                        placeholder_signs,
                        survivors,
                        sweeps,
                        sweep_inputs,
                    })
                } else if clears(self, nonce) {
                    Step::ToEth(ToEthStep::Recover {
                        placeholder,
                        salt,
                        nonce: None,
                        proven_at: None,
                        variants,
                        placeholder_signs,
                        survivors,
                        sweeps,
                        sweep_inputs,
                    })
                } else {
                    return Err(BridgeError::Waiting("no effect yet".to_string()));
                }
            }
            Step::ToEth(ToEthStep::Claim {
                placeholder,
                proven_at,
                lock,
                proof,
                nonce,
            }) => {
                if self.proves(proofs, &slots::head_slots(&placeholder))
                    && self.claimed.contains(&id)
                {
                    Step::ToEth(ToEthStep::Delivered {
                        placeholder,
                        claim: placeholder,
                        lock,
                        nonce,
                        proof,
                        proven_at,
                        tx_hash: [0; 32],
                        settled_at: Some(proofs.block_number),
                    })
                } else if nonce.is_some_and(|nonce| clears(self, nonce)) {
                    Step::ToEth(ToEthStep::Claim {
                        placeholder,
                        proven_at,
                        lock,
                        proof,
                        nonce: None,
                    })
                } else {
                    return Err(BridgeError::Waiting("no effect yet".to_string()));
                }
            }
            Step::ToLtc(ToLtcStep::BeamOut {
                anchor,
                tx_id,
                spend_sig,
                nonce: Some(nonce),
            }) => {
                if self.proves(proofs, &[slots::beam_source_slot(&tx_id)])
                    && self.eth_landed.contains(&tx_id)
                {
                    order.step.clone()
                } else if clears(self, nonce) {
                    Step::ToLtc(ToLtcStep::BeamOut {
                        anchor,
                        tx_id,
                        spend_sig,
                        nonce: None,
                    })
                } else {
                    return Err(BridgeError::Waiting("no effect yet".to_string()));
                }
            }
            Step::ToEth(ToEthStep::Abandoned { nonce: Some(nonce) }) => {
                if clears(self, nonce) {
                    Step::ToEth(ToEthStep::Abandoned { nonce: None })
                } else {
                    return Err(BridgeError::Waiting("no effect yet".to_string()));
                }
            }
            Step::ToEth(ToEthStep::Delivered {
                placeholder,
                claim,
                lock,
                nonce,
                proof,
                proven_at,
                tx_hash,
                settled_at: None,
            }) => {
                if self.proves(proofs, &slots::head_slots(&placeholder))
                    && self.claimed.contains(&id)
                {
                    Step::ToEth(ToEthStep::Delivered {
                        placeholder,
                        claim,
                        lock,
                        nonce,
                        proof,
                        proven_at,
                        tx_hash,
                        settled_at: Some(proofs.block_number),
                    })
                } else if nonce.is_some_and(|nonce| clears(self, nonce))
                    && !self.claimed.contains(&id)
                {
                    Step::ToEth(ToEthStep::Claim {
                        placeholder,
                        proven_at,
                        lock,
                        proof: None,
                        nonce: None,
                    })
                } else {
                    return Err(BridgeError::Waiting("no effect yet".to_string()));
                }
            }
            _ => return Err(BridgeError::WrongStep("nothing to prove".to_string())),
        };
        self.set_step(id, next);
        self.order(id)
    }

    fn certify_beam_out(&mut self, id: OrderId) -> Result<Order, BridgeError> {
        let order = self.order(id)?;
        let Step::ToLtc(ToLtcStep::BeamOut {
            anchor,
            tx_id,
            nonce: Some(nonce),
            ..
        }) = order.step
        else {
            return Err(BridgeError::WrongStep("not a beam-out".to_string()));
        };
        if nonce >= self.eth.state.confirmed_nonce || !self.eth_landed.contains(&tx_id) {
            return Err(BridgeError::Waiting(
                "the beam-out is not final".to_string(),
            ));
        }
        self.beam_outs.insert(id, tx_id);
        self.set_budget(id, budget::SignBudget::default());
        self.set_step(
            id,
            Step::ToLtc(ToLtcStep::Unlock {
                anchor,
                beam: EthFinal {
                    signature: b"beam".to_vec(),
                },
                variants: Vec::new(),
            }),
        );
        self.order(id)
    }

    fn sign_ltc(
        &mut self,
        id: OrderId,
        tx: Vec<u8>,
        spell: &[u8],
        scroll_txs: &[Vec<u8>],
    ) -> Result<ByteBuf, BridgeError> {
        if let Some(err) = self.sign_errors.pop_front() {
            return Err(err);
        }
        let order = self.order(id)?;
        let (variants, unlock) = match &order.step {
            Step::ToEth(ToEthStep::Lock { variants, .. } | ToEthStep::Recover { variants, .. }) => {
                (variants.clone(), false)
            }
            Step::ToLtc(ToLtcStep::Unlock { variants, .. }) => (variants.clone(), true),
            _ => return Err(BridgeError::WrongStep("no Litecoin variant".to_string())),
        };
        let Some(built) = self.built.get(&tx).cloned() else {
            return Err(self.violation("a transaction the prover did not build".to_string()));
        };
        if !self.spells.contains_key(&commitment(spell)) {
            return Err(self.violation("sign before the spell was published".to_string()));
        }
        let txid = txid_of(&tx);
        if variants.iter().all(|variant| variant.txid != txid) {
            let mut signs = self.budget(id);
            signs
                .admit(self.now)
                .map_err(|err| BridgeError::Waiting(err.to_string()))?;
            let raises = |prev: &LtcSigned| {
                u128::from(built.miner_fee) * u128::from(prev.vsize_bound)
                    > u128::from(prev.miner_fee) * u128::from(built.vsize)
            };
            let mut same = built.scrolls.clone();
            same.sort();
            let outbid = if unlock {
                variants
                    .iter()
                    .filter(|prev| {
                        let mut theirs = prev.scroll_inputs.clone();
                        theirs.sort();
                        theirs == same
                    })
                    .all(raises)
            } else {
                variants.last().is_none_or(raises)
            };
            if !outbid {
                return Err(
                    self.violation(format!("variant of order {id} does not raise the rate"))
                );
            }
            if !unlock {
                let bounds = self.fees.bounds.expect("fee bounds");
                let unpaid = matches!(
                    &order.step,
                    Step::ToEth(
                        ToEthStep::Lock {
                            proven_at: None,
                            ..
                        } | ToEthStep::Recover {
                            proven_at: None,
                            ..
                        }
                    )
                );
                let claim = rules::eth_cost_litoshis(
                    bounds.gas.claim,
                    order.inputs.eth_max_fee_per_gas,
                    order.inputs.litoshis_per_eth,
                );
                let placeholder = if unpaid {
                    rules::eth_cost_litoshis(
                        bounds.gas.placeholder,
                        order.inputs.eth_max_fee_per_gas,
                        order.inputs.litoshis_per_eth,
                    )
                } else {
                    0
                };
                let remaining = order
                    .fee
                    .saturating_sub(order.authorized.eth_litoshis)
                    .saturating_sub(claim)
                    .saturating_sub(placeholder);
                if built.miner_fee.saturating_add(rules::BEAM_DUST) > remaining {
                    return Err(self.violation(format!(
                        "lock miner fee {} exceeds the remaining fee",
                        built.miner_fee
                    )));
                }
            }
            let created: BTreeSet<[u8; 32]> = scroll_txs.iter().map(|raw| txid_of(raw)).collect();
            if built
                .scrolls
                .iter()
                .any(|scroll| !created.contains(&scroll.txid))
            {
                return Err(self.violation("a scroll without its creating transaction".to_string()));
            }
            let mut step = order.step.clone();
            let recorded = LtcSigned {
                txid,
                raw: None,
                inputs: Vec::new(),
                miner_fee: built.miner_fee,
                vsize_bound: built.vsize,
                scroll_inputs: built.scrolls,
                signed_at: self.now,
            };
            match &mut step {
                Step::ToEth(
                    ToEthStep::Lock { variants, .. } | ToEthStep::Recover { variants, .. },
                )
                | Step::ToLtc(ToLtcStep::Unlock { variants, .. }) => variants.push(recorded),
                _ => unreachable!("checked above"),
            }
            self.set_step(id, step);
            signs.record(self.now);
            self.set_budget(id, signs);
        }
        if self.partial_signs > 0 {
            self.partial_signs -= 1;
            return Err(BridgeError::Call("a signer call timed out".to_string()));
        }
        let mut step = self.orders[&id].order.step.clone();
        let raw = match &mut step {
            Step::ToEth(ToEthStep::Lock { variants, .. } | ToEthStep::Recover { variants, .. })
            | Step::ToLtc(ToLtcStep::Unlock { variants, .. }) => variants
                .iter_mut()
                .find(|variant| variant.txid == txid)
                .expect("a recorded variant")
                .raw
                .get_or_insert(tx)
                .clone(),
            Step::ToEth(
                ToEthStep::Claim { .. } | ToEthStep::Delivered { .. } | ToEthStep::Abandoned { .. },
            )
            | Step::ToLtc(ToLtcStep::BeamOut { .. } | ToLtcStep::Delivered { .. }) => {
                unreachable!("checked above")
            }
        };
        self.set_step(id, step);
        Ok(ByteBuf::from(raw))
    }

    fn report_delivered(&mut self, id: OrderId, tx: &[u8]) -> Result<Order, BridgeError> {
        let tx: [u8; 32] = tx
            .try_into()
            .map_err(|_| BridgeError::Rejected("tx must be 32 bytes".to_string()))?;
        let order = self.order(id)?;
        let next = match order.step {
            Step::ToEth(ToEthStep::Claim {
                placeholder,
                proven_at,
                lock,
                nonce,
                proof,
            }) if nonce.is_some() => Step::ToEth(ToEthStep::Delivered {
                placeholder,
                claim: placeholder,
                lock,
                nonce,
                proof,
                proven_at,
                tx_hash: tx,
                settled_at: None,
            }),
            Step::ToLtc(ToLtcStep::Unlock {
                anchor,
                beam,
                variants,
            }) if variants
                .iter()
                .any(|variant| variant.txid == tx && variant.raw.is_some()) =>
            {
                Step::ToLtc(ToLtcStep::Delivered {
                    unlock: tx,
                    anchor,
                    variants,
                    beam,
                    settled: None,
                })
            }
            Step::ToEth(ToEthStep::Delivered { .. }) | Step::ToLtc(ToLtcStep::Delivered { .. }) => {
                return Ok(order);
            }
            _ => {
                return Err(BridgeError::WrongStep("not a delivery step".to_string()));
            }
        };
        self.set_budget(id, budget::SignBudget::default());
        self.set_step(id, next);
        self.order(id)
    }

    fn prove_ltc_final(
        &mut self,
        id: OrderId,
        proof: &FinalityProof,
    ) -> Result<Order, BridgeError> {
        let order = self.order(id)?;
        let txid = txid_of(&proof.tx);
        let height = self.final_height(&txid, "prove_ltc_final")?;
        let tx = decode(&proof.tx);
        let lock = LtcFinal {
            txid,
            block_height: height,
            signature: b"final".to_vec(),
        };
        let is_variant =
            |variants: &[LtcSigned]| variants.iter().any(|variant| variant.txid == txid);
        let (next, treasury_vout) = match order.step {
            Step::ToEth(ToEthStep::Lock {
                placeholder,
                proven_at: Some(proven_at),
                variants,
                lock: None,
                ..
            }) if is_variant(&variants) => (
                Step::ToEth(ToEthStep::Claim {
                    placeholder,
                    proven_at,
                    lock,
                    proof: None,
                    nonce: None,
                }),
                2,
            ),
            Step::ToEth(ToEthStep::Recover {
                placeholder,
                proven_at: Some(proven_at),
                variants,
                ..
            }) if is_variant(&variants) => (
                Step::ToEth(ToEthStep::Claim {
                    placeholder,
                    proven_at,
                    lock,
                    proof: None,
                    nonce: None,
                }),
                2,
            ),
            Step::ToEth(ToEthStep::Recover {
                placeholder,
                salt,
                nonce,
                proven_at: None,
                variants,
                placeholder_signs,
                ..
            }) if is_variant(&variants) => (
                Step::ToEth(ToEthStep::Lock {
                    placeholder,
                    salt,
                    nonce,
                    proven_at: None,
                    variants,
                    lock: Some(lock),
                    placeholder_signs,
                }),
                2,
            ),
            Step::ToEth(ToEthStep::Lock {
                placeholder,
                salt,
                nonce,
                proven_at: None,
                variants,
                lock: None,
                placeholder_signs,
            }) if is_variant(&variants) => (
                Step::ToEth(ToEthStep::Lock {
                    placeholder,
                    salt,
                    nonce,
                    proven_at: None,
                    variants,
                    lock: Some(lock),
                    placeholder_signs,
                }),
                2,
            ),
            Step::ToLtc(ToLtcStep::Unlock {
                anchor,
                beam,
                variants,
            }) if is_variant(&variants) => (
                Step::ToLtc(ToLtcStep::Delivered {
                    unlock: txid,
                    anchor,
                    variants,
                    beam,
                    settled: Some(lock),
                }),
                1,
            ),
            Step::ToLtc(ToLtcStep::Delivered {
                unlock,
                anchor,
                variants,
                beam,
                settled: None,
            }) if is_variant(&variants) => (
                Step::ToLtc(ToLtcStep::Delivered {
                    unlock,
                    anchor,
                    variants,
                    beam,
                    settled: Some(lock),
                }),
                1,
            ),
            _ => {
                return Err(BridgeError::WrongStep(
                    "not a variant of the step".to_string(),
                ));
            }
        };
        let value = tx.output[treasury_vout as usize].value.to_sat();
        self.add_treasury(
            LtcOutPoint {
                txid,
                vout: treasury_vout,
            },
            value,
            UtxoState::Available,
        );
        self.set_budget(id, budget::SignBudget::default());
        self.set_step(id, next);
        self.order(id)
    }

    fn sign_lock_recovery(
        &mut self,
        id: OrderId,
        survivors: Vec<LtcOutPoint>,
    ) -> Result<ByteBuf, BridgeError> {
        let order = self.order(id)?;
        let signed = match &order.step {
            Step::ToEth(ToEthStep::Lock { variants, .. } | ToEthStep::Recover { variants, .. }) => {
                variants.iter().any(|variant| {
                    variant.raw.is_some()
                        || variant.inputs.iter().any(|input| input.signature.is_some())
                })
            }
            _ => {
                return Err(BridgeError::WrongStep(
                    "recovery needs a signed lock".to_string(),
                ));
            }
        };
        if !signed {
            return Err(BridgeError::Rejected(
                "recovery needs a lock that already holds a signature".to_string(),
            ));
        }
        let known: BTreeSet<LtcOutPoint> = order
            .deposits
            .iter()
            .filter_map(|deposit| match deposit {
                DepositId::Ltc(outpoint) => Some(*outpoint),
                DepositId::Eth(_) => None,
            })
            .collect();
        let named: BTreeSet<_> = survivors.iter().copied().collect();
        if survivors.is_empty() || named.len() != survivors.len() || !named.is_subset(&known) {
            return Err(BridgeError::Rejected("bad survivors".to_string()));
        }
        if named == known {
            return Err(BridgeError::Rejected(
                "recovery needs at least one missing deposit".to_string(),
            ));
        }
        if let Step::ToEth(ToEthStep::Recover {
            survivors: recorded,
            sweeps,
            ..
        }) = &order.step
            && recorded == &survivors
            && let Some(raw) = sweeps.last().and_then(|sweep| sweep.raw.clone())
        {
            return Ok(ByteBuf::from(raw));
        }
        let script = self
            .routes
            .iter()
            .find(|route| route.id == order.route)
            .map(|route| match &route.route.deposit {
                DepositAddress::Litecoin(script) => script.clone(),
                DepositAddress::Ethereum(_) => Vec::new(),
            })
            .unwrap_or_else(deposit_script);
        let total: u64 = self.orders[&id]
            .deposits
            .iter()
            .filter(
                |entry| matches!(entry.id, DepositId::Ltc(outpoint) if named.contains(&outpoint)),
            )
            .map(|entry| entry.deposit.amount)
            .sum();
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: survivors.iter().map(input).collect(),
            output: vec![output(&script, total.saturating_sub(1_000))],
        };
        let raw = consensus::serialize(&tx);
        let txid = txid_of(&raw);
        let sweep = LtcSigned {
            txid,
            raw: Some(raw.clone()),
            inputs: survivors
                .iter()
                .enumerate()
                .map(|(index, _)| LtcInputSig {
                    index: index as u32,
                    digest: [index as u8; 32],
                    signature: Some(LtcSignature([0x11; 64])),
                })
                .collect(),
            miner_fee: 1_000,
            vsize_bound: 200,
            scroll_inputs: Vec::new(),
            signed_at: self.now,
        };
        let (
            placeholder,
            salt,
            nonce,
            proven_at,
            variants,
            placeholder_signs,
            mut sweeps,
            mut sweep_inputs,
        ) = match order.step {
            Step::ToEth(ToEthStep::Lock {
                placeholder,
                salt,
                nonce,
                proven_at,
                variants,
                lock: None,
                placeholder_signs,
            }) => (
                placeholder,
                salt,
                nonce,
                proven_at,
                variants,
                placeholder_signs,
                Vec::new(),
                Vec::new(),
            ),
            Step::ToEth(ToEthStep::Recover {
                placeholder,
                salt,
                nonce,
                proven_at,
                variants,
                placeholder_signs,
                sweeps,
                sweep_inputs,
                ..
            }) => (
                placeholder,
                salt,
                nonce,
                proven_at,
                variants,
                placeholder_signs,
                sweeps,
                sweep_inputs,
            ),
            _ => unreachable!("checked above"),
        };
        sweeps.push(sweep);
        sweep_inputs.push(survivors.clone());
        self.set_step(
            id,
            Step::ToEth(ToEthStep::Recover {
                placeholder,
                salt,
                nonce,
                proven_at,
                variants,
                placeholder_signs,
                survivors,
                sweeps,
                sweep_inputs,
            }),
        );
        Ok(ByteBuf::from(raw))
    }

    fn prove_lock_recovery(
        &mut self,
        id: OrderId,
        proof: &FinalityProof,
    ) -> Result<Order, BridgeError> {
        let order = self.order(id)?;
        let txid = txid_of(&proof.tx);
        let Step::ToEth(ToEthStep::Recover {
            sweeps,
            survivors,
            nonce,
            proven_at,
            ..
        }) = order.step
        else {
            return Err(BridgeError::WrongStep("not recovering".to_string()));
        };
        if !sweeps
            .iter()
            .any(|sweep| sweep.txid == txid && sweep.raw.is_some())
        {
            return Err(BridgeError::Rejected("not a recovery sweep".to_string()));
        }
        self.final_height(&txid, "prove_lock_recovery")?;
        let tx = decode(&proof.tx);
        let value = tx.output[0].value.to_sat();
        let route = order.route;
        for entry in &self.orders[&id].deposits {
            if let DepositId::Ltc(outpoint) = entry.id {
                self.ltc
                    .entry(outpoint.txid)
                    .and_modify(|seen| seen.seen = Seen::Dropped);
            }
        }
        self.held.entry(route).or_default().push(HeldDeposit {
            id: DepositId::Ltc(LtcOutPoint { txid, vout: 0 }),
            amount: value,
        });
        let _ = survivors;
        let abandoned_nonce = if proven_at.is_none() { nonce } else { None };
        self.set_step(
            id,
            Step::ToEth(ToEthStep::Abandoned {
                nonce: abandoned_nonce,
            }),
        );
        self.order(id)
    }
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

/// Every port, over one shared `World`.
#[derive(Clone)]
pub struct Fake(pub Rc<RefCell<World>>);

pub struct Fakes {
    pub world: Rc<RefCell<World>>,
    bridge: BridgeClient<Fake>,
    fake: Fake,
}

impl Fakes {
    pub fn new(world: World) -> Self {
        let world = Rc::new(RefCell::new(world));
        Self {
            bridge: BridgeClient::new(Fake(world.clone()), BRIDGE),
            fake: Fake(world.clone()),
            world,
        }
    }

    /// One tick at the world's `now`, with the default config.
    pub fn tick(&self) -> Report {
        let now = self.world.borrow().now;
        futures::executor::block_on(tick(self, &TickConfig::default(), now * 1_000_000_000))
    }
}

impl Ports for Fakes {
    type Ic = Fake;
    type Litecoin = Fake;
    type Ethereum = Fake;
    type Beacon = Fake;
    type Prices = Fake;
    type Prover = Fake;
    type Spells = Fake;
    type Hints = Fake;
    type Unsigned = Fake;
    type Records = Fake;

    fn bridge(&self) -> &BridgeClient<Fake> {
        &self.bridge
    }

    fn litecoin(&self) -> &Fake {
        &self.fake
    }

    fn ethereum(&self) -> &Fake {
        &self.fake
    }

    fn beacon(&self) -> &Fake {
        &self.fake
    }

    fn prices(&self) -> &Fake {
        &self.fake
    }

    fn prover(&self) -> &Fake {
        &self.fake
    }

    fn spells(&self) -> &Fake {
        &self.fake
    }

    fn hints(&self) -> &Fake {
        &self.fake
    }

    fn unsigned(&self) -> &Fake {
        &self.fake
    }

    fn records(&self) -> &Fake {
        &self.fake
    }
}

impl Records for Fake {
    async fn get(&self, tx_id: &[u8; 32]) -> anyhow::Result<Option<EthRecord>> {
        Ok(self.0.borrow().records.get(tx_id).cloned())
    }

    async fn put(&self, tx_id: &[u8; 32], record: &EthRecord) -> anyhow::Result<()> {
        self.0.borrow_mut().records.insert(*tx_id, record.clone());
        Ok(())
    }

    async fn cursor(&self, tx_id: &[u8; 32]) -> anyhow::Result<Option<u64>> {
        Ok(self.0.borrow().scan_cursors.get(tx_id).copied())
    }

    async fn set_cursor(&self, tx_id: &[u8; 32], to: u64) -> anyhow::Result<()> {
        let mut world = self.0.borrow_mut();
        world.scan_cursors.insert(*tx_id, to);
        world.cursor_writes += 1;
        Ok(())
    }

    async fn order_hashes(&self, order: u64) -> anyhow::Result<Option<(u64, Vec<[u8; 32]>)>> {
        Ok(self.0.borrow().order_hashes.get(&order).cloned())
    }

    async fn set_order_hashes(
        &self,
        order: u64,
        nonce: u64,
        hashes: &[[u8; 32]],
    ) -> anyhow::Result<()> {
        self.0
            .borrow_mut()
            .order_hashes
            .insert(order, (nonce, hashes.to_vec()));
        Ok(())
    }

    fn spare(&self) -> u32 {
        u32::MAX
    }
}

impl Unsigned for Fake {
    async fn get(&self, txid: &[u8; 32]) -> anyhow::Result<Option<UnsignedTx>> {
        let mut world = self.0.borrow_mut();
        world
            .calls
            .push(format!("unsigned.get {}", display_hex(txid)));
        Ok(world.unsigned.get(txid).cloned())
    }

    async fn put(&self, txid: &[u8; 32], tx: &UnsignedTx) -> anyhow::Result<()> {
        let mut world = self.0.borrow_mut();
        world
            .calls
            .push(format!("unsigned.put {}", display_hex(txid)));
        world.unsigned.insert(*txid, tx.clone());
        Ok(())
    }
}

impl Hints for Fake {
    async fn next(&self, limit: usize) -> anyhow::Result<Vec<Hint>> {
        let mut world = self.0.borrow_mut();
        if let Some(err) = &world.hints_down {
            anyhow::bail!("{err}");
        }
        world.calls.push("hints.next".to_string());
        let mut listed: Vec<(String, Hint)> = world
            .hints
            .iter()
            .map(|(deposit, destination)| {
                let hint = Hint {
                    deposit: deposit.clone(),
                    destination: destination.clone(),
                };
                (hints::key(deposit), hint)
            })
            .filter(|(key, _)| world.hints_cursor.as_ref().is_none_or(|after| key > after))
            .collect();
        listed.sort_by(|(a, _), (b, _)| a.cmp(b));
        let more = listed.len() > limit;
        listed.truncate(limit);
        world.hints_cursor = listed.last().filter(|_| more).map(|(key, _)| key.clone());
        Ok(listed.into_iter().map(|(_, hint)| hint).collect())
    }

    async fn put(&self, hint: &Hint) -> anyhow::Result<()> {
        let mut world = self.0.borrow_mut();
        if let Some(err) = &world.hints_down {
            anyhow::bail!("{err}");
        }
        world
            .calls
            .push(format!("hints.put {}", hints::key(&hint.deposit)));
        world
            .hints
            .insert(hint.deposit.clone(), hint.destination.clone());
        Ok(())
    }

    async fn remove(&self, deposit: &DepositAddress) -> anyhow::Result<()> {
        let mut world = self.0.borrow_mut();
        if let Some(err) = &world.hints_down {
            anyhow::bail!("{err}");
        }
        world
            .calls
            .push(format!("hints.remove {}", hints::key(deposit)));
        world.hints.remove(deposit);
        Ok(())
    }
}

impl Canister for Fake {
    fn caller(&self) -> Principal {
        Principal::anonymous()
    }

    async fn call(
        &self,
        canister: Principal,
        method: &str,
        arg: Vec<u8>,
    ) -> Result<Vec<u8>, IcError> {
        let mut world = self.0.borrow_mut();
        if canister == FINALITY {
            assert_eq!(method, "tip");
            return Ok(encode(&TipInfo {
                height: world.ltc_tip,
                hash: Vec::new(),
                chainwork: Vec::new(),
                time: 0,
            }));
        }
        assert_eq!(canister, BRIDGE);
        if method == "order"
            && let Some(left) = &mut world.order_reads_left
        {
            if *left == 0 {
                return Err(IcError::Transport("order read failed".to_string()));
            }
            *left -= 1;
        }
        Ok(world.bridge(method, &arg))
    }
}

impl Litecoin for Fake {
    async fn script_utxos(&self, script: &[u8]) -> anyhow::Result<Vec<ScriptUtxo>> {
        let mut world = self.0.borrow_mut();
        if let Some(err) = &world.ltc_down {
            anyhow::bail!("{err}");
        }
        if let Some(left) = &mut world.script_reads_left {
            anyhow::ensure!(*left > 0, "Too many subrequests.");
            *left -= 1;
        }
        let mut utxos = Vec::new();
        for (txid, tx, seen) in world.visible() {
            for (vout, out) in (0u32..).zip(&tx.output) {
                let outpoint = LtcOutPoint { txid, vout };
                if out.script_pubkey.as_bytes() == script && world.spender_of(&outpoint).is_none() {
                    utxos.push(ScriptUtxo {
                        outpoint,
                        value: out.value.to_sat(),
                        height: match seen {
                            Seen::Confirmed(height) => Some(height),
                            Seen::Mempool | Seen::Dropped => None,
                        },
                    });
                }
            }
        }
        Ok(utxos)
    }

    async fn tx_status(&self, txid: &[u8; 32]) -> anyhow::Result<TxStatus> {
        Ok(match self.0.borrow().ltc.get(txid).map(|tx| tx.seen) {
            Some(Seen::Confirmed(height)) => TxStatus::Confirmed { height },
            Some(Seen::Mempool) => TxStatus::Mempool,
            Some(Seen::Dropped) | None => TxStatus::Unknown,
        })
    }

    async fn raw_tx(&self, txid: &[u8; 32]) -> anyhow::Result<Vec<u8>> {
        match self.0.borrow().ltc.get(txid) {
            Some(tx) => Ok(tx.raw.clone()),
            None => anyhow::bail!("unknown transaction {}", display_hex(txid)),
        }
    }

    async fn finality_proof(&self, txid: &[u8; 32]) -> anyhow::Result<FinalityProof> {
        match self.0.borrow().ltc.get(txid) {
            Some(LtcTx {
                raw,
                seen: Seen::Confirmed(_),
            }) => Ok(FinalityProof {
                tx: raw.clone(),
                tx_index: 0,
                block_hash: [0; 32],
                merkle_branch: Vec::new(),
            }),
            _ => anyhow::bail!("{} is not confirmed", display_hex(txid)),
        }
    }

    async fn spender(&self, outpoint: &LtcOutPoint) -> anyhow::Result<Option<[u8; 32]>> {
        Ok(self.0.borrow().spender_of(outpoint))
    }

    async fn broadcast(&self, raw: &[u8]) -> anyhow::Result<litecoin::Broadcast> {
        let mut world = self.0.borrow_mut();
        let txid = txid_of(raw);
        world
            .calls
            .push(format!("ltc.broadcast {}", display_hex(&txid)));
        if world.ltc_refused.contains(&txid) {
            return Ok(litecoin::Broadcast::Refused("insufficient fee".to_string()));
        }
        match world.ltc.get(&txid).map(|tx| tx.seen) {
            Some(Seen::Mempool | Seen::Confirmed(_)) => return Ok(litecoin::Broadcast::Known),
            Some(Seen::Dropped) | None => {}
        }
        let conflict = decode(raw).input.iter().any(|input| {
            world
                .spender_of(&outpoint_of(&input.previous_output))
                .is_some()
        });
        if conflict {
            return Ok(litecoin::Broadcast::Refused(
                "txn-mempool-conflict".to_string(),
            ));
        }
        world.ltc.insert(
            txid,
            LtcTx {
                raw: raw.to_vec(),
                seen: Seen::Mempool,
            },
        );
        Ok(litecoin::Broadcast::Accepted)
    }

    async fn feerate_kvb(&self, _blocks: u32) -> anyhow::Result<u64> {
        Ok(self.0.borrow().ltc_feerate)
    }
}

impl Ethereum for Fake {
    async fn utxos_of(
        &self,
        app_key: [u8; 32],
        owner: EthAddress,
        _block: u64,
    ) -> anyhow::Result<Vec<EthUtxoRef>> {
        let token = eth::ZkltcToken {
            identity: ltc::fixtures::ZKLTC_IDENTITY,
            vk: ltc::fixtures::ZKLTC_VK,
        };
        anyhow::ensure!(app_key == token.app_key(), "not the zkLTC app key");
        let world = self.0.borrow();
        Ok(world
            .eth_utxos
            .get(&owner)
            .map(|utxos| utxos.iter().map(|(utxo, _)| *utxo).collect())
            .unwrap_or_default())
    }

    async fn proofs(&self, block: u64, request: &ProofRequest) -> anyhow::Result<EthProofs> {
        self.0
            .borrow_mut()
            .calls
            .push(format!("eth.proofs {block}"));
        Ok(EthProofs {
            block_number: block,
            accounts: request
                .accounts
                .iter()
                .map(|address| AccountProof {
                    address: *address,
                    proof: Vec::new(),
                })
                .collect(),
            storage: request
                .storage
                .iter()
                .flat_map(|(address, slots)| {
                    slots.iter().map(|slot| StorageProof {
                        address: *address,
                        slot: *slot,
                        proof: Vec::new(),
                    })
                })
                .collect(),
        })
    }

    async fn broadcast(&self, raw: &[u8]) -> anyhow::Result<ethereum::Broadcast> {
        let mut world = self.0.borrow_mut();
        world
            .calls
            .push(format!("eth.broadcast {}", String::from_utf8_lossy(raw)));
        if world.eth_refused.contains(raw) {
            return Ok(ethereum::Broadcast::Refused(
                "insufficient funds".to_string(),
            ));
        }
        world.eth_broadcast.insert(raw.to_vec());
        Ok(ethereum::Broadcast::Accepted)
    }

    async fn included(&self, tx_hash: [u8; 32]) -> anyhow::Result<bool> {
        let world = self.0.borrow();
        Ok(world.eth_broadcast.iter().any(|raw| {
            alloy_primitives::keccak256(raw).0 == tx_hash
                && fake_eth_nonce(raw).is_some_and(|nonce| world.eth_nonce > nonce)
        }))
    }

    async fn fees(&self) -> anyhow::Result<EthFees> {
        Ok(self.0.borrow().eth_fees)
    }

    /// Every record exists, and its spell is its id.
    async fn record(
        &self,
        tx_id: [u8; 32],
        block: u64,
        tx_hash: Option<[u8; 32]>,
    ) -> anyhow::Result<Option<EthRecord>> {
        self.0.borrow_mut().calls.push(format!(
            "eth.record {} {block}{}",
            hex::encode(tx_id),
            tx_hash
                .map(|hash| format!(" {}", hex::encode(hash)))
                .unwrap_or_default()
        ));
        let world = self.0.borrow();
        if world.hidden_records.contains(&tx_id) {
            return Ok(None);
        }
        if tx_hash.is_some_and(|hash| world.missing_receipts.contains(&hash)) {
            return Ok(None);
        }
        Ok(Some(EthRecord {
            anchor: [0; 32],
            spell: tx_id.to_vec(),
        }))
    }

    async fn record_window(&self, tx_id: [u8; 32], to: u64) -> anyhow::Result<Option<EthRecord>> {
        self.record(tx_id, to, None).await
    }
}

impl Beacon for Fake {
    async fn updates(&self, start_period: u64, count: u64) -> anyhow::Result<Vec<Vec<u8>>> {
        self.0
            .borrow_mut()
            .calls
            .push(format!("beacon.updates {start_period} {count}"));
        Ok((start_period..start_period + count)
            .map(|period| period.to_be_bytes().to_vec())
            .collect())
    }

    async fn finality_update(&self) -> anyhow::Result<FinalityUpdate> {
        Ok(self.0.borrow().finality.clone())
    }
}

impl Prices for Fake {
    async fn litoshis_per_eth(&self) -> anyhow::Result<u64> {
        Ok(self.0.borrow().price)
    }
}

impl Prover for Fake {
    async fn lock(&self, plan: &LockPlan) -> anyhow::Result<SpellTx> {
        let mut world = self.0.borrow_mut();
        world
            .calls
            .push(format!("prover.lock {} {}", plan.order, plan.miner_fee));
        if !world.creates(
            &plan.deposit_txs,
            plan.deposits.iter().map(|(outpoint, _)| outpoint),
        ) {
            world.violations.push(format!(
                "lock of order {} without its deposits' transactions",
                plan.order
            ));
        }
        let spell = spell(&[0, 1]);
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: plan
                .deposits
                .iter()
                .map(|(outpoint, _)| input(outpoint))
                .collect(),
            output: vec![
                output(&plan.treasury_script, plan.dust),
                output(&ltc::fixtures::scroll_script(1).into_bytes(), plan.net),
                output(&plan.treasury_script, plan.fee - plan.dust - plan.miner_fee),
                commitment_output(&spell),
            ],
        };
        let vsize = ltc::vsize_bound(&tx, &vec![ltc::P2WPKH_WITNESS_WEIGHT; tx.input.len()]);
        let tx = consensus::serialize(&tx);
        world.built.insert(
            tx.clone(),
            Built {
                miner_fee: plan.miner_fee,
                vsize,
                scrolls: Vec::new(),
            },
        );
        Ok(SpellTx { tx, spell })
    }

    async fn unlock(&self, plan: &UnlockPlan) -> anyhow::Result<SpellTx> {
        let mut world = self.0.borrow_mut();
        world.calls.push(format!(
            "prover.unlock {} {} {}",
            plan.order,
            plan.miner_fee,
            plan.scrolls.len()
        ));
        if world.beam_outs.get(&plan.order) != Some(&plan.beam_tx_id)
            || plan.beam_out.spell != plan.beam_tx_id
        {
            world.violations.push(format!(
                "unlock of order {} names another beam-out",
                plan.order
            ));
        }
        let sources: BTreeSet<Vec<u8>> = world.orders[&plan.order]
            .order
            .deposits
            .iter()
            .filter_map(|deposit| match deposit {
                DepositId::Eth(utxo) => Some(utxo.tx_id.to_vec()),
                DepositId::Ltc(_) => None,
            })
            .collect();
        let inputs: BTreeSet<Vec<u8>> = plan
            .beam_inputs
            .iter()
            .map(|record| record.spell.clone())
            .collect();
        if inputs != sources || inputs.len() != plan.beam_inputs.len() {
            world.violations.push(format!(
                "unlock of order {} without the records of its beam-out's inputs",
                plan.order
            ));
        }
        let scrolls_created = plan
            .scrolls
            .iter()
            .all(|scroll| world.creates([&scroll.creating_tx], [&scroll.outpoint]));
        if !world.creates([&plan.anchor_tx], [&plan.anchor]) || !scrolls_created {
            world.violations.push(format!(
                "unlock of order {} without its anchor's or scrolls' transactions",
                plan.order
            ));
        }
        let total: u64 = plan.scrolls.iter().map(|scroll| scroll.value).sum();
        let spell = spell(&[2]);
        let mut outputs = vec![
            output(&plan.dest_script, plan.net),
            output(
                &plan.treasury_script,
                plan.anchor_value + plan.fee - plan.miner_fee,
            ),
        ];
        if total > plan.gross {
            outputs.push(output(
                &ltc::fixtures::scroll_script(2).into_bytes(),
                total - plan.gross,
            ));
        }
        outputs.push(commitment_output(&spell));
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: [plan.anchor]
                .iter()
                .chain(plan.scrolls.iter().map(|scroll| &scroll.outpoint))
                .map(input)
                .collect(),
            output: outputs,
        };
        let weights: Vec<u64> = [ltc::P2WPKH_WITNESS_WEIGHT]
            .into_iter()
            .chain(plan.scrolls.iter().map(|_| 135))
            .collect();
        let vsize = ltc::vsize_bound(&tx, &weights);
        let tx = consensus::serialize(&tx);
        world.built.insert(
            tx.clone(),
            Built {
                miner_fee: plan.miner_fee,
                vsize,
                scrolls: plan.scrolls.iter().map(|scroll| scroll.outpoint).collect(),
            },
        );
        Ok(SpellTx { tx, spell })
    }

    async fn claim(&self, plan: &ClaimPlan) -> anyhow::Result<Vec<u8>> {
        let mut world = self.0.borrow_mut();
        world.calls.push(format!("prover.claim {}", plan.order));
        let hash = spell_commitment_hash(&decode(&plan.lock_tx));
        if hash.is_none_or(|hash| world.spells.get(&hash) != Some(&plan.lock_spell)) {
            world.violations.push(format!(
                "claim of order {} without the lock's spell",
                plan.order
            ));
        }
        if plan.gas_wallet.0 != world.gas_wallet() {
            world.violations.push(format!(
                "claim of order {} names another gas wallet",
                plan.order
            ));
        }
        Ok(format!("claim proof {}", plan.order).into_bytes())
    }
}

impl SpellStore for Fake {
    async fn get(&self, hash: &[u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self.0.borrow().spells.get(hash).cloned())
    }

    async fn publish(&self, spell: &[u8]) -> anyhow::Result<()> {
        let mut world = self.0.borrow_mut();
        world.calls.push("spells.publish".to_string());
        world.spells.insert(commitment(spell), spell.to_vec());
        Ok(())
    }
}

pub fn treasury_script() -> Vec<u8> {
    ltc::p2wpkh_script(&ltc::fixtures::public_key(&ltc::fixtures::TREASURY_KEY)).into_bytes()
}

pub fn deposit_script() -> Vec<u8> {
    ltc::p2wpkh_script(&ltc::fixtures::public_key(&ltc::fixtures::DEPOSIT_KEY)).into_bytes()
}

pub fn payout_script() -> Vec<u8> {
    ltc::p2wpkh_script(&ltc::fixtures::public_key(&PAYOUT_SECRET)).into_bytes()
}

pub fn scroll_script() -> Vec<u8> {
    ltc::fixtures::scroll_script(1).into_bytes()
}

pub fn proxy() -> [u8; 20] {
    eth::parse_address(PROXY)
        .expect("the proxy address")
        .bytes()
}

/// The beam-out of `deposits` toward `anchor`, as the canister computes its id.
pub fn beam_out_tx_id(deposits: &[(EthUtxoRef, u64)], anchor: &LtcOutPoint) -> [u8; 32] {
    let token = eth::ZkltcToken {
        identity: ltc::fixtures::ZKLTC_IDENTITY,
        vk: ltc::fixtures::ZKLTC_VK,
    };
    let inputs: Vec<(eth::EthUtxoRef, u64)> = deposits
        .iter()
        .map(|(utxo, amount)| {
            (
                eth::EthUtxoRef {
                    tx_id: utxo.tx_id,
                    index: utxo.index,
                },
                *amount,
            )
        })
        .collect();
    let dest = utxo_id_hash(&UtxoId(TxId(anchor.txid), anchor.vout)).0;
    eth::beam_out_spell(&token, &inputs, dest)
        .expect("a beam-out spell")
        .tx_id(
            CHAIN_ID,
            eth::parse_address(PROXY).expect("the proxy address"),
            None,
        )
}

pub fn txid_of(raw: &[u8]) -> [u8; 32] {
    decode(raw).compute_txid().to_byte_array()
}

fn decode(raw: &[u8]) -> Transaction {
    consensus::deserialize(raw).expect("a consensus-encoded transaction")
}

fn input(outpoint: &LtcOutPoint) -> TxIn {
    TxIn {
        previous_output: OutPoint {
            txid: Txid::from_byte_array(outpoint.txid),
            vout: outpoint.vout,
        },
        script_sig: ScriptBuf::new(),
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
        witness: Witness::new(),
    }
}

fn output(script: &[u8], value: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(value),
        script_pubkey: ScriptBuf::from_bytes(script.to_vec()),
    }
}

fn commitment_output(spell: &[u8]) -> TxOut {
    TxOut {
        value: Amount::ZERO,
        script_pubkey: spell_commitment_op_return(spell),
    }
}

fn outpoint_of(outpoint: &OutPoint) -> LtcOutPoint {
    LtcOutPoint {
        txid: outpoint.txid.to_byte_array(),
        vout: outpoint.vout,
    }
}

/// A spell that puts a charm on each of `charmed`.
fn spell(charmed: &[u32]) -> Vec<u8> {
    let mut spell = NormalizedSpell::default();
    let last = charmed.iter().copied().max().unwrap_or(0);
    spell.tx.outs = (0..=last)
        .map(|vout| {
            if charmed.contains(&vout) {
                NormalizedCharms::from([(0, Data::from(&1u64))])
            } else {
                NormalizedCharms::new()
            }
        })
        .collect();
    util::write(&(spell, vec![1u8, 2, 3])).expect("a spell")
}

/// The hash a transaction committing to `spell` carries.
fn commitment(spell: &[u8]) -> [u8; 32] {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: Vec::new(),
        output: vec![commitment_output(spell)],
    };
    spell_commitment_hash(&tx).expect("a commitment")
}

/// The nonce in a fake Ethereum transaction `tx {nonce}.{n}`.
fn fake_eth_nonce(raw: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(raw).ok()?;
    let rest = text.strip_prefix("tx ")?;
    rest.split('.').next()?.parse().ok()
}

fn canister_fees(fees: &EthFees) -> gas::EthFees {
    gas::EthFees {
        max_fee_per_gas: fees.max_fee_per_gas,
        max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
    }
}

fn route_id(bytes: &ByteBuf) -> RouteId {
    RouteId(bytes.as_slice().try_into().expect("a 32-byte route id"))
}

fn args<T: for<'a> ArgumentDecoder<'a>>(arg: &[u8]) -> T {
    candid::decode_args(arg).expect("the method's Candid arguments")
}

fn encode<T: CandidType>(value: &T) -> Vec<u8> {
    candid::encode_one(value).expect("a Candid reply")
}

/// The destinations a credit call names, as its call log shows them.
fn named(destinations: &[String]) -> String {
    match destinations {
        [] => String::new(),
        names => format!(" naming {}", names.join(", ")),
    }
}
