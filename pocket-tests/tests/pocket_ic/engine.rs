//! The relayer's tick engine driving the bridge over PocketIC, from Litecoin deposits to zkLTC and
//! from zkLTC back to Litecoin. Each route starts as the relayer's hint, which `POST /destinations`
//! registers, and the relayer's first credit stores it. Both chains are simulations that change
//! only when the relayer broadcasts or a test pays in: the bridge's light client finalizes the
//! Ethereum one from the relayer's finality updates, and the mocks certify whatever the simulated
//! chains confirm.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

use alloy_consensus::{Signed, Transaction as _, TxEip1559};
use bitcoin::{
    OutPoint, ScriptBuf, Transaction, Txid,
    consensus::{deserialize, serialize},
    hashes::Hash,
};
use candid::{CandidType, Principal, decode_one, encode_one};
use charms_client::utxo_tx::spell_commitment_op_return;
use futures::executor::block_on;
use serde::de::DeserializeOwned;
use zkltc_bridge::{
    api::DestinationArg,
    eth::{self, EthAddress, Head, Kind},
    light::fixtures::{self as light_fx, Attestation, State},
    ltc::{self, LockRules, UnlockRules, fixtures as ltc_fx},
    model::{DepositAddress, DepositId, OrderId, RouteId, Step, ToEthStep, ToLtcStep},
};
use zkltc_bridge_relayer::{
    beacon::{Beacon, FinalityUpdate},
    blobs::SpellStore,
    bridge::{
        BridgeClient,
        types::{self as mirror, EthFees, EthProofs, FinalityProof, GasEntry},
    },
    engine::{self, Ports, Report, TickConfig},
    ethereum::{self as ethereum_port, EthRecord, ProofRequest},
    fees::Prices,
    finality::{FINAL_DEPTH, TipInfo},
    hints::{self, Hint, Hints},
    ic::{Canister, IcError},
    litecoin::{self as litecoin_port, ScriptUtxo, TxStatus},
    prover::{ClaimPlan, LockPlan, Prover, SpellTx, UnlockPlan},
    records::Records,
    unsigned::{Unsigned, UnsignedTx},
};

use crate::{
    relay::{self, Bridge},
    steps::CHAIN_ID,
    verify::alloy_address,
};

/// The Litecoin height the simulated chain starts at.
const FIRST_LTC_BLOCK: u64 = 3_000;

/// Re-encodes a value as the Candid type that mirrors it on the other side of the wire.
fn convert<A: CandidType, B: CandidType + DeserializeOwned>(value: &A) -> B {
    decode_one(&encode_one(value).expect("the value encodes")).expect("the mirror decodes")
}

fn txid(bytes: &[u8; 32]) -> Txid {
    Txid::from_byte_array(*bytes)
}

fn outpoint(outpoint: &mirror::LtcOutPoint) -> OutPoint {
    OutPoint::new(txid(&outpoint.txid), outpoint.vout)
}

/// The Litecoin chain: every transaction anyone broadcast, with the height that confirmed it.
struct Litecoin {
    height: u64,
    txs: BTreeMap<Txid, (Transaction, Option<u64>)>,
    /// Every transaction the relayer broadcast and the chain accepted, in order.
    relayed: Vec<Txid>,
}

impl Litecoin {
    fn spender(&self, spent: OutPoint) -> Option<Txid> {
        self.txs.iter().find_map(|(id, (tx, _))| {
            tx.input
                .iter()
                .any(|input| input.previous_output == spent)
                .then_some(*id)
        })
    }

    fn accept(&mut self, tx: Transaction) -> litecoin_port::Broadcast {
        let id = tx.compute_txid();
        if self.txs.contains_key(&id) {
            return litecoin_port::Broadcast::Known;
        }
        if let Some(conflict) = tx
            .input
            .iter()
            .find_map(|input| self.spender(input.previous_output))
        {
            return litecoin_port::Broadcast::Refused(format!(
                "txn-mempool-conflict with {conflict}"
            ));
        }
        self.txs.insert(id, (tx, None));
        litecoin_port::Broadcast::Accepted
    }

    /// Mines the mempool into the next block and `blocks - 1` empty blocks on top. Returns what
    /// it confirmed, with the height.
    fn mine(&mut self, blocks: u64) -> Vec<(Txid, u64)> {
        let height = self.height + 1;
        self.height += blocks;
        self.txs
            .iter_mut()
            .filter(|(_, (_, confirmed))| confirmed.is_none())
            .map(|(id, (_, confirmed))| {
                *confirmed = Some(height);
                (*id, height)
            })
            .collect()
    }

    /// Drops `id` from the chain, as a one-block reorg would, and drops unconfirmed
    /// transactions that spent an output the reorg removed.
    fn reorg(&mut self, id: Txid) {
        self.txs.remove(&id);
        loop {
            let gone: Vec<Txid> = self
                .txs
                .iter()
                .filter(|(_, (tx, confirmed))| {
                    confirmed.is_none()
                        && tx
                            .input
                            .iter()
                            .any(|input| !self.txs.contains_key(&input.previous_output.txid))
                })
                .map(|(txid, _)| *txid)
                .collect();
            if gone.is_empty() {
                break;
            }
            for txid in gone {
                self.txs.remove(&txid);
            }
        }
    }
}

/// The Ethereum chain beyond the state `Bridge::chain` holds: what the light client finalized,
/// what waits in the mempool, and the `utxosOf` index.
struct Ethereum {
    /// The state at each block the simulated beacon chain finalized.
    finalized: BTreeMap<u64, State>,
    /// Gas wallet transactions waiting to be mined, by nonce.
    pending: BTreeMap<u64, Vec<Signed<TxEip1559>>>,
    /// Every zkLTC UTXO `utxosOf` lists, with its owner.
    holders: Vec<(EthAddress, eth::EthUtxoRef)>,
    /// The calldata of each mined gas wallet transaction, by nonce.
    mined: BTreeMap<u64, Vec<u8>>,
    /// Hashes of mined gas wallet transactions.
    mined_hashes: BTreeSet<[u8; 32]>,
    /// The Charms transactions on chain, which the proxy's `Transaction` events record.
    records: BTreeSet<[u8; 32]>,
}

/// Everything the simulated ports share.
struct World {
    bridge: RefCell<Bridge>,
    litecoin: RefCell<Litecoin>,
    ethereum: RefCell<Ethereum>,
    spells: RefCell<BTreeMap<[u8; 32], Vec<u8>>>,
    /// The relayer's Workers KV hints.
    hints: RefCell<BTreeMap<mirror::DepositAddress, String>>,
    /// The key of the last hint `Hints::next` returned, while hints after it remain.
    hints_cursor: RefCell<Option<String>>,
    /// The relayer's Workers KV unsigned variants, by txid.
    unsigned: RefCell<BTreeMap<[u8; 32], UnsignedTx>>,
}

impl World {
    fn start() -> Rc<Self> {
        let bridge = Bridge::start();
        let finalized = BTreeMap::from([(bridge.chain.block(), bridge.chain.state.clone())]);
        Rc::new(Self {
            bridge: RefCell::new(bridge),
            litecoin: RefCell::new(Litecoin {
                height: FIRST_LTC_BLOCK,
                txs: BTreeMap::new(),
                relayed: Vec::new(),
            }),
            ethereum: RefCell::new(Ethereum {
                finalized,
                pending: BTreeMap::new(),
                holders: Vec::new(),
                mined: BTreeMap::new(),
                mined_hashes: BTreeSet::new(),
                records: BTreeSet::new(),
            }),
            spells: RefCell::new(BTreeMap::new()),
            hints: RefCell::new(BTreeMap::new()),
            hints_cursor: RefCell::new(None),
            unsigned: RefCell::new(BTreeMap::new()),
        })
    }

    fn gas_nonce(&self) -> u64 {
        let bridge = self.bridge.borrow();
        bridge.chain.state.accounts[&bridge.gas_wallet.bytes()].nonce
    }

    /// Pays `amounts` to `script` from a fresh transaction in the mempool.
    fn pay_ltc(&self, seed: u8, script: &ScriptBuf, amounts: &[u64]) -> Transaction {
        let tx = relay::payment(seed, script, amounts);
        let accepted = self.litecoin.borrow_mut().accept(tx.clone());
        assert_eq!(accepted, litecoin_port::Broadcast::Accepted);
        tx
    }

    /// Mines `blocks` Litecoin blocks, the first holding the mempool, and has the mock certify
    /// what they confirm at its height.
    fn mine_ltc(&self, blocks: u64) {
        let confirmed = self.litecoin.borrow_mut().mine(blocks);
        let bridge = self.bridge.borrow();
        for (id, height) in confirmed {
            bridge.env.mark_ltc_final(id, height);
        }
    }

    /// Mints a Plain zkLTC UTXO of `amount` to `owner` in the next Ethereum block.
    fn mint_zkltc(&self, owner: EthAddress, utxo: eth::EthUtxoRef, amount: u64) {
        let head = Head {
            owner,
            kind: Kind::Plain,
            index: utxo.index as u8,
            amount,
            tx_id: utxo.tx_id,
            link: relay::token().app_key(),
        };
        self.bridge.borrow_mut().chain.set_head(&utxo, Some(head));
        let mut chain = self.ethereum.borrow_mut();
        chain.holders.push((owner, utxo));
        chain.records.insert(utxo.tx_id);
    }

    /// Mines every pending gas wallet transaction whose nonce is next, applying what its call
    /// does on chain. A transaction that is not the ledger's call at its nonce is a cancel, which
    /// only moves the nonce on.
    fn mine_eth(&self) {
        loop {
            let nonce = self.gas_nonce();
            let Some(txs) = self.ethereum.borrow_mut().pending.remove(&nonce) else {
                return;
            };
            let tx = txs.last().expect("a pending nonce has a transaction");
            let input = tx.tx().input().to_vec();
            let hash = tx.hash().0;
            let entry = self.ledger_entry(nonce);
            if input == entry.tx.call {
                self.apply(OrderId::from(entry.tx.order), nonce);
            }
            let mut bridge = self.bridge.borrow_mut();
            bridge.chain.set_gas_nonce(nonce + 1);
            let mut chain = self.ethereum.borrow_mut();
            chain.mined.insert(nonce, input);
            chain.mined_hashes.insert(hash);
        }
    }

    fn ledger_entry(&self, nonce: u64) -> GasEntry {
        let bridge = self.bridge.borrow();
        let entries: Vec<GasEntry> =
            convert(&bridge.query::<Vec<zkltc_bridge::api::GasEntry>>("gas_ledger", (nonce, 1u64)));
        entries
            .into_iter()
            .find(|entry| entry.nonce == nonce)
            .unwrap_or_else(|| panic!("the ledger has no entry at nonce {nonce}"))
    }

    /// What the order's gas wallet call at `nonce` does to the proxy's storage.
    fn apply(&self, id: OrderId, nonce: u64) {
        let order = self.bridge.borrow().order(id).order;
        let mut bridge = self.bridge.borrow_mut();
        match order.step {
            Step::ToEth(ToEthStep::Lock {
                placeholder,
                proven_at: None,
                ..
            }) => {
                let utxo = placeholder;
                let tx_id = placeholder.tx_id;
                let head = Head {
                    owner: bridge.gas_wallet,
                    kind: Kind::Empty,
                    index: 0,
                    amount: 0,
                    tx_id,
                    link: [0; 32],
                };
                bridge.chain.set_head(&utxo, Some(head));
            }
            Step::ToEth(ToEthStep::Claim { placeholder, .. }) => {
                bridge.chain.set_head(&placeholder, None);
            }
            Step::ToLtc(ToLtcStep::BeamOut { tx_id, .. }) => {
                bridge
                    .chain
                    .set_word(eth::beam_source_slot(&tx_id), [0x5c; 32]);
                for deposit in &order.deposits {
                    if let DepositId::Eth(utxo) = deposit {
                        bridge.chain.set_head(utxo, None);
                        self.ethereum
                            .borrow_mut()
                            .holders
                            .retain(|(_, held)| held != utxo);
                    }
                }
                bridge.env.mark_eth_final(tx_id);
                self.ethereum.borrow_mut().records.insert(tx_id);
            }
            step => panic!("nonce {nonce} pays for order {id} at {}", step.name()),
        }
    }
}

/// The bridge and the mocks over PocketIC, called as the relayer. `finality_litecoin`'s `tip`,
/// which the mock lacks, answers from the simulated chain.
struct Pic(Rc<World>);

impl Canister for Pic {
    fn caller(&self) -> Principal {
        relay::relayer()
    }

    async fn call(
        &self,
        canister: Principal,
        method: &str,
        arg: Vec<u8>,
    ) -> Result<Vec<u8>, IcError> {
        let bridge = self.0.bridge.borrow();
        if canister == bridge.env.finality_litecoin && method == "tip" {
            let tip = TipInfo {
                height: self.0.litecoin.borrow().height,
                hash: vec![0; 32],
                chainwork: Vec::new(),
                time: u32::try_from(bridge.env.now_secs()).expect("the clock fits"),
            };
            return Ok(encode_one(tip).expect("the tip encodes"));
        }
        bridge
            .env
            .pic
            .update_call(canister, relay::relayer(), method, arg)
            .map_err(|reject| IcError::Reject {
                code: reject.reject_code as u64,
                message: reject.reject_message,
            })
    }
}

struct Ltc(Rc<World>);

impl litecoin_port::Litecoin for Ltc {
    async fn script_utxos(&self, script: &[u8]) -> anyhow::Result<Vec<ScriptUtxo>> {
        let chain = self.0.litecoin.borrow();
        Ok(chain
            .txs
            .iter()
            .flat_map(|(id, (tx, height))| {
                tx.output
                    .iter()
                    .enumerate()
                    .filter(|(_, out)| out.script_pubkey.as_bytes() == script)
                    .map(move |(vout, out)| (OutPoint::new(*id, vout as u32), out.value, *height))
            })
            .filter(|(spent, _, _)| chain.spender(*spent).is_none())
            .map(|(utxo, value, height)| ScriptUtxo {
                outpoint: mirror::LtcOutPoint {
                    txid: utxo.txid.to_byte_array(),
                    vout: utxo.vout,
                },
                value: value.to_sat(),
                height,
            })
            .collect())
    }

    async fn tx_status(&self, id: &[u8; 32]) -> anyhow::Result<TxStatus> {
        Ok(match self.0.litecoin.borrow().txs.get(&txid(id)) {
            None => TxStatus::Unknown,
            Some((_, None)) => TxStatus::Mempool,
            Some((_, Some(height))) => TxStatus::Confirmed { height: *height },
        })
    }

    async fn raw_tx(&self, id: &[u8; 32]) -> anyhow::Result<Vec<u8>> {
        let chain = self.0.litecoin.borrow();
        let (tx, _) = chain
            .txs
            .get(&txid(id))
            .ok_or_else(|| anyhow::anyhow!("no transaction {}", txid(id)))?;
        Ok(serialize(tx))
    }

    async fn finality_proof(&self, id: &[u8; 32]) -> anyhow::Result<FinalityProof> {
        let chain = self.0.litecoin.borrow();
        match chain.txs.get(&txid(id)) {
            Some((tx, Some(_))) => Ok(convert(&relay::finality_proof(tx))),
            _ => anyhow::bail!("{} is not confirmed", txid(id)),
        }
    }

    async fn spender(&self, spent: &mirror::LtcOutPoint) -> anyhow::Result<Option<[u8; 32]>> {
        Ok(self
            .0
            .litecoin
            .borrow()
            .spender(outpoint(spent))
            .map(|id| id.to_byte_array()))
    }

    async fn broadcast(&self, raw: &[u8]) -> anyhow::Result<litecoin_port::Broadcast> {
        let tx: Transaction = deserialize(raw)?;
        let id = tx.compute_txid();
        let mut chain = self.0.litecoin.borrow_mut();
        let outcome = chain.accept(tx);
        if outcome == litecoin_port::Broadcast::Accepted {
            chain.relayed.push(id);
        }
        Ok(outcome)
    }

    async fn feerate_kvb(&self, _blocks: u32) -> anyhow::Result<u64> {
        Ok(relay::fee_inputs().ltc_feerate_kvb)
    }
}

struct Eth(Rc<World>);

impl ethereum_port::Ethereum for Eth {
    async fn utxos_of(
        &self,
        app_key: [u8; 32],
        owner: mirror::EthAddress,
        block: u64,
    ) -> anyhow::Result<Vec<mirror::EthUtxoRef>> {
        assert_eq!(app_key, relay::token().app_key(), "only zkLTC is indexed");
        let owner: EthAddress = convert(&owner);
        let chain = self.0.ethereum.borrow();
        let state = chain
            .finalized
            .get(&block)
            .ok_or_else(|| anyhow::anyhow!("block {block} is not finalized"))?;
        let proxy = self.0.bridge.borrow().proxy.bytes();
        Ok(chain
            .holders
            .iter()
            .filter(|(holder, utxo)| {
                *holder == owner
                    && state.accounts[&proxy]
                        .storage
                        .contains_key(&relay::head_slots(utxo)[0])
            })
            .map(|(_, utxo)| convert(utxo))
            .collect())
    }

    async fn proofs(&self, block: u64, request: &ProofRequest) -> anyhow::Result<EthProofs> {
        let chain = self.0.ethereum.borrow();
        let state = chain
            .finalized
            .get(&block)
            .ok_or_else(|| anyhow::anyhow!("block {block} is not finalized"))?;
        let mut accounts = request.accounts.clone();
        let mut storage = Vec::new();
        for (address, slots) in &request.storage {
            if !accounts.contains(address) {
                accounts.push(*address);
            }
            storage.extend(slots.iter().map(|slot| (*address, *slot)));
        }
        Ok(convert(&state.proofs(block, &accounts, &storage)))
    }

    async fn included(&self, tx_hash: [u8; 32]) -> anyhow::Result<bool> {
        let chain = self.0.ethereum.borrow();
        Ok(chain
            .pending
            .values()
            .flatten()
            .any(|tx| tx.hash().0 == tx_hash)
            || chain.mined_hashes.contains(&tx_hash))
    }

    async fn broadcast(&self, raw: &[u8]) -> anyhow::Result<ethereum_port::Broadcast> {
        let signed = Signed::<TxEip1559>::eip2718_decode(&mut &raw[..])?;
        let signer = signed.signature().recover_address_from_prehash(
            &alloy_consensus::SignableTransaction::signature_hash(signed.tx()),
        )?;
        let gas_wallet = alloy_address(self.0.bridge.borrow().gas_wallet);
        if signer != gas_wallet {
            return Ok(ethereum_port::Broadcast::Refused(format!(
                "signed by {signer}, not the gas wallet"
            )));
        }
        let nonce = signed.tx().nonce;
        if nonce < self.0.gas_nonce() {
            return Ok(ethereum_port::Broadcast::Known);
        }
        let mut chain = self.0.ethereum.borrow_mut();
        let pending = chain.pending.entry(nonce).or_default();
        if pending.iter().any(|tx| tx.hash() == signed.hash()) {
            return Ok(ethereum_port::Broadcast::Known);
        }
        pending.push(signed);
        Ok(ethereum_port::Broadcast::Accepted)
    }

    async fn fees(&self) -> anyhow::Result<EthFees> {
        let inputs = relay::fee_inputs();
        Ok(EthFees {
            max_fee_per_gas: inputs.eth_max_fee_per_gas,
            max_priority_fee_per_gas: inputs.eth_priority_fee_per_gas,
        })
    }

    async fn record(
        &self,
        tx_id: [u8; 32],
        _block: u64,
        _tx_hash: Option<[u8; 32]>,
    ) -> anyhow::Result<Option<EthRecord>> {
        let known = self.0.ethereum.borrow().records.contains(&tx_id);
        Ok(known.then(|| EthRecord {
            anchor: [0; 32],
            spell: Vec::new(),
        }))
    }

    async fn record_window(
        &self,
        tx_id: [u8; 32],
        block: u64,
    ) -> anyhow::Result<Option<EthRecord>> {
        self.record(tx_id, block, None).await
    }
}

/// The beacon chain finalizes the Ethereum state as a new block each time the relayer asks,
/// moving the clock on when the update's signature slot is still ahead.
struct Beacons(Rc<World>);

impl Beacon for Beacons {
    async fn updates(&self, _start_period: u64, _count: u64) -> anyhow::Result<Vec<Vec<u8>>> {
        Ok(Vec::new())
    }

    async fn finality_update(&self) -> anyhow::Result<FinalityUpdate> {
        let mut bridge = self.0.bridge.borrow_mut();
        let by_clock = (bridge.env.now_secs() - light_fx::time_of(0)) / 12;
        let exec = light_fx::block(
            (bridge.chain.latest.slot + 1).max(by_clock.saturating_sub(2)),
            bridge.chain.latest.block_number + 1,
            bridge.chain.state.root(),
        );
        let attestation = Attestation::after(&exec);
        let signed_at = light_fx::time_of(attestation.signature_slot);
        if bridge.env.now_secs() < signed_at {
            bridge.env.set_time_secs(signed_at);
        }
        self.0
            .ethereum
            .borrow_mut()
            .finalized
            .insert(exec.block_number, bridge.chain.state.clone());
        bridge.chain.latest = exec;
        Ok(FinalityUpdate {
            ssz: light_fx::finality_update(&exec, attestation),
            period: attestation.attested_slot / light_fx::SLOTS_PER_PERIOD,
            execution_block: exec.block_number,
        })
    }
}

struct FixedPrice;

impl Prices for FixedPrice {
    async fn litoshis_per_eth(&self) -> anyhow::Result<u64> {
        Ok(relay::fee_inputs().litoshis_per_eth)
    }
}

/// Builds what the real prover builds, sealed with the fixture Falcon and verifier keys the
/// bridge pins.
struct FixtureProver(Rc<World>);

impl Prover for FixtureProver {
    async fn lock(&self, plan: &LockPlan) -> anyhow::Result<SpellTx> {
        let deposit_script = ScriptBuf::from_bytes(plan.deposit_script.clone());
        let placeholder: eth::EthUtxoRef = convert(&plan.placeholder);
        let rules = LockRules {
            deposits: plan
                .deposits
                .iter()
                .map(|(deposit, value)| (outpoint(deposit), *value, deposit_script.clone()))
                .collect(),
            treasury: ScriptBuf::from_bytes(plan.treasury_script.clone()),
            net: plan.net,
            fee: plan.fee,
            dust: plan.dust,
            fee_remaining: plan.fee,
            feerate_kvb: relay::fee_inputs().ltc_feerate_kvb,
            placeholder: placeholder.utxo_id(),
            apps: ltc_fx::apps(),
        };
        let (tx, spell) = ltc_fx::lock_tx(&rules, plan.miner_fee);
        Ok(SpellTx {
            tx: serialize(&tx),
            spell,
        })
    }

    async fn unlock(&self, plan: &UnlockPlan) -> anyhow::Result<SpellTx> {
        let rules = UnlockRules {
            anchor: (outpoint(&plan.anchor), plan.anchor_value),
            treasury: ScriptBuf::from_bytes(plan.treasury_script.clone()),
            dest: ScriptBuf::from_bytes(plan.dest_script.clone()),
            gross: plan.gross,
            net: plan.net,
            fee: plan.fee,
            fee_remaining: plan.fee,
            feerate_kvb: relay::fee_inputs().ltc_feerate_kvb,
            apps: ltc_fx::apps(),
            max_scroll_inputs: plan.scrolls.len(),
        };
        let scrolls: Vec<(OutPoint, u64)> = plan
            .scrolls
            .iter()
            .map(|scroll| (outpoint(&scroll.outpoint), scroll.value))
            .collect();
        let (tx, spell) = ltc_fx::unlock_tx(&rules, &scrolls, plan.miner_fee);
        Ok(SpellTx {
            tx: serialize(&tx),
            spell,
        })
    }

    async fn claim(&self, plan: &ClaimPlan) -> anyhow::Result<Vec<u8>> {
        let spell = eth::claim_spell(
            &relay::token(),
            convert(&plan.placeholder),
            convert(&plan.dest),
            plan.net,
        );
        Ok(eth::fixtures::claim_proof(
            &spell,
            &ltc_fx::SPELL_VK,
            &ltc_fx::falcon_keypair().0,
            CHAIN_ID,
            self.0.bridge.borrow().proxy,
        ))
    }
}

/// `charms_blobs`, keyed as a v16 commitment names a spell.
struct Spells(Rc<World>);

fn commitment(spell: &[u8]) -> [u8; 32] {
    let script = spell_commitment_op_return(spell);
    script.as_bytes()[script.len() - 32..]
        .try_into()
        .expect("the commitment ends in its digest")
}

impl SpellStore for Spells {
    async fn get(&self, hash: &[u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self.0.spells.borrow().get(hash).cloned())
    }

    async fn publish(&self, spell: &[u8]) -> anyhow::Result<()> {
        self.0
            .spells
            .borrow_mut()
            .insert(commitment(spell), spell.to_vec());
        Ok(())
    }
}

/// The relayer's Workers KV namespace.
struct Kv(Rc<World>);

impl Hints for Kv {
    async fn next(&self, limit: usize) -> anyhow::Result<Vec<Hint>> {
        let mut cursor = self.0.hints_cursor.borrow_mut();
        let mut listed: Vec<(String, Hint)> = self
            .0
            .hints
            .borrow()
            .iter()
            .map(|(deposit, destination)| {
                let hint = Hint {
                    deposit: deposit.clone(),
                    destination: destination.clone(),
                };
                (hints::key(deposit), hint)
            })
            .filter(|(key, _)| cursor.as_ref().is_none_or(|after| key > after))
            .collect();
        listed.sort_by(|(a, _), (b, _)| a.cmp(b));
        let more = listed.len() > limit;
        listed.truncate(limit);
        *cursor = listed.last().filter(|_| more).map(|(key, _)| key.clone());
        Ok(listed.into_iter().map(|(_, hint)| hint).collect())
    }

    async fn put(&self, hint: &Hint) -> anyhow::Result<()> {
        self.0
            .hints
            .borrow_mut()
            .insert(hint.deposit.clone(), hint.destination.clone());
        Ok(())
    }

    async fn remove(&self, deposit: &mirror::DepositAddress) -> anyhow::Result<()> {
        self.0.hints.borrow_mut().remove(deposit);
        Ok(())
    }
}

impl Unsigned for Kv {
    async fn get(&self, txid: &[u8; 32]) -> anyhow::Result<Option<UnsignedTx>> {
        Ok(self.0.unsigned.borrow().get(txid).cloned())
    }

    async fn put(&self, txid: &[u8; 32], tx: &UnsignedTx) -> anyhow::Result<()> {
        self.0.unsigned.borrow_mut().insert(*txid, tx.clone());
        Ok(())
    }
}

impl Records for Kv {
    async fn get(&self, _tx_id: &[u8; 32]) -> anyhow::Result<Option<EthRecord>> {
        Ok(None)
    }

    async fn put(&self, _tx_id: &[u8; 32], _record: &EthRecord) -> anyhow::Result<()> {
        Ok(())
    }

    async fn cursor(&self, _tx_id: &[u8; 32]) -> anyhow::Result<Option<u64>> {
        Ok(None)
    }

    async fn set_cursor(&self, _tx_id: &[u8; 32], _to: u64) -> anyhow::Result<()> {
        Ok(())
    }

    async fn order_hashes(&self, _order: u64) -> anyhow::Result<Option<(u64, Vec<[u8; 32]>)>> {
        Ok(None)
    }

    async fn set_order_hashes(
        &self,
        _order: u64,
        _nonce: u64,
        _hashes: &[[u8; 32]],
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn spare(&self) -> u32 {
        u32::MAX
    }
}

/// Every port over one simulated world.
struct Sim {
    world: Rc<World>,
    bridge: BridgeClient<Pic>,
    litecoin: Ltc,
    ethereum: Eth,
    beacon: Beacons,
    prover: FixtureProver,
    spells: Spells,
    hints: Kv,
}

impl Ports for Sim {
    type Ic = Pic;
    type Litecoin = Ltc;
    type Ethereum = Eth;
    type Beacon = Beacons;
    type Prices = FixedPrice;
    type Prover = FixtureProver;
    type Spells = Spells;
    type Hints = Kv;
    type Unsigned = Kv;
    type Records = Kv;

    fn bridge(&self) -> &BridgeClient<Pic> {
        &self.bridge
    }

    fn litecoin(&self) -> &Ltc {
        &self.litecoin
    }

    fn ethereum(&self) -> &Eth {
        &self.ethereum
    }

    fn beacon(&self) -> &Beacons {
        &self.beacon
    }

    fn prices(&self) -> &FixedPrice {
        &FixedPrice
    }

    fn prover(&self) -> &FixtureProver {
        &self.prover
    }

    fn spells(&self) -> &Spells {
        &self.spells
    }

    fn hints(&self) -> &Kv {
        &self.hints
    }

    fn unsigned(&self) -> &Kv {
        &self.hints
    }

    fn records(&self) -> &Kv {
        &self.hints
    }
}

impl Sim {
    fn start() -> Self {
        let world = World::start();
        let bridge = world.bridge.borrow().env.bridge;
        Self {
            bridge: BridgeClient::new(Pic(world.clone()), bridge),
            litecoin: Ltc(world.clone()),
            ethereum: Eth(world.clone()),
            beacon: Beacons(world.clone()),
            prover: FixtureProver(world.clone()),
            spells: Spells(world.clone()),
            hints: Kv(world.clone()),
            world,
        }
    }

    fn tick(&self) -> Report {
        let now_ns = self.world.bridge.borrow().env.now_secs() * 1_000_000_000;
        block_on(engine::tick(self, &TickConfig::default(), now_ns))
    }

    fn step(&self, id: OrderId) -> Option<Step> {
        let bridge = self.world.bridge.borrow();
        let view: Option<zkltc_bridge::api::OrderView> = bridge.query("order", (id,));
        view.map(|view| view.order.step)
    }

    /// Ticks, then mines what the tick broadcast deep enough to be final, until `id` is
    /// delivered. No tick may fail. Returns every tick's report lines.
    fn deliver(&self, id: OrderId, rounds: usize) -> Vec<String> {
        let mut log = Vec::new();
        for round in 0..rounds {
            let report = self.tick();
            log.extend(
                report
                    .entries
                    .iter()
                    .map(|entry| format!("{round}: {entry}")),
            );
            assert!(!report.failed(), "{log:#?}");
            assert!(!report.ended_early, "{log:#?}");
            self.world.mine_eth();
            self.world.mine_ltc(FINAL_DEPTH + 1);
            if self.step(id).is_some_and(|step| step.name() == "Delivered") {
                return log;
            }
        }
        panic!("order {id} is at {:?}: {log:#?}", self.step(id));
    }

    /// Registers `dest` as `POST /destinations` does and returns its route's deposit address.
    fn register(&self, dest: DestinationArg) -> DepositAddress {
        let route = block_on(hints::register(&self.bridge, &self.hints, convert(&dest)))
            .unwrap_or_else(|err| panic!("the relayer registers the destination: {err:?}"));
        assert!(
            !self.stores(&route.route.deposit),
            "a hint, not a stored route"
        );
        convert(&route.route.deposit)
    }

    /// Whether the bridge stores the route paying `deposit`.
    fn stores(&self, deposit: &mirror::DepositAddress) -> bool {
        let deposit: DepositAddress = convert(deposit);
        let routes: Vec<zkltc_bridge::api::RouteView> = self
            .world
            .bridge
            .borrow()
            .query("routes", (None::<RouteId>, 100u64));
        routes.iter().any(|route| route.route.deposit == deposit)
    }

    /// The route paying `deposit` is stored and the relayer has dropped its hint.
    fn assert_stored(&self, deposit: &DepositAddress) {
        let deposit: mirror::DepositAddress = convert(deposit);
        assert!(self.stores(&deposit), "the first credit stores the route");
        assert!(
            !self.world.hints.borrow().contains_key(&deposit),
            "the relayer drops the hint of a stored route"
        );
    }
}

/// Registers the user's destination, pays its deposit address, and lets the relayer drive the
/// order to delivery.
fn ltc_to_zkltc(sim: &Sim) -> (OrderId, Vec<String>) {
    let deposit = sim.register(DestinationArg::Ethereum(relay::user().to_string()));
    let DepositAddress::Litecoin(script) = &deposit else {
        panic!("an Ethereum route takes Litecoin deposits");
    };
    sim.world.pay_ltc(
        0xd1,
        &ScriptBuf::from_bytes(script.clone()),
        &[45_000_000, 60_000_000],
    );
    sim.world.mine_ltc(1);
    let log = sim.deliver(0, 12);
    sim.assert_stored(&deposit);
    (0, log)
}

#[test]
fn the_relayer_delivers_litecoin_deposits_as_zkltc() {
    let sim = Sim::start();
    let (id, log) = ltc_to_zkltc(&sim);

    let order = sim.world.bridge.borrow().order(id).order;
    let Step::ToEth(ToEthStep::Delivered { claim, .. }) = order.step else {
        panic!("{log:#?}");
    };
    assert_eq!(order.net, 104_640_300, "{log:#?}");
    let chain = sim.world.ethereum.borrow();
    let calls: Vec<&Vec<u8>> = chain.mined.values().collect();
    assert_eq!(calls.len(), 2, "a placeholder and a claim: {log:#?}");
    assert_ne!(claim.tx_id, [0; 32]);
    let litecoin = sim.world.litecoin.borrow();
    assert_eq!(litecoin.relayed.len(), 1, "one lock: {log:#?}");
    let lock = &litecoin.txs[&litecoin.relayed[0]].0;
    assert!(
        lock.output.iter().any(|out| out.script_pubkey.is_p2tr()),
        "the lock creates a scroll"
    );
}

#[test]
fn the_relayer_releases_zkltc_as_litecoin_from_a_locks_scroll() {
    let sim = Sim::start();
    let (_, mut log) = ltc_to_zkltc(&sim);
    let payout = ltc::address_of(&relay::payout_script(), ltc::Network::Regtest)
        .expect("the payout script has an address");
    let address = sim.register(DestinationArg::Litecoin(payout));
    let DepositAddress::Ethereum(owner) = address else {
        panic!("a Litecoin route takes Ethereum deposits");
    };
    let deposit = eth::EthUtxoRef {
        tx_id: [0xe1; 32],
        index: 0,
    };
    sim.world.mint_zkltc(owner, deposit, 50_000_000);

    log.extend(sim.deliver(1, 12));
    sim.assert_stored(&address);

    let order = sim.world.bridge.borrow().order(1).order;
    let Step::ToLtc(ToLtcStep::Delivered { unlock, .. }) = order.step else {
        panic!("{log:#?}");
    };
    let litecoin = sim.world.litecoin.borrow();
    assert_eq!(litecoin.relayed.len(), 2, "a lock and an unlock: {log:#?}");
    let (tx, _) = &litecoin.txs[&txid(&unlock)];
    let paid: u64 = tx
        .output
        .iter()
        .filter(|out| out.script_pubkey == relay::payout_script())
        .map(|out| out.value.to_sat())
        .sum();
    assert_eq!(paid, order.net, "{log:#?}");
    let lock = litecoin.relayed[0];
    assert!(
        tx.input
            .iter()
            .any(|input| input.previous_output.txid == lock),
        "the unlock spends the lock's scroll"
    );
}

#[test]
fn the_relayer_drops_a_reorged_deposit_and_abandons_its_order() {
    let sim = Sim::start();
    let deposit = sim.register(DestinationArg::Ethereum(relay::user().to_string()));
    let DepositAddress::Litecoin(script) = &deposit else {
        panic!("an Ethereum route takes Litecoin deposits");
    };
    let tx = sim
        .world
        .pay_ltc(0xd1, &ScriptBuf::from_bytes(script.clone()), &[60_000_000]);
    sim.world.mine_ltc(1);
    let credited = sim.tick();
    assert!(!credited.failed(), "{credited:?}");
    sim.world.mine_eth();
    let signed = sim.tick();
    assert!(!signed.failed(), "{signed:?}");
    assert!(matches!(
        sim.step(0),
        Some(Step::ToEth(ToEthStep::Lock {
            nonce: Some(0),
            proven_at: None,
            ..
        }))
    ));
    let lock_signed = matches!(
        sim.step(0),
        Some(Step::ToEth(ToEthStep::Lock { ref variants, .. }))
            if variants.iter().any(|variant| variant.raw.is_some()
                || variant.inputs.iter().any(|input| input.signature.is_some()))
    );
    sim.world.litecoin.borrow_mut().reorg(tx.compute_txid());
    let dropped = sim.tick();
    assert!(!dropped.failed(), "{dropped:?}");
    if lock_signed {
        assert!(matches!(
            sim.step(0),
            Some(Step::ToEth(ToEthStep::Lock { .. }))
        ));
    } else {
        assert!(matches!(
            sim.step(0),
            Some(Step::ToEth(ToEthStep::Abandoned { nonce: Some(0), .. }))
        ));
    }
}

fn drive_until_signed_lock(sim: &Sim, id: OrderId) {
    for _ in 0..10 {
        let report = sim.tick();
        assert!(!report.failed(), "{report:?}");
        sim.world.mine_eth();
        if let Some(Step::ToEth(ToEthStep::Lock { variants, .. })) = sim.step(id)
            && variants.iter().any(|variant| variant.raw.is_some())
        {
            break;
        }
        sim.world.mine_ltc(1);
    }
    for _ in 0..10 {
        if let Some(Step::ToEth(ToEthStep::Lock {
            proven_at: Some(_), ..
        })) = sim.step(id)
        {
            return;
        }
        let report = sim.tick();
        assert!(!report.failed(), "{report:?}");
        sim.world.mine_eth();
    }
    panic!("order {id} is at {:?}", sim.step(id));
}

#[test]
fn the_relayer_recovers_surviving_deposits_of_a_signed_lock_after_a_reorg() {
    let sim = Sim::start();
    let deposit = sim.register(DestinationArg::Ethereum(relay::user().to_string()));
    let DepositAddress::Litecoin(script) = &deposit else {
        panic!("an Ethereum route takes Litecoin deposits");
    };
    let script = ScriptBuf::from_bytes(script.clone());
    let missing = sim.world.pay_ltc(0xd1, &script, &[80_000]);
    let survivor = sim.world.pay_ltc(0xd2, &script, &[80_000]);
    sim.world.mine_ltc(1);
    drive_until_signed_lock(&sim, 0);
    sim.world
        .litecoin
        .borrow_mut()
        .reorg(missing.compute_txid());
    let recovering = sim.tick();
    assert!(!recovering.failed(), "{recovering:?}");
    assert!(
        matches!(sim.step(0), Some(Step::ToEth(ToEthStep::Recover { .. }))),
        "{:?}",
        sim.step(0)
    );
    sim.world.mine_ltc(FINAL_DEPTH + 1);
    let recovered = sim.tick();
    assert!(!recovered.failed(), "{recovered:?}");
    assert!(
        matches!(
            sim.step(0),
            Some(Step::ToEth(ToEthStep::Abandoned { nonce: None }))
        ),
        "{:?} {recovered:?}",
        sim.step(0)
    );
    let held: Vec<zkltc_bridge::api::HeldDeposit> = sim.world.bridge.borrow().query(
        "held",
        (
            sim.world.bridge.borrow().order(0).order.route,
            None::<zkltc_bridge::api::HeldDeposit>,
            100u64,
        ),
    );
    assert_eq!(held.len(), 1, "{held:?}");
    let sweep = match held[0].id {
        DepositId::Ltc(outpoint) => txid(&outpoint.txid),
        DepositId::Eth(_) => panic!("a Litecoin recovery output"),
    };
    let litecoin = sim.world.litecoin.borrow();
    let sweep_tx = &litecoin.txs[&sweep].0;
    assert!(sweep_tx.input.iter().any(|input| {
        input.previous_output.txid == survivor.compute_txid() && input.previous_output.vout == 0
    }));
    assert!(!litecoin.txs.contains_key(&missing.compute_txid()));
}
