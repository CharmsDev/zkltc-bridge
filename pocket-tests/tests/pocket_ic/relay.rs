//! A relayer driving the bridge over PocketIC. It finalizes a fixture Ethereum chain through the
//! bridge's light client, marks Litecoin transactions final in the mock, and calls the bridge the
//! way the relayer service does.

use std::{cell::RefCell, collections::BTreeMap};

use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, consensus::serialize};
use candid::{CandidType, Deserialize, Principal, utils::ArgumentEncoder};
use harness::{BRIDGE_WASM, Env, START_SLOT, Wasm};
use zkltc_bridge::{
    api::{ControlsView, DestinationArg, OrderView, RouteView, TreasuryView},
    audit::{AuditEntry, AuditEvent},
    calls::FinalityProof,
    config::InitArgs,
    eth::{self, EthAddress, EthUtxoRef, Head, ZkltcToken},
    fees::{FeeBounds, FeeInputs, GasLimits},
    light::{
        EthProofs, FinalizedExec,
        fixtures::{self as light_fx, Account, Attestation, State},
    },
    ltc::fixtures as ltc_fx,
    model::{DepositAddress, EthState, FeeState, LtcOutPoint, OrderId, PublicKey},
    orders::{Credited, Error},
};

use crate::verify;

/// The Litecoin height the mock certifies every marked transaction at.
pub const LTC_FINAL_HEIGHT: u64 = 2_000;

const FIRST_BLOCK: u64 = 1_000;
/// The checkpoint is this many slots before [`START_SLOT`], so the first finality updates need no
/// clock change.
const CHECKPOINT_LEAD: u64 = 16;

pub fn relayer() -> Principal {
    Principal::from_slice(&[0x5e; 29])
}

pub fn stranger() -> Principal {
    Principal::from_slice(&[0x99; 29])
}

pub fn user() -> EthAddress {
    EthAddress::new([0x5a; 20]).expect("nonzero")
}

pub fn implementation() -> EthAddress {
    EthAddress::new([0xc1; 20]).expect("nonzero")
}

pub fn payout_script() -> ScriptBuf {
    verify::p2wpkh(&PublicKey(ltc_fx::public_key(&[0x55; 32])))
}

pub fn token() -> ZkltcToken {
    ZkltcToken {
        identity: ltc_fx::ZKLTC_IDENTITY,
        vk: ltc_fx::ZKLTC_VK,
    }
}

/// Init args with every pin set to the fixtures', so fixture spells and proofs verify.
pub fn pinned(args: InitArgs) -> InitArgs {
    InitArgs {
        zkltc_vk: ltc_fx::ZKLTC_VK.to_vec(),
        zkltc_identity: Some(ltc_fx::ZKLTC_IDENTITY.to_vec()),
        spell_vk: Some(ltc_fx::SPELL_VK.to_vec()),
        v16_falcon_pubkey: Some(ltc_fx::falcon_keypair().1.clone()),
        implementation: Some(implementation().to_string()),
        eth_verifier_pubkey: Some(
            eth::fixtures::verifier_pubkey(&eth::fixtures::VERIFIER_SECRET).to_vec(),
        ),
        ..args
    }
}

pub fn fee_inputs() -> FeeInputs {
    FeeInputs {
        ltc_feerate_kvb: 10_000,
        eth_max_fee_per_gas: 10_000_000,
        eth_priority_fee_per_gas: 1_000_000,
        litoshis_per_eth: 3_000_000_000,
        proving: 5_000,
    }
}

/// `inputs` with both Ethereum fees `percent` higher, rounded up as a replacement must be.
pub fn raised(inputs: FeeInputs, percent: u128) -> FeeInputs {
    FeeInputs {
        eth_max_fee_per_gas: (inputs.eth_max_fee_per_gas * (100 + percent)).div_ceil(100),
        eth_priority_fee_per_gas: (inputs.eth_priority_fee_per_gas * (100 + percent)).div_ceil(100),
        ..inputs
    }
}

pub fn bounds() -> FeeBounds {
    FeeBounds {
        min: FeeInputs {
            ltc_feerate_kvb: 1_000,
            eth_max_fee_per_gas: 1,
            eth_priority_fee_per_gas: 1,
            litoshis_per_eth: 1,
            proving: 0,
        },
        max: FeeInputs {
            ltc_feerate_kvb: 5_000_000,
            eth_max_fee_per_gas: 10_000_000_000_000,
            eth_priority_fee_per_gas: 10_000_000_000_000,
            litoshis_per_eth: 10_000_000_000,
            proving: 1_000_000,
        },
        gas: GasLimits {
            placeholder: 150_000,
            claim: 300_000,
            beam_out_base: 200_000,
            beam_out_per_input: 50_000,
        },
        max_age_secs: 3_600,
        quote_ttl_secs: 600,
    }
}

pub fn pay(value: u64, script: &ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(value),
        script_pubkey: script.clone(),
    }
}

/// A transaction from `[seed; 32]:0` with one output per amount, each paying `script`.
pub fn payment(seed: u8, script: &ScriptBuf, amounts: &[u64]) -> Transaction {
    ltc_fx::payment(
        seed,
        amounts.iter().map(|amount| pay(*amount, script)).collect(),
    )
}

pub fn finality_proof(tx: &Transaction) -> FinalityProof {
    FinalityProof {
        tx: serialize(tx),
        tx_index: 1,
        block_hash: [0x0b; 32],
        merkle_branch: vec![],
    }
}

pub fn head_slots(utxo: &EthUtxoRef) -> Vec<[u8; 32]> {
    eth::head_slots(&eth::utxo_key(&utxo.tx_id, utxo.index)).to_vec()
}

/// Ethereum state that the bridge's light client finalizes one block at a time.
pub struct Chain {
    pub state: State,
    pub latest: FinalizedExec,
    proxy: EthAddress,
    gas_wallet: EthAddress,
}

impl Chain {
    fn new(proxy: EthAddress, gas_wallet: EthAddress) -> Self {
        let mut word = [0; 32];
        word[12..].copy_from_slice(&implementation().bytes());
        let mut state = State::default();
        state.accounts.insert(
            proxy.bytes(),
            Account {
                code_hash: [0xc0; 32],
                storage: [(eth::IMPLEMENTATION_SLOT, word)].into(),
                ..Account::default()
            },
        );
        state
            .accounts
            .insert(gas_wallet.bytes(), Account::default());
        let latest = light_fx::block(START_SLOT - CHECKPOINT_LEAD, FIRST_BLOCK, state.root());
        Self {
            state,
            latest,
            proxy,
            gas_wallet,
        }
    }

    pub fn block(&self) -> u64 {
        self.latest.block_number
    }

    fn proxy_storage(&mut self) -> &mut BTreeMap<[u8; 32], [u8; 32]> {
        &mut self
            .state
            .accounts
            .get_mut(&self.proxy.bytes())
            .expect("the proxy account exists")
            .storage
    }

    pub fn set_word(&mut self, slot: [u8; 32], word: [u8; 32]) {
        self.proxy_storage().insert(slot, word);
    }

    pub fn set_head(&mut self, utxo: &EthUtxoRef, head: Option<Head>) {
        let words = head.map_or([[0; 32]; 3], |head| eth::encode_head(&head));
        for (slot, word) in head_slots(utxo).into_iter().zip(words) {
            self.set_word(slot, word);
        }
    }

    pub fn set_gas_nonce(&mut self, nonce: u64) {
        self.state
            .accounts
            .get_mut(&self.gas_wallet.bytes())
            .expect("the gas wallet account exists")
            .nonce = nonce;
    }

    /// Proofs at the newest block of the proxy and gas wallet accounts and the proxy's `slots`
    /// and implementation slot.
    pub fn proofs(&self, slots: &[[u8; 32]]) -> EthProofs {
        let mut slots = slots.to_vec();
        if !slots.contains(&eth::IMPLEMENTATION_SLOT) {
            slots.push(eth::IMPLEMENTATION_SLOT);
        }
        self.bare_proofs(&slots)
    }

    /// Proofs at the newest block of the proxy and gas wallet accounts and the proxy's `slots`
    /// alone.
    pub fn bare_proofs(&self, slots: &[[u8; 32]]) -> EthProofs {
        let storage: Vec<([u8; 20], [u8; 32])> = slots
            .iter()
            .map(|slot| (self.proxy.bytes(), *slot))
            .collect();
        self.state.proofs(
            self.block(),
            &[self.proxy.bytes(), self.gas_wallet.bytes()],
            &storage,
        )
    }
}

/// A bridge installed with every pin, a relayer, fee bounds, fresh fee inputs, its root key
/// fetched, and a light client checkpoint.
pub struct Bridge {
    pub env: Env,
    pub chain: Chain,
    pub proxy: EthAddress,
    pub gas_wallet: EthAddress,
    pub treasury_key: PublicKey,
    /// The relayer's hints: each deposit address `open_route` showed, with its destination.
    hints: RefCell<BTreeMap<DepositAddress, String>>,
}

impl Bridge {
    pub fn start() -> Self {
        Self::start_with_wasm(&BRIDGE_WASM)
    }

    pub fn start_with_wasm(wasm: &'static Wasm) -> Self {
        let env = Env::start_with_wasm(wasm, pinned);
        let controller = env.controller;
        let ok = |result: Result<(), Error>| result.expect("the controller sets it");
        ok(env
            .update(env.bridge, controller, "set_relayers", (vec![relayer()],))
            .expect("set_relayers replies"));
        ok(env
            .update(env.bridge, controller, "set_fee_bounds", (bounds(),))
            .expect("set_fee_bounds replies"));
        let posted: Result<(), Error> = env
            .update(env.bridge, relayer(), "post_fee_inputs", (fee_inputs(),))
            .expect("post_fee_inputs replies");
        posted.expect("the relayer posts fee inputs");

        // The bridge fetches its root key on its first credit, and a relayer needs the treasury
        // address before it can fund an anchor.
        let nothing = payment(0x01, &ScriptBuf::new(), &[1]);
        let credited: Result<Credited, Error> = env
            .update(
                env.bridge,
                relayer(),
                "credit_ltc",
                (
                    finality_proof(&nothing),
                    None::<Vec<u8>>,
                    Vec::<String>::new(),
                ),
            )
            .expect("credit_ltc replies");
        assert_eq!(credited, Ok(Credited::default()));
        let controls: ControlsView = env
            .query(env.bridge, Principal::anonymous(), "controls", ())
            .expect("controls answers");
        let gas_wallet = EthAddress::new(
            verify::eth_address(&controls.gas_wallet_key.expect("the gas wallet key")).into_array(),
        )
        .expect("nonzero");
        let config: InitArgs = env
            .query(env.bridge, Principal::anonymous(), "config", ())
            .expect("config answers");
        let proxy = eth::parse_address(&config.charms_proxy).expect("the proxy parses");

        let chain = Chain::new(proxy, gas_wallet);
        let (ssz, root) = light_fx::bootstrap(&chain.latest);
        let checkpoint: Result<u64, Error> = env
            .update(
                env.bridge,
                controller,
                "set_eth_checkpoint",
                (ssz, root.to_vec()),
            )
            .expect("set_eth_checkpoint replies");
        assert_eq!(checkpoint, Ok(FIRST_BLOCK));
        Self {
            env,
            chain,
            proxy,
            gas_wallet,
            treasury_key: controls.treasury_key.expect("the treasury key"),
            hints: RefCell::default(),
        }
    }

    /// Calls update `method` as `sender`. Panics if the call is rejected rather than replied.
    pub fn call_as<R>(&self, sender: Principal, method: &str, args: impl ArgumentEncoder) -> R
    where
        R: CandidType + for<'de> Deserialize<'de>,
    {
        self.env
            .update(self.env.bridge, sender, method, args)
            .unwrap_or_else(|reject| panic!("{method} was rejected: {reject}"))
    }

    /// Calls update `method` as the relayer.
    pub fn call<R>(&self, method: &str, args: impl ArgumentEncoder) -> R
    where
        R: CandidType + for<'de> Deserialize<'de>,
    {
        self.call_as(relayer(), method, args)
    }

    pub fn query<R>(&self, method: &str, args: impl ArgumentEncoder) -> R
    where
        R: CandidType + for<'de> Deserialize<'de>,
    {
        self.env
            .query(self.env.bridge, Principal::anonymous(), method, args)
            .unwrap_or_else(|reject| panic!("{method} was rejected: {reject}"))
    }

    /// Opens the route to `dest` as the UI does, and keeps the relayer's hint for it.
    pub fn open_route(&self, dest: DestinationArg) -> RouteView {
        let route = self
            .call_as::<Result<RouteView, Error>>(stranger(), "open_route", (dest,))
            .expect("the route opens");
        self.hints
            .borrow_mut()
            .insert(route.route.deposit.clone(), route.destination.clone());
        route
    }

    /// The destination hinted for `deposit`.
    pub fn hint(&self, deposit: &DepositAddress) -> Option<String> {
        self.hints.borrow().get(deposit).cloned()
    }

    pub fn order(&self, id: OrderId) -> OrderView {
        self.query::<Option<OrderView>>("order", (id,))
            .expect("the order exists")
    }

    pub fn treasury(&self) -> TreasuryView {
        self.query("treasury", (None::<LtcOutPoint>, 100u64))
    }

    pub fn fee_state(&self) -> FeeState {
        self.query("fee_state", ())
    }

    pub fn audit_log(&self) -> Vec<AuditEntry> {
        let mut log = Vec::new();
        loop {
            let page: Vec<AuditEntry> = self.query("audit_log", (log.len() as u64, 100u64));
            if page.is_empty() {
                return log;
            }
            log.extend(page);
        }
    }

    /// The digests the bridge asked the threshold signer for, oldest first.
    pub fn sign_requests(&self) -> Vec<[u8; 32]> {
        self.audit_log()
            .into_iter()
            .filter_map(|entry| match entry.event {
                AuditEvent::SignRequested { digest, .. } => Some(digest),
                _ => None,
            })
            .collect()
    }

    pub fn posted_inputs(&self) -> FeeInputs {
        self.fee_state()
            .posted
            .expect("fee inputs are posted")
            .inputs
    }

    pub fn post_fee_inputs(&self, inputs: FeeInputs) {
        self.call::<Result<(), Error>>("post_fee_inputs", (inputs,))
            .expect("the relayer posts fee inputs");
    }

    /// Credits `tx` with the hinted destinations of its outputs, as the relayer does.
    pub fn credit_ltc(&self, tx: &Transaction) -> Result<Credited, Error> {
        let destinations: Vec<String> = tx
            .output
            .iter()
            .filter_map(|output| {
                self.hint(&DepositAddress::Litecoin(output.script_pubkey.to_bytes()))
            })
            .collect();
        self.call(
            "credit_ltc",
            (finality_proof(tx), None::<Vec<u8>>, destinations),
        )
    }

    /// Credits `utxo` with the destination hinted for its owner, as the relayer does.
    pub fn credit_eth(
        &self,
        utxo: &EthUtxoRef,
        owner: EthAddress,
        proofs: EthProofs,
    ) -> Result<Credited, Error> {
        self.call(
            "credit_eth",
            (*utxo, proofs, self.hint(&DepositAddress::Ethereum(owner))),
        )
    }

    /// Marks `tx` final in the mock and credits it.
    pub fn credit_final_ltc(&self, tx: &Transaction) -> Credited {
        self.env.mark_ltc_final(tx.compute_txid(), LTC_FINAL_HEIGHT);
        self.credit_ltc(tx).expect("the final transaction credits")
    }

    pub fn treasury_script(&self) -> ScriptBuf {
        verify::p2wpkh(&self.treasury_key)
    }

    /// Finalizes the chain's state as the next block through a finality update, moving time on
    /// when the update's signature slot is still ahead. The block's slot keeps up with the clock,
    /// so its timestamp is recent.
    pub fn finalize(&mut self) -> u64 {
        let by_clock = (self.env.now_secs() - light_fx::time_of(0)) / 12;
        let exec = light_fx::block(
            (self.chain.latest.slot + 1).max(by_clock.saturating_sub(2)),
            self.chain.latest.block_number + 1,
            self.chain.state.root(),
        );
        let attestation = Attestation::after(&exec);
        let signed_at = light_fx::time_of(attestation.signature_slot);
        if self.env.now_secs() < signed_at {
            self.env.set_time_secs(signed_at);
        }
        let update = light_fx::finality_update(&exec, attestation);
        let latest: Result<u64, Error> =
            self.call("submit_eth_updates", (Vec::<Vec<u8>>::new(), update));
        assert_eq!(latest, Ok(exec.block_number));
        self.chain.latest = exec;
        exec.block_number
    }

    /// Finalizes a block and proves the proxy's implementation slot at it.
    pub fn prove_implementation(&mut self) {
        self.finalize();
        let proofs = self.chain.proofs(&[eth::IMPLEMENTATION_SLOT]);
        self.call::<Result<EthState, Error>>("prove_implementation", (proofs,))
            .expect("the implementation proves");
    }
}
