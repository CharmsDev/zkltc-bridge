use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    future::Future,
    pin::{Pin, pin},
    rc::Rc,
    task::{Context, Poll, Waker},
};

use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, consensus::serialize};
use candid::Principal;
use ic_secp256k1::PrivateKey;

use crate::{
    audit::{self, AuditEntry, AuditEvent},
    calls::{CallError, CertifyProofs, FinalityCert, FinalityProof},
    config::{self, Config, InitArgs},
    ecdsa::DerivationPath,
    eth::{self, Eip1559, EthAddress, EthUtxoRef, Head, ZkltcToken},
    fees::{FeeBounds, FeeInputs, GasLimits},
    light::{
        EthProofs,
        fixtures::{self as light_fx, Account, Attestation, FULU_START_SLOT, State},
    },
    ltc::{self, fixtures as ltc_fx},
    model::{
        DepositAddress, DepositId, Destination, LtcOutPoint, Order, OrderId, PublicKey, RootKey,
        Route, RouteId,
    },
    orders::{self as engine, Credited, Error, Host},
    state,
};

pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
}

pub fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// Pending on its first poll, like a call waiting for its reply.
#[derive(Default)]
struct Pause(bool);

impl Future for Pause {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            Poll::Pending
        }
    }
}

pub fn controller() -> Principal {
    Principal::from_slice(&[0xc0])
}

pub fn relayer() -> Principal {
    Principal::from_slice(&[0x5e])
}

pub fn stranger() -> Principal {
    Principal::from_slice(&[0x99])
}

const ROOT_SECRET: [u8; 32] = [0x2b; 32];
const ROOT_CHAIN_CODE: [u8; 32] = [0xc4; 32];

/// The fake threshold key at `path` and its chain code, derived by `ic_secp256k1` as the
/// management canister derives them.
fn threshold_key(path: &DerivationPath) -> (PrivateKey, [u8; 32]) {
    PrivateKey::deserialize_sec1(&ROOT_SECRET)
        .expect("a secp256k1 secret key")
        .derive_subkey_with_chain_code(&path.to_ic_secp256k1(), &ROOT_CHAIN_CODE)
}

pub fn secret(path: &DerivationPath) -> [u8; 32] {
    threshold_key(path)
        .0
        .serialize_sec1()
        .try_into()
        .expect("a secret key has 32 bytes")
}

pub fn public_key(path: &DerivationPath) -> [u8; 33] {
    ltc_fx::public_key(&secret(path))
}

pub struct FakeHost {
    pub now: Rc<Cell<u64>>,
    pub caller: Cell<Principal>,
    pub ltc_final: Cell<bool>,
    pub beam_final: Cell<bool>,
    pub signer_up: Cell<bool>,
    pub pause_signer: Cell<bool>,
    /// When set, how many more signatures the signer returns before it fails every request.
    pub signatures_left: Cell<Option<usize>>,
    /// Every digest the signer was asked for, with its key.
    pub signed: RefCell<Vec<(DerivationPath, [u8; 32])>>,
    /// Digests the signer was asked for before `SignRequested` was the newest audit entry.
    pub unannounced: RefCell<Vec<[u8; 32]>>,
    /// The transactions `certify_litecoin` was asked about.
    pub certified: RefCell<Vec<Vec<u8>>>,
    pub beam_certified: RefCell<Vec<[u8; 32]>>,
    /// Every path the management canister was asked for a key at.
    pub key_requests: RefCell<Vec<DerivationPath>>,
    /// When set, the management canister answers for the gas wallet with the treasury key.
    pub wrong_gas_wallet_key: Cell<bool>,
}

impl Host for FakeHost {
    fn now(&self) -> u64 {
        self.now.get()
    }

    fn now_ns(&self) -> u64 {
        self.now.get() * 1_000_000_000
    }

    fn caller(&self) -> Principal {
        self.caller.get()
    }

    fn is_controller(&self, principal: &Principal) -> bool {
        *principal == controller()
    }

    async fn public_key(&self, path: &DerivationPath) -> Result<RootKey, CallError> {
        self.key_requests.borrow_mut().push(path.clone());
        let answered = if self.wrong_gas_wallet_key.get() && *path == DerivationPath::gas_wallet() {
            DerivationPath::treasury()
        } else {
            path.clone()
        };
        let chain_code = threshold_key(&answered).1;
        Ok(RootKey {
            public_key: PublicKey(public_key(&answered)),
            chain_code,
        })
    }

    async fn sign(&self, path: &DerivationPath, digest: &[u8; 32]) -> Result<[u8; 64], CallError> {
        let announced = matches!(
            audit_log().last(),
            Some(AuditEntry { event: AuditEvent::SignRequested { digest: requested, .. }, .. })
                if requested == digest
        );
        if !announced {
            self.unannounced.borrow_mut().push(*digest);
        }
        self.signed.borrow_mut().push((path.clone(), *digest));
        if self.pause_signer.get() {
            Pause::default().await;
        }
        if !self.signer_up.get() {
            return Err(CallError::Call("the signer is down".to_string()));
        }
        match self.signatures_left.get() {
            Some(0) => return Err(CallError::Call("the signing queue is full".to_string())),
            Some(left) => self.signatures_left.set(Some(left - 1)),
            None => {}
        }
        Ok(ltc_fx::sign(&secret(path), digest))
    }

    async fn certify_litecoin(&self, proof: &FinalityProof) -> Result<FinalityCert, CallError> {
        self.certified.borrow_mut().push(proof.tx.clone());
        if self.ltc_final.get() {
            Ok(FinalityCert {
                signature: vec![0xf1; 4],
                block_height: 2_000,
            })
        } else {
            Err(CallError::Callee("not final".to_string()))
        }
    }

    async fn certify_beam_out(
        &self,
        tx_id: &[u8; 32],
        _: Option<&CertifyProofs>,
    ) -> Result<Vec<u8>, CallError> {
        self.beam_certified.borrow_mut().push(*tx_id);
        if self.beam_final.get() {
            Ok(vec![0xbe; 4])
        } else {
            Err(CallError::Callee("not final".to_string()))
        }
    }
}

pub fn audit_log() -> Vec<AuditEntry> {
    let mut log = Vec::new();
    loop {
        let page = audit::page(log.len() as u64, audit::PAGE_LIMIT);
        if page.is_empty() {
            return log;
        }
        log.extend(page);
    }
}

pub fn user() -> EthAddress {
    EthAddress::new([0x5a; 20]).expect("nonzero")
}

pub fn implementation() -> EthAddress {
    EthAddress::new([0xc1; 20]).expect("nonzero")
}

pub fn verifier_pubkey() -> Vec<u8> {
    eth::fixtures::verifier_pubkey(&eth::fixtures::VERIFIER_SECRET).to_vec()
}

pub fn payout_script() -> ScriptBuf {
    ltc::p2wpkh_script(&ltc_fx::public_key(&[0x55; 32]))
}

pub fn token() -> ZkltcToken {
    ZkltcToken {
        identity: ltc_fx::ZKLTC_IDENTITY,
        vk: ltc_fx::ZKLTC_VK,
    }
}

pub fn proxy() -> EthAddress {
    config::read(|config| config.charms_proxy)
}

pub fn gas_wallet() -> EthAddress {
    eth::address_of(&public_key(&DerivationPath::gas_wallet())).expect("valid key")
}

pub fn treasury_key() -> PublicKey {
    PublicKey(public_key(&DerivationPath::treasury()))
}

pub fn treasury_script() -> ScriptBuf {
    ltc::p2wpkh_script(&treasury_key().0)
}

pub fn init_args() -> InitArgs {
    InitArgs {
        ecdsa_key_name: "key_1".to_string(),
        litecoin_network: ltc::Network::Mainnet,
        ethereum_chain_id: 1,
        charms_proxy: "0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0".to_string(),
        finality_litecoin: Principal::from_slice(&[0xf1]),
        scrolls_ethereum: Principal::from_slice(&[0xf2]),
        zkltc_vk: ltc_fx::ZKLTC_VK.to_vec(),
        zkltc_identity: Some(ltc_fx::ZKLTC_IDENTITY.to_vec()),
        spell_vk: Some(ltc_fx::SPELL_VK.to_vec()),
        v16_falcon_pubkey: Some(ltc_fx::falcon_keypair().1.clone()),
        implementation: Some(implementation().to_string()),
        eth_verifier_pubkey: Some(verifier_pubkey()),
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

const CHECKPOINT_SLOT: u64 = FULU_START_SLOT + 64;
const FIRST_BLOCK: u64 = 1_000;
pub const IMPLEMENTATION_SLOT: [u8; 32] = eth::IMPLEMENTATION_SLOT;

/// Ethereum state the light client finalizes one block at a time.
pub struct Chain {
    pub state: State,
    pub block: u64,
    now: Rc<Cell<u64>>,
}

impl Chain {
    fn new(now: Rc<Cell<u64>>) -> Self {
        let mut word = [0; 32];
        word[12..].copy_from_slice(&implementation().bytes());
        let mut state = State::default();
        state.accounts.insert(
            proxy().bytes(),
            Account {
                code_hash: [0xc0; 32],
                storage: [(IMPLEMENTATION_SLOT, word)].into(),
                ..Account::default()
            },
        );
        state
            .accounts
            .insert(gas_wallet().bytes(), Account::default());
        Self {
            state,
            block: FIRST_BLOCK,
            now,
        }
    }

    fn slot_by_clock(&self) -> u64 {
        CHECKPOINT_SLOT + (self.now.get() - light_fx::time_of(CHECKPOINT_SLOT)) / 12
    }

    /// Finalizes the current state as the next block from a new checkpoint, which drops every
    /// earlier header, and returns its number. The block's slot keeps up with the host's clock,
    /// one slot per block at the least.
    pub fn finalize(&mut self) -> u64 {
        self.block += 1;
        let exec = light_fx::block(
            (CHECKPOINT_SLOT + self.block - FIRST_BLOCK).max(self.slot_by_clock()),
            self.block,
            self.state.root(),
        );
        let (ssz, root) = light_fx::bootstrap(&exec);
        state::update_light(|client| {
            client.set_checkpoint(&ssz, root, light_fx::time_of(exec.slot))
        })
        .expect("fixture bootstraps verify");
        self.block
    }

    /// Finalizes the current state as the next block with a finality update, which keeps the
    /// earlier headers, and returns its number. The clock moves to the update's signature slot if
    /// it is behind.
    pub fn extend(&mut self) -> u64 {
        let latest = state::light(|client| *client.latest().expect("a finalized block"));
        self.block += 1;
        let slot = (latest.slot + 1).max(self.slot_by_clock().saturating_sub(2));
        let exec = light_fx::block(slot, self.block, self.state.root());
        let attestation = Attestation::after(&exec);
        self.now.set(
            self.now
                .get()
                .max(light_fx::time_of(attestation.signature_slot)),
        );
        let finality = light_fx::finality_update(&exec, attestation);
        state::update_light(|client| client.submit(&[], &finality, self.now.get()))
            .expect("fixture finality updates verify");
        self.block
    }

    fn proxy_storage(&mut self) -> &mut BTreeMap<[u8; 32], [u8; 32]> {
        &mut self
            .state
            .accounts
            .get_mut(&proxy().bytes())
            .expect("the proxy account exists")
            .storage
    }

    pub fn set_word(&mut self, slot: [u8; 32], word: [u8; 32]) {
        self.proxy_storage().insert(slot, word);
    }

    /// Points the proxy at `implementation`.
    pub fn set_implementation(&mut self, implementation: [u8; 20]) {
        let mut word = [0; 32];
        word[12..].copy_from_slice(&implementation);
        self.set_word(IMPLEMENTATION_SLOT, word);
    }

    /// The live head of `utxo` in the current state.
    pub fn head(&self, utxo: &EthUtxoRef) -> Option<Head> {
        let storage = &self.state.accounts[&proxy().bytes()].storage;
        let words = eth::head_slots(&eth::utxo_key(&utxo.tx_id, utxo.index))
            .map(|slot| storage.get(&slot).copied().unwrap_or_default());
        eth::decode_head(&words).expect("a fixture head decodes")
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
            .get_mut(&gas_wallet().bytes())
            .expect("the gas wallet account exists")
            .nonce = nonce;
    }

    /// Proofs at the newest block of the gas wallet account and the proxy's `slots` and
    /// implementation slot.
    pub fn proofs(&self, slots: &[[u8; 32]]) -> EthProofs {
        let mut slots = slots.to_vec();
        if !slots.contains(&IMPLEMENTATION_SLOT) {
            slots.push(IMPLEMENTATION_SLOT);
        }
        self.bare_proofs(&slots)
    }

    /// Proofs at the newest block of the gas wallet account and the proxy's `slots` alone.
    pub fn bare_proofs(&self, slots: &[[u8; 32]]) -> EthProofs {
        let storage: Vec<([u8; 20], [u8; 32])> =
            slots.iter().map(|slot| (proxy().bytes(), *slot)).collect();
        self.state.proofs(
            self.block,
            &[proxy().bytes(), gas_wallet().bytes()],
            &storage,
        )
    }
}

pub fn head_slots(utxo: &EthUtxoRef) -> Vec<[u8; 32]> {
    eth::head_slots(&eth::utxo_key(&utxo.tx_id, utxo.index)).to_vec()
}

pub fn finality_proof(tx: &Transaction) -> FinalityProof {
    FinalityProof {
        tx: serialize(tx),
        tx_index: 1,
        block_hash: [0x0b; 32],
        merkle_branch: vec![],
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

pub fn outpoint(tx: &Transaction, vout: u32) -> LtcOutPoint {
    LtcOutPoint::from(OutPoint::new(tx.compute_txid(), vout))
}

/// The gas wallet transaction with these fields, signed the way the canister must sign it.
pub fn gas_tx(
    nonce: u64,
    inputs: &FeeInputs,
    gas_limit: u64,
    to: EthAddress,
    data: Vec<u8>,
) -> Vec<u8> {
    let tx = Eip1559 {
        chain_id: 1,
        nonce,
        max_priority_fee_per_gas: inputs.eth_priority_fee_per_gas,
        max_fee_per_gas: inputs.eth_max_fee_per_gas,
        gas_limit,
        to,
        data,
    };
    let path = DerivationPath::gas_wallet();
    let digest = tx.signing_hash();
    let signature = ltc_fx::sign(&secret(&path), &digest);
    tx.encode_signed(&eth::recoverable(&digest, &signature, &public_key(&path)).expect("signed"))
}

pub struct Bridge {
    pub host: FakeHost,
    pub chain: Chain,
    /// The relayer's hints: each deposit address `open_route` showed, with its destination.
    pub hints: RefCell<BTreeMap<DepositAddress, Destination>>,
}

impl Bridge {
    /// A canister installed with every pin, a relayer, fee bounds, fresh fee inputs, and a
    /// finalized Ethereum block.
    pub fn new() -> Self {
        Self::with_args(init_args())
    }

    pub fn with_args(args: InitArgs) -> Self {
        config::install(Config::try_from(args).expect("test init args are valid"));
        let host = FakeHost {
            now: Rc::new(Cell::new(light_fx::time_of(CHECKPOINT_SLOT))),
            caller: Cell::new(controller()),
            ltc_final: Cell::new(true),
            beam_final: Cell::new(true),
            signer_up: Cell::new(true),
            pause_signer: Cell::new(false),
            signatures_left: Cell::new(None),
            signed: RefCell::default(),
            unannounced: RefCell::default(),
            certified: RefCell::default(),
            beam_certified: RefCell::default(),
            key_requests: RefCell::default(),
            wrong_gas_wallet_key: Cell::new(false),
        };
        engine::set_relayers(&host, vec![relayer()]).expect("controller");
        engine::set_fee_bounds(&host, bounds()).expect("valid bounds");
        host.caller.set(relayer());
        engine::post_fee_inputs(&host, fee_inputs()).expect("relayer");
        block_on(engine::root_key(&host)).expect("the root key derives the gas wallet key");
        let mut chain = Chain::new(Rc::clone(&host.now));
        chain.finalize();
        Self {
            host,
            chain,
            hints: RefCell::default(),
        }
    }

    pub fn as_controller<R>(&self, f: impl FnOnce(&FakeHost) -> R) -> R {
        self.host.caller.set(controller());
        let result = f(&self.host);
        self.host.caller.set(relayer());
        result
    }

    pub fn advance(&self, secs: u64) {
        self.host.now.set(self.host.now.get() + secs);
    }

    /// Advances time and posts `inputs`.
    pub fn post(&self, secs: u64, inputs: FeeInputs) {
        self.advance(secs);
        engine::post_fee_inputs(&self.host, inputs).expect("relayer");
    }

    /// Opens the route to `dest` as the UI does, and keeps the relayer's hint for it.
    pub fn route_to(&self, dest: Destination) -> (RouteId, Route) {
        let (id, route) = engine::open_route(dest.clone()).expect("route opens");
        self.hints.borrow_mut().insert(route.deposit.clone(), dest);
        (id, route)
    }

    /// The hinted Ethereum destinations of `tx`'s outputs, as the relayer passes them.
    pub fn destinations(&self, tx: &Transaction) -> Vec<EthAddress> {
        let hints = self.hints.borrow();
        tx.output
            .iter()
            .filter_map(|output| {
                match hints.get(&DepositAddress::Litecoin(output.script_pubkey.to_bytes())) {
                    Some(Destination::Ethereum(address)) => Some(*address),
                    Some(Destination::Litecoin(_)) | None => None,
                }
            })
            .collect()
    }

    pub fn credit_ltc(&self, tx: &Transaction) -> Result<Credited, Error> {
        block_on(engine::credit_ltc(
            &self.host,
            finality_proof(tx),
            None,
            self.destinations(tx),
        ))
    }

    /// `credit_eth` with the hinted destination of the UTXO's owner, as the relayer calls it.
    pub fn credit_eth(&self, utxo: &EthUtxoRef, proofs: EthProofs) -> Result<Credited, Error> {
        let destination = self.chain.head(utxo).and_then(|head| {
            match self
                .hints
                .borrow()
                .get(&DepositAddress::Ethereum(head.owner))
            {
                Some(Destination::Litecoin(script)) => Some(ScriptBuf::from_bytes(script.clone())),
                Some(Destination::Ethereum(_)) | None => None,
            }
        });
        block_on(engine::credit_eth(&self.host, *utxo, proofs, destination))
    }

    pub fn order(&self, id: OrderId) -> Order {
        state::order(id).expect("order exists")
    }

    pub fn prove_implementation(&mut self) {
        self.chain.finalize();
        block_on(engine::prove_implementation(
            &self.host,
            self.chain.proofs(&[IMPLEMENTATION_SLOT]),
        ))
        .expect("implementation proves");
    }

    pub fn signed_digests(&self) -> Vec<[u8; 32]> {
        self.host
            .signed
            .borrow()
            .iter()
            .map(|(_, digest)| *digest)
            .collect()
    }
}

pub fn deposit_script(route: &Route) -> ScriptBuf {
    match &route.deposit {
        DepositAddress::Litecoin(script) => ScriptBuf::from_bytes(script.clone()),
        DepositAddress::Ethereum(_) => panic!("the route takes Ethereum deposits"),
    }
}

/// The first page of the route's held deposits.
pub fn held(route: &RouteId) -> Vec<(DepositId, u64)> {
    state::held(route, None, state::PAGE_LIMIT)
}

pub fn deposit_owner(route: &Route) -> EthAddress {
    match &route.deposit {
        DepositAddress::Ethereum(address) => *address,
        DepositAddress::Litecoin(_) => panic!("the route takes Litecoin deposits"),
    }
}
