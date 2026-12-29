//! Candid mirrors of the `zkltc_bridge` interface types the relayer sends or reads, field for
//! field with `canister/zkltc_bridge.did`.

use candid::{CandidType, Principal};
use serde::Deserialize;

pub type OrderId = u64;

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteId(pub [u8; 32]);

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey(#[serde(with = "serde_bytes")] pub [u8; 33]);

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendSignature(#[serde(with = "serde_bytes")] pub [u8; 65]);

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct LtcSignature(#[serde(with = "serde_bytes")] pub [u8; 64]);

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EthAddress(pub [u8; 20]);

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    Ethereum(EthAddress),
    Litecoin(Vec<u8>),
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DepositAddress {
    Litecoin(Vec<u8>),
    Ethereum(EthAddress),
}

/// A destination as text, which `open_route` parses. Its JSON form, `{"Ethereum": "0x…"}` or
/// `{"Litecoin": "ltc1…"}`, is the body of `POST /destinations`.
#[derive(CandidType, Deserialize, serde::Serialize, Clone, Debug, PartialEq, Eq)]
pub enum DestinationArg {
    Ethereum(String),
    Litecoin(String),
}

/// A Litecoin outpoint with its txid in internal byte order.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LtcOutPoint {
    pub txid: [u8; 32],
    pub vout: u32,
}

/// `ICharms.UtxoRef`: `tx_id` is the `ethTxId` in keccak byte order.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EthUtxoRef {
    pub tx_id: [u8; 32],
    pub index: u32,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DepositId {
    Ltc(LtcOutPoint),
    Eth(EthUtxoRef),
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepositState {
    Held,
    Committed(OrderId),
    Settled(OrderId),
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Deposit {
    pub route: RouteId,
    pub amount: u64,
    pub state: DepositState,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Authorized {
    pub ltc_miner: u64,
    pub dust: u64,
    pub eth_litoshis: u64,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignBudget {
    pub variants: u8,
    pub last_signed_at: u64,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeInputs {
    pub ltc_feerate_kvb: u64,
    pub eth_max_fee_per_gas: u128,
    pub eth_priority_fee_per_gas: u128,
    pub litoshis_per_eth: u64,
    pub proving: u64,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasLimits {
    pub placeholder: u64,
    pub claim: u64,
    pub beam_out_base: u64,
    pub beam_out_per_input: u64,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeBounds {
    pub min: FeeInputs,
    pub max: FeeInputs,
    pub gas: GasLimits,
    pub max_age_secs: u64,
    pub quote_ttl_secs: u64,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Posted {
    pub inputs: FeeInputs,
    pub at: u64,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeeTotals {
    pub fees: u64,
    pub ltc_miner: u64,
    pub dust: u64,
    pub eth_gas: u64,
    pub cancel_gas: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct FeeState {
    pub bounds: Option<FeeBounds>,
    pub posted: Option<Posted>,
    pub totals: FeeTotals,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pricing {
    pub total_cost: u64,
    pub fee_floor: u64,
    pub tier1_threshold: u64,
    pub tier2_threshold: u64,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quote {
    pub inputs: FeeInputs,
    pub pricing: Pricing,
    pub expires_at: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub dest: Destination,
    pub deposit: DepositAddress,
    pub deposit_key: PublicKey,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RouteView {
    pub id: RouteId,
    pub destination: String,
    pub deposit_address: String,
    pub route: Route,
    pub quote: Option<Quote>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub route: RouteId,
    pub deposits: Vec<DepositId>,
    pub gross: u64,
    pub fee: u64,
    pub net: u64,
    pub step: Step,
    pub signs: SignBudget,
    pub authorized: Authorized,
    pub inputs: FeeInputs,
    pub opened_at: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Step {
    ToEth(ToEthStep),
    ToLtc(ToLtcStep),
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ToEthStep {
    Lock {
        placeholder: EthUtxoRef,
        salt: [u8; 32],
        nonce: Option<u64>,
        proven_at: Option<u64>,
        variants: Vec<LtcSigned>,
        lock: Option<LtcFinal>,
        placeholder_signs: SignBudget,
    },
    Recover {
        placeholder: EthUtxoRef,
        salt: [u8; 32],
        nonce: Option<u64>,
        proven_at: Option<u64>,
        variants: Vec<LtcSigned>,
        placeholder_signs: SignBudget,
        survivors: Vec<LtcOutPoint>,
        sweeps: Vec<LtcSigned>,
        sweep_inputs: Vec<Vec<LtcOutPoint>>,
    },
    Claim {
        placeholder: EthUtxoRef,
        proven_at: u64,
        lock: LtcFinal,
        proof: Option<Vec<u8>>,
        nonce: Option<u64>,
    },
    Delivered {
        claim: EthUtxoRef,
        placeholder: EthUtxoRef,
        lock: LtcFinal,
        nonce: Option<u64>,
        proof: Option<Vec<u8>>,
        proven_at: u64,
        tx_hash: [u8; 32],
        settled_at: Option<u64>,
    },
    Abandoned {
        nonce: Option<u64>,
    },
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ToLtcStep {
    BeamOut {
        anchor: LtcOutPoint,
        tx_id: [u8; 32],
        spend_sig: Option<SpendSignature>,
        nonce: Option<u64>,
    },
    Unlock {
        anchor: LtcOutPoint,
        beam: EthFinal,
        variants: Vec<LtcSigned>,
    },
    Delivered {
        unlock: [u8; 32],
        anchor: LtcOutPoint,
        variants: Vec<LtcSigned>,
        beam: EthFinal,
        settled: Option<LtcFinal>,
    },
}

/// One signed variant of a Litecoin transaction. `raw` is `None` until every input in `inputs`
/// has its threshold signature.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LtcSigned {
    pub txid: [u8; 32],
    pub raw: Option<Vec<u8>>,
    pub inputs: Vec<LtcInputSig>,
    pub miner_fee: u64,
    pub vsize_bound: u64,
    pub scroll_inputs: Vec<LtcOutPoint>,
    pub signed_at: u64,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct LtcInputSig {
    pub index: u32,
    pub digest: [u8; 32],
    pub signature: Option<LtcSignature>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LtcFinal {
    pub txid: [u8; 32],
    pub block_height: u64,
    pub signature: Vec<u8>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EthFinal {
    pub signature: Vec<u8>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DepositEntry {
    pub id: DepositId,
    pub deposit: Deposit,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HeldDeposit {
    pub id: DepositId,
    pub amount: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OrderView {
    pub id: OrderId,
    pub order: Order,
    pub deposits: Vec<DepositEntry>,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthFees {
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
}

/// One signed variant at a nonce. `raw` is `None` while its threshold signature is outstanding.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EthVariant {
    pub fees: EthFees,
    pub digest: [u8; 32],
    pub raw: Option<Vec<u8>>,
    pub signed_at: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EthTxRef {
    pub order: OrderId,
    pub call: Vec<u8>,
    pub gas_limit: u64,
    pub variants: Vec<EthVariant>,
    pub cancels: Vec<EthVariant>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GasEntry {
    pub nonce: u64,
    pub tx: EthTxRef,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum UtxoState {
    Available,
    Reserved(OrderId),
    Spent([u8; 32]),
    Withdrawn([u8; 32]),
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LtcUtxo {
    pub value: u64,
    pub state: UtxoState,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TreasuryEntry {
    pub outpoint: LtcOutPoint,
    pub utxo: LtcUtxo,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TreasuryView {
    pub balance: u64,
    pub utxos: Vec<TreasuryEntry>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ImplementationProof {
    pub slot: [u8; 32],
    pub block: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EthState {
    pub implementation: Option<ImplementationProof>,
    pub confirmed_nonce: u64,
    pub confirmed_block: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EthStateView {
    pub state: EthState,
    /// The light client's newest finalized execution block.
    pub latest_block: Option<u64>,
    /// The `start_period` of the next light client update request.
    pub update_period: Option<u64>,
}

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ControlsView {
    pub relayers: Vec<Principal>,
    pub cold: Option<Vec<u8>>,
    pub root_key: Option<RootKey>,
    pub gas_wallet_key: Option<PublicKey>,
    pub treasury_key: Option<PublicKey>,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootKey {
    pub public_key: PublicKey,
    pub chain_code: [u8; 32],
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
    Regtest,
}

/// The bridge configuration: the install argument and the `config` reply.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InitArgs {
    pub ecdsa_key_name: String,
    pub litecoin_network: Network,
    pub ethereum_chain_id: u64,
    pub charms_proxy: String,
    pub implementation: Option<String>,
    pub eth_verifier_pubkey: Option<Vec<u8>>,
    pub finality_litecoin: Principal,
    pub scrolls_ethereum: Principal,
    pub zkltc_identity: Option<Vec<u8>>,
    pub zkltc_vk: Vec<u8>,
    pub spell_vk: Option<Vec<u8>>,
    pub v16_falcon_pubkey: Option<Vec<u8>>,
}

/// `finality_litecoin.certify_final` input.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FinalityProof {
    /// Consensus-encoded raw transaction.
    pub tx: Vec<u8>,
    pub tx_index: u32,
    /// Internal byte order.
    pub block_hash: [u8; 32],
    /// Sibling hashes from leaf to root, internal byte order.
    pub merkle_branch: Vec<[u8; 32]>,
}

/// EIP-1186 `accountProof`: RLP trie nodes from the state root along `keccak256(address)`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AccountProof {
    pub address: [u8; 20],
    pub proof: Vec<Vec<u8>>,
}

/// EIP-1186 `storageProof` entry. `slot` is the logical key, before the trie hashes it.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StorageProof {
    pub address: [u8; 20],
    pub slot: [u8; 32],
    pub proof: Vec<Vec<u8>>,
}

/// `eth_getProof` results for one finalized block.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EthProofs {
    pub block_number: u64,
    pub accounts: Vec<AccountProof>,
    pub storage: Vec<StorageProof>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StorageProofArg {
    pub key: Vec<u8>,
    pub proof: Vec<Vec<u8>>,
}

/// Proofs a caller supplies so `scrolls_ethereum` need not fetch them.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CertifyProofs {
    pub updates: Vec<Vec<u8>>,
    pub finality: Vec<u8>,
    pub account_proof: Vec<Vec<u8>>,
    pub storage_proofs: Vec<StorageProofArg>,
}

/// What a credit call recorded: new deposits, new treasury UTXOs, and the orders it opened.
#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Credited {
    pub orders: Vec<OrderId>,
    pub deposits: Vec<DepositId>,
    pub treasury: Vec<LtcOutPoint>,
}

/// What dropping a reorged Litecoin credit removed.
#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Dropped {
    pub deposits: Vec<DepositId>,
    pub treasury: Vec<LtcOutPoint>,
    pub orders: Vec<OrderId>,
}

/// A signed gas wallet transaction, ready for `eth_sendRawTransaction`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SignedEth {
    pub raw: Vec<u8>,
    pub nonce: u64,
}

/// The bridge's `Error` variant.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum BridgeError {
    /// Locks and beam-outs wait for a fresh implementation proof that matches the pin.
    Paused(String),
    /// Another call for the same order, or a treasury withdrawal, is in flight.
    Busy,
    /// A call to another canister or the threshold signer failed.
    Call(String),
    NotFound(String),
    /// The evidence or the transaction breaks a rule.
    Rejected(String),
    Unauthorized,
    /// A precondition that time or the relayer may satisfy.
    Waiting(String),
    /// The order is not in a step this method serves.
    WrongStep(String),
}
