//! The records the bridge keeps in stable memory.
//!
//! Each value is stored as a versioned Candid enum, so a later canister version reads what an
//! earlier one wrote: a released variant never changes, and a new layout adds a variant. Keys are
//! fixed byte layouts.

use std::{borrow::Cow, fmt};

use bitcoin::{OutPoint, Txid, hashes::Hash};
use candid::{CandidType, Decode, Deserialize, Encode, Principal};
use ic_stable_structures::{Storable, storable::Bound};
use sha2::{Digest, Sha256};

use crate::{
    budget::SignBudget,
    eth::{EthAddress, EthUtxoRef},
    fees::{FeeBounds, FeeInputs, Posted, Quote},
    gas::EthFees,
};

pub type OrderId = u64;

const ETHEREUM_TAG: u8 = 0x01;
const LITECOIN_TAG: u8 = 0x02;

/// SHA-256 of the destination's chain tag and canonical bytes.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteId(pub [u8; 32]);

/// Where a route delivers: an Ethereum address, or a Litecoin `scriptPubKey`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    Ethereum(EthAddress),
    Litecoin(Vec<u8>),
}

impl Destination {
    pub fn route_id(&self) -> RouteId {
        let (tag, bytes): (u8, &[u8]) = match self {
            Self::Ethereum(address) => (ETHEREUM_TAG, &address.bytes()),
            Self::Litecoin(script) => (LITECOIN_TAG, script),
        };
        RouteId(
            Sha256::new()
                .chain_update([tag])
                .chain_update(bytes)
                .finalize()
                .into(),
        )
    }
}

/// A compressed SEC1 secp256k1 public key.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey(#[serde(with = "serde_bytes")] pub [u8; 33]);

/// An `r ‖ s ‖ v` Ethereum signature.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendSignature(#[serde(with = "serde_bytes")] pub [u8; 65]);

/// The address a route's deposits pay: a P2WPKH `scriptPubKey` for an Ethereum destination, an
/// Ethereum address for a Litecoin destination.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DepositAddress {
    Litecoin(Vec<u8>),
    Ethereum(EthAddress),
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub dest: Destination,
    pub deposit: DepositAddress,
    /// The key behind `deposit`.
    pub deposit_key: PublicKey,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct RouteV1 {
    dest: Destination,
    deposit: DepositAddress,
    deposit_key: PublicKey,
    quote: Option<Quote>,
}

/// Drops the quote, since an order uses the fee inputs current when it opens.
impl From<RouteV1> for Route {
    fn from(route: RouteV1) -> Self {
        Self {
            dest: route.dest,
            deposit: route.deposit,
            deposit_key: route.deposit_key,
        }
    }
}

/// A Litecoin outpoint with its txid in internal byte order.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LtcOutPoint {
    pub txid: [u8; 32],
    pub vout: u32,
}

impl From<OutPoint> for LtcOutPoint {
    fn from(outpoint: OutPoint) -> Self {
        Self {
            txid: outpoint.txid.to_byte_array(),
            vout: outpoint.vout,
        }
    }
}

impl From<LtcOutPoint> for OutPoint {
    fn from(outpoint: LtcOutPoint) -> Self {
        Self {
            txid: Txid::from_byte_array(outpoint.txid),
            vout: outpoint.vout,
        }
    }
}

/// `txid:vout` with the txid in the RPC byte order.
impl fmt::Display for LtcOutPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        OutPoint::from(*self).fmt(f)
    }
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DepositId {
    Ltc(LtcOutPoint),
    Eth(EthUtxoRef),
}

impl DepositId {
    /// The creating transaction and output index, in the deposit chain's byte order.
    pub fn tx_and_index(&self) -> ([u8; 32], u32) {
        match self {
            Self::Ltc(outpoint) => (outpoint.txid, outpoint.vout),
            Self::Eth(utxo) => (utxo.tx_id, utxo.index),
        }
    }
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

/// Every network fee the canister authorized for one order, in litoshis.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Authorized {
    pub ltc_miner: u64,
    pub dust: u64,
    pub eth_litoshis: u64,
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
    /// The fee inputs the order opened with.
    pub inputs: FeeInputs,
    pub opened_at: u64,
}

impl Order {
    /// The part of the fee no network fee is authorized against yet.
    pub fn fee_remaining(&self) -> u64 {
        let Authorized {
            ltc_miner,
            dust,
            eth_litoshis,
        } = self.authorized;
        self.fee
            .saturating_sub(ltc_miner)
            .saturating_sub(dust)
            .saturating_sub(eth_litoshis)
    }
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Step {
    ToEth(ToEthStep),
    ToLtc(ToLtcStep),
}

impl Step {
    pub fn name(&self) -> &'static str {
        match self {
            Self::ToEth(ToEthStep::Lock { .. }) => "Lock",
            Self::ToEth(ToEthStep::Recover { .. }) => "Recover",
            Self::ToEth(ToEthStep::Claim { .. }) => "Claim",
            Self::ToEth(ToEthStep::Delivered { .. }) => "Delivered",
            Self::ToEth(ToEthStep::Abandoned { .. }) => "Abandoned",
            Self::ToLtc(ToLtcStep::BeamOut { .. }) => "BeamOut",
            Self::ToLtc(ToLtcStep::Unlock { .. }) => "Unlock",
            Self::ToLtc(ToLtcStep::Delivered { .. }) => "Delivered",
        }
    }
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ToEthStep {
    /// Placeholder signing and Litecoin lock run together. `proven_at` is set once a finalized
    /// block shows the placeholder. `lock` is set if that lock certifies first.
    Lock {
        placeholder: EthUtxoRef,
        salt: [u8; 32],
        nonce: Option<u64>,
        /// The finalized block that proved the placeholder, once it exists.
        proven_at: Option<u64>,
        variants: Vec<LtcSigned>,
        /// The certified lock, held until the placeholder is proved.
        lock: Option<LtcFinal>,
        /// Placeholder replacements use this budget. Lock variants use `Order::signs`.
        placeholder_signs: SignBudget,
    },
    /// A signed lock cannot confirm because at least one of its deposits left the chain.
    /// `sweeps` spend `survivors` back to the deposit address. The order stays here until a
    /// lock variant or a sweep is certified final.
    Recover {
        placeholder: EthUtxoRef,
        salt: [u8; 32],
        nonce: Option<u64>,
        /// The finalized block that proved the placeholder, once it exists.
        proven_at: Option<u64>,
        variants: Vec<LtcSigned>,
        /// Placeholder replacements use this budget while the placeholder is unproven.
        placeholder_signs: SignBudget,
        survivors: Vec<LtcOutPoint>,
        sweeps: Vec<LtcSigned>,
        /// The surviving deposits each sweep spends, in the same order as `sweeps`.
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
        placeholder: EthUtxoRef,
        claim: EthUtxoRef,
        /// The certified lock, kept so a reorg that leaves the placeholder live can return to Claim.
        lock: LtcFinal,
        /// The claim nonce, kept so a finalized proof can see that a cancel took it.
        nonce: Option<u64>,
        /// The claim proof, kept so a controller reset can sign a replacement at the same nonce.
        proof: Option<Vec<u8>>,
        /// The finalized block that proved the placeholder, kept so settlement can require a
        /// later block.
        proven_at: u64,
        /// Hash of the signed claim transaction the relayer reported included.
        tx_hash: [u8; 32],
        /// The finalized block where the placeholder's head is deleted. `None` until settlement.
        settled_at: Option<u64>,
    },
    /// A 1-confirmation deposit of this order left the canonical chain. The order holds its
    /// placeholder nonce until that nonce confirms, so the gas wallet can still cancel it.
    Abandoned { nonce: Option<u64> },
}

impl ToEthStep {
    /// The placeholder this order beams to, once the order has opened.
    pub fn placeholder(&self) -> Option<EthUtxoRef> {
        match self {
            Self::Lock { placeholder, .. }
            | Self::Recover { placeholder, .. }
            | Self::Claim { placeholder, .. } => Some(*placeholder),
            Self::Delivered { .. } | Self::Abandoned { .. } => None,
        }
    }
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
        /// The unlock variant the relayer reported included.
        unlock: [u8; 32],
        anchor: LtcOutPoint,
        /// Signed unlock variants, kept so settlement can certify whichever one is final.
        variants: Vec<LtcSigned>,
        /// The certified beam-out, kept so a controller reset can return the order to Unlock.
        beam: EthFinal,
        /// `Some` once `finality_litecoin` has certified a signed unlock variant.
        settled: Option<LtcFinal>,
    },
}

/// V1 stored a sequential Placeholder step. Decode converts it to Lock so in-flight orders keep
/// their salt, tx id, and nonce.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct OrderV1 {
    route: RouteId,
    deposits: Vec<DepositId>,
    gross: u64,
    fee: u64,
    net: u64,
    step: StepV1,
    signs: SignBudget,
    authorized: Authorized,
    inputs: FeeInputs,
    opened_at: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
enum StepV1 {
    ToEth(ToEthStepV1),
    ToLtc(ToLtcStepV1),
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
enum ToEthStepV1 {
    Placeholder {
        salt: [u8; 32],
        tx_id: [u8; 32],
        nonce: Option<u64>,
    },
    Lock {
        placeholder: EthUtxoRef,
        proven_at: u64,
        variants: Vec<LtcSigned>,
    },
    Recover {
        placeholder: EthUtxoRef,
        proven_at: u64,
        variants: Vec<LtcSigned>,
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
        spent_at: u64,
    },
    Abandoned {
        nonce: Option<u64>,
    },
}

impl From<OrderV1> for Order {
    fn from(order: OrderV1) -> Self {
        let (step, signs) = match order.step {
            StepV1::ToEth(ToEthStepV1::Placeholder { salt, tx_id, nonce }) => (
                Step::ToEth(ToEthStep::Lock {
                    placeholder: EthUtxoRef { tx_id, index: 0 },
                    salt,
                    nonce,
                    proven_at: None,
                    variants: vec![],
                    lock: None,
                    placeholder_signs: order.signs,
                }),
                SignBudget::default(),
            ),
            StepV1::ToEth(ToEthStepV1::Lock {
                placeholder,
                proven_at,
                variants,
            }) => (
                Step::ToEth(ToEthStep::Lock {
                    placeholder,
                    salt: [0; 32],
                    nonce: None,
                    proven_at: Some(proven_at),
                    variants,
                    lock: None,
                    placeholder_signs: SignBudget::default(),
                }),
                order.signs,
            ),
            StepV1::ToEth(ToEthStepV1::Recover {
                placeholder,
                proven_at,
                variants,
                survivors,
                sweeps,
                sweep_inputs,
            }) => (
                Step::ToEth(ToEthStep::Recover {
                    placeholder,
                    salt: [0; 32],
                    nonce: None,
                    proven_at: Some(proven_at),
                    variants,
                    placeholder_signs: SignBudget::default(),
                    survivors,
                    sweeps,
                    sweep_inputs,
                }),
                order.signs,
            ),
            StepV1::ToEth(ToEthStepV1::Claim {
                placeholder,
                proven_at,
                lock,
                proof,
                nonce,
            }) => (
                Step::ToEth(ToEthStep::Claim {
                    placeholder,
                    proven_at,
                    lock,
                    proof,
                    nonce,
                }),
                order.signs,
            ),
            StepV1::ToEth(ToEthStepV1::Delivered { claim, spent_at }) => (
                Step::ToEth(ToEthStep::Delivered {
                    placeholder: claim,
                    claim,
                    lock: settled_lock(),
                    nonce: None,
                    proof: None,
                    proven_at: 0,
                    tx_hash: [0; 32],
                    settled_at: Some(spent_at),
                }),
                order.signs,
            ),
            StepV1::ToEth(ToEthStepV1::Abandoned { nonce }) => {
                (Step::ToEth(ToEthStep::Abandoned { nonce }), order.signs)
            }
            StepV1::ToLtc(step) => (Step::ToLtc(step.into()), order.signs),
        };
        Self {
            route: order.route,
            deposits: order.deposits,
            gross: order.gross,
            fee: order.fee,
            net: order.net,
            step,
            signs,
            authorized: order.authorized,
            inputs: order.inputs,
            opened_at: order.opened_at,
        }
    }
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

/// An input the canister signs: its index, its BIP-143 digest, and the threshold signature over
/// that digest once the signer returns it.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct LtcInputSig {
    pub index: u32,
    pub digest: [u8; 32],
    pub signature: Option<LtcSignature>,
}

/// A compact `r ‖ s` secp256k1 signature.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct LtcSignature(#[serde(with = "serde_bytes")] pub [u8; 64]);

/// Placeholder lock stored on a Delivered record that was already settled before this layout.
/// Those orders never return to Claim, so the lock is unused.
fn settled_lock() -> LtcFinal {
    LtcFinal {
        txid: [0; 32],
        block_height: 0,
        signature: vec![],
    }
}

/// A Litecoin transaction `finality_litecoin` certified final.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LtcFinal {
    pub txid: [u8; 32],
    pub block_height: u64,
    pub signature: Vec<u8>,
}

/// The `scrolls_ethereum` certificate that a beam-out is final.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EthFinal {
    pub signature: Vec<u8>,
}

/// A treasury UTXO.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LtcUtxo {
    pub value: u64,
    pub state: UtxoState,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum UtxoState {
    Available,
    Reserved(OrderId),
    /// Spent by the transaction with this txid, in internal byte order.
    Spent([u8; 32]),
    /// Signed into the treasury withdrawal with this txid, in internal byte order. Only a later
    /// withdrawal to the cold address can sign it again, which replaces that one.
    Withdrawn([u8; 32]),
}

/// A signed treasury withdrawal, keyed by its txid in internal byte order.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    /// The cold address `scriptPubKey` it pays.
    pub to: Vec<u8>,
}

/// A gas wallet nonce ledger entry: the order transaction at one nonce and the cancels for it.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EthTxRef {
    pub order: OrderId,
    /// The `transact` calldata to the Charms proxy.
    pub call: Vec<u8>,
    pub gas_limit: u64,
    pub variants: Vec<EthVariant>,
    pub cancels: Vec<EthVariant>,
}

/// One signed variant at a nonce. `raw` is `None` while its threshold signature is outstanding.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EthVariant {
    pub fees: EthFees,
    pub digest: [u8; 32],
    pub raw: Option<Vec<u8>>,
    pub signed_at: u64,
}

/// Running totals of what orders charged and what the canister authorized, in litoshis.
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

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Controls {
    pub relayers: Vec<Principal>,
    /// The treasury withdrawal `scriptPubKey`.
    pub cold: Option<Vec<u8>>,
    /// The canister's threshold key, cached once a key derived from it matched the management
    /// canister's key at the same path.
    pub root_key: Option<RootKey>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct ControlsV1 {
    relayers: Vec<Principal>,
    cold: Option<Vec<u8>>,
    gas_wallet_key: Option<PublicKey>,
    treasury_key: Option<PublicKey>,
}

/// Drops the cached gas wallet and treasury keys. Both derive from the root key, which the next
/// call that needs a key fetches.
impl From<ControlsV1> for Controls {
    fn from(controls: ControlsV1) -> Self {
        Self {
            relayers: controls.relayers,
            cold: controls.cold,
            root_key: None,
        }
    }
}

/// The canister's threshold key at the empty derivation path and its chain code, as
/// `ecdsa_public_key` returns them. Every key the canister uses derives from it.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootKey {
    pub public_key: PublicKey,
    pub chain_code: [u8; 32],
}

/// The proxy's ERC-1967 implementation slot at a finalized block.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImplementationProof {
    pub block: u64,
    pub slot: [u8; 32],
}

impl ImplementationProof {
    /// The address in the slot, when its upper 12 bytes are zero.
    pub fn address(&self) -> Option<EthAddress> {
        let (upper, low) = self.slot.split_at(12);
        if upper.iter().any(|&byte| byte != 0) {
            return None;
        }
        EthAddress::new(low.try_into().ok()?).ok()
    }
}

/// Litecoin steps stored before 1-confirmation delivery. Delivered kept only the certified unlock.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
enum ToLtcStepV1 {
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
        unlock: LtcFinal,
    },
}

impl From<ToLtcStepV1> for ToLtcStep {
    fn from(step: ToLtcStepV1) -> Self {
        match step {
            ToLtcStepV1::BeamOut {
                anchor,
                tx_id,
                spend_sig,
                nonce,
            } => Self::BeamOut {
                anchor,
                tx_id,
                spend_sig,
                nonce,
            },
            ToLtcStepV1::Unlock {
                anchor,
                beam,
                variants,
            } => Self::Unlock {
                anchor,
                beam,
                variants,
            },
            ToLtcStepV1::Delivered { unlock } => Self::Delivered {
                unlock: unlock.txid,
                anchor: LtcOutPoint {
                    txid: [0; 32],
                    vout: 0,
                },
                variants: vec![],
                beam: EthFinal { signature: vec![] },
                settled: Some(unlock),
            },
        }
    }
}

/// Order layout stored after parallel placeholder/lock and before 1-confirmation delivery.
/// Delivered records convert on read: a ToEth order is already settled at `spent_at`, and a
/// ToLtc order is already settled with its `LtcFinal`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct OrderV2 {
    route: RouteId,
    deposits: Vec<DepositId>,
    gross: u64,
    fee: u64,
    net: u64,
    step: StepV2,
    signs: SignBudget,
    authorized: Authorized,
    inputs: FeeInputs,
    opened_at: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
enum StepV2 {
    ToEth(ToEthStepV2),
    ToLtc(ToLtcStepV1),
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
enum ToEthStepV2 {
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
        spent_at: u64,
    },
    Abandoned {
        nonce: Option<u64>,
    },
}

impl From<OrderV2> for Order {
    fn from(order: OrderV2) -> Self {
        Self {
            route: order.route,
            deposits: order.deposits,
            gross: order.gross,
            fee: order.fee,
            net: order.net,
            step: order.step.into(),
            signs: order.signs,
            authorized: order.authorized,
            inputs: order.inputs,
            opened_at: order.opened_at,
        }
    }
}

impl From<StepV2> for Step {
    fn from(step: StepV2) -> Self {
        match step {
            StepV2::ToEth(step) => Self::ToEth(step.into()),
            StepV2::ToLtc(step) => Self::ToLtc(step.into()),
        }
    }
}

impl From<ToEthStepV2> for ToEthStep {
    fn from(step: ToEthStepV2) -> Self {
        match step {
            ToEthStepV2::Lock {
                placeholder,
                salt,
                nonce,
                proven_at,
                variants,
                lock,
                placeholder_signs,
            } => Self::Lock {
                placeholder,
                salt,
                nonce,
                proven_at,
                variants,
                lock,
                placeholder_signs,
            },
            ToEthStepV2::Recover {
                placeholder,
                salt,
                nonce,
                proven_at,
                variants,
                placeholder_signs,
                survivors,
                sweeps,
                sweep_inputs,
            } => Self::Recover {
                placeholder,
                salt,
                nonce,
                proven_at,
                variants,
                placeholder_signs,
                survivors,
                sweeps,
                sweep_inputs,
            },
            ToEthStepV2::Claim {
                placeholder,
                proven_at,
                lock,
                proof,
                nonce,
            } => Self::Claim {
                placeholder,
                proven_at,
                lock,
                proof,
                nonce,
            },
            ToEthStepV2::Delivered { claim, spent_at } => Self::Delivered {
                placeholder: claim,
                claim,
                lock: settled_lock(),
                nonce: None,
                proof: None,
                proven_at: 0,
                tx_hash: [0; 32],
                settled_at: Some(spent_at),
            },
            ToEthStepV2::Abandoned { nonce } => Self::Abandoned { nonce },
        }
    }
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EthState {
    /// The gas wallet's account nonce at `confirmed_block`.
    pub confirmed_nonce: u64,
    pub confirmed_block: u64,
    pub implementation: Option<ImplementationProof>,
}

/// `Storable` as a Candid enum of every layout the record was stored in. A record writes its
/// current variant, and each older one converts into it with `From`.
macro_rules! versioned {
    ($($ty:ident => $stored:ident { $current:ident $(from $($old:ident($prev:ty)),+)? }),* $(,)?) => {$(
        #[derive(CandidType, Deserialize)]
        enum $stored {
            $($($old($prev),)+)?
            $current($ty),
        }

        impl Storable for $ty {
            const BOUND: Bound = Bound::Unbounded;

            fn to_bytes(&self) -> Cow<'_, [u8]> {
                Cow::Owned(self.clone().into_bytes())
            }

            fn into_bytes(self) -> Vec<u8> {
                Encode!(&$stored::$current(self)).expect("record encodes as Candid")
            }

            fn from_bytes(bytes: Cow<[u8]>) -> Self {
                match Decode!(&bytes, $stored).expect("stored record decodes") {
                    $($($stored::$old(old) => old.into(),)+)?
                    $stored::$current(value) => value,
                }
            }
        }
    )*};
}

versioned!(
    Route => StoredRoute { V2 from V1(RouteV1) },
    Deposit => StoredDeposit { V1 },
    Order => StoredOrder { V3 from V1(OrderV1), V2(OrderV2) },
    LtcUtxo => StoredLtcUtxo { V1 },
    EthTxRef => StoredEthTxRef { V1 },
    FeeState => StoredFeeState { V1 },
    Controls => StoredControls { V2 from V1(ControlsV1) },
    EthState => StoredEthState { V1 },
    Withdrawal => StoredWithdrawal { V1 },
);

fn bytes32(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("stored key holds 32 bytes")
}

fn u32_be(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes.try_into().expect("stored key holds a u32"))
}

impl Storable for RouteId {
    const BOUND: Bound = Bound::Bounded {
        max_size: 32,
        is_fixed_size: true,
    };

    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(&self.0)
    }

    fn into_bytes(self) -> Vec<u8> {
        self.0.to_vec()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        Self(bytes32(&bytes))
    }
}

/// `txid ‖ vout`, the vout big-endian.
impl Storable for LtcOutPoint {
    const BOUND: Bound = Bound::Bounded {
        max_size: 36,
        is_fixed_size: true,
    };

    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.into_bytes())
    }

    fn into_bytes(self) -> Vec<u8> {
        [self.txid.as_slice(), &self.vout.to_be_bytes()].concat()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        Self {
            txid: bytes32(&bytes[..32]),
            vout: u32_be(&bytes[32..]),
        }
    }
}

/// A chain tag (0 Litecoin, 1 Ethereum), then the creating tx id and the big-endian index.
impl Storable for DepositId {
    const BOUND: Bound = Bound::Bounded {
        max_size: 37,
        is_fixed_size: true,
    };

    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.into_bytes())
    }

    fn into_bytes(self) -> Vec<u8> {
        let tag = match self {
            Self::Ltc(_) => 0,
            Self::Eth(_) => 1,
        };
        let (tx_id, index) = self.tx_and_index();
        [[tag].as_slice(), &tx_id, &index.to_be_bytes()].concat()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let (tx_id, index) = (bytes32(&bytes[1..33]), u32_be(&bytes[33..]));
        match bytes[0] {
            0 => Self::Ltc(LtcOutPoint {
                txid: tx_id,
                vout: index,
            }),
            1 => Self::Eth(EthUtxoRef { tx_id, index }),
            tag => panic!("stored deposit id has tag {tag}"),
        }
    }
}

/// A chain tag (0 Litecoin, 1 Ethereum), then the script or address bytes.
impl Storable for DepositAddress {
    const BOUND: Bound = Bound::Bounded {
        max_size: 1 + 34,
        is_fixed_size: false,
    };

    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.clone().into_bytes())
    }

    fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::Litecoin(script) => [[0].as_slice(), &script].concat(),
            Self::Ethereum(address) => [[1].as_slice(), &address.bytes()].concat(),
        }
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        match bytes[0] {
            0 => Self::Litecoin(bytes[1..].to_vec()),
            1 => Self::Ethereum(
                bytes[1..]
                    .try_into()
                    .ok()
                    .and_then(|address| EthAddress::new(address).ok())
                    .expect("stored deposit address is a nonzero Ethereum address"),
            ),
            tag => panic!("stored deposit address has tag {tag}"),
        }
    }
}

#[cfg(test)]
pub(crate) mod samples {
    use std::{fmt::Debug, path::Path};

    use super::*;
    use crate::fees::GasLimits;

    pub fn address(byte: u8) -> EthAddress {
        EthAddress::new([byte; 20]).unwrap()
    }

    pub fn inputs() -> FeeInputs {
        FeeInputs {
            ltc_feerate_kvb: 10_000,
            eth_max_fee_per_gas: 30_000_000_000,
            eth_priority_fee_per_gas: 1_000_000_000,
            litoshis_per_eth: 4_000_000_000,
            proving: 50_000,
        }
    }

    pub fn route() -> Route {
        Route {
            dest: Destination::Ethereum(address(0xd1)),
            deposit: DepositAddress::Litecoin([[0x00, 0x14].as_slice(), &[0xd2; 20]].concat()),
            deposit_key: PublicKey([0x02; 33]),
        }
    }

    pub fn deposit() -> Deposit {
        Deposit {
            route: RouteId([0x11; 32]),
            amount: 100_000_000,
            state: DepositState::Committed(7),
        }
    }

    pub fn ltc_signed() -> LtcSigned {
        LtcSigned {
            txid: [0x21; 32],
            raw: Some(vec![0x02, 0x00, 0x00, 0x00]),
            inputs: vec![
                LtcInputSig {
                    index: 0,
                    digest: [0x22; 32],
                    signature: Some(LtcSignature([0x25; 64])),
                },
                LtcInputSig {
                    index: 1,
                    digest: [0x23; 32],
                    signature: Some(LtcSignature([0x26; 64])),
                },
            ],
            miner_fee: 2_500,
            vsize_bound: 250,
            scroll_inputs: vec![LtcOutPoint {
                txid: [0x24; 32],
                vout: 1,
            }],
            signed_at: 1_800_000_100,
        }
    }

    pub fn ltc_final() -> LtcFinal {
        LtcFinal {
            txid: [0x21; 32],
            block_height: 2_800_000,
            signature: vec![0x31; 64],
        }
    }

    pub fn placeholder() -> EthUtxoRef {
        EthUtxoRef {
            tx_id: [0x41; 32],
            index: 0,
        }
    }

    pub fn anchor() -> LtcOutPoint {
        LtcOutPoint {
            txid: [0x51; 32],
            vout: 2,
        }
    }

    /// One order per step, named for its fixture.
    pub fn orders() -> Vec<(&'static str, Order)> {
        let to_eth = |step| Order {
            route: RouteId([0x11; 32]),
            deposits: vec![DepositId::Ltc(LtcOutPoint {
                txid: [0x12; 32],
                vout: 0,
            })],
            gross: 100_000_000,
            fee: 3_000_000,
            net: 97_000_000,
            step: Step::ToEth(step),
            signs: SignBudget {
                variants: 1,
                last_signed_at: 1_800_000_100,
            },
            authorized: Authorized {
                ltc_miner: 2_500,
                dust: 5_880,
                eth_litoshis: 400_000,
            },
            inputs: inputs(),
            opened_at: 1_800_000_000,
        };
        let to_ltc = |step| Order {
            deposits: vec![DepositId::Eth(EthUtxoRef {
                tx_id: [0x13; 32],
                index: 0,
            })],
            step: Step::ToLtc(step),
            ..to_eth(ToEthStep::Delivered {
                placeholder: placeholder(),
                claim: placeholder(),
                lock: ltc_final(),
                nonce: None,
                proof: None,
                proven_at: 0,
                tx_hash: [0; 32],
                settled_at: Some(0),
            })
        };
        vec![
            (
                "lock",
                to_eth(ToEthStep::Lock {
                    placeholder: placeholder(),
                    salt: [0x42; 32],
                    nonce: Some(3),
                    proven_at: None,
                    variants: vec![],
                    lock: None,
                    placeholder_signs: SignBudget {
                        variants: 1,
                        last_signed_at: 1_800_000_100,
                    },
                }),
            ),
            (
                "lock_proved",
                to_eth(ToEthStep::Lock {
                    placeholder: placeholder(),
                    salt: [0x42; 32],
                    nonce: None,
                    proven_at: Some(21_000_000),
                    variants: vec![ltc_signed()],
                    lock: None,
                    placeholder_signs: SignBudget::default(),
                }),
            ),
            (
                "recover",
                to_eth(ToEthStep::Recover {
                    placeholder: placeholder(),
                    salt: [0x42; 32],
                    nonce: None,
                    proven_at: Some(21_000_000),
                    variants: vec![ltc_signed()],
                    placeholder_signs: SignBudget::default(),
                    survivors: vec![LtcOutPoint {
                        txid: [0x12; 32],
                        vout: 0,
                    }],
                    sweeps: vec![ltc_signed()],
                    sweep_inputs: vec![vec![LtcOutPoint {
                        txid: [0x12; 32],
                        vout: 0,
                    }]],
                }),
            ),
            (
                "claim",
                to_eth(ToEthStep::Claim {
                    placeholder: placeholder(),
                    proven_at: 21_000_000,
                    lock: ltc_final(),
                    proof: Some(vec![0x43; 8]),
                    nonce: Some(4),
                }),
            ),
            (
                "delivered_eth",
                to_eth(ToEthStep::Delivered {
                    placeholder: EthUtxoRef {
                        tx_id: [0x44; 32],
                        index: 0,
                    },
                    claim: EthUtxoRef {
                        tx_id: [0x44; 32],
                        index: 0,
                    },
                    lock: ltc_final(),
                    nonce: None,
                    proof: None,
                    proven_at: 0,
                    tx_hash: [0; 32],
                    settled_at: Some(21_000_100),
                }),
            ),
            (
                "beam_out",
                to_ltc(ToLtcStep::BeamOut {
                    anchor: anchor(),
                    tx_id: [0x52; 32],
                    spend_sig: Some(SpendSignature([0x53; 65])),
                    nonce: Some(5),
                }),
            ),
            (
                "unlock",
                to_ltc(ToLtcStep::Unlock {
                    anchor: anchor(),
                    beam: EthFinal {
                        signature: vec![0x54; 64],
                    },
                    variants: vec![ltc_signed()],
                }),
            ),
            (
                "delivered_ltc",
                to_ltc(ToLtcStep::Delivered {
                    unlock: ltc_final().txid,
                    anchor: LtcOutPoint {
                        txid: [0; 32],
                        vout: 0,
                    },
                    variants: vec![],
                    beam: EthFinal { signature: vec![] },
                    settled: Some(ltc_final()),
                }),
            ),
        ]
    }

    pub fn ltc_utxo() -> LtcUtxo {
        LtcUtxo {
            value: 2_940,
            state: UtxoState::Reserved(9),
        }
    }

    pub fn eth_tx_ref() -> EthTxRef {
        let variant = |fee: u128, raw| EthVariant {
            fees: EthFees {
                max_fee_per_gas: fee,
                max_priority_fee_per_gas: 1_000_000_000,
            },
            digest: [fee as u8; 32],
            raw,
            signed_at: 1_800_000_000 + fee as u64,
        };
        EthTxRef {
            order: 7,
            call: vec![0x61; 36],
            gas_limit: 200_000,
            variants: vec![variant(30, Some(vec![0x02, 0xf8])), variant(33, None)],
            cancels: vec![variant(37, Some(vec![0x02, 0xf0]))],
        }
    }

    pub fn fee_state() -> FeeState {
        let mut max = inputs();
        max.ltc_feerate_kvb = 100_000;
        FeeState {
            bounds: Some(FeeBounds {
                min: inputs(),
                max,
                gas: GasLimits {
                    placeholder: 150_000,
                    claim: 300_000,
                    beam_out_base: 250_000,
                    beam_out_per_input: 40_000,
                },
                max_age_secs: 600,
                quote_ttl_secs: 3_600,
            }),
            posted: Some(Posted {
                inputs: inputs(),
                at: 1_800_000_000,
            }),
            totals: FeeTotals {
                fees: 3_000_000,
                ltc_miner: 2_500,
                dust: 5_880,
                eth_gas: 400_000,
                cancel_gas: 21_000,
            },
        }
    }

    pub fn controls() -> Controls {
        Controls {
            relayers: vec![Principal::from_slice(&[0x71; 29])],
            cold: Some([[0x00, 0x14].as_slice(), &[0x72; 20]].concat()),
            root_key: Some(RootKey {
                public_key: PublicKey([0x03; 33]),
                chain_code: [0x74; 32],
            }),
        }
    }

    pub fn withdrawal() -> Withdrawal {
        Withdrawal {
            to: [[0x00, 0x14].as_slice(), &[0x73; 20]].concat(),
        }
    }

    pub fn eth_state() -> EthState {
        EthState {
            confirmed_nonce: 12,
            confirmed_block: 21_000_050,
            implementation: Some(ImplementationProof {
                block: 21_000_040,
                slot: [[0; 12].as_slice(), &[0x81; 20]]
                    .concat()
                    .try_into()
                    .unwrap(),
            }),
        }
    }

    /// Checks that `canister/fixtures/{name}.hex` decodes to `sample`. With
    /// `ZKLTC_WRITE_FIXTURES` set, writes the fixture first when it is missing.
    pub fn check_fixture<T: Storable + PartialEq + Debug>(name: &str, sample: T) {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("fixtures/{name}.hex"));
        if !path.exists() && std::env::var_os("ZKLTC_WRITE_FIXTURES").is_some() {
            std::fs::write(&path, hex::encode(sample.to_bytes()) + "\n").unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap_or_else(|err| {
            panic!(
                "{}: {err}; ZKLTC_WRITE_FIXTURES=1 writes missing fixtures",
                path.display()
            )
        });
        let bytes = hex::decode(text.trim()).unwrap();
        assert_eq!(T::from_bytes(Cow::Owned(bytes)), sample, "{name}");
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Debug;

    use super::{samples::*, *};

    fn round_trips<T: Storable + PartialEq + Debug + Clone>(value: T) {
        assert_eq!(T::from_bytes(value.to_bytes()), value.clone());
        assert_eq!(T::from_bytes(Cow::Owned(value.clone().into_bytes())), value);
    }

    fn v1_order(step: StepV1, signs: SignBudget) -> OrderV1 {
        OrderV1 {
            route: RouteId([0x11; 32]),
            deposits: vec![DepositId::Ltc(LtcOutPoint {
                txid: [0x12; 32],
                vout: 0,
            })],
            gross: 100_000_000,
            fee: 3_000_000,
            net: 97_000_000,
            step,
            signs,
            authorized: Authorized {
                ltc_miner: 2_500,
                dust: 5_880,
                eth_litoshis: 400_000,
            },
            inputs: inputs(),
            opened_at: 1_800_000_000,
        }
    }

    #[test]
    fn reads_v1_records() {
        check_fixture("route_v1", route());
        check_fixture("deposit_v1", deposit());
        let signs = SignBudget {
            variants: 1,
            last_signed_at: 1_800_000_100,
        };
        check_fixture(
            "order_v1_placeholder",
            Order::from(v1_order(
                StepV1::ToEth(ToEthStepV1::Placeholder {
                    salt: [0x42; 32],
                    tx_id: [0x41; 32],
                    nonce: Some(3),
                }),
                signs,
            )),
        );
        check_fixture(
            "order_v1_lock",
            Order::from(v1_order(
                StepV1::ToEth(ToEthStepV1::Lock {
                    placeholder: placeholder(),
                    proven_at: 21_000_000,
                    variants: vec![ltc_signed()],
                }),
                signs,
            )),
        );
        check_fixture(
            "order_v1_recover",
            Order::from(v1_order(
                StepV1::ToEth(ToEthStepV1::Recover {
                    placeholder: placeholder(),
                    proven_at: 21_000_000,
                    variants: vec![ltc_signed()],
                    survivors: vec![LtcOutPoint {
                        txid: [0x12; 32],
                        vout: 0,
                    }],
                    sweeps: vec![ltc_signed()],
                    sweep_inputs: vec![vec![LtcOutPoint {
                        txid: [0x12; 32],
                        vout: 0,
                    }]],
                }),
                signs,
            )),
        );
        check_fixture(
            "order_v1_claim",
            Order::from(v1_order(
                StepV1::ToEth(ToEthStepV1::Claim {
                    placeholder: placeholder(),
                    proven_at: 21_000_000,
                    lock: ltc_final(),
                    proof: Some(vec![0x43; 8]),
                    nonce: Some(4),
                }),
                signs,
            )),
        );
        check_fixture(
            "order_v1_delivered_eth",
            Order::from(v1_order(
                StepV1::ToEth(ToEthStepV1::Delivered {
                    claim: EthUtxoRef {
                        tx_id: [0x44; 32],
                        index: 0,
                    },
                    spent_at: 21_000_100,
                }),
                signs,
            )),
        );
        for (name, order) in orders() {
            if name.starts_with("beam_")
                || name.starts_with("unlock")
                || name.starts_with("delivered_ltc")
            {
                check_fixture(&format!("order_v1_{name}"), order);
            }
        }
        check_fixture("ltc_utxo_v1", ltc_utxo());
        check_fixture("eth_tx_ref_v1", eth_tx_ref());
        check_fixture("fee_state_v1", fee_state());
        check_fixture(
            "controls_v1",
            Controls {
                root_key: None,
                ..controls()
            },
        );
        check_fixture("eth_state_v1", eth_state());
        check_fixture("withdrawal_v1", withdrawal());
    }

    #[test]
    fn reads_v2_records() {
        check_fixture("route_v2", route());
        check_fixture("controls_v2", controls());
        for (name, mut order) in orders() {
            if name == "delivered_eth" {
                let Step::ToEth(ToEthStep::Delivered { lock, .. }) = &mut order.step else {
                    panic!("delivered_eth");
                };
                *lock = settled_lock();
            }
            check_fixture(&format!("order_v2_{name}"), order);
        }
    }

    #[test]
    fn reads_v3_records() {
        for (name, order) in orders() {
            check_fixture(&format!("order_v3_{name}"), order);
        }
    }

    #[test]
    fn records_round_trip() {
        round_trips(route());
        round_trips(Route {
            dest: Destination::Litecoin(vec![0x51, 0x20, 0x01]),
            deposit: DepositAddress::Ethereum(address(0xd3)),
            ..route()
        });
        round_trips(deposit());
        for (_, order) in orders() {
            round_trips(order);
        }
        round_trips(ltc_utxo());
        round_trips(eth_tx_ref());
        round_trips(fee_state());
        round_trips(FeeState::default());
        round_trips(controls());
        round_trips(Controls::default());
        round_trips(eth_state());
        round_trips(EthState::default());
        round_trips(withdrawal());
    }

    #[test]
    fn key_layouts_are_fixed() {
        let outpoint = LtcOutPoint {
            txid: [0xaa; 32],
            vout: 0x0102_0304,
        };
        assert_eq!(
            outpoint.into_bytes(),
            [[0xaa; 32].as_slice(), &[1, 2, 3, 4]].concat()
        );
        assert_eq!(
            DepositId::Ltc(outpoint).into_bytes(),
            [[0].as_slice(), &[0xaa; 32], &[1, 2, 3, 4]].concat()
        );
        let utxo = EthUtxoRef {
            tx_id: [0xbb; 32],
            index: 5,
        };
        assert_eq!(
            DepositId::Eth(utxo).into_bytes(),
            [[1].as_slice(), &[0xbb; 32], &[0, 0, 0, 5]].concat()
        );
        assert_eq!(
            DepositAddress::Ethereum(address(0xcc)).into_bytes(),
            [[1].as_slice(), &[0xcc; 20]].concat()
        );
        assert_eq!(
            DepositAddress::Litecoin(vec![0x00, 0x14]).into_bytes(),
            [0, 0x00, 0x14]
        );
        round_trips(outpoint);
        round_trips(DepositId::Ltc(outpoint));
        round_trips(DepositId::Eth(utxo));
        round_trips(DepositAddress::Ethereum(address(0xcc)));
        round_trips(DepositAddress::Litecoin(vec![0x00, 0x14, 0xdd]));
        round_trips(RouteId([0xee; 32]));
    }

    #[test]
    fn route_ids_separate_the_chains() {
        let bytes = [0x11; 20];
        let ethereum = Destination::Ethereum(EthAddress::new(bytes).unwrap()).route_id();
        let litecoin = Destination::Litecoin(bytes.to_vec()).route_id();
        assert_ne!(ethereum, litecoin);
        let expected: [u8; 32] = Sha256::new()
            .chain_update([0x01])
            .chain_update(bytes)
            .finalize()
            .into();
        assert_eq!(ethereum, RouteId(expected));
    }

    #[test]
    fn outpoints_convert_in_internal_byte_order() {
        let mut txid = [0; 32];
        txid[0] = 0xab;
        let outpoint = LtcOutPoint { txid, vout: 1 };
        let bitcoin = OutPoint::from(outpoint);
        assert_eq!(bitcoin.txid.to_byte_array(), txid);
        assert_eq!(LtcOutPoint::from(bitcoin), outpoint);
        assert!(outpoint.to_string().ends_with("ab:1"));
    }

    #[test]
    fn fee_remaining_subtracts_every_authorized_fee() {
        let (_, order) = orders().remove(0);
        assert_eq!(order.fee_remaining(), 3_000_000 - 2_500 - 5_880 - 400_000);
        let over = Order {
            authorized: Authorized {
                eth_litoshis: 4_000_000,
                ..order.authorized
            },
            ..order
        };
        assert_eq!(over.fee_remaining(), 0);
    }

    #[test]
    fn implementation_address_needs_zero_upper_bytes() {
        let proof = eth_state().implementation.unwrap();
        assert_eq!(proof.address(), Some(address(0x81)));
        let mut dirty = proof;
        dirty.slot[0] = 1;
        assert_eq!(dirty.address(), None);
        assert_eq!(
            ImplementationProof {
                block: 1,
                slot: [0; 32]
            }
            .address(),
            None
        );
    }
}
