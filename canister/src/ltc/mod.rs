//! Litecoin addresses and transactions, and the checks the canister runs before it signs one.
//!
//! Every function is pure. The caller supplies amounts and scripts it has already verified, the
//! pins, and the clamped fee rate, and gets back what to sign or the rule that failed.

mod address;
mod check;
#[cfg(any(test, feature = "fixtures"))]
pub mod fixtures;
mod recovery;
mod sign;
mod tx;
mod withdrawal;

use std::fmt;

use bitcoin::{OutPoint, Txid};
use candid::{CandidType, Deserialize};
use charms_data::{App, B32, SCROLL, TOKEN};

pub use address::{address_of, p2wpkh_script, parse_address};
pub use check::{LockRules, UnlockRules, check_lock, check_unlock};
pub use recovery::{build_recovery, check_recovery, rebuild_recovery};
pub use sign::{
    P2WPKH_WITNESS_WEIGHT, der_low_s, dust_limit, p2wpkh_sighash, set_p2wpkh_witness, vsize_bound,
};
pub use tx::{ScannedOutput, decode_tx, prev_output, scan_outputs};
pub use withdrawal::build_withdrawal;

/// A transaction the checks accept, and what the canister signs in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LtcVariant {
    pub txid: Txid,
    pub miner_fee: u64,
    pub vsize_bound: u64,
    /// The scroll outpoints an unlock spends, in input order.
    pub scroll_inputs: Vec<OutPoint>,
    pub signed_inputs: Vec<SignInput>,
}

/// One P2WPKH input the canister signs with `SIGHASH_ALL`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInput {
    pub index: usize,
    pub sighash: [u8; 32],
    pub key: SignerKey,
}

/// Which threshold key signs an input. The caller maps each to its derivation path: `Deposit` is
/// the order's route key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerKey {
    Deposit,
    Treasury,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
    Regtest,
}

/// The keys a v16 spell must verify under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpellPins {
    pub spell_vk: [u8; 32],
    pub falcon_pubkey: Vec<u8>,
}

/// zkLTC (`t`) and its scrolls (`s`), which share one identity and verification key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZkltcApps {
    token: App,
    scroll: App,
}

impl ZkltcApps {
    pub fn new(identity: [u8; 32], vk: [u8; 32]) -> Self {
        let app = |tag| App {
            tag,
            identity: B32(identity),
            vk: B32(vk),
        };
        Self {
            token: app(TOKEN),
            scroll: app(SCROLL),
        }
    }

    pub fn token(&self) -> &App {
        &self.token
    }

    pub fn scroll(&self) -> &App {
        &self.scroll
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LtcError {
    AddressSyntax,
    AddressNetwork,
    MwebAddress,
    UnsupportedAddress,
    InputIndex(usize),
    NotP2wpkh,
    Signature,
    TxDecode,
    TxidMismatch { expected: Txid, actual: Txid },
    MissingOutput(OutPoint),
    SpellUnpinned,
    Spell(String),
    TxVersion,
    LockTime,
    Sequence(usize),
    ScriptSig(usize),
    Inputs,
    OutputCount(usize),
    Output(usize),
    Dust(usize),
    Commitment,
    OutputsExceedInputs,
    MinerFee { miner_fee: u128, cap: u64 },
    SpellVersion(u32),
    SpellApps,
    SpellRefs,
    SpellOuts,
    SpellBeams,
    SpellScrolls,
    ScrollInputCount(usize),
    ScrollTxs,
    ScrollInput(usize),
    UnlockAmount,
    ValueOverflow,
}

impl fmt::Display for LtcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AddressSyntax => f.write_str("not a base58check or bech32 address"),
            Self::AddressNetwork => f.write_str("address is for another network"),
            Self::MwebAddress => f.write_str("MWEB addresses cannot receive a normal output"),
            Self::UnsupportedAddress => f.write_str("unsupported witness version or program"),
            Self::InputIndex(index) => write!(f, "transaction has no input {index}"),
            Self::NotP2wpkh => f.write_str("script is not P2WPKH"),
            Self::Signature => f.write_str("signature scalars are out of range"),
            Self::TxDecode => f.write_str("not a consensus-encoded Litecoin transaction"),
            Self::TxidMismatch { expected, actual } => {
                write!(f, "creating transaction is {actual}, not {expected}")
            }
            Self::MissingOutput(outpoint) => write!(f, "no output {outpoint}"),
            Self::SpellUnpinned => f.write_str("transaction carries a spell but no pins are set"),
            Self::Spell(err) => write!(f, "spell does not verify: {err}"),
            Self::TxVersion => f.write_str("transaction version must be 2"),
            Self::LockTime => f.write_str("transaction locktime must be 0"),
            Self::Sequence(index) => write!(f, "input {index} sequence must be 0xfffffffd"),
            Self::ScriptSig(index) => write!(f, "input {index} must have an empty scriptSig"),
            Self::Inputs => f.write_str("inputs are not exactly the expected outpoints, each once"),
            Self::OutputCount(count) => write!(f, "transaction has {count} outputs"),
            Self::Output(index) => write!(f, "output {index} has the wrong script or value"),
            Self::Dust(index) => write!(f, "output {index} is below the dust limit"),
            Self::Commitment => f.write_str("last output is not the spell's zero-value commitment"),
            Self::OutputsExceedInputs => f.write_str("outputs exceed inputs"),
            Self::MinerFee { miner_fee, cap } => {
                write!(f, "miner fee {miner_fee} exceeds the cap {cap}")
            }
            Self::SpellVersion(version) => write!(f, "spell version {version} is not 16"),
            Self::SpellApps => f.write_str("spell apps are not exactly zkLTC and its scrolls"),
            Self::SpellRefs => f.write_str("spell has reference inputs"),
            Self::SpellOuts => f.write_str("spell output charms do not match the order"),
            Self::SpellBeams => f.write_str("spell beams do not match the order"),
            Self::SpellScrolls => f.write_str("spell scroll outputs do not match the order"),
            Self::ScrollInputCount(count) => write!(f, "unlock spends {count} scrolls"),
            Self::ScrollTxs => {
                f.write_str("scroll transactions are not exactly one per scroll input's txid")
            }
            Self::ScrollInput(index) => write!(f, "input {index} does not spend a P2TR output"),
            Self::UnlockAmount => f.write_str("scrolls less the rest scroll do not release gross"),
            Self::ValueOverflow => f.write_str("input values overflow a litoshi amount"),
        }
    }
}
