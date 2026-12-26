//! Litecoin addresses and transactions, and the checks the canister runs before it signs one.
//!
//! Every function is pure. The caller supplies amounts and scripts it has already verified, the
//! pins, and the clamped fee rate, and gets back what to sign or the rule that failed.

mod address;
#[cfg(any(test, feature = "fixtures"))]
pub mod fixtures;
mod sign;
mod tx;

use std::fmt;

use bitcoin::{OutPoint, Txid};
use charms_data::{App, B32, SCROLL, TOKEN};

pub use address::{address_of, p2wpkh_script, parse_address};
pub use sign::{
    P2WPKH_WITNESS_WEIGHT, der_low_s, dust_limit, p2wpkh_sighash, set_p2wpkh_witness, vsize_bound,
};
pub use tx::{ScannedOutput, decode_tx, prev_output, scan_outputs};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
        }
    }
}
