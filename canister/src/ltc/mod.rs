//! Litecoin addresses and transactions, and the checks the canister runs before it signs one.
//!
//! Every function is pure. The caller supplies amounts and scripts it has already verified, the
//! pins, and the clamped fee rate, and gets back what to sign or the rule that failed.

mod address;
#[cfg(any(test, feature = "fixtures"))]
pub mod fixtures;
mod sign;

use std::fmt;

pub use address::{address_of, p2wpkh_script, parse_address};
pub use sign::{
    P2WPKH_WITNESS_WEIGHT, der_low_s, dust_limit, p2wpkh_sighash, set_p2wpkh_witness, vsize_bound,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
    Regtest,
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
        }
    }
}
