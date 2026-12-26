//! Ethereum addresses, Charms spells and storage, and the transactions the gas wallet signs.

mod address;

use std::fmt;

pub use address::{EthAddress, address_of, parse_address};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EthError {
    AddressFormat,
    AddressChecksum,
    ZeroAddress,
    PublicKey,
}

impl fmt::Display for EthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AddressFormat => f.write_str("an Ethereum address is 0x and 40 hex digits"),
            Self::AddressChecksum => f.write_str("mixed-case address fails its EIP-55 checksum"),
            Self::ZeroAddress => f.write_str("the zero address is not allowed"),
            Self::PublicKey => f.write_str("not a SEC1 secp256k1 public key"),
        }
    }
}
