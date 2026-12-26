use std::fmt;

use alloy_primitives::Address;
use candid::{
    CandidType,
    types::{Serializer, Type, TypeInner},
};
use k256::ecdsa::VerifyingKey;
use serde::{Deserialize, Deserializer, de::Error as _};

use super::EthError;

/// A nonzero Ethereum address. Every address the bridge binds (destinations, deposit addresses,
/// the gas wallet, the proxy) is nonzero, and `address(0)` marks a beamed output on Ethereum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EthAddress([u8; 20]);

impl EthAddress {
    pub fn new(bytes: [u8; 20]) -> Result<Self, EthError> {
        if bytes == [0; 20] {
            return Err(EthError::ZeroAddress);
        }
        Ok(Self(bytes))
    }

    pub fn bytes(self) -> [u8; 20] {
        self.0
    }

    pub(super) fn alloy(self) -> Address {
        Address::from(self.0)
    }
}

/// The 20 address bytes as a `blob`.
impl CandidType for EthAddress {
    fn _ty() -> Type {
        TypeInner::Vec(TypeInner::Nat8.into()).into()
    }

    fn idl_serialize<S: Serializer>(&self, serializer: S) -> Result<(), S::Error> {
        serializer.serialize_blob(&self.0)
    }
}

impl<'de> Deserialize<'de> for EthAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: [u8; 20] = serde_bytes::deserialize(deserializer)?;
        Self::new(bytes).map_err(|_| D::Error::custom("zero Ethereum address"))
    }
}

/// EIP-55 checksummed.
impl fmt::Display for EthAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.alloy().to_checksum(None))
    }
}

/// `0x` and 40 hex digits. All-lowercase and all-uppercase digits carry no checksum. Mixed case
/// must be the EIP-55 checksum.
pub fn parse_address(text: &str) -> Result<EthAddress, EthError> {
    let digits = text.strip_prefix("0x").ok_or(EthError::AddressFormat)?;
    let mut bytes = [0; 20];
    hex::decode_to_slice(digits, &mut bytes).map_err(|_| EthError::AddressFormat)?;
    let mixed_case = digits.bytes().any(|b| b.is_ascii_lowercase())
        && digits.bytes().any(|b| b.is_ascii_uppercase());
    if mixed_case && Address::from(bytes).to_checksum(None)[2..] != *digits {
        return Err(EthError::AddressChecksum);
    }
    EthAddress::new(bytes)
}

/// The address of a SEC1 secp256k1 public key, compressed or not.
pub fn address_of(pubkey_sec1: &[u8]) -> Result<EthAddress, EthError> {
    let key = VerifyingKey::from_sec1_bytes(pubkey_sec1).map_err(|_| EthError::PublicKey)?;
    EthAddress::new(Address::from_public_key(&key).into())
}

#[cfg(test)]
mod tests {
    use alloy_primitives::hex;
    use candid::{Decode, Encode};
    use k256::ecdsa::SigningKey;
    use serde_bytes::ByteBuf;

    use super::*;

    const PROXY: [u8; 20] = hex!("7f7ab9224782de7a20e89e6fc0de52ff6b48d8f0");

    #[test]
    fn parses_checksummed_lowercase_and_uppercase() {
        for text in [
            "0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0",
            "0x7f7ab9224782de7a20e89e6fc0de52ff6b48d8f0",
            "0x7F7AB9224782DE7A20E89E6FC0DE52FF6B48D8F0",
        ] {
            assert_eq!(parse_address(text).unwrap().bytes(), PROXY, "{text}");
        }
    }

    // The four mixed-case examples from EIP-55.
    #[test]
    fn displays_eip55_checksum() {
        for text in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            assert_eq!(parse_address(text).unwrap().to_string(), text);
        }
    }

    #[test]
    fn rejects_a_bad_checksum() {
        assert_eq!(
            parse_address("0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8F0"),
            Err(EthError::AddressChecksum)
        );
    }

    #[test]
    fn rejects_the_zero_address() {
        assert_eq!(
            parse_address("0x0000000000000000000000000000000000000000"),
            Err(EthError::ZeroAddress)
        );
        assert_eq!(EthAddress::new([0; 20]), Err(EthError::ZeroAddress));
    }

    #[test]
    fn rejects_malformed_text() {
        for text in [
            "7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0",
            "0X7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0",
            "0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8",
            "0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f000",
            "0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8zz",
            " 0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0",
        ] {
            assert_eq!(parse_address(text), Err(EthError::AddressFormat), "{text}");
        }
    }

    // Private key 1 is the generator point, whose address is well known.
    #[test]
    fn derives_the_address_of_compressed_and_uncompressed_keys() {
        let key = SigningKey::from_slice(&[[0; 31].as_slice(), &[1]].concat()).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        let expected = parse_address("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf").unwrap();
        assert_eq!(address_of(point.as_bytes()).unwrap(), expected);
        let compressed = key.verifying_key().to_encoded_point(true);
        assert_eq!(address_of(compressed.as_bytes()).unwrap(), expected);
    }

    #[test]
    fn candid_is_the_address_bytes_and_rejects_zero() {
        let address = EthAddress::new(PROXY).unwrap();
        let bytes = Encode!(&address).unwrap();
        assert_eq!(bytes, Encode!(&ByteBuf::from(PROXY)).unwrap());
        assert_eq!(Decode!(&bytes, EthAddress).unwrap(), address);
        let zero = Encode!(&ByteBuf::from([0; 20])).unwrap();
        assert!(Decode!(&zero, EthAddress).is_err());
        let short = Encode!(&ByteBuf::from([1; 19])).unwrap();
        assert!(Decode!(&short, EthAddress).is_err());
    }

    #[test]
    fn rejects_bytes_that_are_not_a_key() {
        let above_p = [[0x02].as_slice(), &[0xff; 32]].concat();
        assert_eq!(address_of(&above_p), Err(EthError::PublicKey));
        assert_eq!(address_of(&[0x02; 32]), Err(EthError::PublicKey));
    }
}
