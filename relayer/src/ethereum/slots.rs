//! Storage keys of the Charms proxy, as `canister/src/eth/storage.rs` computes them, and the
//! addresses and app keys the relayer derives from the bridge configuration.

use alloy_primitives::{Address, U256, hex, keccak256};
use bitcoin::secp256k1::PublicKey;

use crate::bridge::types::EthUtxoRef;

/// The app tag of a token.
pub const TAG_T: u32 = 't' as u32;
const HEAD_SLOT: u64 = 4;
const BEAM_SOURCES_SLOT: u64 = 7;

/// The ERC-1967 implementation slot, `keccak256("eip1967.proxy.implementation") - 1`.
pub const IMPLEMENTATION_SLOT: [u8; 32] =
    hex!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc");

/// `eth::utxo_key`: `keccak256(abi.encodePacked(txId, uint32 index))`.
pub fn utxo_key(utxo: &EthUtxoRef) -> [u8; 32] {
    keccak256([utxo.tx_id.as_slice(), &utxo.index.to_be_bytes()].concat()).0
}

/// The three slots of `head[utxo_key]` a proof of the UTXO's existence reads.
pub fn head_slots(utxo: &EthUtxoRef) -> [[u8; 32]; 3] {
    let base = U256::from_be_bytes(mapping_slot(&utxo_key(utxo), HEAD_SLOT));
    [0u8, 1, 2].map(|i| base.wrapping_add(U256::from(i)).to_be_bytes())
}

/// The slot of `beamSource[tx_id]`.
pub fn beam_source_slot(tx_id: &[u8; 32]) -> [u8; 32] {
    mapping_slot(tx_id, BEAM_SOURCES_SLOT)
}

/// `keccak256(abi.encode(tag, identity, vk))`, the key `utxosOf` takes for an app.
pub fn app_key(tag: u32, identity: &[u8; 32], vk: &[u8; 32]) -> [u8; 32] {
    keccak256([word(tag.into()), *identity, *vk].concat()).0
}

/// The Ethereum address of a compressed secp256k1 key, or `None` unless `compressed` is a point
/// on the curve.
pub fn eth_address(compressed: &[u8; 33]) -> Option<[u8; 20]> {
    let key = PublicKey::from_slice(compressed).ok()?;
    Some(Address::from_raw_public_key(&key.serialize_uncompressed()[1..]).into())
}

fn mapping_slot(key: &[u8; 32], slot: u64) -> [u8; 32] {
    keccak256([*key, word(slot)].concat()).0
}

fn word(value: u64) -> [u8; 32] {
    U256::from(value).to_be_bytes()
}

#[cfg(test)]
mod tests {
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use zkltc_bridge::eth as canister;

    use super::*;

    const UTXOS: [([u8; 32], u32); 4] = [
        ([0; 32], 0),
        ([0x42; 32], 1),
        ([0xff; 32], u32::MAX),
        (
            hex!("6c1d3a2b9f0e8d7c6b5a4f3e2d1c0b0a99887766554433221100ffeeddccbbaa"),
            0x0102_0304,
        ),
    ];

    #[test]
    fn implementation_slot_matches_the_canister() {
        assert_eq!(IMPLEMENTATION_SLOT, canister::IMPLEMENTATION_SLOT);
    }

    #[test]
    fn utxo_keys_and_head_slots_match_the_canister() {
        for (tx_id, index) in UTXOS {
            let utxo = EthUtxoRef { tx_id, index };
            let key = canister::utxo_key(&tx_id, index);
            assert_eq!(utxo_key(&utxo), key, "{index}");
            assert_eq!(head_slots(&utxo), canister::head_slots(&key), "{index}");
        }
    }

    #[test]
    fn beam_source_slots_match_the_canister() {
        for (tx_id, _) in UTXOS {
            assert_eq!(beam_source_slot(&tx_id), canister::beam_source_slot(&tx_id));
        }
    }

    #[test]
    fn app_keys_match_the_canister() {
        for (tag, identity, vk) in [
            (TAG_T, [1; 32], [2; 32]),
            (0, [0; 32], [0; 32]),
            (u32::MAX, [0xab; 32], [0xcd; 32]),
        ] {
            assert_eq!(
                app_key(tag, &identity, &vk),
                canister::app_key(tag, &identity, &vk)
            );
        }
    }

    #[test]
    fn eth_address_matches_the_canister() {
        let secp = Secp256k1::signing_only();
        for scalar in [1u8, 2, 0x5a, 0xfe] {
            let secret = SecretKey::from_slice(&[[0; 31].as_slice(), &[scalar]].concat()).unwrap();
            let compressed = PublicKey::from_secret_key(&secp, &secret).serialize();
            let expected = canister::address_of(&compressed).unwrap().bytes();
            assert_eq!(eth_address(&compressed), Some(expected), "{scalar}");
        }
    }

    // Private key 1 is the generator point, whose address is well known.
    #[test]
    fn eth_address_of_the_generator() {
        let generator = hex!("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        assert_eq!(
            eth_address(&generator),
            Some(hex!("7e5f4552091a69125d5dfcb7b8c2659029395bdf"))
        );
    }

    #[test]
    fn eth_address_of_an_invalid_key_is_none() {
        let mut generator =
            hex!("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        generator[0] = 0x04;
        assert_eq!(eth_address(&generator), None);
        assert_eq!(eth_address(&[0; 33]), None);
    }
}
