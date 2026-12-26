//! Checks of every signature the bridge returns that share no code with how it signs: secp256k1
//! over a hand-built BIP-143 sighash, and alloy for EIP-1559 and EIP-712.

use alloy_consensus::{SignableTransaction, Signed, Transaction as _, TxEip1559};
use alloy_primitives::{Address, B256, Signature, TxKind, U256};
use alloy_sol_types::{Eip712Domain, SolStruct, sol};
use bitcoin::{
    Amount, CompressedPublicKey, ScriptBuf, Transaction, TxOut, hashes::Hash, secp256k1,
};
use k256::ecdsa::VerifyingKey;
use zkltc_bridge::{eth::EthAddress, ltc::fixtures as ltc_fx, model::PublicKey};

sol! {
    struct Spend {
        bytes32 txId;
    }
}

const SECP256K1_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

pub fn alloy_address(address: EthAddress) -> Address {
    Address::from(address.bytes())
}

/// The Ethereum address of a SEC1 secp256k1 key.
pub fn eth_address(key: &PublicKey) -> Address {
    Address::from_public_key(&VerifyingKey::from_sec1_bytes(&key.0).expect("a valid key"))
}

/// The P2WPKH script a compressed key receives at.
pub fn p2wpkh(key: &PublicKey) -> ScriptBuf {
    let key = CompressedPublicKey(secp256k1::PublicKey::from_slice(&key.0).expect("a valid key"));
    ScriptBuf::new_p2wpkh(&key.wpubkey_hash())
}

/// Input `index` of `tx` spends `value` held by `key` with a low-S `SIGHASH_ALL` signature over
/// its BIP-143 sighash.
pub fn p2wpkh_input(tx: &Transaction, index: usize, value: u64, key: &PublicKey) {
    let prevout = TxOut {
        value: Amount::from_sat(value),
        script_pubkey: p2wpkh(key),
    };
    ltc_fx::verify_p2wpkh_input(tx, index, &prevout)
        .unwrap_or_else(|err| panic!("input {index} of {}: {err}", tx.compute_txid()));
}

/// The gas wallet transaction the bridge must sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GasTx {
    pub nonce: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: Address,
    pub input: Vec<u8>,
}

/// Decodes `raw` as a signed EIP-1559 transaction, checks that it is `want` with no value or
/// access list on `chain_id`, and that it recovers `signer` with a low S.
pub fn gas_tx(raw: &[u8], chain_id: u64, signer: Address, want: &GasTx) {
    assert_eq!(raw.first(), Some(&2), "an EIP-1559 envelope");
    let signed = Signed::<TxEip1559>::eip2718_decode(&mut &raw[..]).expect("an EIP-1559 tx");
    let tx = signed.tx();
    let got = GasTx {
        nonce: tx.nonce,
        max_fee_per_gas: tx.max_fee_per_gas,
        max_priority_fee_per_gas: tx.max_priority_fee_per_gas,
        gas_limit: tx.gas_limit,
        to: match tx.to {
            TxKind::Call(to) => to,
            TxKind::Create => panic!("a contract creation"),
        },
        input: tx.input().to_vec(),
    };
    assert_eq!(&got, want);
    assert_eq!(tx.chain_id, chain_id);
    assert_eq!(tx.value, U256::ZERO);
    assert!(tx.access_list.is_empty());
    let signature = signed.signature();
    assert!(is_low_s(&signature.s().to_be_bytes::<32>()));
    assert_eq!(
        signature
            .recover_address_from_prehash(&tx.signature_hash())
            .expect("the signature recovers"),
        signer
    );
}

/// `signature` is a 65-byte `r ‖ s ‖ v` signature, `v` 27 or 28 and S low, by `owner` over the
/// EIP-712 `Spend(bytes32 txId)` under the Charms domain at `proxy` on `chain_id`.
pub fn spend(signature: &[u8; 65], chain_id: u64, proxy: Address, tx_id: [u8; 32], owner: Address) {
    assert!(matches!(signature[64], 27 | 28), "v is {}", signature[64]);
    assert!(is_low_s(&signature[32..64]));
    let domain = Eip712Domain::new(
        Some("Charms".into()),
        Some("1".into()),
        Some(U256::from(chain_id)),
        Some(proxy),
        None,
    );
    let digest = Spend {
        txId: B256::from(tx_id),
    }
    .eip712_signing_hash(&domain);
    let parsed = Signature::from_raw_array(signature).expect("65 bytes");
    assert_eq!(
        parsed
            .recover_address_from_prehash(&digest)
            .expect("the signature recovers"),
        owner
    );
}

fn is_low_s(s: &[u8]) -> bool {
    s <= &SECP256K1_HALF_ORDER[..]
}

/// The txid a Litecoin transaction has, as the bridge's records hold it.
pub fn txid(tx: &Transaction) -> [u8; 32] {
    tx.compute_txid().to_byte_array()
}
