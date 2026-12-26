//! Deterministic keys and transactions for tests, and an independent checker for the signatures
//! the canister returns.

use bitcoin::{
    Transaction, TxOut,
    consensus::serialize,
    hashes::{Hash, hash160, sha256d},
    secp256k1::{Message, PublicKey, Secp256k1, SecretKey, ecdsa::Signature},
};

/// The secret key behind every deposit address in these fixtures.
pub const DEPOSIT_KEY: [u8; 32] = [0x11; 32];
/// The secret key behind the treasury in these fixtures.
pub const TREASURY_KEY: [u8; 32] = [0x22; 32];

fn secret_key(secret: &[u8; 32]) -> SecretKey {
    SecretKey::from_slice(secret).expect("fixture keys are valid scalars")
}

/// The compressed public key of `secret`.
pub fn public_key(secret: &[u8; 32]) -> [u8; 33] {
    PublicKey::from_secret_key(&Secp256k1::signing_only(), &secret_key(secret)).serialize()
}

/// A compact RFC 6979 signature of `digest`, as threshold ECDSA would return it.
pub fn sign(secret: &[u8; 32], digest: &[u8; 32]) -> [u8; 64] {
    Secp256k1::signing_only()
        .sign_ecdsa(&Message::from_digest(*digest), &secret_key(secret))
        .serialize_compact()
}

/// The BIP-143 `SIGHASH_ALL` digest of input `index` spending the P2WPKH output `prevout`, built
/// from the preimage layout in the BIP rather than through `SighashCache`.
pub fn bip143_sighash(tx: &Transaction, index: usize, prevout: &TxOut) -> [u8; 32] {
    let digest = |data: &[u8]| sha256d::Hash::hash(data).to_byte_array();
    let prevouts: Vec<u8> = tx
        .input
        .iter()
        .flat_map(|input| serialize(&input.previous_output))
        .collect();
    let sequences: Vec<u8> = tx
        .input
        .iter()
        .flat_map(|input| input.sequence.0.to_le_bytes())
        .collect();
    let outputs: Vec<u8> = tx.output.iter().flat_map(serialize).collect();
    let input = &tx.input[index];
    let key_hash = &prevout.script_pubkey.as_bytes()[2..];

    let mut preimage = Vec::new();
    preimage.extend(tx.version.0.to_le_bytes());
    preimage.extend(digest(&prevouts));
    preimage.extend(digest(&sequences));
    preimage.extend(serialize(&input.previous_output));
    preimage.extend([0x19, 0x76, 0xa9, 0x14]);
    preimage.extend(key_hash);
    preimage.extend([0x88, 0xac]);
    preimage.extend(prevout.value.to_sat().to_le_bytes());
    preimage.extend(input.sequence.0.to_le_bytes());
    preimage.extend(digest(&outputs));
    preimage.extend(tx.lock_time.to_consensus_u32().to_le_bytes());
    preimage.extend(1u32.to_le_bytes());
    digest(&preimage)
}

/// Checks that input `index` of `tx` spends the P2WPKH output `prevout` the way Litecoin Core's
/// standardness rules require: a `[signature, key]` witness, the key hashing to the program, a
/// strict low-S DER signature with `SIGHASH_ALL`, valid over the BIP-143 digest.
pub fn verify_p2wpkh_input(tx: &Transaction, index: usize, prevout: &TxOut) -> Result<(), String> {
    let script = prevout.script_pubkey.as_bytes();
    if !prevout.script_pubkey.is_p2wpkh() {
        return Err(format!(
            "prevout script {} is not P2WPKH",
            hex::encode(script)
        ));
    }
    let input = tx.input.get(index).ok_or("no such input")?;
    if !input.script_sig.is_empty() {
        return Err("P2WPKH spends carry an empty scriptSig".into());
    }
    let items: Vec<&[u8]> = input.witness.iter().collect();
    let [sig, key] = items[..] else {
        return Err(format!("witness has {} items, want 2", items.len()));
    };
    if hash160::Hash::hash(key).as_byte_array()[..] != script[2..] {
        return Err("witness key does not hash to the program".into());
    }
    let key = PublicKey::from_slice(key).map_err(|err| err.to_string())?;
    let Some((&0x01, der)) = sig.split_last() else {
        return Err("signature does not end in SIGHASH_ALL".into());
    };
    let signature = Signature::from_der(der).map_err(|err| err.to_string())?;
    if signature.serialize_der()[..] != *der {
        return Err("signature is not canonical DER".into());
    }
    let mut low = signature;
    low.normalize_s();
    if low != signature {
        return Err("signature has a high S".into());
    }
    let digest = Message::from_digest(bip143_sighash(tx, index, prevout));
    Secp256k1::verification_only()
        .verify_ecdsa(&digest, &signature, &key)
        .map_err(|err| err.to_string())
}
