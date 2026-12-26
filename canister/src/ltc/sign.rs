use bitcoin::{
    Amount, EcdsaSighashType, FeeRate, Script, Transaction, Witness,
    hashes::Hash,
    secp256k1::ecdsa::Signature,
    sighash::{P2wpkhError, SighashCache},
};

use super::{LtcError, p2wpkh_script};

/// Witness weight of a P2WPKH spend: the item count, a DER signature of at most 72 bytes with its
/// sighash byte, and a 33-byte key, each with its length prefix.
pub const P2WPKH_WITNESS_WEIGHT: u64 = 108;

/// Litecoin Core's default `-dustrelayfee`, ten times Bitcoin's.
const DUST_RELAY_FEE: FeeRate = FeeRate::from_sat_per_vb_u32(30);

/// The smallest value Litecoin Core relays in an output paying `script`.
pub fn dust_limit(script: &Script) -> u64 {
    script.minimal_non_dust_custom(DUST_RELAY_FEE).to_sat()
}

/// The BIP-143 `SIGHASH_ALL` digest of input `index` spending `value` litoshis from the P2WPKH
/// output of `pubkey`.
pub fn p2wpkh_sighash(
    tx: &Transaction,
    index: usize,
    pubkey: &[u8; 33],
    value: u64,
) -> Result<[u8; 32], LtcError> {
    segwit_sighash(
        &mut SighashCache::new(tx),
        index,
        &p2wpkh_script(pubkey),
        value,
    )
}

pub(super) fn segwit_sighash(
    cache: &mut SighashCache<&Transaction>,
    index: usize,
    script: &Script,
    value: u64,
) -> Result<[u8; 32], LtcError> {
    cache
        .p2wpkh_signature_hash(
            index,
            script,
            Amount::from_sat(value),
            EcdsaSighashType::All,
        )
        .map(|sighash| sighash.to_byte_array())
        .map_err(|err| match err {
            P2wpkhError::NotP2wpkhScript => LtcError::NotP2wpkh,
            _ => LtcError::InputIndex(index),
        })
}

/// The strict DER encoding of a compact `r || s` signature with `s` normalized to the low half,
/// without the sighash byte.
pub fn der_low_s(sig: &[u8; 64]) -> Result<Vec<u8>, LtcError> {
    let mut sig = Signature::from_compact(sig).map_err(|_| LtcError::Signature)?;
    sig.normalize_s();
    Ok(sig.serialize_der().to_vec())
}

/// Sets the witness of input `index` to spend a P2WPKH output of `pubkey` with `SIGHASH_ALL`.
pub fn set_p2wpkh_witness(
    tx: &mut Transaction,
    index: usize,
    sig: &[u8; 64],
    pubkey: &[u8; 33],
) -> Result<(), LtcError> {
    let mut sig = der_low_s(sig)?;
    sig.push(EcdsaSighashType::All as u8);
    let input = tx.input.get_mut(index).ok_or(LtcError::InputIndex(index))?;
    input.witness = Witness::from_slice(&[sig.as_slice(), pubkey.as_slice()]);
    Ok(())
}

/// An upper bound on the virtual size of `tx` once input `i` carries a witness of at most
/// `witness_weights[i]` weight units, its item count included. Witnesses already on `tx` do not
/// count.
pub fn vsize_bound(tx: &Transaction, witness_weights: &[u64]) -> u64 {
    let segwit_marker_and_flag = 2;
    let weight =
        tx.base_size() as u64 * 4 + segwit_marker_and_flag + witness_weights.iter().sum::<u64>();
    weight.div_ceil(4)
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        Amount, OutPoint, PubkeyHash, ScriptBuf, ScriptHash, TxIn, TxOut, Txid,
        absolute::LockTime,
        consensus::{deserialize, serialize},
        secp256k1::SecretKey,
        transaction::Version,
    };

    use super::*;
    use crate::ltc::fixtures;

    const NATIVE_UNSIGNED: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";
    const NATIVE_SIGNED: &str = "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f00000000494830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee0121025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee635711000000";
    const NATIVE_KEY: &str = "619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9";
    const NATIVE_PUBKEY: &str =
        "025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357";
    const NATIVE_SIGHASH: &str = "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670";
    const NATIVE_DER: &str = "304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee";

    const NESTED_UNSIGNED: &str = "0100000001db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a54770100000000feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac92040000";
    const NESTED_KEY: &str = "eb696a065ef48a2192da5b28b694f87544b30fae8327c4510137a922f32c6dcf";
    const NESTED_PUBKEY: &str =
        "03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873";
    const NESTED_SIGHASH: &str = "64f3b0f4dd2bb3aa1ce8566d220cc74dda9df97d8490cc81d89d735c92e59fb6";
    const NESTED_DER: &str = "3044022047ac8e878352d3ebbde1c94ce3a10d057c24175747116f8288e5d794d12d482f0220217f36a485cae903c713331d877c1f64677e3622ad4010726870540656fe9dcb";

    fn tx(hex: &str) -> Transaction {
        deserialize(&hex::decode(hex).unwrap()).unwrap()
    }

    fn bytes<const N: usize>(hex: &str) -> [u8; N] {
        hex::decode(hex).unwrap().try_into().unwrap()
    }

    fn compact(der: &str) -> [u8; 64] {
        Signature::from_der(&hex::decode(der).unwrap())
            .unwrap()
            .serialize_compact()
    }

    /// The same signature with `s` replaced by `n - s`.
    fn high_s(sig: [u8; 64]) -> [u8; 64] {
        let s = SecretKey::from_slice(&sig[32..]).unwrap().negate();
        let mut high = sig;
        high[32..].copy_from_slice(&s.secret_bytes());
        high
    }

    #[test]
    fn bip143_keys_match_their_published_public_keys() {
        assert_eq!(
            fixtures::public_key(&bytes(NATIVE_KEY)),
            bytes(NATIVE_PUBKEY)
        );
        assert_eq!(
            fixtures::public_key(&bytes(NESTED_KEY)),
            bytes(NESTED_PUBKEY)
        );
    }

    #[test]
    fn bip143_native_p2wpkh_sighash() {
        let tx = tx(NATIVE_UNSIGNED);
        assert_eq!(
            p2wpkh_sighash(&tx, 1, &bytes(NATIVE_PUBKEY), 600_000_000),
            Ok(bytes(NATIVE_SIGHASH))
        );
    }

    #[test]
    fn bip143_p2sh_p2wpkh_sighash() {
        let tx = tx(NESTED_UNSIGNED);
        assert_eq!(
            p2wpkh_sighash(&tx, 0, &bytes(NESTED_PUBKEY), 1_000_000_000),
            Ok(bytes(NESTED_SIGHASH))
        );
    }

    #[test]
    fn sighash_commits_to_the_input_value() {
        let tx = tx(NATIVE_UNSIGNED);
        assert_ne!(
            p2wpkh_sighash(&tx, 1, &bytes(NATIVE_PUBKEY), 600_000_001),
            Ok(bytes(NATIVE_SIGHASH))
        );
    }

    #[test]
    fn sighash_rejects_a_missing_input() {
        let tx = tx(NATIVE_UNSIGNED);
        assert_eq!(
            p2wpkh_sighash(&tx, 2, &bytes(NATIVE_PUBKEY), 600_000_000),
            Err(LtcError::InputIndex(2))
        );
    }

    #[test]
    fn reference_sighash_matches_bip143() {
        let native = tx(NATIVE_UNSIGNED);
        let prevout = TxOut {
            value: Amount::from_sat(600_000_000),
            script_pubkey: p2wpkh_script(&bytes(NATIVE_PUBKEY)),
        };
        assert_eq!(
            fixtures::bip143_sighash(&native, 1, &prevout),
            bytes(NATIVE_SIGHASH)
        );
        let nested = tx(NESTED_UNSIGNED);
        let prevout = TxOut {
            value: Amount::from_sat(1_000_000_000),
            script_pubkey: p2wpkh_script(&bytes(NESTED_PUBKEY)),
        };
        assert_eq!(
            fixtures::bip143_sighash(&nested, 0, &prevout),
            bytes(NESTED_SIGHASH)
        );
    }

    #[test]
    fn der_low_s_reproduces_bip143_signatures() {
        for der in [NATIVE_DER, NESTED_DER] {
            let sig = compact(der);
            assert_eq!(der_low_s(&sig), Ok(hex::decode(der).unwrap()));
            assert_eq!(der_low_s(&high_s(sig)), Ok(hex::decode(der).unwrap()));
        }
    }

    #[test]
    fn der_low_s_rejects_scalars_out_of_range() {
        assert_eq!(der_low_s(&[0xff; 64]), Err(LtcError::Signature));
    }

    #[test]
    fn assembles_the_bip143_signed_transaction() {
        let signed = tx(NATIVE_SIGNED);
        for sig in [compact(NATIVE_DER), high_s(compact(NATIVE_DER))] {
            let mut tx = tx(NATIVE_UNSIGNED);
            tx.input[0].script_sig = signed.input[0].script_sig.clone();
            set_p2wpkh_witness(&mut tx, 1, &sig, &bytes(NATIVE_PUBKEY)).unwrap();
            assert_eq!(hex::encode(serialize(&tx)), NATIVE_SIGNED);
        }
    }

    #[test]
    fn set_witness_rejects_a_missing_input() {
        let mut tx = tx(NATIVE_UNSIGNED);
        assert_eq!(
            set_p2wpkh_witness(&mut tx, 2, &compact(NATIVE_DER), &bytes(NATIVE_PUBKEY)),
            Err(LtcError::InputIndex(2))
        );
    }

    #[test]
    fn assembled_signatures_verify_against_the_sighash() {
        let secret = fixtures::DEPOSIT_KEY;
        let pubkey = fixtures::public_key(&secret);
        let prevout = TxOut {
            value: Amount::from_sat(70_000),
            script_pubkey: p2wpkh_script(&pubkey),
        };
        let mut tx = tx(NATIVE_UNSIGNED);
        for index in 0..tx.input.len() {
            let sighash = p2wpkh_sighash(&tx, index, &pubkey, 70_000).unwrap();
            let sig = high_s(fixtures::sign(&secret, &sighash));
            set_p2wpkh_witness(&mut tx, index, &sig, &pubkey).unwrap();
        }
        for index in 0..tx.input.len() {
            assert_eq!(fixtures::verify_p2wpkh_input(&tx, index, &prevout), Ok(()));
        }
        let other_value = TxOut {
            value: Amount::from_sat(70_001),
            ..prevout
        };
        assert!(fixtures::verify_p2wpkh_input(&tx, 0, &other_value).is_err());
    }

    #[test]
    fn vsize_bound_covers_signed_p2wpkh_spends() {
        let secret = fixtures::DEPOSIT_KEY;
        let pubkey = fixtures::public_key(&secret);
        for inputs in 1..=4u32 {
            let mut tx = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: (0..inputs)
                    .map(|vout| TxIn {
                        previous_output: OutPoint::new(Txid::from_byte_array([9; 32]), vout),
                        ..TxIn::default()
                    })
                    .collect(),
                output: vec![TxOut {
                    value: Amount::from_sat(1),
                    script_pubkey: p2wpkh_script(&pubkey),
                }],
            };
            let weights = vec![P2WPKH_WITNESS_WEIGHT; tx.input.len()];
            let bound = vsize_bound(&tx, &weights);
            assert_eq!(bound, 42 + 68 * u64::from(inputs));
            for index in 0..tx.input.len() {
                let sighash = p2wpkh_sighash(&tx, index, &pubkey, 1).unwrap();
                set_p2wpkh_witness(&mut tx, index, &fixtures::sign(&secret, &sighash), &pubkey)
                    .unwrap();
            }
            assert!(tx.vsize() as u64 <= bound);
            assert_eq!(vsize_bound(&tx, &weights), bound);
        }
    }

    #[test]
    fn dust_limits_match_litecoin_core() {
        let hash = [7; 20];
        for (script, dust) in [
            (p2wpkh_script(&[2; 33]), 2_940),
            (
                ScriptBuf::from_bytes([&[0x51, 0x20][..], &[7; 32]].concat()),
                3_300,
            ),
            (
                ScriptBuf::from_bytes([&[0x00, 0x20][..], &[7; 32]].concat()),
                3_300,
            ),
            (
                ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(hash)),
                5_460,
            ),
            (
                ScriptBuf::new_p2sh(&ScriptHash::from_byte_array(hash)),
                5_400,
            ),
            (ScriptBuf::new_op_return([1]), 0),
        ] {
            assert_eq!(dust_limit(&script), dust, "{script}");
        }
    }
}
