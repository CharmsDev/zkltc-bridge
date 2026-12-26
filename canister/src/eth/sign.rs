use alloy_consensus::{SignableTransaction, TxEip1559, transaction::RlpEcdsaEncodableTx};
use alloy_primitives::{Signature, TxKind, U256, keccak256};
use k256::ecdsa::{self, RecoveryId, VerifyingKey};

use super::{EthAddress, EthError};

/// A type-2 transaction from the gas wallet. Value is always zero and the access list empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Eip1559 {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: EthAddress,
    pub data: Vec<u8>,
}

impl Eip1559 {
    pub fn signing_hash(&self) -> [u8; 32] {
        self.alloy().signature_hash().0
    }

    /// The EIP-2718 bytes `eth_sendRawTransaction` takes.
    pub fn encode_signed(&self, sig: &RecoverableSig) -> Vec<u8> {
        let mut raw = Vec::new();
        self.alloy().eip2718_encode(&sig.alloy(), &mut raw);
        raw
    }

    fn alloy(&self) -> TxEip1559 {
        TxEip1559 {
            chain_id: self.chain_id,
            nonce: self.nonce,
            gas_limit: self.gas_limit,
            max_fee_per_gas: self.max_fee_per_gas,
            max_priority_fee_per_gas: self.max_priority_fee_per_gas,
            to: TxKind::Call(self.to.alloy()),
            value: U256::ZERO,
            input: self.data.clone().into(),
            ..Default::default()
        }
    }
}

pub fn tx_hash(raw: &[u8]) -> [u8; 32] {
    keccak256(raw).0
}

/// The digest `CharmsApply._authorize` checks an input owner's signature against:
/// EIP-712 `Spend(bytes32 txId)` under the domain ("Charms", "1", chainId, proxy).
pub fn spend_digest(chain_id: u64, proxy: EthAddress, tx_id: &[u8; 32]) -> [u8; 32] {
    let domain_typehash = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    );
    let domain = keccak256(
        [
            domain_typehash,
            keccak256("Charms"),
            keccak256("1"),
            U256::from(chain_id).into(),
            proxy.alloy().into_word(),
        ]
        .concat(),
    );
    let spend = keccak256([keccak256("Spend(bytes32 txId)").as_slice(), tx_id].concat());
    keccak256([b"\x19\x01".as_slice(), domain.as_slice(), spend.as_slice()].concat()).0
}

/// A low-S secp256k1 signature with the parity that recovers the signer's key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoverableSig {
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub y_parity: bool,
}

impl RecoverableSig {
    fn alloy(&self) -> Signature {
        Signature::new(
            U256::from_be_bytes(self.r),
            U256::from_be_bytes(self.s),
            self.y_parity,
        )
    }
}

/// Completes a threshold ECDSA signature (`r ‖ s`, no recovery id) for Ethereum: normalizes S to
/// the low half, which OpenZeppelin `ECDSA` requires, and picks the parity whose recovered key is
/// `pubkey_sec1`.
pub fn recoverable(
    digest: &[u8; 32],
    sig: &[u8; 64],
    pubkey_sec1: &[u8],
) -> Result<RecoverableSig, EthError> {
    let key = VerifyingKey::from_sec1_bytes(pubkey_sec1).map_err(|_| EthError::PublicKey)?;
    let sig = ecdsa::Signature::from_slice(sig).map_err(|_| EthError::Signature)?;
    let sig = sig.normalize_s().unwrap_or(sig);
    let y_parity = [false, true]
        .into_iter()
        .find(|&odd| {
            VerifyingKey::recover_from_prehash(digest, &sig, RecoveryId::new(odd, false))
                .is_ok_and(|recovered| recovered == key)
        })
        .ok_or(EthError::SignatureKey)?;
    let (r, s) = sig.split_bytes();
    Ok(RecoverableSig {
        r: r.into(),
        s: s.into(),
        y_parity,
    })
}

/// The 65-byte `r ‖ s ‖ v` signature `transact` takes, with `v` 27 or 28.
pub fn spend_signature(sig: &RecoverableSig) -> [u8; 65] {
    let mut out = [0; 65];
    out[..32].copy_from_slice(&sig.r);
    out[32..64].copy_from_slice(&sig.s);
    out[64] = 27 + u8::from(sig.y_parity);
    out
}

#[cfg(test)]
mod tests {
    use alloy_consensus::{Signed, Transaction};
    use alloy_primitives::{B256, hex};
    use alloy_sol_types::{Eip712Domain, SolStruct, sol};
    use k256::ecdsa::SigningKey;

    use super::*;
    use crate::eth::address_of;

    sol! {
        struct Spend {
            bytes32 txId;
        }
    }

    const ORDER: U256 = U256::from_be_bytes(hex!(
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
    ));

    fn key(seed: &str) -> SigningKey {
        SigningKey::from_bytes(&keccak256(seed).0.into()).unwrap()
    }

    fn pubkey(key: &SigningKey) -> Vec<u8> {
        key.verifying_key().to_sec1_bytes().to_vec()
    }

    // Threshold ECDSA returns `r ‖ s` and no recovery id.
    fn threshold_sign(key: &SigningKey, digest: &[u8; 32]) -> ([u8; 64], bool) {
        let (sig, id) = key.sign_prehash_recoverable(digest).unwrap();
        (sig.to_bytes()[..].try_into().unwrap(), id.is_y_odd())
    }

    fn high_s(sig: &[u8; 64]) -> [u8; 64] {
        let mut out = *sig;
        let s = U256::from_be_slice(&sig[32..]);
        out[32..].copy_from_slice(&(ORDER - s).to_be_bytes::<32>());
        out
    }

    fn is_low_s(s: &[u8]) -> bool {
        U256::from_be_slice(s) <= ORDER >> 1
    }

    fn address(byte: u8) -> EthAddress {
        EthAddress::new([byte; 20]).unwrap()
    }

    fn digests() -> impl Iterator<Item = [u8; 32]> {
        (0u8..16).map(|i| keccak256([i]).0)
    }

    #[test]
    fn keeps_a_low_s_signature_and_finds_its_parity() {
        let key = key("gas wallet");
        let mut seen = [false; 2];
        for digest in digests() {
            let (sig, odd) = threshold_sign(&key, &digest);
            let completed = recoverable(&digest, &sig, &pubkey(&key)).unwrap();
            assert_eq!(
                (completed.r, completed.s),
                (sig[..32].try_into().unwrap(), sig[32..].try_into().unwrap())
            );
            assert_eq!(completed.y_parity, odd);
            seen[usize::from(odd)] = true;
        }
        assert_eq!(seen, [true, true]);
    }

    #[test]
    fn normalizes_a_high_s_signature_to_its_low_s_twin() {
        let key = key("gas wallet");
        for digest in digests() {
            let (sig, odd) = threshold_sign(&key, &digest);
            let high = high_s(&sig);
            assert!(!is_low_s(&high[32..]));
            let completed = recoverable(&digest, &high, &pubkey(&key)).unwrap();
            assert_eq!(completed.s, sig[32..]);
            assert_eq!(completed.y_parity, odd);
        }
    }

    #[test]
    fn accepts_an_uncompressed_public_key() {
        let key = key("gas wallet");
        let digest = keccak256("uncompressed").0;
        let (sig, odd) = threshold_sign(&key, &digest);
        let uncompressed = key.verifying_key().to_encoded_point(false);
        let completed = recoverable(&digest, &sig, uncompressed.as_bytes()).unwrap();
        assert_eq!(completed.y_parity, odd);
    }

    #[test]
    fn rejects_a_signature_by_another_key() {
        let digest = keccak256("spend").0;
        let (sig, _) = threshold_sign(&key("someone else"), &digest);
        assert_eq!(
            recoverable(&digest, &sig, &pubkey(&key("gas wallet"))),
            Err(EthError::SignatureKey)
        );
    }

    #[test]
    fn rejects_a_signature_over_another_digest() {
        let key = key("gas wallet");
        let (sig, _) = threshold_sign(&key, &keccak256("spend").0);
        assert_eq!(
            recoverable(&keccak256("other").0, &sig, &pubkey(&key)),
            Err(EthError::SignatureKey)
        );
    }

    #[test]
    fn rejects_malformed_signatures_and_keys() {
        let key = key("gas wallet");
        let digest = keccak256("spend").0;
        let (sig, _) = threshold_sign(&key, &digest);
        let mut zero_r = sig;
        zero_r[..32].fill(0);
        assert_eq!(
            recoverable(&digest, &zero_r, &pubkey(&key)),
            Err(EthError::Signature)
        );
        let mut r_past_order = sig;
        r_past_order[..32].copy_from_slice(&ORDER.to_be_bytes::<32>());
        assert_eq!(
            recoverable(&digest, &r_past_order, &pubkey(&key)),
            Err(EthError::Signature)
        );
        let x_past_prime = [[0x02].as_slice(), &[0xff; 32]].concat();
        assert_eq!(
            recoverable(&digest, &sig, &x_past_prime),
            Err(EthError::PublicKey)
        );
    }

    #[test]
    fn signed_transactions_recover_to_the_gas_wallet() {
        let key = key("gas wallet");
        let wallet = address_of(&pubkey(&key)).unwrap();
        let call = Eip1559 {
            chain_id: 1,
            nonce: 7,
            max_priority_fee_per_gas: 1_500_000_000,
            max_fee_per_gas: 30_000_000_000,
            gas_limit: 400_000,
            to: address(0x2d),
            data: vec![0xab; 100],
        };
        let cancel = Eip1559 {
            to: wallet,
            data: Vec::new(),
            gas_limit: 21_000,
            ..call.clone()
        };
        for tx in [call, cancel] {
            let digest = tx.signing_hash();
            let (sig, _) = threshold_sign(&key, &digest);
            for sig in [sig, high_s(&sig)] {
                let raw = tx.encode_signed(&recoverable(&digest, &sig, &pubkey(&key)).unwrap());
                assert_eq!(raw[0], 2);
                let signed = Signed::<TxEip1559>::eip2718_decode(&mut raw.as_slice()).unwrap();
                assert_eq!(signed.recover_signer().unwrap(), wallet.alloy());
                assert_eq!(signed.hash().0, tx_hash(&raw));
                assert!(is_low_s(&signed.signature().s().to_be_bytes::<32>()));
                let decoded = signed.tx();
                assert_eq!(decoded.chain_id, tx.chain_id);
                assert_eq!(decoded.nonce, tx.nonce);
                assert_eq!(
                    decoded.max_priority_fee_per_gas,
                    tx.max_priority_fee_per_gas
                );
                assert_eq!(decoded.max_fee_per_gas, tx.max_fee_per_gas);
                assert_eq!(decoded.gas_limit, tx.gas_limit);
                assert_eq!(decoded.to, TxKind::Call(tx.to.alloy()));
                assert_eq!(decoded.value, U256::ZERO);
                assert!(decoded.access_list.is_empty());
                assert_eq!(decoded.input(), tx.data.as_slice());
            }
        }
    }

    #[test]
    fn spend_digest_is_the_eip712_hash_under_the_charms_domain() {
        for (chain_id, proxy) in [
            (1, address(0x2d)),
            (11_155_111, address(0x2d)),
            (1, address(0x2e)),
        ] {
            let domain = Eip712Domain::new(
                Some("Charms".into()),
                Some("1".into()),
                Some(U256::from(chain_id)),
                Some(proxy.alloy()),
                None,
            );
            for tx_id in digests() {
                let expected = Spend { txId: tx_id.into() }.eip712_signing_hash(&domain);
                assert_eq!(spend_digest(chain_id, proxy, &tx_id), expected.0);
            }
        }
    }

    // OpenZeppelin `ECDSA.recover` rejects `v` outside 27 and 28 and S in the upper half.
    #[test]
    fn spend_signatures_recover_the_owner_with_v_27_or_28() {
        let key = key("deposit owner");
        let owner = address_of(&pubkey(&key)).unwrap();
        let mut seen = [false; 2];
        for tx_id in digests() {
            let digest = spend_digest(1, address(0x2d), &tx_id);
            let (sig, _) = threshold_sign(&key, &digest);
            let bytes =
                spend_signature(&recoverable(&digest, &high_s(&sig), &pubkey(&key)).unwrap());
            assert!(matches!(bytes[64], 27 | 28));
            assert!(is_low_s(&bytes[32..64]));
            seen[usize::from(bytes[64] - 27)] = true;
            let parsed = Signature::from_raw_array(&bytes).unwrap();
            assert_eq!(
                parsed
                    .recover_address_from_prehash(&B256::from(digest))
                    .unwrap(),
                owner.alloy()
            );
        }
        assert_eq!(seen, [true, true]);
    }
}
