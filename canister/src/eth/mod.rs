//! Ethereum addresses, Charms spells and storage, and the transactions the gas wallet signs.

mod address;
#[cfg(any(test, feature = "fixtures"))]
pub mod fixtures;
mod sign;
mod spell;
mod storage;
#[cfg(test)]
mod vectors;

use std::fmt;

pub use address::{EthAddress, address_of, parse_address};
pub use sign::{Eip1559, RecoverableSig, recoverable, spend_digest, spend_signature, tx_hash};
pub use spell::{
    CLAIM_PROOF_LEN, EthSpell, EthUtxoRef, ICharms, SPELL_VERSION, VerifierKey, beam_out_spell,
    call_spell, check_claim_proof, check_claim_signature, claim_spell, placeholder_anchor,
    placeholder_spell, transact_calldata,
};
pub use storage::{
    Head, IMPLEMENTATION_SLOT, Kind, TAG_T, ZkltcToken, app_key, beam_source_slot, decode_head,
    encode_head, head_slots, utxo_key,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EthError {
    AddressFormat,
    AddressChecksum,
    ZeroAddress,
    PublicKey,
    MalformedHead,
    AmountOverflow,
    ProofLength(usize),
    ProofVk,
    ProofInvalid,
    ProofSignature,
    VerifierKey,
    Signature,
    SignatureKey,
}

impl fmt::Display for EthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AddressFormat => f.write_str("an Ethereum address is 0x and 40 hex digits"),
            Self::AddressChecksum => f.write_str("mixed-case address fails its EIP-55 checksum"),
            Self::ZeroAddress => f.write_str("the zero address is not allowed"),
            Self::PublicKey => f.write_str("not a SEC1 secp256k1 public key"),
            Self::MalformedHead => f.write_str("head record does not match the Charms layout"),
            Self::AmountOverflow => f.write_str("zkLTC amounts overflow a uint64"),
            Self::ProofLength(len) => {
                write!(f, "a claim proof is {CLAIM_PROOF_LEN} bytes, got {len}")
            }
            Self::ProofVk => f.write_str("claim proof names another spell vk"),
            Self::ProofInvalid => f.write_str("claim proof does not verify"),
            Self::ProofSignature => {
                f.write_str("claim proof's BIP-340 signature does not verify under the pinned key")
            }
            Self::VerifierKey => f.write_str(
                "not a BIP-340 x-only key below the group order, as Bip340.isValidPubkey requires",
            ),
            Self::Signature => f.write_str("not a secp256k1 r and s"),
            Self::SignatureKey => f.write_str("signature does not recover the expected key"),
        }
    }
}
