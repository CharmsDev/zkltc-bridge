//! Beacon light client and Merkle Patricia proofs against its finalized execution state roots.

mod client;
#[cfg(any(test, feature = "fixtures"))]
pub mod fixtures;
mod proof;
#[cfg(test)]
mod tests;

use std::fmt;

pub use alloy_trie::TrieAccount;

pub use client::{FinalizedExec, GENESIS_TIME, LightClient, RETAINED_HEADERS, WS_PERIOD_EPOCHS};
pub use proof::{AccountProof, EthProofs, ProvenState, StorageProof, prove};

/// The light-client payload an error refers to. `Update(i)` is the `i`th entry of `updates_ssz`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payload {
    Bootstrap,
    Update(usize),
    Finality,
}

/// A `helios-consensus-core` check that a payload failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    CheckpointRoot,
    CurrentCommitteeProof,
    NextCommitteeProof,
    FinalityProof,
    ExecutionProof,
    Timestamp,
    Period,
    NotRelevant,
    Signature,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LightError {
    NoCheckpoint,
    OutsideWeakSubjectivity,
    Decode(Payload),
    Quorum(Payload, u64),
    Rejected(Payload, Rejection),
    NotAdvancing(Payload),
    UnknownBlock(u64),
    DuplicateAccount([u8; 20]),
    DuplicateSlot([u8; 20], [u8; 32]),
    StorageWithoutAccount([u8; 20]),
    AccountProof([u8; 20]),
    StorageProof([u8; 20], [u8; 32]),
}

impl fmt::Display for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bootstrap => f.write_str("bootstrap"),
            Self::Update(index) => write!(f, "light client update {index}"),
            Self::Finality => f.write_str("finality update"),
        }
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CheckpointRoot => "header root is not the checkpoint root",
            Self::CurrentCommitteeProof => "invalid current sync committee proof",
            Self::NextCommitteeProof => "invalid next sync committee proof",
            Self::FinalityProof => "invalid finality proof",
            Self::ExecutionProof => "invalid execution payload proof",
            Self::Timestamp => "slots are out of order or in the future",
            Self::Period => "signed in a sync committee period the client cannot verify",
            Self::NotRelevant => "attested header is not newer than the finalized header",
            Self::Signature => "invalid sync committee signature",
            Self::Other => "rejected by the light client",
        })
    }
}

impl fmt::Display for LightError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCheckpoint => f.write_str("the light client checkpoint is not set"),
            Self::OutsideWeakSubjectivity => {
                f.write_str("the finalized header is outside the weak subjectivity window")
            }
            Self::Decode(payload) => write!(f, "{payload} is not Electra SSZ"),
            Self::Quorum(payload, participants) => write!(
                f,
                "{payload} has {participants} of 512 sync committee signers, below two thirds"
            ),
            Self::Rejected(payload, rejection) => write!(f, "{payload}: {rejection}"),
            Self::NotAdvancing(payload) => {
                write!(f, "{payload} does not advance the light client")
            }
            Self::UnknownBlock(number) => {
                write!(f, "block {number} is not a retained finalized block")
            }
            Self::DuplicateAccount(address) => {
                write!(f, "two account proofs for 0x{}", hex::encode(address))
            }
            Self::DuplicateSlot(address, slot) => write!(
                f,
                "two storage proofs for 0x{} slot 0x{}",
                hex::encode(address),
                hex::encode(slot)
            ),
            Self::StorageWithoutAccount(address) => write!(
                f,
                "storage proof for 0x{} without its account proof",
                hex::encode(address)
            ),
            Self::AccountProof(address) => {
                write!(f, "invalid account proof for 0x{}", hex::encode(address))
            }
            Self::StorageProof(address, slot) => write!(
                f,
                "invalid storage proof for 0x{} slot 0x{}",
                hex::encode(address),
                hex::encode(slot)
            ),
        }
    }
}
