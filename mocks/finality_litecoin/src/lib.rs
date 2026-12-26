//! Test stand-in for `finality_litecoin`: certifies the transactions a test marks final.

use std::{cell::RefCell, collections::BTreeMap};

use bitcoin::{Transaction, Txid, consensus::deserialize, hashes::Hash};
use candid::CandidType;
use serde::Deserialize;

/// What `finality_litecoin` charges for each certificate.
const CERTIFY_CYCLES: u128 = 5_000_000_000;
const SIGNATURE_LEN: usize = 1_280;

/// Input to `certify_final` across all PoW finality canisters.
#[derive(CandidType, Deserialize)]
pub struct FinalityProof {
    /// Consensus-encoded raw transaction bytes.
    #[serde(with = "serde_bytes")]
    pub tx: Vec<u8>,
    /// Zero-based transaction index within the block.
    pub tx_index: u32,
    /// Canonical block hash (32 bytes, internal byte order).
    #[serde(with = "serde_bytes")]
    pub block_hash: Vec<u8>,
    /// Sibling 32-byte Merkle branch hashes from leaf to root (internal byte order).
    pub merkle_branch: Vec<Vec<u8>>,
}

/// Finality certificate returned by `certify_final`.
#[derive(CandidType, Deserialize)]
pub struct FinalityCert {
    /// In place of the 1,280-byte Falcon-1024 signature: the txid (internal byte order) and the
    /// big-endian block height, zero-padded to 1,280 bytes. Nothing verifies it.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
    /// Height of the finalized canonical block containing the transaction.
    pub block_height: u64,
}

thread_local! {
    static FINAL: RefCell<BTreeMap<Txid, u64>> = RefCell::default();
}

/// Test control: `certify_final` certifies the transaction `txid` (32 bytes, internal byte order)
/// at `block_height` from now on.
#[ic_cdk::update]
fn mark_final(txid: Vec<u8>, block_height: u64) {
    let txid: [u8; 32] = txid
        .try_into()
        .unwrap_or_else(|_| ic_cdk::trap("txid must be 32 bytes"));
    FINAL.with_borrow_mut(|marked| marked.insert(Txid::from_byte_array(txid), block_height));
}

#[ic_cdk::update]
fn certify_final(proof: FinalityProof) -> Result<FinalityCert, String> {
    let available = ic_cdk::api::msg_cycles_available();
    if available < CERTIFY_CYCLES {
        return Err(format!(
            "Input error: certification requires {CERTIFY_CYCLES} cycles, attached {available}"
        ));
    }
    ic_cdk::api::msg_cycles_accept(CERTIFY_CYCLES);
    let tx: Transaction = deserialize(&proof.tx).map_err(|err| format!("Input error: {err}"))?;
    let txid = tx.compute_txid();
    let block_height = FINAL
        .with_borrow(|marked| marked.get(&txid).copied())
        .ok_or_else(|| format!("Input error: {txid} is not final"))?;
    let mut signature = [txid.as_byte_array().as_slice(), &block_height.to_be_bytes()].concat();
    signature.resize(SIGNATURE_LEN, 0);
    Ok(FinalityCert {
        signature,
        block_height,
    })
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use std::path::Path;

    use candid_parser::utils::{CandidSource, service_equal};

    use super::*;

    #[test]
    fn committed_candid_matches_interface() {
        let committed = Path::new(env!("CARGO_MANIFEST_DIR")).join("finality_litecoin.did");
        service_equal(
            CandidSource::Text(&__export_service()),
            CandidSource::File(&committed),
        )
        .unwrap_or_else(|err| {
            panic!(
                "{} differs from the generated interface: {err}\n{}",
                committed.display(),
                __export_service()
            )
        });
    }
}
