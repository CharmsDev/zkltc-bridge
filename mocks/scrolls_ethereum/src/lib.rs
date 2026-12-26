//! Test stand-in for `scrolls_ethereum`: certifies the beam-outs a test marks final.

use std::{cell::RefCell, collections::BTreeSet};

use candid::CandidType;
use serde::Deserialize;

/// What `scrolls_ethereum` charges for each certificate.
const SIGN_CYCLES: u128 = 5_000_000_000;
const SIGNATURE_LEN: usize = 1_280;

#[derive(CandidType, Deserialize)]
pub struct StorageProofArg {
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    pub proof: Vec<Vec<u8>>,
}

#[derive(CandidType, Deserialize)]
pub struct CertifyProofs {
    pub updates: Vec<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    pub finality: Vec<u8>,
    pub account_proof: Vec<Vec<u8>>,
    pub storage_proofs: Vec<StorageProofArg>,
}

thread_local! {
    static FINAL: RefCell<BTreeSet<[u8; 32]>> = RefCell::default();
}

/// Test control: `certify_final` certifies the beam-out `eth_tx_id` (32 bytes) from now on.
#[ic_cdk::update]
fn mark_final(eth_tx_id: Vec<u8>) {
    let eth_tx_id: [u8; 32] = eth_tx_id
        .try_into()
        .unwrap_or_else(|_| ic_cdk::trap("eth_tx_id must be 32 bytes"));
    FINAL.with_borrow_mut(|marked| marked.insert(eth_tx_id));
}

/// Answers `Ok` with a stand-in for the 1,280-byte Falcon-1024 signature: `eth_tx_id`
/// zero-padded to 1,280 bytes. Nothing verifies it. The proofs are ignored.
#[ic_cdk::update]
fn certify_final(eth_tx_id: Vec<u8>, _proofs: Option<CertifyProofs>) -> Result<Vec<u8>, String> {
    let eth_tx_id: [u8; 32] = eth_tx_id
        .try_into()
        .map_err(|_| "Input error: eth_tx_id must be 32 bytes".to_string())?;
    if !FINAL.with_borrow(|marked| marked.contains(&eth_tx_id)) {
        return Err("Input error: beam-out is not final".into());
    }
    let available = ic_cdk::api::msg_cycles_available();
    if available < SIGN_CYCLES {
        return Err(format!(
            "Input error: signing requires {SIGN_CYCLES} cycles, attached {available}"
        ));
    }
    ic_cdk::api::msg_cycles_accept(SIGN_CYCLES);
    let mut signature = eth_tx_id.to_vec();
    signature.resize(SIGNATURE_LEN, 0);
    Ok(signature)
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use std::path::Path;

    use candid_parser::utils::{CandidSource, service_equal};

    use super::*;

    #[test]
    fn committed_candid_matches_interface() {
        let committed = Path::new(env!("CARGO_MANIFEST_DIR")).join("scrolls_ethereum.did");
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
