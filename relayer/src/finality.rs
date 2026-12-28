//! `finality_litecoin`'s canonical tip, which decides when `certify_final` can succeed.

use candid::{CandidType, Principal};
use serde::Deserialize;

use crate::ic::{Canister, IcError};

/// `certify_final` certifies a transaction once this many blocks sit on top of its block.
pub const FINAL_DEPTH: u64 = 24;

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TipInfo {
    pub height: u64,
    pub hash: Vec<u8>,
    pub chainwork: Vec<u8>,
    /// Unix seconds.
    pub time: u32,
}

pub async fn tip(ic: &impl Canister, finality: Principal) -> Result<TipInfo, IcError> {
    let arg = candid::encode_args(()).map_err(|err| IcError::Candid(err.to_string()))?;
    let reply = ic.call(finality, "tip", arg).await?;
    candid::decode_one(&reply).map_err(|err| IcError::Candid(format!("tip: {err}")))
}

/// Whether a transaction confirmed at `height` is final under `tip`.
pub fn is_final(height: u64, tip: u64) -> bool {
    tip.checked_sub(height)
        .is_some_and(|depth| depth >= FINAL_DEPTH)
}

/// Whether a transaction confirmed at `height` has at least one confirmation under `tip`.
pub fn is_confirmed(height: u64, tip: u64) -> bool {
    tip >= height
}
