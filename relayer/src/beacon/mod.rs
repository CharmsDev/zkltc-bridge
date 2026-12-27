//! What the relayer reads from the Ethereum Beacon API for the canister's light client.

pub mod api;

use std::future::Future;

/// A `LightClientFinalityUpdate`, with the facts the relayer needs to decide whether it advances
/// the canister's light client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalityUpdate {
    /// SSZ bytes, as `submit_eth_updates` takes them.
    pub ssz: Vec<u8>,
    /// The sync committee period of the attested header.
    pub period: u64,
    /// The finalized execution block number.
    pub execution_block: u64,
}

pub trait Beacon {
    /// SSZ `LightClientUpdate`s for up to `count` periods from `start_period`, oldest first.
    fn updates(
        &self,
        start_period: u64,
        count: u64,
    ) -> impl Future<Output = anyhow::Result<Vec<Vec<u8>>>>;

    fn finality_update(&self) -> impl Future<Output = anyhow::Result<FinalityUpdate>>;
}
