//! What the relayer reads from and sends to Litecoin.

pub mod esplora;

use std::future::Future;

use crate::bridge::types::{FinalityProof, LtcOutPoint};

/// A txid or block hash, held in internal byte order, as display-order hex.
pub fn display_hex(hash: &[u8; 32]) -> String {
    let mut display = *hash;
    display.reverse();
    hex::encode(display)
}

/// An unspent output paying a watched script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptUtxo {
    pub outpoint: LtcOutPoint,
    pub value: u64,
    /// The confirming block's height, or `None` while the transaction is in the mempool.
    pub height: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStatus {
    /// Neither confirmed nor in the node's mempool.
    Unknown,
    Mempool,
    Confirmed {
        height: u64,
    },
}

/// What a broadcast did. A transaction the node already has, or one already confirmed, is not a
/// failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Broadcast {
    Accepted,
    Known,
    /// The node refused it, with its reason, such as a spent input or a fee too low to replace.
    Refused(String),
}

pub trait Litecoin {
    /// The unspent outputs paying `script`, confirmed and in the mempool.
    fn script_utxos(&self, script: &[u8]) -> impl Future<Output = anyhow::Result<Vec<ScriptUtxo>>>;

    /// Whether `txid`, in internal byte order, is confirmed, in the mempool, or unknown.
    fn tx_status(&self, txid: &[u8; 32]) -> impl Future<Output = anyhow::Result<TxStatus>>;

    /// The consensus-encoded transaction `txid`, in internal byte order.
    fn raw_tx(&self, txid: &[u8; 32]) -> impl Future<Output = anyhow::Result<Vec<u8>>>;

    /// The `finality_litecoin` proof that confirmed transaction `txid` is in its block.
    fn finality_proof(
        &self,
        txid: &[u8; 32],
    ) -> impl Future<Output = anyhow::Result<FinalityProof>>;

    /// The txid, in internal byte order, of the transaction spending `outpoint`, if any.
    fn spender(
        &self,
        outpoint: &LtcOutPoint,
    ) -> impl Future<Output = anyhow::Result<Option<[u8; 32]>>>;

    fn broadcast(&self, raw: &[u8]) -> impl Future<Output = anyhow::Result<Broadcast>>;

    /// The fee rate, in litoshis per 1,000 vB, that confirms within `blocks` blocks.
    fn feerate_kvb(&self, blocks: u32) -> impl Future<Output = anyhow::Result<u64>>;
}
