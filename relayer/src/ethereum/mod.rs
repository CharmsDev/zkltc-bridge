//! What the relayer reads from and sends to Ethereum.

pub mod rpc;
pub mod slots;

use std::future::Future;

use crate::bridge::types::{EthAddress, EthFees, EthProofs, EthUtxoRef};

/// What a broadcast did. A transaction the node already has, or a nonce already used, is not a
/// failure: the canister learns the outcome from proofs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Broadcast {
    Accepted,
    Known,
    /// The node refused it, with its reason.
    Refused(String),
}

/// The accounts and storage slots to prove. Every address in `storage` also gets an account
/// proof, since its storage proofs hang off the account's storage root.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProofRequest {
    pub accounts: Vec<[u8; 20]>,
    pub storage: Vec<([u8; 20], Vec<[u8; 32]>)>,
}

/// A Charms record on Ethereum, as the proxy's `Transaction(txId, anchor, spell)` event reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EthRecord {
    /// Zero unless the record spends no inputs.
    pub anchor: [u8; 32],
    /// The spell's canonical CBOR.
    pub spell: Vec<u8>,
}

pub trait Ethereum {
    /// Every UTXO of app `app_key` that `owner` holds at `block`, from `ICharms.utxosOf`.
    fn utxos_of(
        &self,
        app_key: [u8; 32],
        owner: EthAddress,
        block: u64,
    ) -> impl Future<Output = anyhow::Result<Vec<EthUtxoRef>>>;

    /// `eth_getProof` results for `request` at `block`.
    fn proofs(
        &self,
        block: u64,
        request: &ProofRequest,
    ) -> impl Future<Output = anyhow::Result<EthProofs>>;

    fn broadcast(&self, raw: &[u8]) -> impl Future<Output = anyhow::Result<Broadcast>>;

    /// Whether `tx_hash` has a successful receipt in a block, which is one confirmation.
    fn included(&self, tx_hash: [u8; 32]) -> impl Future<Output = anyhow::Result<bool>>;

    /// EIP-1559 fees that land a transaction in the next few blocks.
    fn fees(&self) -> impl Future<Output = anyhow::Result<EthFees>>;

    /// The Charms record `tx_id`, from the proxy's `Transaction` event, if one was emitted at or
    /// before `block`. `tx_hash` is the Ethereum transaction that emitted it, when the caller has
    /// that hash.
    fn record(
        &self,
        tx_id: [u8; 32],
        block: u64,
        tx_hash: Option<[u8; 32]>,
    ) -> impl Future<Output = anyhow::Result<Option<EthRecord>>>;

    /// One `eth_getLogs` window of at most 10 blocks ending at `to`.
    fn record_window(
        &self,
        tx_id: [u8; 32],
        to: u64,
    ) -> impl Future<Output = anyhow::Result<Option<EthRecord>>>;
}
