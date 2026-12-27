//! Builds the Litecoin lock and unlock transactions and the Ethereum claim proof, and proves their
//! spells on teeVM. The canister checks everything this module produces before it signs.

pub mod build;
pub mod charms;
pub mod teevm;

use std::future::Future;

use crate::bridge::types::{EthAddress, EthUtxoRef, LtcFinal, LtcOutPoint, OrderId};

pub use self::charms::{CharmsProver, Deployment};
pub use crate::ethereum::EthRecord;
pub use build::{Zkltc, app_vk};
pub use teevm::TeeVm;

/// A Litecoin transaction and the off-chain spell its commitment output names. A spell proof
/// covers its previous transactions, and one that commits to a spell verifies only with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LtcTx {
    /// The consensus-encoded transaction.
    pub raw: Vec<u8>,
    /// Present exactly when the transaction carries a spell commitment.
    pub spell: Option<Vec<u8>>,
}

/// The lock the canister's `check_lock` accepts for one order at one miner fee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockPlan {
    pub order: OrderId,
    /// The order's deposit outpoints and values, in the order's order.
    pub deposits: Vec<(LtcOutPoint, u64)>,
    /// The transactions that created the deposits.
    pub deposit_txs: Vec<LtcTx>,
    /// The route's P2WPKH deposit `scriptPubKey`.
    pub deposit_script: Vec<u8>,
    pub treasury_script: Vec<u8>,
    pub net: u64,
    pub fee: u64,
    pub dust: u64,
    pub miner_fee: u64,
    pub placeholder: EthUtxoRef,
}

/// A scroll the unlock can spend, with the transaction that created it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scroll {
    pub outpoint: LtcOutPoint,
    pub value: u64,
    pub creating_tx: LtcTx,
}

/// The unlock the canister's `check_unlock` accepts for one order at one miner fee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlockPlan {
    pub order: OrderId,
    pub anchor: LtcOutPoint,
    pub anchor_value: u64,
    /// The transaction that created the anchor.
    pub anchor_tx: LtcTx,
    /// The beam-out's Ethereum transaction id, the anchor's beam source.
    pub beam_tx_id: [u8; 32],
    /// The `scrolls_ethereum` certificate that the beam-out is final.
    pub beam_signature: Vec<u8>,
    /// The beam-out record. Its id is `beam_tx_id`.
    pub beam_out: EthRecord,
    /// The records that created the beam-out's inputs, in any order.
    pub beam_inputs: Vec<EthRecord>,
    pub treasury_script: Vec<u8>,
    pub dest_script: Vec<u8>,
    pub gross: u64,
    pub net: u64,
    pub fee: u64,
    pub miner_fee: u64,
    /// Scrolls holding at least `gross`, in input order.
    pub scrolls: Vec<Scroll>,
}

/// The claim spell for one order: it spends the placeholder, takes the lock's beamed output as
/// its beam source, and pays `net` zkLTC to `dest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimPlan {
    pub order: OrderId,
    pub placeholder: EthUtxoRef,
    /// The gas wallet that sent the placeholder. With the order id it fixes the placeholder's
    /// anchor.
    pub gas_wallet: EthAddress,
    pub dest: EthAddress,
    pub net: u64,
    /// The final lock transaction and its off-chain spell.
    pub lock_tx: Vec<u8>,
    pub lock_spell: Vec<u8>,
    pub lock: LtcFinal,
}

/// A Litecoin transaction the canister has yet to sign, and its proven off-chain spell, which the
/// transaction's last output commits to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpellTx {
    pub tx: Vec<u8>,
    pub spell: Vec<u8>,
}

pub trait Prover {
    fn lock(&self, plan: &LockPlan) -> impl Future<Output = anyhow::Result<SpellTx>>;

    /// The unlock with teeVM's signature on every scroll input. Only the anchor input is left
    /// for the canister to sign.
    fn unlock(&self, plan: &UnlockPlan) -> impl Future<Output = anyhow::Result<SpellTx>>;

    /// The claim proof `sign_eth` takes: `SPELL_VK`, the BIP-340 signature, and the Falcon
    /// proof.
    fn claim(&self, plan: &ClaimPlan) -> impl Future<Output = anyhow::Result<Vec<u8>>>;
}
