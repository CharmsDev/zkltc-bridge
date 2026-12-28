//! Typed calls to the `zkltc_bridge` canister.

pub mod types;

use std::fmt;

use candid::{CandidType, Principal, utils::ArgumentEncoder};
use serde::de::DeserializeOwned;

use crate::ic::{Canister, IcError};
use types::*;

/// Why a bridge call failed: the IC call itself, or the bridge's own `Error`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallError {
    Ic(IcError),
    Bridge(BridgeError),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ic(err) => write!(f, "{err}"),
            Self::Bridge(err) => write!(f, "{err:?}"),
        }
    }
}

impl std::error::Error for CallError {}

impl From<IcError> for CallError {
    fn from(err: IcError) -> Self {
        Self::Ic(err)
    }
}

pub type CallResult<T> = Result<T, CallError>;

#[derive(CandidType, serde::Deserialize)]
enum Reply<T> {
    Ok(T),
    Err(BridgeError),
}

/// The bridge canister at `id`, called through `ic`.
pub struct BridgeClient<C> {
    pub ic: C,
    pub id: Principal,
}

impl<C: Canister> BridgeClient<C> {
    pub fn new(ic: C, id: Principal) -> Self {
        Self { ic, id }
    }

    async fn raw<A: ArgumentEncoder, R: DeserializeOwned + CandidType>(
        &self,
        method: &str,
        args: A,
    ) -> Result<R, IcError> {
        let arg = candid::encode_args(args).map_err(|err| IcError::Candid(err.to_string()))?;
        let reply = self.ic.call(self.id, method, arg).await?;
        candid::decode_one(&reply).map_err(|err| IcError::Candid(format!("{method}: {err}")))
    }

    async fn result<A: ArgumentEncoder, R: DeserializeOwned + CandidType>(
        &self,
        method: &str,
        args: A,
    ) -> CallResult<R> {
        match self.raw::<A, Reply<R>>(method, args).await? {
            Reply::Ok(value) => Ok(value),
            Reply::Err(err) => Err(CallError::Bridge(err)),
        }
    }

    pub async fn config(&self) -> CallResult<InitArgs> {
        Ok(self.raw("config", ()).await?)
    }

    pub async fn controls(&self) -> CallResult<ControlsView> {
        Ok(self.raw("controls", ()).await?)
    }

    pub async fn eth_state(&self) -> CallResult<EthStateView> {
        Ok(self.raw("eth_state", ()).await?)
    }

    pub async fn fee_state(&self) -> CallResult<FeeState> {
        Ok(self.raw("fee_state", ()).await?)
    }

    /// Up to `limit` gas ledger entries from nonce `start` on.
    pub async fn gas_ledger(&self, start: u64, limit: u64) -> CallResult<Vec<GasEntry>> {
        Ok(self.raw("gas_ledger", (start, limit)).await?)
    }

    /// The route's held deposits, largest first, from `start` on.
    pub async fn held(
        &self,
        route: RouteId,
        start: Option<HeldDeposit>,
        limit: u64,
    ) -> CallResult<Vec<HeldDeposit>> {
        Ok(self
            .raw("held", (serde_bytes::ByteBuf::from(route.0), start, limit))
            .await?)
    }

    pub async fn order(&self, id: OrderId) -> CallResult<Option<OrderView>> {
        Ok(self.raw("order", (id,)).await?)
    }

    /// Up to `limit` orders from id `start` on.
    pub async fn orders(&self, start: OrderId, limit: u64) -> CallResult<Vec<OrderView>> {
        Ok(self.raw("orders", (start, limit)).await?)
    }

    /// The route to `dest`, stored or not. It writes nothing.
    pub async fn open_route(&self, dest: DestinationArg) -> CallResult<RouteView> {
        self.result("open_route", (dest,)).await
    }

    /// Up to `limit` stored routes from `start` on.
    pub async fn routes(&self, start: Option<RouteId>, limit: u64) -> CallResult<Vec<RouteView>> {
        let start = start.map(|id| serde_bytes::ByteBuf::from(id.0));
        Ok(self.raw("routes", (start, limit)).await?)
    }

    /// Up to `limit` treasury UTXOs from `start` on.
    pub async fn treasury(
        &self,
        start: Option<LtcOutPoint>,
        limit: u64,
    ) -> CallResult<TreasuryView> {
        Ok(self.raw("treasury", (start, limit)).await?)
    }

    /// Credits the final transaction in `proof`. `destinations` are the Ethereum destinations of
    /// the unstored routes whose deposit addresses it pays; the credit stores those routes.
    pub async fn credit_ltc(
        &self,
        proof: FinalityProof,
        spell: Option<Vec<u8>>,
        destinations: Vec<String>,
    ) -> CallResult<Credited> {
        let spell = spell.map(serde_bytes::ByteBuf::from);
        self.result("credit_ltc", (proof, spell, destinations))
            .await
    }

    /// Drops the credits of Litecoin transaction `txid` after a reorg. `txid` is in internal
    /// byte order.
    pub async fn drop_ltc_credit(&self, txid: [u8; 32]) -> CallResult<Dropped> {
        self.result("drop_ltc_credit", (txid.to_vec(),)).await
    }

    /// Credits `utxo`. `destination` is the Litecoin destination of its owner's route while
    /// that route is unstored; the credit stores it.
    pub async fn credit_eth(
        &self,
        utxo: EthUtxoRef,
        proofs: EthProofs,
        destination: Option<String>,
    ) -> CallResult<Credited> {
        self.result("credit_eth", (utxo, proofs, destination)).await
    }

    pub async fn open_order(&self, route: RouteId) -> CallResult<Vec<OrderId>> {
        self.result("open_order", (serde_bytes::ByteBuf::from(route.0),))
            .await
    }

    pub async fn sign_eth(&self, id: OrderId, proof: Option<Vec<u8>>) -> CallResult<SignedEth> {
        let proof = proof.map(serde_bytes::ByteBuf::from);
        self.result("sign_eth", (id, proof)).await
    }

    pub async fn cancel_eth(&self, nonce: u64) -> CallResult<SignedEth> {
        self.result("cancel_eth", (nonce,)).await
    }

    pub async fn prove_eth(&self, id: OrderId, proofs: EthProofs) -> CallResult<Order> {
        self.result("prove_eth", (id, proofs)).await
    }

    pub async fn report_delivered(&self, id: OrderId, tx: [u8; 32]) -> CallResult<Order> {
        self.result(
            "report_delivered",
            (id, serde_bytes::ByteBuf::from(tx.to_vec())),
        )
        .await
    }

    pub async fn prove_implementation(&self, proofs: EthProofs) -> CallResult<EthState> {
        self.result("prove_implementation", (proofs,)).await
    }

    pub async fn prove_ltc_final(&self, id: OrderId, proof: FinalityProof) -> CallResult<Order> {
        self.result("prove_ltc_final", (id, proof)).await
    }

    pub async fn certify_beam_out(
        &self,
        id: OrderId,
        proofs: Option<CertifyProofs>,
    ) -> CallResult<Order> {
        self.result("certify_beam_out", (id, proofs)).await
    }

    /// Builds and signs a recovery sweep of `survivors` back to the deposit address.
    pub async fn sign_lock_recovery(
        &self,
        id: OrderId,
        survivors: Vec<LtcOutPoint>,
    ) -> CallResult<Vec<u8>> {
        let reply: serde_bytes::ByteBuf =
            self.result("sign_lock_recovery", (id, survivors)).await?;
        Ok(reply.into_vec())
    }

    /// Abandons a Recover order once its sweep is final.
    pub async fn prove_lock_recovery(&self, id: OrderId, cert: FinalityProof) -> CallResult<Order> {
        self.result("prove_lock_recovery", (id, cert)).await
    }

    /// Signs the lock `tx` with its off-chain `spell` and returns the signed transaction.
    pub async fn sign_lock(&self, id: OrderId, tx: Vec<u8>, spell: Vec<u8>) -> CallResult<Vec<u8>> {
        let reply: serde_bytes::ByteBuf = self
            .result(
                "sign_lock",
                (
                    id,
                    serde_bytes::ByteBuf::from(tx),
                    serde_bytes::ByteBuf::from(spell),
                ),
            )
            .await?;
        Ok(reply.into_vec())
    }

    /// Signs the unlock `tx` with its off-chain `spell` and the transactions that created its
    /// scroll inputs, and returns the signed transaction.
    pub async fn sign_unlock(
        &self,
        id: OrderId,
        tx: Vec<u8>,
        spell: Vec<u8>,
        scroll_txs: Vec<Vec<u8>>,
    ) -> CallResult<Vec<u8>> {
        let scroll_txs: Vec<serde_bytes::ByteBuf> = scroll_txs
            .into_iter()
            .map(serde_bytes::ByteBuf::from)
            .collect();
        let reply: serde_bytes::ByteBuf = self
            .result(
                "sign_unlock",
                (
                    id,
                    serde_bytes::ByteBuf::from(tx),
                    serde_bytes::ByteBuf::from(spell),
                    scroll_txs,
                ),
            )
            .await?;
        Ok(reply.into_vec())
    }

    /// Submits light client updates in order, then a finality update. Returns the new finalized
    /// execution block.
    pub async fn submit_eth_updates(
        &self,
        updates: Vec<Vec<u8>>,
        finality: Vec<u8>,
    ) -> CallResult<u64> {
        let updates: Vec<serde_bytes::ByteBuf> = updates
            .into_iter()
            .map(serde_bytes::ByteBuf::from)
            .collect();
        self.result(
            "submit_eth_updates",
            (updates, serde_bytes::ByteBuf::from(finality)),
        )
        .await
    }

    pub async fn post_fee_inputs(&self, inputs: FeeInputs) -> CallResult<()> {
        self.result("post_fee_inputs", (inputs,)).await
    }
}
