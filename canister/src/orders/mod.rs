//! The order state machine and the endpoints that drive it.
//!
//! An endpoint checks the caller, loads state, verifies the evidence, and computes the next state
//! before its first await. Before it awaits the threshold signer it stores the digests it will
//! sign and appends `SignRequested`, so a retry after any failure signs the same digests. After an
//! await it reloads and commits, so a call that fails or traps after an await leaves the order
//! where the last commit put it.

mod admin;
mod credit;
mod ethereum;
mod guard;
mod litecoin;
#[cfg(test)]
mod tests;

use std::{fmt, future::Future};

use bitcoin::{Script, ScriptBuf};
use candid::{CandidType, Deserialize, Principal};
use charms_client::utxo_id_hash;
use charms_data::{TxId, UtxoId};
use futures::future::join_all;

pub use admin::{
    post_fee_inputs, reset_sign_budget, set_cold_address, set_eth_checkpoint, set_fee_bounds,
    set_implementation, set_relayers, submit_eth_updates, withdraw_treasury,
};
pub use credit::{Credited, credit_eth, credit_ltc, open_order, open_route, salt};
pub use ethereum::{SignedEth, cancel_eth, prove_eth, prove_implementation, sign_eth};
pub use guard::{Guard, Lock};
pub use litecoin::{
    certify_beam_out, lock_rules, prove_ltc_final, sign_lock, sign_unlock, unlock_rules,
};

use crate::{
    audit::{self, AuditEvent},
    calls::{CallError, CertifyProofs, FinalityCert, FinalityProof},
    config,
    ecdsa::DerivationPath,
    eth::{self, EthAddress, ZkltcToken},
    fees::{self, Direction, FeeInputs},
    light::{self, EthProofs, ProvenState},
    ltc::{self, SpellPins, ZkltcApps},
    model::{
        Authorized, Controls, Destination, FeeState, ImplementationProof, LtcOutPoint, Order,
        OrderId, PublicKey, Route, RouteId,
    },
    state,
};

/// How far behind the light client's newest block an implementation proof may be for locks and
/// beam-outs to sign.
pub const IMPLEMENTATION_MAX_AGE_BLOCKS: u64 = 96;
/// How long before now the implementation proof's block may be, at one block per 12-second slot.
pub const IMPLEMENTATION_MAX_AGE_SECS: u64 = IMPLEMENTATION_MAX_AGE_BLOCKS * 12;
/// The most scroll inputs an unlock may spend.
pub const MAX_SCROLL_INPUTS: usize = 16;
/// The most threshold signatures a call requests at once. A key's signing queue holds 20
/// requests, shared by every canister on the signing subnet.
pub const SIGN_BATCH: usize = 8;

/// What an endpoint needs from the Internet Computer.
pub trait Host {
    /// Seconds since the Unix epoch.
    fn now(&self) -> u64;
    /// Nanoseconds since the Unix epoch.
    fn now_ns(&self) -> u64;
    fn caller(&self) -> Principal;
    fn is_controller(&self, principal: &Principal) -> bool;
    fn public_key(
        &self,
        path: &DerivationPath,
    ) -> impl Future<Output = Result<[u8; 33], CallError>>;
    fn sign(
        &self,
        path: &DerivationPath,
        digest: &[u8; 32],
    ) -> impl Future<Output = Result<[u8; 64], CallError>>;
    fn certify_litecoin(
        &self,
        proof: &FinalityProof,
    ) -> impl Future<Output = Result<FinalityCert, CallError>>;
    fn certify_beam_out(
        &self,
        tx_id: &[u8; 32],
        proofs: Option<&CertifyProofs>,
    ) -> impl Future<Output = Result<Vec<u8>, CallError>>;
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Unauthorized,
    /// Another call for the same order, or a treasury withdrawal, is in flight.
    Busy,
    NotFound(String),
    /// The order is not in a step this method serves.
    WrongStep(String),
    /// A precondition that time or the relayer may satisfy: fresh fee inputs, a free nonce, the
    /// sign budget, a pin.
    Waiting(String),
    /// Locks and beam-outs wait for a fresh implementation proof that matches the pin.
    Paused(String),
    /// The evidence or the transaction breaks a rule.
    Rejected(String),
    /// A call to another canister or the threshold signer failed.
    Call(String),
}

impl From<CallError> for Error {
    fn from(err: CallError) -> Self {
        Self::Call(err.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("unauthorized"),
            Self::Busy => f.write_str("busy"),
            Self::NotFound(what) => write!(f, "not found: {what}"),
            Self::WrongStep(step) => write!(f, "wrong step: {step}"),
            Self::Waiting(why) => write!(f, "waiting: {why}"),
            Self::Paused(why) => write!(f, "paused: {why}"),
            Self::Rejected(why) => write!(f, "rejected: {why}"),
            Self::Call(err) => write!(f, "call failed: {err}"),
        }
    }
}

fn rejected(err: impl fmt::Display) -> Error {
    Error::Rejected(err.to_string())
}

fn waiting(err: impl fmt::Display) -> Error {
    Error::Waiting(err.to_string())
}

fn wrong_step(order: &Order) -> Error {
    Error::WrongStep(order.step.name().to_string())
}

/// Allow-listed relayers and controllers.
fn require_relayer(host: &impl Host) -> Result<(), Error> {
    let caller = host.caller();
    if host.is_controller(&caller) || state::controls().relayers.contains(&caller) {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}

fn require_controller(host: &impl Host) -> Result<(), Error> {
    if host.is_controller(&host.caller()) {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}

fn audit(host: &impl Host, event: AuditEvent) {
    audit::record(host.now_ns(), host.caller(), event);
}

fn step_advanced(host: &impl Host, id: OrderId, order: &Order) {
    audit(
        host,
        AuditEvent::StepAdvanced {
            order: id,
            step: order.step.name().to_string(),
        },
    );
}

fn load_order(id: OrderId) -> Result<Order, Error> {
    state::order(id).ok_or_else(|| Error::NotFound(format!("order {id}")))
}

fn load_route(id: &RouteId) -> Result<Route, Error> {
    state::route(id).ok_or_else(|| Error::NotFound(format!("route {}", hex::encode(id.0))))
}

fn direction(dest: &Destination) -> Direction {
    match dest {
        Destination::Ethereum(_) => Direction::ToEth,
        Destination::Litecoin(_) => Direction::ToLtc,
    }
}

fn deposit_path(dest: &Destination) -> DerivationPath {
    match dest {
        Destination::Ethereum(address) => DerivationPath::ltc_deposit(address),
        Destination::Litecoin(script) => DerivationPath::eth_deposit(Script::from_bytes(script)),
    }
}

fn pins() -> Result<SpellPins, Error> {
    config::read(
        |config| match (config.spell_vk, &config.v16_falcon_pubkey) {
            (Some(vk), Some(key)) => Ok(SpellPins {
                spell_vk: vk.0,
                falcon_pubkey: key.as_bytes().to_vec(),
            }),
            _ => Err(Error::Waiting(
                "spell_vk and v16_falcon_pubkey are not pinned".to_string(),
            )),
        },
    )
}

fn token() -> Result<ZkltcToken, Error> {
    config::read(|config| {
        config.zkltc_identity.map(|identity| ZkltcToken {
            identity: identity.0,
            vk: config.zkltc_vk.0,
        })
    })
    .ok_or_else(|| Error::Waiting("zkltc_identity is not pinned".to_string()))
}

fn apps(token: &ZkltcToken) -> ZkltcApps {
    ZkltcApps::new(token.identity, token.vk)
}

fn chain() -> (u64, EthAddress) {
    config::read(|config| (config.ethereum_chain_id, config.charms_proxy))
}

/// The clamped posted fee inputs, or `Waiting` when bounds are unset or the inputs are stale.
fn current_inputs(fee_state: &FeeState, now: u64) -> Result<FeeInputs, Error> {
    let bounds = fee_state
        .bounds
        .as_ref()
        .ok_or_else(|| Error::Waiting("fee bounds are unset".to_string()))?;
    fees::current(fee_state.posted.as_ref(), bounds, now).map_err(waiting)
}

/// Adds what `after` authorizes beyond `before` to the fee totals.
fn charge(fee_state: &mut FeeState, before: &Authorized, after: &Authorized) {
    let totals = &mut fee_state.totals;
    totals.ltc_miner = totals
        .ltc_miner
        .saturating_add(after.ltc_miner.saturating_sub(before.ltc_miner));
    totals.dust = totals
        .dust
        .saturating_add(after.dust.saturating_sub(before.dust));
    totals.eth_gas = totals
        .eth_gas
        .saturating_add(after.eth_litoshis.saturating_sub(before.eth_litoshis));
}

/// What the order's fee priced for its lock: the miner fee at the order's fee rate and the dust.
fn lock_cost(order: &Order) -> u64 {
    fees::ltc_fee(
        fees::lock_vsize(order.deposits.len()),
        order.inputs.ltc_feerate_kvb,
    )
    .saturating_add(fees::BEAM_DUST)
}

/// What the order's fee priced for its claim's gas.
fn claim_cost(order: &Order, claim_gas: u64) -> u64 {
    fees::eth_cost_litoshis(
        claim_gas,
        order.inputs.eth_max_fee_per_gas,
        order.inputs.litoshis_per_eth,
    )
}

/// What the order's fee priced for its unlock's miner fee.
fn unlock_cost(order: &Order) -> u64 {
    fees::ltc_fee(
        fees::unlock_vsize(fees::UNLOCK_FEE_SCROLLS),
        order.inputs.ltc_feerate_kvb,
    )
}

/// The id a Litecoin spell names `outpoint` by, hashed as a beam destination.
fn beam_dest_hash(outpoint: &LtcOutPoint) -> [u8; 32] {
    utxo_id_hash(&UtxoId(TxId(outpoint.txid), outpoint.vout)).0
}

#[derive(Clone, Copy)]
enum Wallet {
    Gas,
    Treasury,
}

/// The gas wallet or treasury key, fetched once and cached in `Controls`.
async fn wallet_key(host: &impl Host, wallet: Wallet) -> Result<PublicKey, Error> {
    let cached = |controls: &Controls| match wallet {
        Wallet::Gas => controls.gas_wallet_key,
        Wallet::Treasury => controls.treasury_key,
    };
    if let Some(key) = cached(&state::controls()) {
        return Ok(key);
    }
    let path = match wallet {
        Wallet::Gas => DerivationPath::gas_wallet(),
        Wallet::Treasury => DerivationPath::treasury(),
    };
    let key = PublicKey(host.public_key(&path).await?);
    let mut controls = state::controls();
    let slot = match wallet {
        Wallet::Gas => &mut controls.gas_wallet_key,
        Wallet::Treasury => &mut controls.treasury_key,
    };
    let key = *slot.get_or_insert(key);
    state::set_controls(controls);
    Ok(key)
}

fn gas_wallet_address(key: &PublicKey) -> Result<EthAddress, Error> {
    eth::address_of(&key.0).map_err(rejected)
}

fn treasury_script(key: &PublicKey) -> ScriptBuf {
    ltc::p2wpkh_script(&key.0)
}

/// Signs `digest` with the key at `path`, with `SignRequested` on record before the call.
async fn sign_digest(
    host: &impl Host,
    order: Option<OrderId>,
    path: &DerivationPath,
    digest: [u8; 32],
) -> Result<[u8; 64], Error> {
    audit(host, AuditEvent::SignRequested { order, digest });
    let signature = host.sign(path, &digest).await?;
    audit(host, AuditEvent::SignReturned { order, digest });
    Ok(signature)
}

/// Signs `digests` with the key at `path`, `SIGN_BATCH` at a time and in order. After each batch
/// returns, `keep` gets the digests it signed with their signatures, then the first error in the
/// batch ends the call.
async fn sign_batches(
    host: &impl Host,
    order: Option<OrderId>,
    path: &DerivationPath,
    digests: &[[u8; 32]],
    mut keep: impl FnMut(&[([u8; 32], [u8; 64])]),
) -> Result<Vec<[u8; 64]>, Error> {
    let mut signatures = Vec::with_capacity(digests.len());
    for batch in digests.chunks(SIGN_BATCH) {
        let results = join_all(
            batch
                .iter()
                .map(|digest| sign_digest(host, order, path, *digest)),
        )
        .await;
        let returned: Vec<([u8; 32], [u8; 64])> = batch
            .iter()
            .zip(&results)
            .filter_map(|(digest, result)| result.as_ref().ok().map(|sig| (*digest, *sig)))
            .collect();
        keep(&returned);
        for result in results {
            signatures.push(result?);
        }
    }
    Ok(signatures)
}

/// Locks and beam-outs sign only while a proof shows the proxy running the pinned implementation
/// at a retained finalized block at most `IMPLEMENTATION_MAX_AGE_BLOCKS` behind the light client's
/// newest block and at most `IMPLEMENTATION_MAX_AGE_SECS` before `now`. A stalled light client
/// then pauses them instead of keeping an old proof fresh.
fn require_fresh_implementation(now: u64) -> Result<(), Error> {
    let paused = |why: &str| Err(Error::Paused(why.to_string()));
    let Some(pin) = config::read(|config| config.implementation).map(|pin| pin.address) else {
        return paused("no implementation is pinned");
    };
    let Some(proof) = state::eth_state().implementation else {
        return paused("no implementation proof");
    };
    let Some((latest, proven_at)) = state::light(|client| {
        let latest = client.latest()?.block_number;
        Some((
            latest,
            client.finalized(proof.block).map(|exec| exec.timestamp),
        ))
    }) else {
        return paused("the light client has no finalized block");
    };
    let Some(proven_at) = proven_at else {
        return paused("the implementation proof's block is no longer retained");
    };
    if latest.saturating_sub(proof.block) > IMPLEMENTATION_MAX_AGE_BLOCKS
        || now.saturating_sub(proven_at) > IMPLEMENTATION_MAX_AGE_SECS
    {
        return paused("the implementation proof is stale");
    }
    if proof.address() != Some(pin) {
        return paused("the proxy runs another implementation");
    }
    Ok(())
}

/// Checks `proofs` against the light client. They must also show the proxy running the pinned
/// implementation, so every storage word they prove reads under the layout the canister knows.
fn prove_pinned(proofs: &EthProofs) -> Result<ProvenState, Error> {
    let paused = |why: &str| Err(Error::Paused(why.to_string()));
    let proven = state::light(|client| light::prove(client, proofs)).map_err(rejected)?;
    let Some(pin) = config::read(|config| config.implementation).map(|pin| pin.address) else {
        return paused("no implementation is pinned");
    };
    let (_, proxy) = chain();
    let Some(&slot) = proven.slots.get(&(proxy.bytes(), eth::IMPLEMENTATION_SLOT)) else {
        return paused("the proof lacks the implementation slot");
    };
    let block = proven.block_number;
    if (ImplementationProof { block, slot }).address() != Some(pin) {
        return paused("the proxy runs another implementation");
    }
    Ok(proven)
}
