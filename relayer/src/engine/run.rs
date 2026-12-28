//! The effects of one tick. Each step reads what it needs, decides with the pure rules, calls
//! the canister and the chains, and records the outcome; a failure ends only its own action.

use std::collections::{BTreeMap, BTreeSet, btree_map};

use alloy_primitives::keccak256;
use bitcoin::{Transaction, WPubkeyHash, consensus, hashes::Hash, script::ScriptBuf};
use charms_client::utxo_tx::spell_commitment_hash;

use crate::{
    beacon::Beacon,
    blobs::SpellStore,
    bridge::{
        CallError, CallResult,
        types::{
            BridgeError, ControlsView, Credited, DepositAddress, DepositId, Destination,
            EthAddress, EthFees, EthProofs, EthStateView, EthUtxoRef, FeeInputs, FeeState,
            GasEntry, HeldDeposit, InitArgs, LtcOutPoint, LtcSigned, OrderId, OrderView, Posted,
            RouteId, RouteView, Step, ToEthStep, ToLtcStep, TreasuryEntry,
        },
    },
    ethereum::{self, Ethereum, ProofRequest},
    fees::Prices,
    finality,
    hints::{Hint, Hints},
    ic::IcError,
    litecoin::{self, Litecoin, ScriptUtxo, TxStatus, display_hex},
    prover::{ClaimPlan, EthRecord, LockPlan, LtcTx, Prover, Scroll, UnlockPlan},
    records::Records,
    unsigned::{Unsigned, UnsignedTx},
};

/// `eth_getLogs` windows one tick walks for one missing record before it saves the cursor.
const SCAN_WINDOWS: u64 = 100;
/// Blocks in one `eth_getLogs` window.
const LOG_RANGE: u64 = 10;

use super::{
    Ports, TickConfig,
    beam::{self, Token},
    credits::{self, Carrier, Known, Payee},
    decide::{self, Facts, GasPlan, Plan, VariantStatus, Wait},
    report::{Action, Entry, Outcome, Report, Stop},
    rules::{self, BudgetWait},
    scrolls, slots,
    turns::{rotated, window},
};

/// Canister listings return at most this many entries per call.
const PAGE: u64 = 100;
/// Litecoin credits one tick checks for a reorg. Later ticks continue the window.
const REORG_CHECKS: usize = 16;
/// Signed locks one tick inspects for recovery. Later ticks continue the window.
const RECOVERY_CHECKS: usize = 8;

/// The Worker ran out of subrequests; the tick stops.
pub(super) struct Halt;

/// Everything a tick knows, rebuilt from the canister at its start and updated by its own calls.
struct View {
    config: InitArgs,
    eth: EthStateView,
    fees: FeeState,
    tip: u64,
    routes: Vec<RouteView>,
    orders: BTreeMap<OrderId, OrderView>,
    treasury: Vec<TreasuryEntry>,
    proxy: Option<[u8; 20]>,
    gas_wallet: Option<[u8; 20]>,
    treasury_script: Option<Vec<u8>>,
    token: Option<Token>,
}

impl View {
    fn route(&self, id: &RouteId) -> Result<&RouteView, Stop> {
        self.routes
            .iter()
            .find(|route| route.id == *id)
            .ok_or_else(|| Stop::Refused(format!("route {} is not listed", hex::encode(id.0))))
    }

    fn current_inputs(&self, now: u64) -> Option<FeeInputs> {
        rules::current(self.fees.posted.as_ref(), self.fees.bounds.as_ref()?, now)
    }

    fn latest_block(&self) -> Result<u64, Stop> {
        self.eth
            .latest_block
            .ok_or_else(|| Stop::Idle("the light client has no finalized block yet".to_string()))
    }

    /// Every deposit a live order still spends. Abandoned orders keep historical ids after a drop.
    fn order_deposits(&self) -> impl Iterator<Item = DepositId> + '_ {
        self.orders.values().flat_map(|view| {
            let abandoned = matches!(view.order.step, Step::ToEth(ToEthStep::Abandoned { .. }));
            view.order
                .deposits
                .iter()
                .copied()
                .filter(move |_| !abandoned)
        })
    }
}

/// The held deposits of each route whose deposit address holds anything.
type Held = BTreeMap<RouteId, Vec<HeldDeposit>>;

/// What the order and gas steps share within a tick.
#[derive(Default)]
struct Drive {
    statuses: BTreeMap<OrderId, Vec<VariantStatus>>,
    /// How many gas wallet nonces are unconfirmed.
    in_flight: u64,
    /// Nonces this tick signed and broadcast, which the gas loop leaves alone.
    fresh: BTreeSet<u64>,
    /// Scrolls of live unlock variants, with the order that spends them.
    reserved: BTreeMap<LtcOutPoint, OrderId>,
    /// Confirmed gas ledger entries, read once when a claim's history matters.
    history: Option<Vec<GasEntry>>,
}

pub(super) struct Run<'a, P: Ports> {
    ports: &'a P,
    config: &'a TickConfig,
    /// Unix seconds.
    now: u64,
    pub(super) report: Report,
}

impl<'a, P: Ports> Run<'a, P> {
    pub(super) fn new(ports: &'a P, config: &'a TickConfig, now: u64) -> Self {
        Self {
            ports,
            config,
            now,
            report: Report::default(),
        }
    }

    pub(super) async fn all(&mut self) -> Result<(), Halt> {
        let mut view = match self.read().await {
            Ok(view) => view,
            Err(stop) => return self.record(Action::Read, Err(stop)),
        };
        let result = self.light_client(&mut view).await;
        self.record_some(Action::LightClient, result)?;
        let result = self.implementation(&mut view).await;
        self.record_some(Action::ProveImplementation, result)?;
        let result = self.post_fees(&mut view).await;
        self.record_some(Action::PostFeeInputs, result)?;
        let mut held = Held::new();
        let mut opened = self.credit_litecoin(&view, &mut held).await?;
        self.drop_reorged_ltc(&mut view, &mut held).await?;
        self.recover_signed_locks(&mut view).await?;
        opened.extend(self.credit_ethereum(&view, &mut held).await?);
        opened.extend(self.open_orders(&held).await?);
        self.add_orders(&mut view, opened).await?;
        let mut drive = Drive::default();
        self.drive_orders(&view, &mut drive).await?;
        self.gas(&view, &drive).await?;
        self.hinted(&view).await
    }

    /// Records one action. `Err(Halt)` once the subrequest budget is spent.
    fn record(&mut self, action: Action, result: Result<String, Stop>) -> Result<(), Halt> {
        let (outcome, halt) = match result {
            Ok(detail) => (Outcome::Done(detail), false),
            Err(stop) => (stop.outcome(), stop.exhausts_budget()),
        };
        self.report.entries.push(Entry { action, outcome });
        if halt {
            self.report.ended_early = true;
            return Err(Halt);
        }
        Ok(())
    }

    /// Records an action that may have had nothing to do, in which case it leaves no entry.
    fn record_some(
        &mut self,
        action: Action,
        result: Result<Option<String>, Stop>,
    ) -> Result<(), Halt> {
        match result {
            Ok(None) => Ok(()),
            Ok(Some(detail)) => self.record(action, Ok(detail)),
            Err(stop) => self.record(action, Err(stop)),
        }
    }

    async fn read(&self) -> Result<View, Stop> {
        let bridge = self.ports.bridge();
        let config = bridge.config().await?;
        let controls = bridge.controls().await?;
        let eth = bridge.eth_state().await?;
        let fees = bridge.fee_state().await?;
        let tip = finality::tip(&bridge.ic, config.finality_litecoin)
            .await?
            .height;
        let routes = self.read_routes().await?;
        let orders = self.read_orders().await?;
        let treasury = self.read_treasury().await?;
        let (gas_wallet, treasury_script) = keys(&controls);
        Ok(View {
            proxy: parse_proxy(&config.charms_proxy),
            token: token(&config),
            config,
            eth,
            fees,
            tip,
            routes,
            orders,
            treasury,
            gas_wallet,
            treasury_script,
        })
    }

    async fn read_routes(&self) -> CallResult<Vec<RouteView>> {
        let mut routes: Vec<RouteView> = Vec::new();
        loop {
            let start = routes.last().map(|route| route.id);
            let page = self.ports.bridge().routes(start, PAGE).await?;
            let full = page.len() as u64 == PAGE;
            let before = routes.len();
            routes.extend(page.into_iter().filter(|route| Some(route.id) != start));
            if !full || routes.len() == before {
                return Ok(routes);
            }
        }
    }

    async fn read_orders(&self) -> CallResult<BTreeMap<OrderId, OrderView>> {
        let mut orders = BTreeMap::new();
        let mut start = 0;
        loop {
            let page = self.ports.bridge().orders(start, PAGE).await?;
            let full = page.len() as u64 == PAGE;
            let Some(last) = page.last().map(|view| view.id) else {
                return Ok(orders);
            };
            orders.extend(page.into_iter().map(|view| (view.id, view)));
            if !full {
                return Ok(orders);
            }
            start = last + 1;
        }
    }

    async fn read_treasury(&self) -> CallResult<Vec<TreasuryEntry>> {
        let mut entries: Vec<TreasuryEntry> = Vec::new();
        loop {
            let start = entries.last().map(|entry| entry.outpoint);
            let page = self.ports.bridge().treasury(start, PAGE).await?.utxos;
            let full = page.len() as u64 == PAGE;
            let before = entries.len();
            entries.extend(
                page.into_iter()
                    .filter(|entry| Some(entry.outpoint) != start),
            );
            if !full || entries.len() == before {
                return Ok(entries);
            }
        }
    }

    async fn read_held(&self, route: RouteId) -> CallResult<Vec<HeldDeposit>> {
        let mut held: Vec<HeldDeposit> = Vec::new();
        loop {
            let start = held.last().cloned();
            let page = self.ports.bridge().held(route, start.clone(), PAGE).await?;
            let full = page.len() as u64 == PAGE;
            let before = held.len();
            held.extend(
                page.into_iter()
                    .filter(|deposit| Some(deposit) != start.as_ref()),
            );
            if !full || held.len() == before {
                return Ok(held);
            }
        }
    }

    /// Submits the newest finality update, after the period updates the light client lacks
    /// before its attested period.
    async fn light_client(&self, view: &mut View) -> Result<Option<String>, Stop> {
        let beacon = self.ports.beacon();
        let update = beacon.finality_update().await?;
        if view
            .eth
            .latest_block
            .is_some_and(|latest| latest >= update.execution_block)
        {
            return Ok(None);
        }
        let updates = match view.eth.update_period {
            Some(next) if next < update.period => {
                beacon.updates(next, update.period - next).await?
            }
            _ => Vec::new(),
        };
        let count = updates.len();
        let block = self
            .ports
            .bridge()
            .submit_eth_updates(updates, update.ssz)
            .await?;
        view.eth.latest_block = Some(block);
        Ok(Some(format!(
            "finalized block {block} after {count} period updates"
        )))
    }

    /// Proves the proxy's implementation, and with it the gas wallet's nonce, at each newer
    /// finalized block.
    async fn implementation(&self, view: &mut View) -> Result<Option<String>, Stop> {
        let Some(latest) = view.eth.latest_block else {
            return Ok(None);
        };
        if view
            .eth
            .state
            .implementation
            .as_ref()
            .is_some_and(|proven| proven.block >= latest)
        {
            return Ok(None);
        }
        let proofs = self.eth_proofs(view, latest, Vec::new()).await?;
        let state = self.ports.bridge().prove_implementation(proofs).await?;
        let detail = format!(
            "proven at block {latest}; confirmed nonce {}",
            state.confirmed_nonce
        );
        view.eth.state = state;
        Ok(Some(detail))
    }

    /// Proofs at `block` of the proxy's `proxy_slots` and implementation slot, and of the gas
    /// wallet's account.
    async fn eth_proofs(
        &self,
        view: &View,
        block: u64,
        mut proxy_slots: Vec<[u8; 32]>,
    ) -> Result<EthProofs, Stop> {
        let proxy = view
            .proxy
            .ok_or_else(|| Stop::Refused("charms_proxy is not an address".to_string()))?;
        proxy_slots.push(slots::IMPLEMENTATION_SLOT);
        let request = ProofRequest {
            accounts: view.gas_wallet.into_iter().collect(),
            storage: vec![(proxy, proxy_slots)],
        };
        Ok(self.ports.ethereum().proofs(block, &request).await?)
    }

    /// Posts market fee inputs, clamped into the bounds, when the posted ones are due for it.
    async fn post_fees(&self, view: &mut View) -> Result<Option<String>, Stop> {
        let bounds = view
            .fees
            .bounds
            .ok_or_else(|| Stop::Idle("no fee bounds are set".to_string()))?;
        let feerate = self
            .ports
            .litecoin()
            .feerate_kvb(self.config.ltc_confirm_blocks)
            .await?;
        let eth = self.ports.ethereum().fees().await?;
        let price = self.ports.prices().litoshis_per_eth().await?;
        let fresh = rules::clamp(
            &FeeInputs {
                ltc_feerate_kvb: feerate,
                eth_max_fee_per_gas: eth.max_fee_per_gas,
                eth_priority_fee_per_gas: eth.max_priority_fee_per_gas,
                litoshis_per_eth: price,
                proving: self.config.proving,
            },
            &bounds,
        );
        if !rules::fee_post_due(view.fees.posted.as_ref(), &bounds, &fresh, self.now) {
            return Ok(None);
        }
        self.ports.bridge().post_fee_inputs(fresh).await?;
        view.fees.posted = Some(Posted {
            inputs: fresh,
            at: self.now,
        });
        Ok(Some(format!(
            "{} lit/kvB, {} wei max fee, {} wei priority fee, {} lit/ETH, {} lit proving",
            fresh.ltc_feerate_kvb,
            fresh.eth_max_fee_per_gas,
            fresh.eth_priority_fee_per_gas,
            fresh.litoshis_per_eth,
            fresh.proving
        )))
    }

    /// The route's held deposits, read once per tick and kept in `held`.
    async fn held_of<'h>(
        &mut self,
        route: RouteId,
        held: &'h mut Held,
    ) -> Result<&'h [HeldDeposit], Halt> {
        let entry = match held.entry(route) {
            btree_map::Entry::Occupied(entry) => return Ok(entry.into_mut()),
            btree_map::Entry::Vacant(entry) => entry,
        };
        let deposits = match self.read_held(route).await {
            Ok(deposits) => deposits,
            Err(err) => {
                self.record(Action::Held { route }, Err(err.into()))?;
                Vec::new()
            }
        };
        Ok(entry.insert(deposits))
    }

    /// Credits confirmed outputs that pay a stored route's Litecoin deposit address or the treasury.
    /// Returns the orders the credits opened.
    async fn credit_litecoin(
        &mut self,
        view: &View,
        held: &mut Held,
    ) -> Result<Vec<OrderId>, Halt> {
        let mut watched: Vec<(Payee, Vec<u8>, Option<RouteId>)> = view
            .routes
            .iter()
            .filter_map(|route| match &route.route.deposit {
                DepositAddress::Litecoin(script) => {
                    Some((Payee::Deposit, script.clone(), Some(route.id)))
                }
                DepositAddress::Ethereum(_) => None,
            })
            .collect();
        if let Some(script) = &view.treasury_script {
            watched.push((Payee::Treasury, script.clone(), None));
        }
        let mut utxos: Vec<(Payee, ScriptUtxo)> = Vec::new();
        let mut known_deposits: Vec<DepositId> = view.order_deposits().collect();
        for (payee, script, route) in watched {
            let Some(found) = self.watch_litecoin(script).await? else {
                continue;
            };
            if let Some(route) = route
                && !found.is_empty()
            {
                let deposits = self.held_of(route, held).await?;
                known_deposits.extend(deposits.iter().map(|deposit| deposit.id));
            }
            utxos.extend(found.into_iter().map(|utxo| (payee, utxo)));
        }
        let known = Known::new(
            known_deposits.into_iter().filter_map(|id| match id {
                DepositId::Ltc(outpoint) => Some(outpoint),
                DepositId::Eth(_) => None,
            }),
            view.treasury.iter().map(|entry| entry.outpoint),
            view.orders.values().flat_map(|view| {
                live_variants(&view.order.step)
                    .iter()
                    .filter(|variant| variant.raw.is_some())
                    .map(|variant| variant.txid)
            }),
        );
        let candidates = credits::candidates(&utxos, &known, view.tip);
        self.credit_txs(candidates, &BTreeMap::new()).await
    }

    /// Drops credits whose Litecoin transaction is no longer confirmed, unless the order already
    /// signed a lock. Treasury credits are already final, so this scan covers deposits only, and
    /// each tick checks a bounded window.
    async fn drop_reorged_ltc(&mut self, view: &mut View, held: &mut Held) -> Result<(), Halt> {
        let mut txids = BTreeSet::new();
        for route in &view.routes {
            if !matches!(route.route.deposit, DepositAddress::Litecoin(_)) {
                continue;
            }
            let deposits = self.held_of(route.id, held).await?;
            for deposit in deposits {
                if let DepositId::Ltc(outpoint) = deposit.id {
                    txids.insert(outpoint.txid);
                }
            }
        }
        for order in view.orders.values() {
            if matches!(
                order.order.step,
                Step::ToEth(
                    ToEthStep::Claim { .. }
                        | ToEthStep::Delivered { .. }
                        | ToEthStep::Abandoned { .. }
                )
            ) {
                continue;
            }
            for deposit in &order.order.deposits {
                if let DepositId::Ltc(outpoint) = deposit {
                    txids.insert(outpoint.txid);
                }
            }
        }
        let txids: Vec<_> = txids.into_iter().collect();
        let mut dropped_any = false;
        for &txid in window(&txids, REORG_CHECKS, self.now / 60) {
            let status = match self.ports.litecoin().tx_status(&txid).await {
                Ok(status) => status,
                Err(err) => {
                    self.record(Action::DropLtc { txid }, Err(err.into()))?;
                    continue;
                }
            };
            if matches!(status, TxStatus::Confirmed { .. }) {
                continue;
            }
            if self.lock_still_live(view, txid).await? {
                continue;
            }
            match self.ports.bridge().drop_ltc_credit(txid).await {
                Ok(dropped) => {
                    if !dropped.deposits.is_empty()
                        || !dropped.treasury.is_empty()
                        || !dropped.orders.is_empty()
                    {
                        dropped_any = true;
                    }
                    self.record(
                        Action::DropLtc { txid },
                        Ok(format!(
                            "{} deposits, {} orders",
                            dropped.deposits.len(),
                            dropped.orders.len()
                        )),
                    )?;
                }
                Err(err) => self.record(Action::DropLtc { txid }, Err(err.into()))?,
            }
        }
        if dropped_any {
            held.clear();
            view.orders = match self.read_orders().await {
                Ok(orders) => orders,
                Err(err) => {
                    self.record(Action::Read, Err(err.into()))?;
                    view.orders.clone()
                }
            };
            view.treasury = match self.read_treasury().await {
                Ok(treasury) => treasury,
                Err(err) => {
                    self.record(Action::Read, Err(err.into()))?;
                    view.treasury.clone()
                }
            };
        }
        Ok(())
    }

    /// Recovers surviving deposits of a signed lock whose other deposits left the chain.
    async fn recover_signed_locks(&mut self, view: &mut View) -> Result<(), Halt> {
        let ids: Vec<OrderId> = view
            .orders
            .iter()
            .filter(|(_, order)| {
                matches!(
                    order.order.step,
                    Step::ToEth(ToEthStep::Lock { .. } | ToEthStep::Recover { .. })
                ) && match &order.order.step {
                    Step::ToEth(
                        ToEthStep::Lock { variants, .. } | ToEthStep::Recover { variants, .. },
                    ) => variants.iter().any(lock_variant_signed),
                    _ => false,
                }
            })
            .map(|(id, _)| *id)
            .collect();
        let ids = window(&ids, RECOVERY_CHECKS, self.now / 60);
        let mut changed = false;
        let mut statuses = BTreeMap::new();
        for &id in ids {
            let order = view.orders[&id].clone();
            let mut survivors = Vec::new();
            let mut missing = false;
            for deposit in &order.order.deposits {
                let DepositId::Ltc(outpoint) = deposit else {
                    continue;
                };
                let status = if let Some(status) = statuses.get(&outpoint.txid) {
                    Ok(*status)
                } else {
                    let status = self.ports.litecoin().tx_status(&outpoint.txid).await;
                    if let Ok(status) = status {
                        statuses.insert(outpoint.txid, status);
                    }
                    status
                };
                match status {
                    Ok(TxStatus::Confirmed { .. }) => survivors.push(*outpoint),
                    Ok(TxStatus::Mempool | TxStatus::Unknown) => missing = true,
                    Err(err) => {
                        self.record(Action::RecoverLock { id }, Err(err.into()))?;
                        missing = false;
                        survivors.clear();
                        break;
                    }
                }
            }
            let signed_sweep = matches!(
                &order.order.step,
                Step::ToEth(ToEthStep::Recover { sweeps, .. })
                    if sweeps.iter().any(|sweep| sweep.raw.is_some())
            );
            if missing && !survivors.is_empty() && !signed_sweep {
                match self
                    .ports
                    .bridge()
                    .sign_lock_recovery(id, survivors.clone())
                    .await
                {
                    Ok(raw) => {
                        let sent = self.broadcast_ltc(&raw).await;
                        if sent.is_ok() {
                            changed = true;
                        }
                        self.record(Action::RecoverLock { id }, sent)?;
                    }
                    Err(err) => self.record(Action::RecoverLock { id }, Err(err.into()))?,
                }
            }
            let step = view.orders[&id].order.step.clone();
            if let Step::ToEth(ToEthStep::Recover { variants, .. }) = &step {
                for variant in variants {
                    let Some(_) = &variant.raw else {
                        continue;
                    };
                    if let Ok(TxStatus::Confirmed { height }) =
                        self.ports.litecoin().tx_status(&variant.txid).await
                        && finality::is_final(height, view.tip)
                    {
                        match self.ports.litecoin().finality_proof(&variant.txid).await {
                            Ok(proof) => match self.ports.bridge().prove_ltc_final(id, proof).await
                            {
                                Ok(_) => {
                                    changed = true;
                                    self.record(
                                        Action::RecoverLock { id },
                                        Ok("lock final".to_string()),
                                    )?;
                                }
                                Err(err) => {
                                    self.record(Action::RecoverLock { id }, Err(err.into()))?
                                }
                            },
                            Err(err) => self.record(Action::RecoverLock { id }, Err(err.into()))?,
                        }
                    }
                }
            }
            if let Step::ToEth(ToEthStep::Recover {
                sweeps,
                survivors: recorded,
                ..
            }) = step
            {
                let bump = if missing && !survivors.is_empty() {
                    survivors.clone()
                } else {
                    recorded
                };
                // A confirmed sweep already spent the inputs. Older unknown sweeps must not
                // request another signature while that sweep waits for finality.
                let mut confirmed = false;
                let mut pending = None;
                for sweep in &sweeps {
                    let Some(raw) = sweep.raw.clone() else {
                        continue;
                    };
                    match self.ports.litecoin().tx_status(&sweep.txid).await {
                        Ok(TxStatus::Confirmed { height }) => {
                            confirmed = true;
                            if finality::is_final(height, view.tip) {
                                match self.ports.litecoin().finality_proof(&sweep.txid).await {
                                    Ok(proof) => {
                                        match self
                                            .ports
                                            .bridge()
                                            .prove_lock_recovery(id, proof)
                                            .await
                                        {
                                            Ok(_) => {
                                                changed = true;
                                                self.record(
                                                    Action::RecoverLock { id },
                                                    Ok("sweep final".to_string()),
                                                )?;
                                            }
                                            Err(err) => self.record(
                                                Action::RecoverLock { id },
                                                Err(err.into()),
                                            )?,
                                        }
                                    }
                                    Err(err) => {
                                        self.record(Action::RecoverLock { id }, Err(err.into()))?
                                    }
                                }
                            }
                        }
                        Ok(TxStatus::Unknown | TxStatus::Mempool) => {
                            pending = Some(raw);
                        }
                        Err(err) => self.record(Action::RecoverLock { id }, Err(err.into()))?,
                    }
                }
                if !confirmed && let Some(raw) = pending {
                    match self.ports.bridge().sign_lock_recovery(id, bump).await {
                        Ok(next) => {
                            let sent = self.broadcast_ltc(&next).await;
                            if sent.is_ok() {
                                changed = true;
                            }
                            self.record(Action::RecoverLock { id }, sent)?;
                        }
                        Err(_) => {
                            let sent = self.broadcast_ltc(&raw).await;
                            self.record(Action::RecoverLock { id }, sent)?;
                        }
                    }
                }
            }
        }
        if changed {
            view.orders = match self.read_orders().await {
                Ok(orders) => orders,
                Err(err) => {
                    self.record(Action::Read, Err(err.into()))?;
                    view.orders.clone()
                }
            };
        }
        Ok(())
    }

    /// Whether a lock that spends a deposit of `txid` is confirmed or in the mempool.
    async fn lock_still_live(&mut self, view: &View, txid: [u8; 32]) -> Result<bool, Halt> {
        for order in view.orders.values() {
            let spends = order.order.deposits.iter().any(
                |deposit| matches!(deposit, DepositId::Ltc(outpoint) if outpoint.txid == txid),
            );
            if !spends {
                continue;
            }
            if live_variants(&order.order.step)
                .iter()
                .any(lock_variant_signed)
                || matches!(order.order.step, Step::ToEth(ToEthStep::Recover { .. }))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The unspent outputs that pay `script`, or `None` after recording why they are unknown.
    async fn watch_litecoin(&mut self, script: Vec<u8>) -> Result<Option<Vec<ScriptUtxo>>, Halt> {
        match self.ports.litecoin().script_utxos(&script).await {
            Ok(found) => Ok(Some(found)),
            Err(err) => {
                self.record(Action::WatchLitecoin { script }, Err(err.into()))?;
                Ok(None)
            }
        }
    }

    /// Hands each candidate transaction to `credit_ltc`, naming the hinted destination of each
    /// candidate output in `hinted`.
    async fn credit_txs(
        &mut self,
        candidates: BTreeMap<[u8; 32], BTreeSet<u32>>,
        hinted: &BTreeMap<LtcOutPoint, String>,
    ) -> Result<Vec<OrderId>, Halt> {
        let mut opened = Vec::new();
        for (txid, vouts) in candidates {
            let destinations: BTreeSet<String> = vouts
                .iter()
                .filter_map(|&vout| hinted.get(&LtcOutPoint { txid, vout }).cloned())
                .collect();
            let result = match self.credit_tx(&txid, &vouts, destinations).await {
                Ok(None) => continue,
                Ok(Some(credited)) => {
                    opened.extend(credited.orders.iter().copied());
                    Ok(describe_credit(&credited))
                }
                Err(stop) => Err(stop),
            };
            self.record(Action::CreditLtc { txid }, result)?;
        }
        Ok(opened)
    }

    /// `credit_ltc` for `txid`, unless its spell puts charms on every candidate output.
    async fn credit_tx(
        &self,
        txid: &[u8; 32],
        vouts: &BTreeSet<u32>,
        destinations: BTreeSet<String>,
    ) -> Result<Option<Credited>, Stop> {
        let proof = self.ports.litecoin().finality_proof(txid).await?;
        let tx: Transaction = consensus::deserialize(&proof.tx)?;
        let spell = match credits::carrier(&tx) {
            Carrier::Plain => None,
            Carrier::Unsupported => {
                return Err(Stop::Idle(
                    "it carries a spell without a v16 commitment, which the bridge cannot verify"
                        .to_string(),
                ));
            }
            Carrier::Committed(hash) => {
                let spell = self.ports.spells().get(&hash).await?.ok_or_else(|| {
                    Stop::Idle(format!("its spell {} is not stored", hex::encode(hash)))
                })?;
                let charmed = credits::charmed_outputs(&spell)?;
                if vouts.iter().all(|vout| charmed.contains(vout)) {
                    return Ok(None);
                }
                Some(spell)
            }
        };
        let destinations = destinations.into_iter().collect();
        Ok(Some(
            self.ports
                .bridge()
                .credit_ltc(proof, spell, destinations)
                .await?,
        ))
    }

    /// Credits the zkLTC UTXOs stored routes' Ethereum deposit addresses hold at the newest
    /// finalized block.
    async fn credit_ethereum(
        &mut self,
        view: &View,
        held: &mut Held,
    ) -> Result<Vec<OrderId>, Halt> {
        let mut opened = Vec::new();
        for route in &view.routes {
            let DepositAddress::Ethereum(owner) = route.route.deposit else {
                continue;
            };
            let Some(utxos) = self.watch_ethereum(view, owner).await? else {
                continue;
            };
            let mut known: BTreeSet<DepositId> = view.order_deposits().collect();
            known.extend(
                self.held_of(route.id, held)
                    .await?
                    .iter()
                    .map(|deposit| deposit.id),
            );
            opened.extend(self.credit_utxos(view, utxos, &known, None).await?);
        }
        Ok(opened)
    }

    /// The zkLTC UTXOs `owner` holds at the newest finalized block, or `None` when there are
    /// none or they are unknown.
    async fn watch_ethereum(
        &mut self,
        view: &View,
        owner: EthAddress,
    ) -> Result<Option<Vec<EthUtxoRef>>, Halt> {
        let (Some(latest), Some(token)) = (view.eth.latest_block, view.token) else {
            return Ok(None);
        };
        let app_key = slots::app_key(slots::TAG_T, &token.identity, &token.vk);
        match self.ports.ethereum().utxos_of(app_key, owner, latest).await {
            Ok(utxos) if utxos.is_empty() => Ok(None),
            Ok(utxos) => Ok(Some(utxos)),
            Err(err) => {
                self.record(Action::WatchEthereum { owner }, Err(err.into()))?;
                Ok(None)
            }
        }
    }

    /// `credit_eth` for each of `utxos` the canister does not hold, naming `destination` for an
    /// owner whose route is unstored.
    async fn credit_utxos(
        &mut self,
        view: &View,
        utxos: Vec<EthUtxoRef>,
        known: &BTreeSet<DepositId>,
        destination: Option<&str>,
    ) -> Result<Vec<OrderId>, Halt> {
        let mut opened = Vec::new();
        for utxo in utxos {
            if known.contains(&DepositId::Eth(utxo)) {
                continue;
            }
            let result = self
                .credit_utxo(view, &utxo, destination.map(str::to_string))
                .await;
            if let Ok(credited) = &result {
                opened.extend(credited.orders.iter().copied());
            }
            self.record(
                Action::CreditEth { utxo },
                result.map(|credited| describe_credit(&credited)),
            )?;
        }
        Ok(opened)
    }

    async fn credit_utxo(
        &self,
        view: &View,
        utxo: &EthUtxoRef,
        destination: Option<String>,
    ) -> Result<Credited, Stop> {
        let latest = view.latest_block()?;
        let proofs = self
            .eth_proofs(view, latest, slots::head_slots(utxo).to_vec())
            .await?;
        Ok(self
            .ports
            .bridge()
            .credit_eth(*utxo, proofs, destination)
            .await?)
    }

    /// Takes the next batch of hints, removes those of stored routes, then credits the first
    /// deposits to the routes the others name, one hint at a time from a start that moves each
    /// tick, so a tick that runs out of subrequests leaves a different part of the batch for the
    /// next pass. It runs last, so a flood of hints spends only the subrequests the orders left.
    /// The orders these credits open are driven from the next tick.
    async fn hinted(&mut self, view: &View) -> Result<(), Halt> {
        let hints = match self.ports.hints().next(self.config.hints_watched).await {
            Ok(hints) => hints,
            Err(err) => return self.record(Action::Hints, Err(err.into())),
        };
        let stored: BTreeSet<&DepositAddress> = view
            .routes
            .iter()
            .map(|route| &route.route.deposit)
            .collect();
        let (stale, pending): (Vec<Hint>, Vec<Hint>) = hints
            .into_iter()
            .partition(|hint| stored.contains(&hint.deposit));
        let mut removed = 0;
        for hint in stale.iter().take(self.config.hint_removals) {
            match self.ports.hints().remove(&hint.deposit).await {
                Ok(()) => removed += 1,
                Err(err) => self.record(Action::Hints, Err(err.into()))?,
            }
        }
        if removed > 0 {
            self.record(
                Action::Hints,
                Ok(format!("removed {removed} hints of stored routes")),
            )?;
        }
        let known: BTreeSet<DepositId> = view.order_deposits().collect();
        for hint in rotated(&pending, self.now / 60) {
            match &hint.deposit {
                DepositAddress::Litecoin(script) => {
                    let Some(found) = self.watch_litecoin(script.clone()).await? else {
                        continue;
                    };
                    let hinted: BTreeMap<LtcOutPoint, String> = found
                        .iter()
                        .map(|utxo| (utxo.outpoint, hint.destination.clone()))
                        .collect();
                    let utxos: Vec<(Payee, ScriptUtxo)> = found
                        .into_iter()
                        .map(|utxo| (Payee::Deposit, utxo))
                        .collect();
                    // An unstored route holds no deposits, so every final output to it is a
                    // candidate, even in a transaction whose other outputs the canister credited.
                    let candidates = credits::candidates(&utxos, &Known::default(), view.tip);
                    self.credit_txs(candidates, &hinted).await?;
                }
                DepositAddress::Ethereum(owner) => {
                    if let Some(utxos) = self.watch_ethereum(view, *owner).await? {
                        self.credit_utxos(view, utxos, &known, Some(&hint.destination))
                            .await?;
                    }
                }
            }
        }
        Ok(())
    }

    /// `open_order` for every route with held deposits.
    async fn open_orders(&mut self, held: &Held) -> Result<Vec<OrderId>, Halt> {
        let mut opened = Vec::new();
        for (route, deposits) in held {
            if deposits.is_empty() {
                continue;
            }
            match self.ports.bridge().open_order(*route).await {
                Ok(ids) if ids.is_empty() => {}
                Ok(ids) => {
                    let detail = format!("opened orders {ids:?}");
                    opened.extend(ids);
                    self.record(Action::OpenOrder { route: *route }, Ok(detail))?;
                }
                Err(err) => self.record(Action::OpenOrder { route: *route }, Err(err.into()))?,
            }
        }
        Ok(opened)
    }

    /// Reads the orders this tick opened.
    async fn add_orders(&mut self, view: &mut View, opened: Vec<OrderId>) -> Result<(), Halt> {
        for id in opened {
            if view.orders.contains_key(&id) {
                continue;
            }
            match self.ports.bridge().order(id).await {
                Ok(Some(order)) => {
                    view.orders.insert(id, order);
                }
                Ok(None) => {}
                Err(err) => self.record(Action::Read, Err(err.into()))?,
            }
        }
        Ok(())
    }

    /// Takes one action per order that is not delivered, oldest order first.
    async fn drive_orders(&mut self, view: &View, drive: &mut Drive) -> Result<(), Halt> {
        let confirmed = view.eth.state.confirmed_nonce;
        drive.in_flight = match self
            .ports
            .bridge()
            .gas_ledger(confirmed, rules::MAX_IN_FLIGHT)
            .await
        {
            Ok(entries) => entries
                .iter()
                .filter(|entry| entry.nonce >= confirmed)
                .count() as u64,
            Err(err) => {
                self.record(Action::Read, Err(err.into()))?;
                rules::MAX_IN_FLIGHT
            }
        };
        for (id, order) in &view.orders {
            if live_variants(&order.order.step).is_empty() {
                continue;
            }
            match self.observe(&order.order.step).await {
                Ok(statuses) => {
                    drive.statuses.insert(*id, statuses);
                }
                Err(stop) => self.record(Action::Variants { id: *id }, Err(stop))?,
            }
        }
        let mut claim_included = BTreeMap::new();
        for (id, order) in &view.orders {
            if matches!(order.order.step, Step::ToEth(ToEthStep::Claim { .. })) {
                match self.included_claim(order).await {
                    Ok(hash) => {
                        claim_included.insert(*id, hash);
                    }
                    Err(stop) => self.record(
                        Action::Order {
                            id: *id,
                            plan: Plan::Wait(Wait::Delivered),
                        },
                        Err(stop),
                    )?,
                }
            }
        }
        for (id, statuses) in &drive.statuses {
            let variants = live_variants(&view.orders[id].order.step);
            for (variant, status) in variants.iter().zip(statuses) {
                if *status != VariantStatus::Dead {
                    for scroll in &variant.scroll_inputs {
                        drive.reserved.insert(*scroll, *id);
                    }
                }
            }
        }
        for (id, snapshot) in &view.orders {
            let statuses = match drive.statuses.get(id) {
                Some(statuses) => statuses.clone(),
                None if live_variants(&snapshot.order.step).is_empty() => Vec::new(),
                None => continue,
            };
            let claim_failed = self.claim_failed(snapshot, view, drive).await?;
            let facts = Facts {
                now: self.now,
                confirmed_nonce: confirmed,
                ltc_tip: view.tip,
                variants: &statuses,
                free_nonce: drive.in_flight < rules::MAX_IN_FLIGHT,
                claim_failed,
                claim_included: claim_included.get(id).copied().flatten(),
            };
            let mut order = snapshot.clone();
            let mut placeholder_ready = placeholder_broadcast_ready(&order.order.step, confirmed);
            for plan in decide::plans(&order.order, &facts) {
                if plan == Plan::Wait(Wait::Delivered) {
                    continue;
                }
                if is_lock_plan(&plan) && !placeholder_ready {
                    match self.placeholder_on_chain(&order).await {
                        Ok(true) => placeholder_ready = true,
                        Ok(false) => continue,
                        Err(err) => {
                            self.record(Action::Order { id: *id, plan }, Err(err))?;
                            continue;
                        }
                    }
                }
                let signed_eth = plan == Plan::SignEth;
                let result = self.execute(*id, &order, &plan, view, drive).await;
                if signed_eth && result.is_ok() {
                    placeholder_ready = true;
                }
                self.record(Action::Order { id: *id, plan }, result)?;
                if signed_eth {
                    match self.ports.bridge().order(*id).await {
                        Ok(Some(fresh)) => order = fresh,
                        Ok(None) => break,
                        Err(err) => {
                            self.record(Action::Read, Err(err.into()))?;
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// What the chain shows for each variant of a lock or unlock step, newest first until one
    /// is confirmed or pending, which settles the older ones.
    async fn observe(&self, step: &Step) -> Result<Vec<VariantStatus>, Stop> {
        let every_input = matches!(
            step,
            Step::ToLtc(ToLtcStep::Unlock { .. } | ToLtcStep::Delivered { .. })
        );
        let variants = live_variants(step);
        let mut statuses = vec![VariantStatus::Dead; variants.len()];
        for (i, variant) in variants.iter().enumerate().rev() {
            let Some(raw) = &variant.raw else {
                statuses[i] = VariantStatus::Partial;
                continue;
            };
            match self.ports.litecoin().tx_status(&variant.txid).await? {
                TxStatus::Confirmed { height } => {
                    statuses[i] = VariantStatus::Confirmed { height };
                    break;
                }
                TxStatus::Mempool => {
                    statuses[i] = VariantStatus::Mempool;
                    break;
                }
                TxStatus::Unknown => {
                    statuses[i] = self.dropped_or_dead(variant, raw, every_input).await?;
                }
            }
        }
        Ok(statuses)
    }

    /// `Dead` once another transaction spends an input of `variant`, else `Dropped`. A lock's
    /// variants all spend the same deposits, so its first input tells; an unlock's scrolls differ
    /// between variants, so every input counts.
    async fn dropped_or_dead(
        &self,
        variant: &LtcSigned,
        raw: &[u8],
        every_input: bool,
    ) -> Result<VariantStatus, Stop> {
        let tx: Transaction = consensus::deserialize(raw)?;
        let checked = if every_input { tx.input.len() } else { 1 };
        for input in tx.input.iter().take(checked) {
            let outpoint = LtcOutPoint {
                txid: input.previous_output.txid.to_byte_array(),
                vout: input.previous_output.vout,
            };
            let spender = self.ports.litecoin().spender(&outpoint).await?;
            if spender.is_some_and(|spender| spender != variant.txid) {
                return Ok(VariantStatus::Dead);
            }
        }
        Ok(VariantStatus::Dropped)
    }

    /// The hash of a signed claim variant that already has a receipt, if any.
    async fn included_claim(&self, order: &OrderView) -> Result<Option<[u8; 32]>, Stop> {
        let Step::ToEth(ToEthStep::Claim {
            nonce: Some(nonce), ..
        }) = order.order.step
        else {
            return Ok(None);
        };
        let entries = self.ports.bridge().gas_ledger(nonce, 1).await?;
        let Some(entry) = entries.into_iter().find(|entry| entry.nonce == nonce) else {
            return Ok(None);
        };
        for variant in entry.tx.variants.iter().rev() {
            let Some(raw) = &variant.raw else {
                continue;
            };
            let hash = keccak256(raw).0;
            if self.ports.ethereum().included(hash).await? {
                return Ok(Some(hash));
            }
        }
        Ok(None)
    }

    /// Whether a claim with the order's stored proof was mined and failed: a confirmed nonce
    /// held its calldata and no cancel was signed there.
    async fn claim_failed(
        &mut self,
        order: &OrderView,
        view: &View,
        drive: &mut Drive,
    ) -> Result<bool, Halt> {
        let Step::ToEth(ToEthStep::Claim {
            proof: Some(proof),
            nonce: None,
            ..
        }) = &order.order.step
        else {
            return Ok(false);
        };
        let confirmed = view.eth.state.confirmed_nonce;
        if drive.history.is_none() {
            let start = confirmed.saturating_sub(self.config.claim_history);
            let entries = match self
                .ports
                .bridge()
                .gas_ledger(start, confirmed - start)
                .await
            {
                Ok(entries) => entries,
                Err(err) => {
                    self.record(Action::Read, Err(err.into()))?;
                    Vec::new()
                }
            };
            drive.history = Some(entries);
        }
        Ok(drive.history.iter().flatten().any(|entry| {
            entry.nonce < confirmed
                && entry.tx.order == order.id
                && contains(&entry.tx.call, proof)
                && entry.tx.cancels.iter().all(|cancel| cancel.raw.is_none())
        }))
    }

    async fn execute(
        &self,
        id: OrderId,
        order: &OrderView,
        plan: &Plan,
        view: &View,
        drive: &mut Drive,
    ) -> Result<String, Stop> {
        match plan {
            Plan::Wait(wait) => Err(Stop::Idle(wait.to_string())),
            Plan::SignEth => self.sign_eth(id, order, None, drive).await,
            Plan::ProveClaim => {
                let proof = self.prove_claim(id, order, view).await?;
                self.sign_eth(id, order, Some(proof), drive).await
            }
            Plan::ProveEth { utxo } => {
                let proofs = self
                    .eth_proofs(view, view.latest_block()?, slots::head_slots(utxo).to_vec())
                    .await?;
                let order = self.ports.bridge().prove_eth(id, proofs).await?;
                Ok(format!("now {}", step_name(&order.step)))
            }
            Plan::CertifyBeamOut { tx_id } => {
                let proofs = self
                    .eth_proofs(
                        view,
                        view.latest_block()?,
                        vec![slots::beam_source_slot(tx_id)],
                    )
                    .await?;
                let order = self.ports.bridge().prove_eth(id, proofs).await?;
                if let Step::ToLtc(ToLtcStep::BeamOut { nonce: None, .. }) = order.step {
                    return Ok("the beam-out did not land, so its nonce cleared".to_string());
                }
                let order = self.ports.bridge().certify_beam_out(id, None).await?;
                Ok(format!("now {}", step_name(&order.step)))
            }
            Plan::ProveFinal { txid } => {
                let proof = self.ports.litecoin().finality_proof(txid).await?;
                let order = self.ports.bridge().prove_ltc_final(id, proof).await?;
                Ok(format!("now {}", step_name(&order.step)))
            }
            Plan::ReportDelivered { tx } => {
                let order = self.ports.bridge().report_delivered(id, *tx).await?;
                Ok(format!("now {}", step_name(&order.step)))
            }
            Plan::Rebroadcast { txid, replace } => {
                let raw = live_variants(&order.order.step)
                    .iter()
                    .find(|variant| variant.txid == *txid)
                    .and_then(|variant| variant.raw.clone())
                    .ok_or_else(|| Stop::Refused("the variant has no signed bytes".to_string()))?;
                match self.ports.litecoin().broadcast(&raw).await? {
                    litecoin::Broadcast::Accepted => Ok("rebroadcast".to_string()),
                    litecoin::Broadcast::Known => Ok("the node already has it".to_string()),
                    litecoin::Broadcast::Refused(reason) if *replace => {
                        let replaced = self.new_variant(id, order, view, drive).await?;
                        Ok(format!("the node refused it ({reason}); {replaced}"))
                    }
                    litecoin::Broadcast::Refused(reason) => {
                        Err(Stop::Refused(format!("the node refused it: {reason}")))
                    }
                }
            }
            Plan::FinishVariant { txid } => match self.ports.unsigned().get(txid).await? {
                Some(unsigned) => {
                    let raw = self.sign_ltc(id, &order.order.step, &unsigned).await?;
                    let sent = self.broadcast_ltc(&raw).await?;
                    Ok(format!("finished signing; {sent}"))
                }
                None => match rules::sign_due(&order.order.signs, self.now) {
                    Ok(()) => {
                        let replaced = self.new_variant(id, order, view, drive).await?;
                        Ok(format!("the unsigned variant was not kept; {replaced}"))
                    }
                    Err(wait) => Err(Stop::Idle(format!(
                        "the unsigned variant was not kept, and {}",
                        Wait::SignBudget(wait)
                    ))),
                },
            },
            Plan::NewVariant => self.new_variant(id, order, view, drive).await,
        }
    }

    /// `sign_eth`, then the broadcast of what it signed.
    async fn sign_eth(
        &self,
        id: OrderId,
        order: &OrderView,
        proof: Option<Vec<u8>>,
        drive: &mut Drive,
    ) -> Result<String, Stop> {
        let signed = self.ports.bridge().sign_eth(id, proof).await?;
        if step_nonce(&order.order.step).is_none() {
            drive.in_flight += 1;
        }
        drive.fresh.insert(signed.nonce);
        let sent = self.broadcast_eth(&signed.raw).await.map_err(|stop| {
            Stop::Refused(format!(
                "signed nonce {}, then {}",
                signed.nonce,
                stop_text(&stop)
            ))
        })?;
        Ok(format!("signed nonce {}; {sent}", signed.nonce))
    }

    /// Rebroadcasts the signed placeholder. `true` once Ethereum accepts it or already has it.
    async fn placeholder_on_chain(&self, order: &OrderView) -> Result<bool, Stop> {
        let Some(nonce) = step_nonce(&order.order.step) else {
            return Ok(false);
        };
        let entries = self.ports.bridge().gas_ledger(nonce, 1).await?;
        let Some(raw) = entries
            .into_iter()
            .find(|entry| entry.nonce == nonce)
            .and_then(|entry| {
                entry
                    .tx
                    .variants
                    .last()
                    .and_then(|variant| variant.raw.clone())
            })
        else {
            return Ok(false);
        };
        match self.broadcast_eth(&raw).await {
            Ok(_) => Ok(true),
            Err(stop) if stop.exhausts_budget() => Err(stop),
            Err(_) => Ok(false),
        }
    }

    async fn broadcast_eth(&self, raw: &[u8]) -> Result<String, Stop> {
        match self.ports.ethereum().broadcast(raw).await? {
            ethereum::Broadcast::Accepted => Ok("broadcast".to_string()),
            ethereum::Broadcast::Known => Ok("the node already has it".to_string()),
            ethereum::Broadcast::Refused(reason) => {
                Err(Stop::Refused(format!("the node refused it: {reason}")))
            }
        }
    }

    async fn broadcast_ltc(&self, raw: &[u8]) -> Result<String, Stop> {
        let txid = txid_of(raw)?;
        match self.ports.litecoin().broadcast(raw).await? {
            litecoin::Broadcast::Accepted => Ok(format!("broadcast {}", display_hex(&txid))),
            litecoin::Broadcast::Known => {
                Ok(format!("the node already has {}", display_hex(&txid)))
            }
            litecoin::Broadcast::Refused(reason) => Err(Stop::Refused(format!(
                "the node refused {}: {reason}",
                display_hex(&txid)
            ))),
        }
    }

    /// The claim proof for the order's final lock.
    async fn prove_claim(
        &self,
        id: OrderId,
        order: &OrderView,
        view: &View,
    ) -> Result<Vec<u8>, Stop> {
        let Step::ToEth(ToEthStep::Claim {
            placeholder, lock, ..
        }) = &order.order.step
        else {
            return Err(Stop::Refused("the order is not at Claim".to_string()));
        };
        let Destination::Ethereum(dest) = view.route(&order.order.route)?.route.dest else {
            return Err(Stop::Refused("the route pays Litecoin".to_string()));
        };
        let gas_wallet = view.gas_wallet.ok_or_else(|| {
            Stop::Idle("the bridge has not fetched its gas wallet key".to_string())
        })?;
        let LtcTx { raw, spell } = self.ltc_tx(&lock.txid).await?;
        let lock_spell =
            spell.ok_or_else(|| Stop::Refused("the lock commits to no spell".to_string()))?;
        let plan = ClaimPlan {
            order: id,
            placeholder: *placeholder,
            gas_wallet: EthAddress(gas_wallet),
            dest,
            net: order.order.net,
            lock_tx: raw,
            lock_spell,
            lock: lock.clone(),
        };
        Ok(self.ports.prover().claim(&plan).await?)
    }

    /// Transaction `txid` with the spell it commits to, which must be stored.
    async fn ltc_tx(&self, txid: &[u8; 32]) -> Result<LtcTx, Stop> {
        let raw = self.ports.litecoin().raw_tx(txid).await?;
        let spell = match spell_commitment_hash(&consensus::deserialize::<Transaction>(&raw)?) {
            None => None,
            Some(hash) => Some(self.ports.spells().get(&hash).await?.ok_or_else(|| {
                Stop::Idle(format!(
                    "the spell {} of {} is not stored",
                    hex::encode(hash),
                    display_hex(txid)
                ))
            })?),
        };
        Ok(LtcTx { raw, spell })
    }

    /// The creating transactions of `outpoints`, each once.
    async fn creating_txs(
        &self,
        outpoints: impl IntoIterator<Item = LtcOutPoint>,
    ) -> Result<Vec<LtcTx>, Stop> {
        let mut seen = BTreeSet::new();
        let mut txs = Vec::new();
        for outpoint in outpoints {
            if seen.insert(outpoint.txid) {
                txs.push(self.ltc_tx(&outpoint.txid).await?);
            }
        }
        Ok(txs)
    }

    /// The Charms record `tx_id` as of the light client's newest block.
    async fn eth_record(
        &self,
        tx_id: &[u8; 32],
        view: &View,
        tx_hash: Option<[u8; 32]>,
    ) -> Result<EthRecord, Stop> {
        if let Some(record) = self.ports.records().get(tx_id).await? {
            return Ok(record);
        }
        let latest = view.latest_block()?;
        let found = if tx_hash.is_some() {
            self.ports
                .ethereum()
                .record(*tx_id, latest, tx_hash)
                .await?
        } else {
            self.scan_record(tx_id, latest).await?
        };
        let record = found.ok_or_else(|| {
            Stop::Idle(format!(
                "Ethereum shows no record {} yet",
                hex::encode(tx_id)
            ))
        })?;
        self.ports.records().put(tx_id, &record).await?;
        Ok(record)
    }

    /// Walks back from the saved cursor, or from `latest`, in 10-block windows.
    /// Saves the cursor once at the end of the batch, or on an early error after progress.
    async fn scan_record(&self, tx_id: &[u8; 32], latest: u64) -> Result<Option<EthRecord>, Stop> {
        let start = self
            .ports
            .records()
            .cursor(tx_id)
            .await?
            .unwrap_or(latest)
            .min(latest);
        let mut to = start;
        let mut walked = false;
        // Keep one request for the cursor write, so a spent budget still saves progress.
        let windows = SCAN_WINDOWS.min(u64::from(self.ports.records().spare().saturating_sub(1)));
        if windows == 0 {
            return Ok(None);
        }
        for _ in 0..windows {
            match self.ports.ethereum().record_window(*tx_id, to).await {
                Ok(Some(record)) => return Ok(Some(record)),
                Ok(None) => {}
                Err(err) => {
                    if walked {
                        self.ports.records().set_cursor(tx_id, to).await?;
                    }
                    return Err(err.into());
                }
            }
            let from = to.saturating_sub(LOG_RANGE - 1);
            if from == 0 {
                self.ports.records().set_cursor(tx_id, latest).await?;
                return Ok(None);
            }
            to = from - 1;
            walked = true;
        }
        self.ports.records().set_cursor(tx_id, to).await?;
        Ok(None)
    }

    /// Ethereum hashes of the signed gas-wallet transactions of `order`.
    /// Unlock runs after the beam-out nonce is confirmed, so the hash list is cached after the
    /// first ledger read and later ticks skip the unrelated history.
    async fn order_eth_hashes(&self, order: OrderId) -> Result<Vec<[u8; 32]>, Stop> {
        if let Some((_, hashes)) = self.ports.records().order_hashes(order).await?
            && !hashes.is_empty()
        {
            return Ok(hashes);
        }
        let mut start = 0;
        let mut hashes = Vec::new();
        let mut last_nonce = 0;
        loop {
            let page = self.ports.bridge().gas_ledger(start, PAGE).await?;
            if page.is_empty() {
                break;
            }
            for entry in &page {
                last_nonce = entry.nonce;
                if entry.tx.order == order {
                    hashes.extend(
                        entry
                            .tx
                            .variants
                            .iter()
                            .filter_map(|variant| variant.raw.as_ref())
                            .map(|raw| keccak256(raw).0),
                    );
                }
            }
            let last = page.last().expect("a non-empty page").nonce;
            if (page.len() as u64) < PAGE {
                break;
            }
            start = last.saturating_add(1);
        }
        if !hashes.is_empty() {
            self.ports
                .records()
                .set_order_hashes(order, last_nonce, &hashes)
                .await?;
        }
        Ok(hashes)
    }

    async fn beam_out_record(
        &self,
        id: OrderId,
        beam_tx_id: &[u8; 32],
        view: &View,
    ) -> Result<EthRecord, Stop> {
        let mut hashes = self.order_eth_hashes(id).await?;
        hashes.reverse();
        for hash in hashes {
            match self.eth_record(beam_tx_id, view, Some(hash)).await {
                Ok(record) => return Ok(record),
                Err(Stop::Idle(_)) => {}
                Err(stop) => return Err(stop),
            }
        }
        self.eth_record(beam_tx_id, view, None).await
    }

    async fn new_variant(
        &self,
        id: OrderId,
        order: &OrderView,
        view: &View,
        drive: &mut Drive,
    ) -> Result<String, Stop> {
        match &order.order.step {
            Step::ToEth(ToEthStep::Lock {
                placeholder,
                variants,
                lock: None,
                ..
            })
            | Step::ToEth(ToEthStep::Recover {
                placeholder,
                variants,
                ..
            }) => self.new_lock(id, order, *placeholder, variants, view).await,
            Step::ToLtc(ToLtcStep::Unlock {
                anchor,
                beam,
                variants,
            }) => {
                self.new_unlock(id, order, *anchor, &beam.signature, variants, view, drive)
                    .await
            }
            Step::ToEth(
                ToEthStep::Lock { lock: Some(_), .. }
                | ToEthStep::Claim { .. }
                | ToEthStep::Delivered { .. }
                | ToEthStep::Abandoned { .. },
            )
            | Step::ToLtc(ToLtcStep::BeamOut { .. } | ToLtcStep::Delivered { .. }) => {
                Err(Stop::Refused(format!(
                    "{} has no Litecoin variants",
                    step_name(&order.order.step)
                )))
            }
        }
    }

    /// The fee rate a new variant may pay: the canister's current inputs.
    fn feerate(&self, view: &View) -> Result<u64, Stop> {
        view.current_inputs(self.now)
            .map(|inputs| inputs.ltc_feerate_kvb)
            .ok_or_else(|| Stop::Idle("the posted fee inputs are stale".to_string()))
    }

    fn treasury_script(view: &View) -> Result<Vec<u8>, Stop> {
        view.treasury_script
            .clone()
            .ok_or_else(|| Stop::Idle("the bridge has not fetched its treasury key".to_string()))
    }

    async fn new_lock(
        &self,
        id: OrderId,
        order: &OrderView,
        placeholder: EthUtxoRef,
        variants: &[LtcSigned],
        view: &View,
    ) -> Result<String, Stop> {
        for deposit in &order.order.deposits {
            let DepositId::Ltc(outpoint) = deposit else {
                continue;
            };
            match self.ports.litecoin().tx_status(&outpoint.txid).await? {
                TxStatus::Confirmed { .. } => {}
                TxStatus::Mempool | TxStatus::Unknown => {
                    return Err(Stop::Idle(format!(
                        "deposit {} is no longer confirmed",
                        display_hex(&outpoint.txid)
                    )));
                }
            }
        }
        let DepositAddress::Litecoin(deposit_script) =
            view.route(&order.order.route)?.route.deposit.clone()
        else {
            return Err(Stop::Refused(
                "the route takes Ethereum deposits".to_string(),
            ));
        };
        let treasury_script = Self::treasury_script(view)?;
        let feerate = self.feerate(view)?;
        let (claim_gas, placeholder_gas) = view
            .fees
            .bounds
            .map_or((0, 0), |bounds| (bounds.gas.claim, bounds.gas.placeholder));
        let miner_fee = rules::lock_miner_fee(
            &order.order,
            variants,
            &treasury_script,
            feerate,
            claim_gas,
            placeholder_gas,
        )
        .ok_or_else(|| {
            Stop::Idle(format!(
                "no miner fee within {feerate} lit/kvB and the order's fee raises the last variant's rate"
            ))
        })?;
        let deposits = deposit_amounts(order, |deposit| match deposit {
            DepositId::Ltc(outpoint) => Some(outpoint),
            DepositId::Eth(_) => None,
        })?;
        let deposit_txs = self
            .creating_txs(deposits.iter().map(|(outpoint, _)| *outpoint))
            .await?;
        let plan = LockPlan {
            order: id,
            deposits,
            deposit_txs,
            deposit_script,
            treasury_script,
            net: order.order.net,
            fee: order.order.fee,
            dust: rules::BEAM_DUST,
            miner_fee,
            placeholder,
        };
        let built = self.ports.prover().lock(&plan).await?;
        self.ports.spells().publish(&built.spell).await?;
        let unsigned = UnsignedTx {
            tx: built.tx,
            spell: built.spell,
            scroll_txs: Vec::new(),
        };
        self.ports
            .unsigned()
            .put(&txid_of(&unsigned.tx)?, &unsigned)
            .await?;
        let raw = self.sign_ltc(id, &order.order.step, &unsigned).await?;
        let sent = self.broadcast_ltc(&raw).await?;
        Ok(format!("lock at {miner_fee} lit miner fee; {sent}"))
    }

    #[allow(clippy::too_many_arguments)]
    async fn new_unlock(
        &self,
        id: OrderId,
        order: &OrderView,
        anchor: LtcOutPoint,
        beam_signature: &[u8],
        variants: &[LtcSigned],
        view: &View,
        drive: &mut Drive,
    ) -> Result<String, Stop> {
        let Destination::Litecoin(dest_script) = view.route(&order.order.route)?.route.dest.clone()
        else {
            return Err(Stop::Refused("the route pays Ethereum".to_string()));
        };
        let treasury_script = Self::treasury_script(view)?;
        let feerate = self.feerate(view)?;
        let anchor_value = view
            .treasury
            .iter()
            .find(|entry| entry.outpoint == anchor)
            .map(|entry| entry.utxo.value)
            .ok_or_else(|| Stop::Refused("the anchor is not a treasury UTXO".to_string()))?;
        let (Some(proxy), Some(token)) = (view.proxy, view.token) else {
            return Err(Stop::Refused(
                "the bridge pins no zkLTC token or proxy address".to_string(),
            ));
        };
        let deposits = deposit_amounts(order, |deposit| match deposit {
            DepositId::Eth(utxo) => Some(utxo),
            DepositId::Ltc(_) => None,
        })?;
        let beam_tx_id = beam::beam_out_tx_id(
            view.config.ethereum_chain_id,
            &proxy,
            &token,
            &deposits,
            &anchor,
        )?;
        let gross = order.order.gross;
        let scrolls = self.find_scrolls(id, view, gross, drive).await?;
        let total: u64 = scrolls.iter().map(|scroll| scroll.value).sum();
        let outpoints: Vec<LtcOutPoint> = scrolls.iter().map(|scroll| scroll.outpoint).collect();
        let vsize = rules::unlock_vsize(scrolls.len(), dest_script.len(), total > gross);
        let miner_fee =
            rules::unlock_miner_fee(&order.order, variants, &outpoints, vsize, feerate)
                .ok_or_else(|| {
                    Stop::Idle(format!(
                        "no miner fee within {feerate} lit/kvB and the order's fee outbids the variants over these scrolls"
                    ))
                })?;
        let mut scroll_txs: Vec<Vec<u8>> = Vec::new();
        let mut creating: BTreeSet<[u8; 32]> = BTreeSet::new();
        for scroll in &scrolls {
            if creating.insert(scroll.outpoint.txid) {
                scroll_txs.push(scroll.creating_tx.raw.clone());
            }
        }
        let anchor_tx = self.ltc_tx(&anchor.txid).await?;
        let beam_out = self.beam_out_record(id, &beam_tx_id, view).await?;
        let mut beam_inputs = Vec::new();
        let mut sources = BTreeSet::new();
        for (utxo, _) in &deposits {
            if sources.insert(utxo.tx_id) {
                beam_inputs.push(self.eth_record(&utxo.tx_id, view, None).await?);
            }
        }
        let plan = UnlockPlan {
            order: id,
            anchor,
            anchor_value,
            anchor_tx,
            beam_tx_id,
            beam_signature: beam_signature.to_vec(),
            beam_out,
            beam_inputs,
            treasury_script,
            dest_script,
            gross,
            net: order.order.net,
            fee: order.order.fee,
            miner_fee,
            scrolls,
        };
        let built = self.ports.prover().unlock(&plan).await?;
        self.ports.spells().publish(&built.spell).await?;
        let unsigned = UnsignedTx {
            tx: built.tx,
            spell: built.spell,
            scroll_txs,
        };
        self.ports
            .unsigned()
            .put(&txid_of(&unsigned.tx)?, &unsigned)
            .await?;
        let raw = self.sign_ltc(id, &order.order.step, &unsigned).await?;
        for outpoint in &outpoints {
            drive.reserved.insert(*outpoint, id);
        }
        let sent = self.broadcast_ltc(&raw).await?;
        Ok(format!(
            "unlock over {} scrolls at {miner_fee} lit miner fee; {sent}",
            outpoints.len()
        ))
    }

    /// Unspent P2TR scrolls for an unlock of `gross`, picked by `scrolls::select`. Each minute
    /// looks up the next window of the candidates, and lookups stop once the scrolls found cover
    /// `gross` with a rest above scroll dust.
    async fn find_scrolls(
        &self,
        id: OrderId,
        view: &View,
        gross: u64,
        drive: &Drive,
    ) -> Result<Vec<Scroll>, Stop> {
        let orders: Vec<(OrderId, &OrderView)> =
            view.orders.iter().map(|(id, order)| (*id, order)).collect();
        let excluded: BTreeSet<LtcOutPoint> = drive
            .reserved
            .iter()
            .filter(|(_, owner)| **owner != id)
            .map(|(outpoint, _)| *outpoint)
            .collect();
        let candidates = scrolls::candidates(&orders, &view.treasury, &excluded);
        let mut found: Vec<Scroll> = Vec::new();
        let mut total = 0u64;
        for &outpoint in window(&candidates, self.config.scroll_lookups, self.now / 60) {
            if self.ports.litecoin().spender(&outpoint).await?.is_some() {
                continue;
            }
            let creating_tx = self.ltc_tx(&outpoint.txid).await?;
            let tx: Transaction = consensus::deserialize(&creating_tx.raw)?;
            let Some(output) = tx.output.get(outpoint.vout as usize) else {
                continue;
            };
            if !output.script_pubkey.is_p2tr() {
                continue;
            }
            let value = output.value.to_sat();
            found.push(Scroll {
                outpoint,
                value,
                creating_tx,
            });
            total = total.saturating_add(value);
            if total >= gross.saturating_add(rules::SCROLL_DUST) {
                break;
            }
        }
        let values: Vec<u64> = found.iter().map(|scroll| scroll.value).collect();
        let picked = scrolls::select(&values, gross).ok_or_else(|| {
            Stop::Idle(format!(
                "{} unspent scrolls hold {total} lit, which cannot release {gross}",
                found.len()
            ))
        })?;
        Ok(picked.into_iter().map(|i| found[i].clone()).collect())
    }

    /// `sign_lock` or `sign_unlock` of `unsigned`, as the order's step takes it.
    async fn sign_ltc(
        &self,
        id: OrderId,
        step: &Step,
        unsigned: &UnsignedTx,
    ) -> Result<Vec<u8>, Stop> {
        let bridge = self.ports.bridge();
        let UnsignedTx {
            tx,
            spell,
            scroll_txs,
        } = unsigned;
        match step {
            Step::ToEth(ToEthStep::Lock { lock: None, .. } | ToEthStep::Recover { .. }) => Ok(self
                .with_retries(async || bridge.sign_lock(id, tx.clone(), spell.clone()).await)
                .await?),
            Step::ToLtc(ToLtcStep::Unlock { .. }) => Ok(self
                .with_retries(async || {
                    bridge
                        .sign_unlock(id, tx.clone(), spell.clone(), scroll_txs.clone())
                        .await
                })
                .await?),
            Step::ToEth(
                ToEthStep::Lock { .. }
                | ToEthStep::Claim { .. }
                | ToEthStep::Delivered { .. }
                | ToEthStep::Abandoned { .. },
            )
            | Step::ToLtc(ToLtcStep::BeamOut { .. } | ToLtcStep::Delivered { .. }) => Err(
                Stop::Refused(format!("{} has no Litecoin variants", step_name(step))),
            ),
        }
    }

    /// Calls `sign` again on `Busy`, a failed signer call, or a timeout, up to
    /// `sign_attempts` times in all. The canister keeps each signature it made, so a retry with
    /// the same bytes signs only what is missing.
    async fn with_retries(
        &self,
        sign: impl AsyncFn() -> CallResult<Vec<u8>>,
    ) -> CallResult<Vec<u8>> {
        let mut attempt = 1;
        loop {
            match sign().await {
                Err(err) if attempt < self.config.sign_attempts && retryable(&err) => {
                    attempt += 1;
                }
                result => return result,
            }
        }
    }

    /// Rebroadcasts, replaces, or cancels the gas wallet's unconfirmed transactions.
    async fn gas(&mut self, view: &View, drive: &Drive) -> Result<(), Halt> {
        let confirmed = view.eth.state.confirmed_nonce;
        let entries = match self
            .ports
            .bridge()
            .gas_ledger(confirmed, rules::MAX_IN_FLIGHT)
            .await
        {
            Ok(entries) => entries,
            Err(err) => return self.record(Action::Read, Err(err.into())),
        };
        let current = view.current_inputs(self.now).map(|inputs| EthFees {
            max_fee_per_gas: inputs.eth_max_fee_per_gas,
            max_priority_fee_per_gas: inputs.eth_priority_fee_per_gas,
        });
        for entry in entries {
            if entry.nonce < confirmed || drive.fresh.contains(&entry.nonce) {
                continue;
            }
            let holder = view.orders.get(&entry.tx.order);
            if let Some(hash) = holder.and_then(|holder| delivered_claim(&holder.order.step)) {
                let result = self.rebroadcast_delivered_claim(&entry, hash).await;
                self.record(
                    Action::Gas {
                        nonce: entry.nonce,
                        plan: GasPlan::Rebroadcast,
                    },
                    result,
                )?;
                continue;
            }
            let holds =
                holder.is_some_and(|holder| step_nonce(&holder.order.step) == Some(entry.nonce));
            let signs = holder.map_or(Err(BudgetWait::Exhausted), |holder| {
                let budget = match &holder.order.step {
                    Step::ToEth(
                        ToEthStep::Lock {
                            proven_at: None,
                            placeholder_signs,
                            ..
                        }
                        | ToEthStep::Recover {
                            proven_at: None,
                            placeholder_signs,
                            ..
                        },
                    ) => placeholder_signs,
                    _ => &holder.order.signs,
                };
                rules::sign_due(budget, self.now)
            });
            let abandoned = holder.is_some_and(|holder| {
                matches!(holder.order.step, Step::ToEth(ToEthStep::Abandoned { .. }))
            });
            let unfinished_cancel = entry
                .tx
                .cancels
                .last()
                .is_some_and(|cancel| cancel.raw.is_none());
            let plan = if abandoned && holds {
                if unfinished_cancel || rules::cancel_due(&entry.tx, self.now) {
                    decide::GasPlan::Cancel
                } else {
                    decide::GasPlan::Rebroadcast
                }
            } else {
                decide::gas_plan(&entry.tx, holds, signs, current.as_ref(), self.now)
            };
            let result = self.run_gas(&entry, plan).await;
            self.record(
                Action::Gas {
                    nonce: entry.nonce,
                    plan,
                },
                result,
            )?;
        }
        Ok(())
    }

    /// Rebroadcasts the reported claim bytes and leaves any saved cancel unsent.
    async fn rebroadcast_delivered_claim(
        &self,
        entry: &GasEntry,
        hash: [u8; 32],
    ) -> Result<String, Stop> {
        let raw = entry
            .tx
            .variants
            .iter()
            .rev()
            .find_map(|variant| {
                variant
                    .raw
                    .as_ref()
                    .filter(|raw| keccak256(raw).0 == hash)
                    .cloned()
            })
            .ok_or_else(|| Stop::Idle("the delivered claim has no signed bytes".to_string()))?;
        self.broadcast_eth(&raw).await
    }

    async fn run_gas(&self, entry: &GasEntry, plan: GasPlan) -> Result<String, Stop> {
        let newest = entry
            .tx
            .variants
            .last()
            .and_then(|variant| variant.raw.clone());
        let cancel = entry
            .tx
            .cancels
            .last()
            .and_then(|cancel| cancel.raw.clone());
        match plan {
            GasPlan::Rebroadcast => {
                let mut sent = Vec::new();
                let mut refused = Vec::new();
                for (name, raw) in [("cancel", &cancel), ("variant", &newest)] {
                    let Some(raw) = raw else {
                        continue;
                    };
                    match self.broadcast_eth(raw).await {
                        Ok(detail) => sent.push(format!("{name}: {detail}")),
                        Err(stop) if stop.exhausts_budget() => return Err(stop),
                        Err(stop) => refused.push(format!("{name}: {}", stop_text(&stop))),
                    }
                }
                match (sent.is_empty(), refused.is_empty()) {
                    (true, true) => Err(Stop::Idle("nothing signed to broadcast".to_string())),
                    (true, false) => Err(Stop::Refused(refused.join("; "))),
                    (false, _) => Ok(sent
                        .into_iter()
                        .chain(refused)
                        .collect::<Vec<_>>()
                        .join("; ")),
                }
            }
            GasPlan::SignEth { or_cancel } => {
                let signed = self.ports.bridge().sign_eth(entry.tx.order, None).await?;
                if newest.as_ref() != Some(&signed.raw) {
                    let sent = self.broadcast_eth(&signed.raw).await?;
                    return Ok(format!("signed a new variant; {sent}"));
                }
                if or_cancel {
                    let cancelled = self.cancel(entry.nonce).await?;
                    return Ok(format!("no replacement; {cancelled}"));
                }
                let sent = self.broadcast_eth(&signed.raw).await?;
                Ok(format!("no replacement; variant: {sent}"))
            }
            GasPlan::Cancel => self.cancel(entry.nonce).await,
        }
    }

    async fn cancel(&self, nonce: u64) -> Result<String, Stop> {
        let signed = self.ports.bridge().cancel_eth(nonce).await?;
        let sent = self.broadcast_eth(&signed.raw).await?;
        Ok(format!("cancel: {sent}"))
    }
}

/// A lock variant is signed once `raw` is assembled or any input already holds a signature.
fn lock_variant_signed(variant: &LtcSigned) -> bool {
    variant.raw.is_some() || variant.inputs.iter().any(|input| input.signature.is_some())
}

/// The variants of a live lock or unlock step.
fn live_variants(step: &Step) -> &[LtcSigned] {
    match step {
        Step::ToEth(ToEthStep::Recover { sweeps, .. })
            if sweeps.iter().any(|sweep| sweep.raw.is_some()) =>
        {
            &[]
        }
        Step::ToEth(ToEthStep::Lock { variants, .. } | ToEthStep::Recover { variants, .. })
        | Step::ToLtc(ToLtcStep::Unlock { variants, .. }) => variants,
        Step::ToLtc(ToLtcStep::Delivered {
            variants,
            settled: None,
            ..
        }) => variants,
        Step::ToEth(
            ToEthStep::Claim { .. } | ToEthStep::Delivered { .. } | ToEthStep::Abandoned { .. },
        )
        | Step::ToLtc(
            ToLtcStep::BeamOut { .. }
            | ToLtcStep::Delivered {
                settled: Some(_), ..
            },
        ) => &[],
    }
}

/// The claim hash a ToEth order reported delivered, while settlement is still open.
fn delivered_claim(step: &Step) -> Option<[u8; 32]> {
    match step {
        Step::ToEth(ToEthStep::Delivered {
            tx_hash,
            settled_at: None,
            ..
        }) => Some(*tx_hash),
        _ => None,
    }
}

/// Whether a lock plan may run: the placeholder is proved, its nonce confirmed, or this tick
/// has not yet learned that the signed placeholder is missing from Ethereum.
fn placeholder_broadcast_ready(step: &Step, confirmed: u64) -> bool {
    match step {
        Step::ToEth(
            ToEthStep::Lock {
                proven_at: Some(_), ..
            }
            | ToEthStep::Recover {
                proven_at: Some(_), ..
            },
        ) => true,
        Step::ToEth(
            ToEthStep::Lock {
                nonce: Some(nonce),
                proven_at: None,
                ..
            }
            | ToEthStep::Recover {
                nonce: Some(nonce),
                proven_at: None,
                ..
            },
        ) => *nonce < confirmed,
        Step::ToEth(ToEthStep::Lock { .. } | ToEthStep::Recover { .. }) => false,
        _ => true,
    }
}

fn is_lock_plan(plan: &Plan) -> bool {
    matches!(
        plan,
        Plan::NewVariant
            | Plan::FinishVariant { .. }
            | Plan::Rebroadcast { .. }
            | Plan::ProveFinal { .. }
    )
}

/// The gas wallet nonce an Ethereum step holds.
fn step_nonce(step: &Step) -> Option<u64> {
    match step {
        Step::ToEth(
            ToEthStep::Lock {
                nonce,
                proven_at: None,
                ..
            }
            | ToEthStep::Recover {
                nonce,
                proven_at: None,
                ..
            }
            | ToEthStep::Claim { nonce, .. }
            | ToEthStep::Abandoned { nonce },
        )
        | Step::ToLtc(ToLtcStep::BeamOut { nonce, .. }) => *nonce,
        Step::ToEth(
            ToEthStep::Lock { .. } | ToEthStep::Recover { .. } | ToEthStep::Delivered { .. },
        )
        | Step::ToLtc(ToLtcStep::Unlock { .. } | ToLtcStep::Delivered { .. }) => None,
    }
}

fn txid_of(raw: &[u8]) -> Result<[u8; 32], Stop> {
    Ok(consensus::deserialize::<Transaction>(raw)?
        .compute_txid()
        .to_byte_array())
}

fn step_name(step: &Step) -> &'static str {
    match step {
        Step::ToEth(ToEthStep::Lock { .. }) => "Lock",
        Step::ToEth(ToEthStep::Recover { .. }) => "Recover",
        Step::ToEth(ToEthStep::Claim { .. }) => "Claim",
        Step::ToEth(ToEthStep::Abandoned { .. }) => "Abandoned",
        Step::ToEth(ToEthStep::Delivered { .. }) | Step::ToLtc(ToLtcStep::Delivered { .. }) => {
            "Delivered"
        }
        Step::ToLtc(ToLtcStep::BeamOut { .. }) => "BeamOut",
        Step::ToLtc(ToLtcStep::Unlock { .. }) => "Unlock",
    }
}

/// The order's deposits that `pick` accepts, with their amounts, in the order's order.
fn deposit_amounts<T>(
    order: &OrderView,
    pick: impl Fn(DepositId) -> Option<T>,
) -> Result<Vec<(T, u64)>, Stop> {
    order
        .order
        .deposits
        .iter()
        .map(|id| {
            let amount = order
                .deposits
                .iter()
                .find(|entry| entry.id == *id)
                .map(|entry| entry.deposit.amount);
            match (pick(*id), amount) {
                (Some(deposit), Some(amount)) => Ok((deposit, amount)),
                _ => Err(Stop::Refused(format!("deposit {id:?} is not listed"))),
            }
        })
        .collect()
}

/// Whether a retry with the same bytes can succeed.
fn retryable(err: &CallError) -> bool {
    match err {
        CallError::Bridge(BridgeError::Busy | BridgeError::Call(_))
        | CallError::Ic(IcError::Timeout) => true,
        CallError::Bridge(
            BridgeError::Paused(_)
            | BridgeError::NotFound(_)
            | BridgeError::Rejected(_)
            | BridgeError::Unauthorized
            | BridgeError::Waiting(_)
            | BridgeError::WrongStep(_),
        )
        | CallError::Ic(
            IcError::Transport(_)
            | IcError::Reject { .. }
            | IcError::Certificate(_)
            | IcError::Candid(_),
        ) => false,
    }
}

fn stop_text(stop: &Stop) -> String {
    match stop.outcome() {
        Outcome::Done(text)
        | Outcome::Expected(text)
        | Outcome::Idle(text)
        | Outcome::Failed(text) => text,
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn describe_credit(credited: &Credited) -> String {
    format!(
        "{} deposits, {} treasury outputs, orders {:?}",
        credited.deposits.len(),
        credited.treasury.len(),
        credited.orders
    )
}

/// The gas wallet address and the treasury's P2WPKH script, once the canister fetched the keys.
/// A gas wallet key that is not a curve point counts as not fetched.
fn keys(controls: &ControlsView) -> (Option<[u8; 20]>, Option<Vec<u8>>) {
    let gas_wallet = controls
        .gas_wallet_key
        .and_then(|key| slots::eth_address(&key.0));
    let treasury = controls
        .treasury_key
        .map(|key| ScriptBuf::new_p2wpkh(&WPubkeyHash::hash(&key.0)).into_bytes());
    (gas_wallet, treasury)
}

fn parse_proxy(text: &str) -> Option<[u8; 20]> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    hex::decode(digits).ok()?.try_into().ok()
}

fn token(config: &InitArgs) -> Option<Token> {
    Some(Token {
        identity: config.zkltc_identity.clone()?.try_into().ok()?,
        vk: config.zkltc_vk.clone().try_into().ok()?,
    })
}
