use std::collections::{BTreeMap, BTreeSet};

use bitcoin::{Script, ScriptBuf, hashes::Hash};
use candid::{CandidType, Deserialize};
use sha2::{Digest, Sha256};

use super::{
    Error, Guard, Host, Lock, Wallet, audit, beam_dest_hash, cached_root_key, chain, deposit_path,
    direction, gas_wallet_address, load_route, pins, prove_pinned, rejected, require_relayer,
    root_key, token, treasury_script, wallet_key,
};
use crate::{
    audit::AuditEvent,
    calls::FinalityProof,
    ecdsa,
    eth::{self, EthAddress, EthUtxoRef, Kind},
    fees::{self, BEAM_DUST, Direction, Quote, SCROLL_DUST},
    light::EthProofs,
    ltc,
    model::{
        Deposit, DepositAddress, DepositId, DepositState, Destination, LtcOutPoint, LtcSigned,
        LtcUtxo, Order, OrderId, RootKey, Route, RouteId, Step, ToEthStep, ToLtcStep, UtxoState,
    },
    selection::{self, Candidate, MAX_ORDER_DEPOSITS},
    state,
};

/// The most orders one call opens for a route. Later calls open the rest.
pub const MAX_ORDERS_PER_CALL: usize = 4;

/// What a credit call recorded: new deposits, new treasury UTXOs, and the orders it opened.
#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Credited {
    pub deposits: Vec<DepositId>,
    pub treasury: Vec<LtcOutPoint>,
    pub orders: Vec<OrderId>,
}

/// What dropping a reorged Litecoin credit removed.
#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Dropped {
    pub deposits: Vec<DepositId>,
    pub treasury: Vec<LtcOutPoint>,
    pub orders: Vec<OrderId>,
}

/// The route to `dest`: the stored one, or the one its first credit stores. Writes nothing, so
/// any caller may ask for any destination.
pub fn open_route(dest: Destination) -> Result<(RouteId, Route), Error> {
    let id = dest.route_id();
    if let Some(route) = state::route(&id) {
        return Ok((id, route));
    }
    Ok((id, derive_route(&cached_root_key()?, dest)?))
}

/// What one deposit to `dest` pays at the fee inputs current at `now`, while they are fresh. An
/// order prices with the inputs current when it opens.
pub fn quote(dest: &Destination, now: u64) -> Option<Quote> {
    let fee_state = state::fee_state();
    let bounds = fee_state.bounds?;
    fees::quote(direction(dest), fee_state.posted.as_ref(), &bounds, now).ok()
}

/// The route to `dest`, with its deposit key derived from `root`.
fn derive_route(root: &RootKey, dest: Destination) -> Result<Route, Error> {
    let key = ecdsa::derive(root, &deposit_path(&dest));
    let deposit = match &dest {
        Destination::Ethereum(_) => DepositAddress::Litecoin(ltc::p2wpkh_script(&key.0).to_bytes()),
        Destination::Litecoin(_) => {
            DepositAddress::Ethereum(eth::address_of(&key.0).map_err(rejected)?)
        }
    };
    Ok(Route {
        dest,
        deposit,
        deposit_key: key,
    })
}

/// Stores `route` and audits it, unless it is stored.
fn store_route(host: &impl Host, id: RouteId, route: Route) {
    if state::route(&id).is_none() {
        state::put_route(id, route);
        audit(host, AuditEvent::RouteOpened { route: id.0 });
    }
}

enum Credit {
    /// A deposit to a stored route, or to the named route the credit stores.
    Deposit(RouteId, Option<Route>),
    Treasury,
}

/// Credits the charmless outputs of a confirmed Litecoin transaction that pay a deposit address
/// or the treasury, then opens the orders their routes can fill. The allow-listed relayer
/// submits the raw transaction after at least one confirmation. The canister checks the raw
/// bytes, the output amounts, the deposit scripts, and that credited outputs carry no charms.
/// It does not call `finality_litecoin.certify_final` on a deposit. Treasury outputs still wait
/// for that certificate, so a beam-out cannot reserve an unfinalized anchor. A deposit address is a
/// stored route's, or the derived one of an Ethereum destination in `destinations`, whose route
/// the credit stores. `destinations` are relayer hints: one that matches no output changes
/// nothing. `spell` is the off-chain spell of a transaction that carries one. Crediting an
/// outpoint twice changes nothing.
pub async fn credit_ltc(
    host: &impl Host,
    proof: FinalityProof,
    spell: Option<Vec<u8>>,
    destinations: Vec<EthAddress>,
) -> Result<Credited, Error> {
    require_relayer(host)?;
    let tx = ltc::decode_tx(&proof.tx).map_err(rejected)?;
    if destinations.len() > tx.output.len() {
        return Err(Error::Rejected(format!(
            "{} destinations name more routes than the {} outputs can pay",
            destinations.len(),
            tx.output.len()
        )));
    }
    let root = root_key(host).await?;
    let treasury = treasury_script(&ecdsa::derive(&root, &Wallet::Treasury.path()));
    let gas_wallet = gas_wallet_address(&ecdsa::derive(&root, &Wallet::Gas.path()))?;
    let named = destinations
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(Destination::Ethereum)
        .filter(|dest| state::route(&dest.route_id()).is_none())
        .map(|dest| {
            let route = derive_route(&root, dest)?;
            Ok((route.deposit.clone(), route))
        })
        .collect::<Result<BTreeMap<DepositAddress, Route>, Error>>()?;
    let outputs =
        ltc::scan_outputs(&tx, spell.as_deref(), pins().ok().as_ref()).map_err(rejected)?;
    let txid = tx.compute_txid().to_byte_array();
    let creditable = || {
        outputs
            .iter()
            .filter(|output| !output.charmed)
            .filter_map(|output| {
                let outpoint = LtcOutPoint {
                    txid,
                    vout: output.vout,
                };
                let credit = if output.script == treasury {
                    state::treasury_utxo(&outpoint)
                        .is_none()
                        .then_some(Credit::Treasury)
                } else {
                    let address = DepositAddress::Litecoin(output.script.to_bytes());
                    let credit = match state::route_paid_by(&address) {
                        Some(route) => Credit::Deposit(route, None),
                        None => {
                            let route = named.get(&address)?;
                            Credit::Deposit(route.dest.route_id(), Some(route.clone()))
                        }
                    };
                    state::deposit(&DepositId::Ltc(outpoint))
                        .is_none()
                        .then_some(credit)
                };
                Some((outpoint, output.value, credit?))
            })
            .collect::<Vec<_>>()
    };
    if creditable().is_empty() {
        return Ok(Credited::default());
    }
    let pending = creditable();
    let treasury_ready = pending
        .iter()
        .any(|(_, _, credit)| matches!(credit, Credit::Treasury));
    let treasury_certified = if treasury_ready {
        match host.certify_litecoin(&proof).await {
            Ok(_) => true,
            Err(_)
                if pending
                    .iter()
                    .any(|(_, _, credit)| matches!(credit, Credit::Deposit(..))) =>
            {
                false
            }
            Err(err) => return Err(err.into()),
        }
    } else {
        false
    };
    // Certification awaits, so another credit of this transaction may have written first.
    let pending = creditable();

    let mut credited = Credited::default();
    let mut routes = Vec::new();
    for (outpoint, amount, credit) in pending {
        match credit {
            Credit::Treasury if !treasury_certified => {}
            Credit::Treasury => {
                state::put_treasury_utxo(
                    outpoint,
                    LtcUtxo {
                        value: amount,
                        state: UtxoState::Available,
                    },
                );
                audit(
                    host,
                    AuditEvent::TreasuryCredited {
                        tx_id: txid,
                        vout: outpoint.vout,
                        amount,
                    },
                );
                credited.treasury.push(outpoint);
            }
            Credit::Deposit(route, named) => {
                if let Some(named) = named {
                    store_route(host, route, named);
                }
                let id = DepositId::Ltc(outpoint);
                credit_deposit(host, id, route, amount);
                credited.deposits.push(id);
                if !routes.contains(&route) {
                    routes.push(route);
                }
            }
        }
    }
    for route in routes {
        credited
            .orders
            .extend(open_orders(host, &route, Some(gas_wallet)));
    }
    Ok(credited)
}

/// Credits the Plain zkLTC UTXO `utxo` that a light client proof shows a deposit address owns,
/// then opens the orders its route can fill. The deposit address is a stored route's, or the
/// derived one of the Litecoin `destination`, whose route the credit stores.
pub async fn credit_eth(
    host: &impl Host,
    utxo: EthUtxoRef,
    proofs: EthProofs,
    destination: Option<ScriptBuf>,
) -> Result<Credited, Error> {
    require_relayer(host)?;
    let root = root_key(host).await?;
    let id = DepositId::Eth(utxo);
    if state::deposit(&id).is_some() {
        return Ok(Credited::default());
    }
    let token = token()?;
    let (_, proxy) = chain();
    let proven = prove_pinned(&proofs)?;
    let words = eth::head_slots(&eth::utxo_key(&utxo.tx_id, utxo.index)).map(|slot| {
        proven
            .slots
            .get(&(proxy.bytes(), slot))
            .copied()
            .ok_or_else(|| Error::Rejected("the proof lacks a head word".to_string()))
    });
    let [w0, w1, w2] = words;
    let head = eth::decode_head(&[w0?, w1?, w2?])
        .map_err(rejected)?
        .ok_or_else(|| Error::Rejected("the UTXO is not live".to_string()))?;
    if head.kind != Kind::Plain {
        return Err(Error::Rejected("the UTXO is not Plain".to_string()));
    }
    if head.link != token.app_key() {
        return Err(Error::Rejected("the UTXO holds another app".to_string()));
    }
    if head.tx_id != utxo.tx_id || u32::from(head.index) != utxo.index {
        return Err(Error::Rejected("the head names another UTXO".to_string()));
    }
    if head.amount == 0 {
        return Err(Error::Rejected("the UTXO holds no zkLTC".to_string()));
    }
    let owner = DepositAddress::Ethereum(head.owner);
    let route = match state::route_paid_by(&owner) {
        Some(route) => route,
        None => {
            let named = destination
                .map(|script| derive_route(&root, Destination::Litecoin(script.into_bytes())))
                .transpose()?
                .filter(|route| route.deposit == owner)
                .ok_or_else(|| Error::Rejected("the owner is no deposit address".to_string()))?;
            let route = named.dest.route_id();
            store_route(host, route, named);
            route
        }
    };
    credit_deposit(host, id, route, head.amount);
    Ok(Credited {
        deposits: vec![id],
        treasury: vec![],
        orders: open_orders(host, &route, None),
    })
}

fn credit_deposit(host: &impl Host, id: DepositId, route: RouteId, amount: u64) {
    state::put_deposit(
        id,
        Deposit {
            route,
            amount,
            state: DepositState::Held,
        },
    );
    let (tx_id, index) = id.tx_and_index();
    audit(
        host,
        AuditEvent::DepositCredited {
            route: route.0,
            tx_id,
            index,
            amount,
        },
    );
}

/// Opens the orders the route's held deposits fill, after fee inputs change.
pub async fn open_order(host: &impl Host, route: RouteId) -> Result<Vec<OrderId>, Error> {
    require_relayer(host)?;
    let gas_wallet = match direction(&load_route(&route)?.dest) {
        Direction::ToEth => Some(gas_wallet_address(&wallet_key(host, Wallet::Gas).await?)?),
        Direction::ToLtc => None,
    };
    Ok(open_orders(host, &route, gas_wallet))
}

/// Opens orders from the route's held deposits until selection finds none or a pin is missing.
/// `gas_wallet` is the placeholder owner, needed for routes to Ethereum.
fn open_orders(
    host: &impl Host,
    route_id: &RouteId,
    gas_wallet: Option<EthAddress>,
) -> Vec<OrderId> {
    let mut opened = Vec::new();
    while opened.len() < MAX_ORDERS_PER_CALL {
        let Ok(Some(id)) = open_next(host, route_id, gas_wallet) else {
            break;
        };
        opened.push(id);
    }
    opened
}

fn open_next(
    host: &impl Host,
    route_id: &RouteId,
    gas_wallet: Option<EthAddress>,
) -> Result<Option<OrderId>, Error> {
    pins()?;
    let token = token()?;
    let now = host.now();
    let route = load_route(route_id)?;
    let direction = direction(&route.dest);
    let mut fee_state = state::fee_state();
    let Some(bounds) = fee_state.bounds else {
        return Ok(None);
    };
    let Ok(inputs) = fees::current(fee_state.posted.as_ref(), &bounds, now) else {
        return Ok(None);
    };
    let held: Vec<Candidate<DepositId>> = state::held(route_id, None, MAX_ORDER_DEPOSITS as u64)
        .into_iter()
        .map(|(id, amount)| Candidate { id, amount })
        .collect();
    let net_dust = match &route.dest {
        Destination::Ethereum(_) => SCROLL_DUST,
        Destination::Litecoin(script) => ltc::dust_limit(Script::from_bytes(script)),
    };
    let Some(selection) = selection::select(&held, direction, &inputs, &bounds.gas, net_dust)
    else {
        return Ok(None);
    };
    let id = state::next_order_id();
    let (chain_id, proxy) = chain();
    let step = match direction {
        Direction::ToEth => {
            let gas_wallet = gas_wallet
                .ok_or_else(|| Error::Waiting("the gas wallet key is not cached".to_string()))?;
            let salt = salt(id);
            let anchor = eth::placeholder_anchor(gas_wallet, &salt);
            let tx_id = eth::placeholder_spell(gas_wallet).tx_id(chain_id, proxy, Some(anchor));
            Step::ToEth(ToEthStep::Lock {
                placeholder: eth::EthUtxoRef { tx_id, index: 0 },
                salt,
                nonce: None,
                proven_at: None,
                variants: vec![],
                lock: None,
                placeholder_signs: Default::default(),
            })
        }
        Direction::ToLtc => {
            if Guard::is_held(Lock::Treasury) {
                return Ok(None);
            }
            let Some((anchor, mut utxo)) = state::smallest_available(BEAM_DUST) else {
                return Ok(None);
            };
            let amounts: Vec<(EthUtxoRef, u64)> = held
                .iter()
                .filter(|candidate| selection.ids.contains(&candidate.id))
                .filter_map(|candidate| match candidate.id {
                    DepositId::Eth(utxo) => Some((utxo, candidate.amount)),
                    DepositId::Ltc(_) => None,
                })
                .collect();
            let spell =
                eth::beam_out_spell(&token, &amounts, beam_dest_hash(&anchor)).map_err(rejected)?;
            utxo.state = UtxoState::Reserved(id);
            state::put_treasury_utxo(anchor, utxo);
            Step::ToLtc(ToLtcStep::BeamOut {
                anchor,
                tx_id: spell.tx_id(chain_id, proxy, None),
                spend_sig: None,
                nonce: None,
            })
        }
    };
    let order = Order {
        route: *route_id,
        deposits: selection.ids.clone(),
        gross: selection.gross,
        fee: selection.fee,
        net: selection.net,
        step,
        signs: Default::default(),
        authorized: Default::default(),
        inputs,
        opened_at: now,
    };
    for deposit_id in &selection.ids {
        if let Some(mut deposit) = state::deposit(deposit_id) {
            deposit.state = DepositState::Committed(id);
            state::put_deposit(*deposit_id, deposit);
        }
    }
    state::put_order(id, order);
    fee_state.totals.fees = fee_state.totals.fees.saturating_add(selection.fee);
    state::set_fee_state(fee_state);
    audit(
        host,
        AuditEvent::OrderOpened {
            order: id,
            route: route_id.0,
            gross: selection.gross,
            fee: selection.fee,
            net: selection.net,
        },
    );
    Ok(Some(id))
}

/// The placeholder salt: SHA-256 of a domain tag and the big-endian order id.
pub fn salt(id: OrderId) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"zkltc-bridge/v1/placeholder")
        .chain_update(id.to_be_bytes())
        .finalize()
        .into()
}

/// Drops the credits of Litecoin transaction `txid` after the allow-listed relayer reports that
/// the transaction is no longer confirmed. Held deposits and available treasury outputs are
/// removed. An order that has not reached Claim is abandoned, its other deposits return to
/// Held, and a placeholder nonce stays on the abandoned order until it confirms. A certified
/// lock is left alone. Dropping a txid that was never credited changes nothing.
pub fn drop_ltc_credit(host: &impl Host, txid: [u8; 32]) -> Result<Dropped, Error> {
    require_relayer(host)?;
    let deposits = state::ltc_deposits(txid);
    let treasury = state::treasury_of_tx(txid);
    if deposits.is_empty() && treasury.is_empty() {
        return Ok(Dropped::default());
    }
    let mut orders = BTreeSet::new();
    for (id, deposit) in &deposits {
        match deposit.state {
            DepositState::Held => {}
            DepositState::Committed(order) => {
                orders.insert(order);
            }
            DepositState::Settled(_) => {
                return Err(Error::Rejected(format!(
                    "deposit {id:?} is settled by a certified lock"
                )));
            }
        }
    }
    for (outpoint, utxo) in &treasury {
        if utxo.state != UtxoState::Available {
            return Err(Error::Waiting(format!(
                "treasury output {outpoint:?} is not available"
            )));
        }
    }
    let mut guards = Vec::new();
    for order in &orders {
        guards.push(Guard::acquire(Lock::Order(*order))?);
        let live = state::order(*order).ok_or_else(|| Error::NotFound(format!("order {order}")))?;
        match &live.step {
            Step::ToEth(ToEthStep::Lock {
                variants,
                lock: None,
                ..
            }) if variants.iter().all(|variant| !lock_variant_signed(variant)) => {}
            Step::ToEth(ToEthStep::Lock { lock: None, .. }) => {
                return Err(Error::Waiting(format!(
                    "order {order} still has a signed lock"
                )));
            }
            Step::ToEth(ToEthStep::Abandoned { .. }) => {}
            _ => {
                return Err(Error::Rejected(format!(
                    "order {order} has a certified lock"
                )));
            }
        }
    }
    let mut dropped = Dropped::default();
    for (outpoint, _) in treasury {
        if state::remove_treasury_utxo(outpoint).is_some() {
            dropped.treasury.push(outpoint);
        }
    }
    for (id, deposit) in deposits {
        if let DepositState::Committed(order) = deposit.state {
            abandon_order(host, order, txid)?;
            if !dropped.orders.contains(&order) {
                dropped.orders.push(order);
            }
        }
        if state::remove_deposit(id).is_some() {
            dropped.deposits.push(id);
        }
    }
    if !dropped.deposits.is_empty() || !dropped.treasury.is_empty() {
        audit(host, AuditEvent::LtcCreditDropped { tx_id: txid });
    }
    Ok(dropped)
}

/// A lock variant is signed once `raw` is assembled or any input already holds a threshold
/// signature. `sign_batches` stores those signatures before `raw` is written, and the public
/// `order` query returns them.
fn lock_variant_signed(variant: &LtcSigned) -> bool {
    variant.raw.is_some() || variant.inputs.iter().any(|input| input.signature.is_some())
}

/// Releases `order`'s surviving deposits and parks the order on Abandoned with its nonce.
fn abandon_order(host: &impl Host, id: OrderId, dropped_txid: [u8; 32]) -> Result<(), Error> {
    let mut order = state::order(id).ok_or_else(|| Error::NotFound(format!("order {id}")))?;
    if matches!(order.step, Step::ToEth(ToEthStep::Abandoned { .. })) {
        return Ok(());
    }
    let nonce = match &order.step {
        Step::ToEth(ToEthStep::Lock {
            nonce,
            variants,
            lock: None,
            ..
        }) if variants.iter().all(|variant| !lock_variant_signed(variant)) => *nonce,
        _ => {
            return Err(Error::Rejected(format!("order {id} has a certified lock")));
        }
    };
    for deposit_id in &order.deposits {
        let DepositId::Ltc(outpoint) = deposit_id else {
            continue;
        };
        if outpoint.txid == dropped_txid {
            continue;
        }
        if let Some(mut deposit) = state::deposit(deposit_id) {
            deposit.state = DepositState::Held;
            state::put_deposit(*deposit_id, deposit);
        }
    }
    let mut fee_state = state::fee_state();
    fee_state.totals.fees = fee_state.totals.fees.saturating_sub(order.fee);
    state::set_fee_state(fee_state);
    order.step = Step::ToEth(ToEthStep::Abandoned { nonce });
    state::put_order(id, order.clone());
    audit(
        host,
        AuditEvent::StepAdvanced {
            order: id,
            step: order.step.name().to_string(),
        },
    );
    Ok(())
}
