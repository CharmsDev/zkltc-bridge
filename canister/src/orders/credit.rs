use bitcoin::{Script, hashes::Hash};
use candid::{CandidType, Deserialize};
use sha2::{Digest, Sha256};

use super::{
    Error, Guard, Host, Lock, Wallet, audit, beam_dest_hash, chain, direction, gas_wallet_address,
    load_route, pins, rejected, require_relayer, token, treasury_script, wallet_key,
};
use crate::{
    audit::AuditEvent,
    calls::FinalityProof,
    eth::{self, EthAddress, EthUtxoRef, Kind},
    fees::{self, BEAM_DUST, Direction, SCROLL_DUST},
    light::{self, EthProofs},
    ltc,
    model::{
        Deposit, DepositAddress, DepositId, DepositState, Destination, LtcOutPoint, LtcUtxo, Order,
        OrderId, PublicKey, Route, RouteId, Step, ToEthStep, ToLtcStep, UtxoState,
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

/// Opens the route to `dest`, or returns it when it exists. Gives the route a quote from the
/// current fee inputs when it has none or its quote expired.
pub async fn open_route(host: &impl Host, dest: Destination) -> Result<(RouteId, Route), Error> {
    let id = dest.route_id();
    if state::route(&id).is_none() {
        let key = host.public_key(&super::deposit_path(&dest)).await?;
        if state::route(&id).is_none() {
            let deposit = match dest {
                Destination::Ethereum(_) => {
                    DepositAddress::Litecoin(ltc::p2wpkh_script(&key).to_bytes())
                }
                Destination::Litecoin(_) => {
                    DepositAddress::Ethereum(eth::address_of(&key).map_err(rejected)?)
                }
            };
            let route = Route {
                dest,
                deposit,
                deposit_key: PublicKey(key),
                quote: None,
            };
            state::put_route(id, route);
            audit(host, AuditEvent::RouteOpened { route: id.0 });
        }
    }
    let mut route = load_route(&id)?;
    let now = host.now();
    let fee_state = state::fee_state();
    let expired = route.quote.is_none_or(|quote| now >= quote.expires_at);
    if let (true, Some(bounds)) = (expired, fee_state.bounds) {
        let quote = fees::quote(
            direction(&route.dest),
            fee_state.posted.as_ref(),
            &bounds,
            now,
        );
        if let Ok(quote) = quote {
            route.quote = Some(quote);
            state::put_route(id, route.clone());
        }
    }
    Ok((id, route))
}

enum Credit {
    Deposit(RouteId),
    Treasury,
}

/// Credits the charmless outputs of a final Litecoin transaction that pay a deposit address or
/// the treasury, then opens the orders their routes can fill. `spell` is the off-chain spell of
/// a transaction that carries one. Crediting an outpoint twice changes nothing.
pub async fn credit_ltc(
    host: &impl Host,
    proof: FinalityProof,
    spell: Option<Vec<u8>>,
) -> Result<Credited, Error> {
    require_relayer(host)?;
    let tx = ltc::decode_tx(&proof.tx).map_err(rejected)?;
    let treasury = treasury_script(&wallet_key(host, Wallet::Treasury).await?);
    let gas_wallet = gas_wallet_address(&wallet_key(host, Wallet::Gas).await?)?;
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
                    let route = state::route_paid_by(&address)?;
                    state::deposit(&DepositId::Ltc(outpoint))
                        .is_none()
                        .then_some(Credit::Deposit(route))
                };
                Some((outpoint, output.value, credit?))
            })
            .collect::<Vec<_>>()
    };
    if creditable().is_empty() {
        return Ok(Credited::default());
    }
    host.certify_litecoin(&proof).await?;

    let mut credited = Credited::default();
    let mut routes = Vec::new();
    for (outpoint, amount, credit) in creditable() {
        match credit {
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
            Credit::Deposit(route) => {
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

/// Credits the Plain zkLTC UTXO `utxo` that a light client proof shows a route's deposit address
/// owns, then opens the orders the route can fill.
pub fn credit_eth(
    host: &impl Host,
    utxo: EthUtxoRef,
    proofs: EthProofs,
) -> Result<Credited, Error> {
    require_relayer(host)?;
    let id = DepositId::Eth(utxo);
    if state::deposit(&id).is_some() {
        return Ok(Credited::default());
    }
    let token = token()?;
    let (_, proxy) = chain();
    let proven = state::light(|client| light::prove(client, &proofs)).map_err(rejected)?;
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
    let route = state::route_paid_by(&DepositAddress::Ethereum(head.owner))
        .ok_or_else(|| Error::Rejected("the owner is no deposit address".to_string()))?;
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
    let Ok(inputs) = fees::order_inputs(
        route.quote.as_ref(),
        fee_state.posted.as_ref(),
        &bounds,
        now,
    ) else {
        return Ok(None);
    };
    let held: Vec<Candidate<DepositId>> = state::held(route_id, None, MAX_ORDER_DEPOSITS as u64)
        .into_iter()
        .map(|(id, amount)| Candidate { id, amount })
        .collect();
    let Some(selection) = selection::select(&held, direction, &inputs, &bounds.gas) else {
        return Ok(None);
    };
    let net_dust = match &route.dest {
        Destination::Ethereum(_) => SCROLL_DUST,
        Destination::Litecoin(script) => ltc::dust_limit(Script::from_bytes(script)),
    };
    if selection.net < net_dust {
        return Ok(None);
    }
    let id = state::next_order_id();
    let (chain_id, proxy) = chain();
    let step = match direction {
        Direction::ToEth => {
            let gas_wallet = gas_wallet
                .ok_or_else(|| Error::Waiting("the gas wallet key is not cached".to_string()))?;
            let salt = salt(id);
            let anchor = eth::placeholder_anchor(gas_wallet, &salt);
            let tx_id = eth::placeholder_spell(gas_wallet).tx_id(chain_id, proxy, Some(anchor));
            Step::ToEth(ToEthStep::Placeholder {
                salt,
                tx_id,
                nonce: None,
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
