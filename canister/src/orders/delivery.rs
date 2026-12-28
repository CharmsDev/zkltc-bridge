//! 1-confirmation delivery reports. The canister cannot observe a single confirmation, so it
//! trusts the allow-listed relayer the same way it trusts a 1-conf Litecoin deposit. The report
//! must name a transaction this order already signed for the delivery step.

use super::{
    Error, Guard, Host, Lock, chain, load_order, load_route, rejected, require_relayer,
    step_advanced, token, wrong_step,
};
use crate::{
    eth::{self, EthUtxoRef},
    model::{Destination, EthTxRef, Order, OrderId, Step, ToEthStep, ToLtcStep},
    state,
};

/// Moves a Claim or Unlock order to Delivered when `tx` names one of that step's signed
/// transactions. Idempotent when the order is already Delivered for the same hash.
pub fn report_delivered(host: &impl Host, id: OrderId, tx: [u8; 32]) -> Result<Order, Error> {
    require_relayer(host)?;
    let _guard = Guard::acquire(Lock::Order(id))?;
    let mut order = load_order(id)?;
    match order.step.clone() {
        Step::ToEth(ToEthStep::Claim {
            placeholder,
            proven_at,
            nonce,
            ..
        }) => {
            if !claim_signed(&order, id, nonce, tx)? {
                return Err(rejected(
                    "the report does not name a signed claim of this order",
                ));
            }
            order.step = Step::ToEth(ToEthStep::Delivered {
                placeholder,
                claim: claim_output(&order, placeholder)?,
                proven_at,
                tx_hash: tx,
                settled_at: None,
            });
        }
        Step::ToLtc(ToLtcStep::Unlock {
            anchor, variants, ..
        }) => {
            if !variants
                .iter()
                .any(|variant| variant.txid == tx && variant.raw.is_some())
            {
                return Err(rejected(
                    "the report does not name a signed unlock of this order",
                ));
            }
            order.step = Step::ToLtc(ToLtcStep::Delivered {
                unlock: tx,
                anchor,
                variants,
                settled: None,
            });
        }
        Step::ToEth(ToEthStep::Delivered { tx_hash, .. })
            if tx_hash == tx || tx_hash == [0; 32] =>
        {
            return Ok(order);
        }
        Step::ToLtc(ToLtcStep::Delivered { unlock, .. }) if unlock == tx => {
            return Ok(order);
        }
        _ => return Err(wrong_step(&order)),
    }
    order.signs = Default::default();
    state::put_order(id, order.clone());
    step_advanced(host, id, &order);
    Ok(order)
}

fn claim_output(order: &Order, placeholder: EthUtxoRef) -> Result<EthUtxoRef, Error> {
    let route = load_route(&order.route)?;
    let Destination::Ethereum(dest) = route.dest else {
        return Err(Error::Rejected("the route pays Litecoin".to_string()));
    };
    let (chain_id, proxy) = chain();
    let spell = eth::claim_spell(&token()?, placeholder, dest, order.net);
    Ok(EthUtxoRef {
        tx_id: spell.tx_id(chain_id, proxy, None),
        index: 0,
    })
}

/// Whether `hash` is the keccak of a signed claim variant of `order`, including variants at a
/// nonce the claim no longer holds. Placeholder and beam-out entries for the same order do not
/// count.
fn claim_signed(
    order: &Order,
    id: OrderId,
    nonce: Option<u64>,
    hash: [u8; 32],
) -> Result<bool, Error> {
    let Step::ToEth(ToEthStep::Claim { placeholder, .. }) = order.step else {
        return Ok(false);
    };
    let route = load_route(&order.route)?;
    let Destination::Ethereum(dest) = route.dest else {
        return Err(Error::Rejected("the route pays Litecoin".to_string()));
    };
    let spell = eth::claim_spell(&token()?, placeholder, dest, order.net);
    let matches = |entry: &EthTxRef| {
        entry.order == id
            && eth::call_spell(&entry.call).as_ref() == Some(&spell)
            && entry.variants.iter().any(|variant| {
                variant
                    .raw
                    .as_ref()
                    .is_some_and(|raw| eth::tx_hash(raw) == hash)
            })
    };
    if nonce.is_some_and(|nonce| state::gas_entry(nonce).is_some_and(|entry| matches(&entry))) {
        return Ok(true);
    }
    let mut start = 0;
    loop {
        let page = state::gas_ledger(start, 100);
        if page.iter().any(|(_, entry)| matches(entry)) {
            return Ok(true);
        }
        let Some((last, _)) = page.last() else {
            return Ok(false);
        };
        if page.len() < 100 {
            return Ok(false);
        }
        start = last.saturating_add(1);
    }
}
