//! 1-confirmation delivery reports. The canister cannot observe a single confirmation, so it
//! trusts the allow-listed relayer the same way it trusts a 1-conf Litecoin deposit. The report
//! must name a transaction this order already signed for the delivery step.

use super::{
    Error, Guard, Host, Lock, audit, chain, load_order, load_route, rejected, require_controller,
    require_relayer, step_advanced, token, wrong_step,
};
use crate::audit::AuditEvent;
use crate::{
    eth::{self, EthUtxoRef},
    model::{Destination, Order, OrderId, Step, ToEthStep, ToLtcStep},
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
            lock,
            nonce,
            proof,
        }) => {
            if !claim_signed(&order, id, nonce, tx)? {
                return Err(rejected(
                    "the report does not name a signed claim of this order",
                ));
            }
            order.step = Step::ToEth(ToEthStep::Delivered {
                placeholder,
                claim: claim_output(&order, placeholder)?,
                lock,
                nonce,
                proof,
                proven_at,
                tx_hash: tx,
                settled_at: None,
            });
        }
        Step::ToLtc(ToLtcStep::Unlock {
            anchor,
            beam,
            variants,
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
                beam,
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

/// Moves an unsettled Delivered order back to Claim or Unlock so a controller can let the
/// relayer sign a replacement after a reorg. Signed variants, the claim nonce, and the lock stay,
/// so a variant that later confirms is still the only delivery.
pub fn reset_delivery(host: &impl Host, id: OrderId) -> Result<(), Error> {
    require_controller(host)?;
    let _guard = Guard::acquire(Lock::Order(id))?;
    let mut order = load_order(id)?;
    order.step = match order.step {
        Step::ToEth(ToEthStep::Delivered {
            placeholder,
            lock,
            nonce,
            proof,
            proven_at,
            settled_at: None,
            ..
        }) => Step::ToEth(ToEthStep::Claim {
            placeholder,
            proven_at,
            lock,
            proof,
            nonce,
        }),
        Step::ToLtc(ToLtcStep::Delivered {
            anchor,
            variants,
            beam,
            settled: None,
            ..
        }) => Step::ToLtc(ToLtcStep::Unlock {
            anchor,
            beam,
            variants,
        }),
        _ => {
            return Err(rejected(
                "only an unsettled Delivered order can return to its delivery step",
            ));
        }
    };
    order.signs = Default::default();
    state::put_order(id, order);
    controller_action(host, format!("reset_delivery {id}"));
    Ok(())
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

fn controller_action(host: &impl Host, detail: String) {
    audit(host, AuditEvent::ControllerAction { detail });
}

/// Whether `hash` is the keccak of a signed claim variant at the claim's current nonce.
/// A cleared nonce means every earlier claim nonce failed, so those hashes are refused.
/// Placeholder and beam-out entries for the same order do not count.
fn claim_signed(
    order: &Order,
    id: OrderId,
    nonce: Option<u64>,
    hash: [u8; 32],
) -> Result<bool, Error> {
    let Some(nonce) = nonce else {
        return Ok(false);
    };
    let Step::ToEth(ToEthStep::Claim { placeholder, .. }) = order.step else {
        return Ok(false);
    };
    let route = load_route(&order.route)?;
    let Destination::Ethereum(dest) = route.dest else {
        return Err(Error::Rejected("the route pays Litecoin".to_string()));
    };
    let spell = eth::claim_spell(&token()?, placeholder, dest, order.net);
    Ok(state::gas_entry(nonce).is_some_and(|entry| {
        entry.order == id
            && eth::call_spell(&entry.call).as_ref() == Some(&spell)
            && entry.variants.iter().any(|variant| {
                variant
                    .raw
                    .as_ref()
                    .is_some_and(|raw| eth::tx_hash(raw) == hash)
            })
    }))
}
