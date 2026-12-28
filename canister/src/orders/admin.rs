use std::collections::BTreeSet;

use bitcoin::{OutPoint, Script, consensus, hashes::Hash};
use candid::Principal;

use super::{
    Error, Guard, Host, Lock, Wallet, audit, current_inputs, load_order, rejected,
    require_controller, require_relayer, sign_batches, treasury_script, wallet_key,
};
use crate::{
    audit::AuditEvent,
    config,
    ecdsa::DerivationPath,
    fees::{FeeBounds, FeeInputs, Posted},
    light::LightError,
    ltc,
    model::{LtcOutPoint, OrderId, Step, ToEthStep, UtxoState, Withdrawal},
    state,
};

fn controller_action(host: &impl Host, detail: String) {
    audit(host, AuditEvent::ControllerAction { detail });
}

pub fn set_relayers(host: &impl Host, relayers: Vec<Principal>) -> Result<(), Error> {
    require_controller(host)?;
    let detail = relayers
        .iter()
        .map(Principal::to_text)
        .collect::<Vec<_>>()
        .join(", ");
    let mut controls = state::controls();
    controls.relayers = relayers;
    state::set_controls(controls);
    controller_action(host, format!("set_relayers [{detail}]"));
    Ok(())
}

pub fn set_fee_bounds(host: &impl Host, bounds: FeeBounds) -> Result<(), Error> {
    require_controller(host)?;
    bounds.check().map_err(rejected)?;
    let mut fee_state = state::fee_state();
    fee_state.bounds = Some(bounds);
    state::set_fee_state(fee_state);
    controller_action(host, format!("set_fee_bounds {bounds:?}"));
    Ok(())
}

/// Stores the relayer's fee inputs stamped with the canister's time. Every use clamps them to the
/// bounds.
pub fn post_fee_inputs(host: &impl Host, inputs: FeeInputs) -> Result<(), Error> {
    require_relayer(host)?;
    let mut fee_state = state::fee_state();
    fee_state.posted = Some(Posted {
        inputs,
        at: host.now(),
    });
    state::set_fee_state(fee_state);
    audit(
        host,
        AuditEvent::FeeInputsAccepted {
            detail: format!("{inputs:?}"),
        },
    );
    Ok(())
}

/// Restarts the light client from the bootstrap whose header root is `root`.
pub fn set_eth_checkpoint(
    host: &impl Host,
    bootstrap: Vec<u8>,
    root: Vec<u8>,
) -> Result<u64, Error> {
    require_controller(host)?;
    let root: [u8; 32] = root
        .try_into()
        .map_err(|_| Error::Rejected("the checkpoint root must be 32 bytes".to_string()))?;
    let now = host.now();
    let block = state::update_light(|client| {
        client.set_checkpoint(&bootstrap, root, now)?;
        Ok(client.latest().map_or(0, |exec| exec.block_number))
    })
    .map_err(|err: LightError| rejected(err))?;
    controller_action(
        host,
        format!("set_eth_checkpoint {} at block {block}", hex::encode(root)),
    );
    Ok(block)
}

/// Applies light client updates and returns the newest finalized block number.
pub fn submit_eth_updates(
    host: &impl Host,
    updates: Vec<Vec<u8>>,
    finality: Vec<u8>,
) -> Result<u64, Error> {
    require_relayer(host)?;
    let now = host.now();
    state::update_light(|client| client.submit(&updates, &finality, now))
        .map(|exec| exec.block_number)
        .map_err(rejected)
}

/// Pins the Charms implementation and its `ETH_VERIFIER_PUBKEY` together.
pub fn set_implementation(
    host: &impl Host,
    implementation: String,
    eth_verifier_pubkey: Vec<u8>,
) -> Result<(), Error> {
    require_controller(host)?;
    let implementation =
        config::parse_implementation(&implementation, &eth_verifier_pubkey).map_err(rejected)?;
    let previous = config::set_implementation(implementation);
    let previous = previous.map_or("none".to_string(), |pin| pin.address.to_string());
    controller_action(
        host,
        format!(
            "set_implementation {previous} -> {} key {}",
            implementation.address,
            hex::encode(implementation.eth_verifier_pubkey.bytes())
        ),
    );
    Ok(())
}

/// Sets the address treasury withdrawals pay.
pub fn set_cold_address(host: &impl Host, address: String) -> Result<(), Error> {
    require_controller(host)?;
    let network = config::read(|config| config.litecoin_network);
    let script = ltc::parse_address(&address, network).map_err(rejected)?;
    let mut controls = state::controls();
    controls.cold = Some(script.to_bytes());
    state::set_controls(controls);
    controller_action(host, format!("set_cold_address {address}"));
    Ok(())
}

pub fn reset_sign_budget(host: &impl Host, id: OrderId) -> Result<(), Error> {
    require_controller(host)?;
    let _guard = Guard::acquire(Lock::Order(id))?;
    let mut order = load_order(id)?;
    order.signs = Default::default();
    if let Step::ToEth(
        ToEthStep::Lock {
            placeholder_signs, ..
        }
        | ToEthStep::Recover {
            placeholder_signs, ..
        },
    ) = &mut order.step
    {
        *placeholder_signs = Default::default();
    }
    state::put_order(id, order);
    controller_action(host, format!("reset_sign_budget {id}"));
    Ok(())
}

/// Sweeps available or withdrawn treasury UTXOs to the cold address and returns the signed
/// transaction, which the audit entry also holds. Signing withdrawn UTXOs again replaces a stuck
/// withdrawal at the current fee rate. Until one confirms, either can, so a replacement that pays
/// another script than a withdrawal it replaces is audited as `WithdrawalRedirected`. While it
/// signs, no order reserves an anchor.
pub async fn withdraw_treasury(
    host: &impl Host,
    outpoints: Vec<LtcOutPoint>,
) -> Result<Vec<u8>, Error> {
    require_controller(host)?;
    let _guard = Guard::acquire(Lock::Treasury)?;
    let key = wallet_key(host, Wallet::Treasury).await?;
    let cold = state::controls()
        .cold
        .ok_or_else(|| Error::Waiting("no cold address is set".to_string()))?;
    let withdrawable = |outpoint: &LtcOutPoint| {
        state::treasury_utxo(outpoint)
            .filter(|utxo| matches!(utxo.state, UtxoState::Available | UtxoState::Withdrawn(_)))
            .map(|utxo| (OutPoint::from(*outpoint), utxo.value))
            .ok_or_else(|| {
                Error::Rejected(format!(
                    "{outpoint} is not an available or withdrawn treasury UTXO"
                ))
            })
    };
    let inputs = outpoints
        .iter()
        .map(withdrawable)
        .collect::<Result<Vec<_>, _>>()?;
    let feerate = current_inputs(&state::fee_state(), host.now())?.ltc_feerate_kvb;
    let (mut tx, variant) = ltc::build_withdrawal(
        &inputs,
        &treasury_script(&key),
        Script::from_bytes(&cold),
        feerate,
    )
    .map_err(rejected)?;
    let digests: Vec<[u8; 32]> = variant
        .signed_inputs
        .iter()
        .map(|input| input.sighash)
        .collect();
    let signatures =
        sign_batches(host, None, &DerivationPath::treasury(), &digests, |_| {}).await?;
    for (input, signature) in variant.signed_inputs.iter().zip(signatures) {
        ltc::set_p2wpkh_witness(&mut tx, input.index, &signature, &key.0).map_err(rejected)?;
    }
    outpoints
        .iter()
        .map(withdrawable)
        .collect::<Result<Vec<_>, _>>()?;
    let txid = tx.compute_txid().to_byte_array();
    let mut replaced = BTreeSet::new();
    for outpoint in &outpoints {
        if let Some(mut utxo) = state::treasury_utxo(outpoint) {
            match utxo.state {
                UtxoState::Withdrawn(old) => {
                    replaced.insert(old);
                }
                UtxoState::Available | UtxoState::Reserved(_) | UtxoState::Spent(_) => {}
            }
            utxo.state = UtxoState::Withdrawn(txid);
            state::put_treasury_utxo(*outpoint, utxo);
        }
    }
    state::put_withdrawal(txid, Withdrawal { to: cold.clone() });
    let raw = consensus::serialize(&tx);
    controller_action(
        host,
        format!(
            "withdraw_treasury {} spends {} outputs, tx {}",
            tx.compute_txid(),
            outpoints.len(),
            hex::encode(&raw)
        ),
    );
    for old in replaced {
        let from = state::withdrawal(&old).map(|withdrawal| withdrawal.to);
        if from.as_ref() != Some(&cold) {
            audit(
                host,
                AuditEvent::WithdrawalRedirected {
                    withdrawal: txid,
                    replaces: old,
                    from,
                    to: cold.clone(),
                },
            );
        }
    }
    Ok(raw)
}
