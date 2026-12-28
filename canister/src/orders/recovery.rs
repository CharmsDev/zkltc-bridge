use std::collections::BTreeSet;

use bitcoin::{OutPoint, ScriptBuf, consensus, hashes::Hash};

use super::{
    Error, Guard, Host, Lock, Wallet, audit, charge, credit_deposit, current_inputs, deposit_path,
    gas_wallet_address, load_order, load_route, open_orders, rejected, require_controller,
    require_relayer, sign_batches, step_advanced, waiting, wallet_key, wrong_step,
};
use crate::{
    audit::AuditEvent,
    calls::FinalityProof,
    ltc::{self, LtcVariant},
    model::{
        DepositAddress, DepositId, DepositState, LtcInputSig, LtcOutPoint, LtcSignature, LtcSigned,
        Order, OrderId, Step, ToEthStep,
    },
    state,
};

/// A lock variant is signed once `raw` is assembled or any input already holds a threshold
/// signature. `sign_batches` stores those signatures before `raw` is written.
pub fn lock_variant_signed(variant: &LtcSigned) -> bool {
    variant.raw.is_some() || variant.inputs.iter().any(|input| input.signature.is_some())
}

fn lock_signed(order: &Order) -> bool {
    match &order.step {
        Step::ToEth(ToEthStep::Lock { variants, .. } | ToEthStep::Recover { variants, .. }) => {
            variants.iter().any(lock_variant_signed)
        }
        _ => false,
    }
}

struct RecoverParts {
    placeholder: crate::eth::EthUtxoRef,
    salt: [u8; 32],
    nonce: Option<u64>,
    proven_at: Option<u64>,
    variants: Vec<LtcSigned>,
    lock: Option<crate::model::LtcFinal>,
    placeholder_signs: crate::budget::SignBudget,
    survivors: Vec<LtcOutPoint>,
    sweeps: Vec<LtcSigned>,
    sweep_inputs: Vec<Vec<LtcOutPoint>>,
}

fn recover_parts(order: &Order) -> Result<RecoverParts, Error> {
    match &order.step {
        Step::ToEth(ToEthStep::Recover {
            placeholder,
            salt,
            nonce,
            proven_at,
            variants,
            lock,
            placeholder_signs,
            survivors,
            sweeps,
            sweep_inputs,
        }) => Ok(RecoverParts {
            placeholder: *placeholder,
            salt: *salt,
            nonce: *nonce,
            proven_at: *proven_at,
            variants: variants.clone(),
            lock: lock.clone(),
            placeholder_signs: *placeholder_signs,
            survivors: survivors.clone(),
            sweeps: sweeps.clone(),
            sweep_inputs: sweep_inputs.clone(),
        }),
        Step::ToEth(ToEthStep::Lock {
            placeholder,
            salt,
            nonce,
            proven_at,
            variants,
            lock: None,
            placeholder_signs,
        }) => Ok(RecoverParts {
            placeholder: *placeholder,
            salt: *salt,
            nonce: *nonce,
            proven_at: *proven_at,
            variants: variants.clone(),
            lock: None,
            placeholder_signs: *placeholder_signs,
            survivors: Vec::new(),
            sweeps: Vec::new(),
            sweep_inputs: Vec::new(),
        }),
        _ => Err(wrong_step(order)),
    }
}

fn order_deposits(order: &Order) -> Result<Vec<(LtcOutPoint, u64)>, Error> {
    order
        .deposits
        .iter()
        .map(|id| match (id, state::deposit(id)) {
            (DepositId::Ltc(outpoint), Some(deposit)) => Ok((*outpoint, deposit.amount)),
            _ => Err(Error::NotFound(format!("Litecoin deposit {id:?}"))),
        })
        .collect()
}

fn survivor_inputs(
    order: &Order,
    survivors: &[LtcOutPoint],
) -> Result<Vec<(OutPoint, u64)>, Error> {
    let deposits = order_deposits(order)?;
    let known: BTreeSet<LtcOutPoint> = deposits.iter().map(|(outpoint, _)| *outpoint).collect();
    let named: BTreeSet<LtcOutPoint> = survivors.iter().copied().collect();
    if survivors.is_empty() || named.len() != survivors.len() {
        return Err(Error::Rejected(
            "recovery needs a nonempty set of distinct surviving deposits".to_string(),
        ));
    }
    if !named.is_subset(&known) {
        return Err(Error::Rejected(
            "recovery survivors must be deposits of the order".to_string(),
        ));
    }
    if named == known {
        return Err(Error::Rejected(
            "recovery needs at least one missing deposit".to_string(),
        ));
    }
    survivors
        .iter()
        .map(|outpoint| {
            deposits
                .iter()
                .find(|(candidate, _)| candidate == outpoint)
                .map(|(outpoint, amount)| (OutPoint::from(*outpoint), *amount))
                .ok_or_else(|| Error::NotFound(format!("Litecoin deposit {outpoint:?}")))
        })
        .collect()
}

fn same_inputs(recorded: &[LtcOutPoint], survivors: &[LtcOutPoint]) -> bool {
    recorded == survivors
}

/// The miner fee a recovery sweep may pay: the order fee less authorized Ethereum gas, the
/// lock's dust, and the claim's reserved gas, so a lock that still confirms can still reach Claim.
fn recovery_fee_remaining(order: &Order) -> u64 {
    let bounds = state::fee_state().bounds;
    let claim_gas = bounds.map_or(0, |bounds| bounds.gas.claim);
    let placeholder_gas = bounds.map_or(0, |bounds| bounds.gas.placeholder);
    order
        .fee
        .saturating_sub(order.authorized.eth_litoshis)
        .saturating_sub(order.authorized.dust)
        .saturating_sub(super::lock_eth_reserve(order, placeholder_gas, claim_gas))
}

fn raises_rate(prev: &LtcSigned, new: &LtcVariant) -> bool {
    u128::from(new.miner_fee) * u128::from(prev.vsize_bound)
        > u128::from(prev.miner_fee) * u128::from(new.vsize_bound)
}

fn recorded_sweep(id: OrderId, txid: [u8; 32]) -> Result<LtcSigned, Error> {
    let order = load_order(id)?;
    match order.step {
        Step::ToEth(ToEthStep::Recover { sweeps, .. }) => sweeps
            .into_iter()
            .find(|sweep| sweep.txid == txid)
            .ok_or_else(|| Error::NotFound(format!("sweep {}", hex::encode(txid)))),
        _ => Err(wrong_step(&order)),
    }
}

fn update_sweep(id: OrderId, txid: [u8; 32], update: impl FnOnce(&mut LtcSigned)) {
    let Some(mut order) = state::order(id) else {
        return;
    };
    let Step::ToEth(ToEthStep::Recover { sweeps, .. }) = &mut order.step else {
        return;
    };
    let Some(sweep) = sweeps.iter_mut().find(|sweep| sweep.txid == txid) else {
        return;
    };
    update(sweep);
    state::put_order(id, order);
}

fn keep_sweep_signatures(id: OrderId, txid: [u8; 32], returned: &[([u8; 32], [u8; 64])]) {
    update_sweep(id, txid, |sweep| {
        for input in &mut sweep.inputs {
            if let Some((_, signature)) =
                returned.iter().find(|(digest, _)| *digest == input.digest)
            {
                input.signature = Some(LtcSignature(*signature));
            }
        }
    });
}

/// Builds and signs a recovery sweep of `survivors` back to the order's deposit address.
/// The first call moves a signed Lock to Recover. A later call retries a partial sweep or
/// replaces it when the survivor set shrinks or the fee rate rises.
pub async fn sign_lock_recovery(
    host: &impl Host,
    id: OrderId,
    survivors: Vec<LtcOutPoint>,
) -> Result<Vec<u8>, Error> {
    require_relayer(host)?;
    let _guard = Guard::acquire(Lock::Order(id))?;
    let mut order = load_order(id)?;
    if !lock_signed(&order) {
        return Err(Error::Rejected(
            "recovery needs a lock that already holds a signature".to_string(),
        ));
    }
    let route = load_route(&order.route)?;
    let DepositAddress::Litecoin(script) = &route.deposit else {
        return Err(Error::Rejected(
            "the route takes Ethereum deposits".to_string(),
        ));
    };
    let deposit = ScriptBuf::from_bytes(script.clone());
    let inputs = survivor_inputs(&order, &survivors)?;
    let RecoverParts {
        placeholder,
        salt,
        nonce,
        proven_at,
        variants,
        lock,
        placeholder_signs,
        survivors: recorded_survivors,
        sweeps,
        sweep_inputs,
    } = recover_parts(&order)?;
    let now = host.now();
    let last_inputs = sweep_inputs.last().map(Vec::as_slice).unwrap_or(&[]);
    let named: BTreeSet<_> = survivors.iter().copied().collect();
    let reset = state::recovery_reset(id);
    let conflict_from = reset.conflict_from as usize;
    if sweeps
        .iter()
        .zip(sweep_inputs.iter())
        .enumerate()
        .any(|(index, (sweep, previous))| {
            index >= conflict_from
                && lock_variant_signed(sweep)
                && previous.iter().all(|outpoint| !named.contains(outpoint))
        })
    {
        return Err(Error::Rejected(
            "a replacement recovery sweep must spend an input of every earlier sweep".to_string(),
        ));
    }
    if let Some(last) = sweeps.last()
        && recorded_survivors == survivors
        && last.raw.is_some()
        && same_inputs(last_inputs, &survivors)
    {
        let feerate = current_inputs(&state::fee_state(), now)?.ltc_feerate_kvb;
        let (_, bumped) = ltc::build_recovery(&inputs, &deposit, feerate).map_err(rejected)?;
        if !raises_rate(last, &bumped)
            || bumped.miner_fee.saturating_add(reset.prior_miner) > recovery_fee_remaining(&order)
        {
            return Ok(last.raw.clone().expect("raw is some"));
        }
    }
    let retry = sweeps.last().filter(|last| {
        recorded_survivors == survivors
            && last.raw.is_none()
            && same_inputs(last_inputs, &survivors)
    });
    let (mut tx, variant, txid) = if let Some(last) = retry {
        let (tx, variant) =
            ltc::rebuild_recovery(&inputs, &deposit, last.miner_fee).map_err(rejected)?;
        let txid = tx.compute_txid().to_byte_array();
        if txid != last.txid {
            return Err(Error::Rejected(
                "the recorded recovery sweep no longer matches its deposits".to_string(),
            ));
        }
        (tx, variant, txid)
    } else {
        let feerate = current_inputs(&state::fee_state(), now)?.ltc_feerate_kvb;
        let (tx, variant) = ltc::build_recovery(&inputs, &deposit, feerate).map_err(rejected)?;
        if variant.miner_fee.saturating_add(reset.prior_miner) > recovery_fee_remaining(&order) {
            return Err(Error::Rejected(
                "the recovery miner fee exceeds the order's remaining fee".to_string(),
            ));
        }
        if let Some(prev) = sweeps.last()
            && recorded_survivors == survivors
            && !raises_rate(prev, &variant)
        {
            return Err(Error::Rejected(
                "a new recovery sweep must raise the fee rate".to_string(),
            ));
        }
        if matches!(order.step, Step::ToEth(ToEthStep::Lock { .. })) {
            order.signs = Default::default();
        }
        order.signs.admit(now).map_err(waiting)?;
        let txid = tx.compute_txid().to_byte_array();
        (tx, variant, txid)
    };
    if retry.is_none() {
        let signed = LtcSigned {
            txid,
            raw: None,
            inputs: variant
                .signed_inputs
                .iter()
                .map(|input| LtcInputSig {
                    index: input.index as u32,
                    digest: input.sighash,
                    signature: None,
                })
                .collect(),
            miner_fee: variant.miner_fee,
            vsize_bound: variant.vsize_bound,
            scroll_inputs: Vec::new(),
            signed_at: now,
        };
        let mut next_sweeps = sweeps;
        next_sweeps.push(signed);
        let mut next_inputs = sweep_inputs;
        next_inputs.push(survivors.clone());
        let entering = matches!(order.step, Step::ToEth(ToEthStep::Lock { .. }));
        let before = order.authorized;
        let generation_max = next_sweeps[conflict_from..]
            .iter()
            .map(|sweep| sweep.miner_fee)
            .max()
            .unwrap_or(variant.miner_fee);
        order.authorized.ltc_miner = order
            .authorized
            .ltc_miner
            .max(reset.prior_miner.saturating_add(generation_max));
        let mut fee_state = state::fee_state();
        charge(&mut fee_state, &before, &order.authorized);
        state::set_fee_state(fee_state);
        order.step = Step::ToEth(ToEthStep::Recover {
            placeholder,
            salt,
            nonce,
            proven_at,
            variants,
            lock,
            placeholder_signs,
            survivors: survivors.clone(),
            sweeps: next_sweeps,
            sweep_inputs: next_inputs,
        });
        state::put_recovery_sweep(txid);
        order.signs.record(now);
        state::put_order(id, order.clone());
        if entering {
            step_advanced(host, id, &order);
        }
    } else if !matches!(order.step, Step::ToEth(ToEthStep::Recover { .. })) {
        return Err(wrong_step(&order));
    }
    let missing: Vec<[u8; 32]> = recorded_sweep(id, txid)?
        .inputs
        .iter()
        .filter(|input| input.signature.is_none())
        .map(|input| input.digest)
        .collect();
    let path = deposit_path(&route.dest);
    sign_batches(host, Some(id), &path, &missing, |returned| {
        keep_sweep_signatures(id, txid, returned)
    })
    .await?;
    for input in recorded_sweep(id, txid)?.inputs {
        let LtcSignature(signature) = input
            .signature
            .ok_or_else(|| Error::NotFound(format!("the signature of input {}", input.index)))?;
        ltc::set_p2wpkh_witness(
            &mut tx,
            input.index as usize,
            &signature,
            &route.deposit_key.0,
        )
        .map_err(rejected)?;
    }
    let raw = consensus::serialize(&tx);
    update_sweep(id, txid, |sweep| sweep.raw = Some(raw.clone()));
    Ok(raw)
}

/// Lifts the replacement-conflict constraint on a Recover order so the relayer can sign a
/// sweep of the deposits that survive now. Prior sweeps stay recorded and pending, so one
/// that confirms later can still be proved, and `credit_ltc` still ignores it until then.
pub fn reset_recovery_sweeps(host: &impl Host, id: OrderId) -> Result<(), Error> {
    require_controller(host)?;
    let _guard = Guard::acquire(Lock::Order(id))?;
    let order = load_order(id)?;
    let Step::ToEth(ToEthStep::Recover { sweeps, .. }) = &order.step else {
        return Err(wrong_step(&order));
    };
    let reset = state::recovery_reset(id);
    let from = reset.conflict_from as usize;
    let generation_max = sweeps
        .get(from..)
        .unwrap_or(&[])
        .iter()
        .map(|sweep| sweep.miner_fee)
        .max()
        .unwrap_or(0);
    state::set_recovery_reset(
        id,
        state::RecoveryReset {
            conflict_from: sweeps.len() as u64,
            prior_miner: reset.prior_miner.saturating_add(generation_max),
        },
    );
    audit(
        host,
        AuditEvent::ControllerAction {
            detail: format!("reset_recovery_sweeps {id}"),
        },
    );
    Ok(())
}

/// Whether `credit_ltc` must leave `txid` uncredited because a recovery sweep of that id is
/// still waiting for 24-block finality.
pub fn recovery_unfinalized(txid: [u8; 32]) -> bool {
    state::recovery_sweep_pending(&txid)
}

/// Advances a Recover order once `finality_litecoin` certifies one of its sweeps. The old
/// signed lock is then unspendable, the order is abandoned, and the sweep output is Held.
pub async fn prove_lock_recovery(
    host: &impl Host,
    id: OrderId,
    proof: FinalityProof,
) -> Result<Order, Error> {
    require_relayer(host)?;
    let _guard = Guard::acquire(Lock::Order(id))?;
    let tx = ltc::decode_tx(&proof.tx).map_err(rejected)?;
    let txid = tx.compute_txid().to_byte_array();
    let order = load_order(id)?;
    let Step::ToEth(ToEthStep::Recover {
        sweeps,
        sweep_inputs,
        ..
    }) = &order.step
    else {
        return Err(wrong_step(&order));
    };
    if sweep_inputs.len() != sweeps.len() {
        return Err(Error::Rejected(
            "the recovery sweeps and their inputs are out of step".to_string(),
        ));
    }
    let Some(index) = sweeps
        .iter()
        .position(|sweep| sweep.txid == txid && sweep.raw.is_some())
    else {
        return Err(Error::Rejected(
            "the transaction is not a signed recovery sweep of the order".to_string(),
        ));
    };
    let survivors = sweep_inputs[index].clone();
    let route = load_route(&order.route)?;
    let DepositAddress::Litecoin(script) = &route.deposit else {
        return Err(Error::Rejected(
            "the route takes Ethereum deposits".to_string(),
        ));
    };
    let inputs = survivor_inputs(&order, &survivors)?;
    ltc::check_recovery(&inputs, &ScriptBuf::from_bytes(script.clone()), &tx).map_err(rejected)?;
    host.certify_litecoin(&proof).await?;
    let gas_wallet = gas_wallet_address(&wallet_key(host, Wallet::Gas).await?)?;
    let mut order = load_order(id)?;
    if !matches!(order.step, Step::ToEth(ToEthStep::Recover { .. })) {
        return Err(wrong_step(&order));
    }
    let recovered = LtcOutPoint { txid, vout: 0 };
    let value = tx.output[0].value.to_sat();
    let spent: BTreeSet<_> = survivors.iter().copied().collect();
    for deposit_id in &order.deposits {
        match deposit_id {
            DepositId::Ltc(outpoint) if spent.contains(outpoint) => {
                if let Some(mut deposit) = state::deposit(deposit_id) {
                    deposit.state = DepositState::Settled(id);
                    state::put_deposit(*deposit_id, deposit);
                }
            }
            _ => {
                state::remove_deposit(*deposit_id);
            }
        }
    }
    if state::deposit(&DepositId::Ltc(recovered)).is_none() {
        credit_deposit(host, DepositId::Ltc(recovered), order.route, value);
    }
    let mut fee_state = state::fee_state();
    fee_state.totals.fees = fee_state.totals.fees.saturating_sub(order.fee);
    state::set_fee_state(fee_state);
    if let Step::ToEth(ToEthStep::Recover { sweeps, .. }) = &order.step {
        for sweep in sweeps {
            state::remove_recovery_sweep(&sweep.txid);
        }
    }
    state::remove_recovery_conflict_from(id);
    let nonce = match &order.step {
        Step::ToEth(ToEthStep::Recover {
            nonce,
            proven_at: None,
            ..
        }) => *nonce,
        _ => None,
    };
    order.step = Step::ToEth(ToEthStep::Abandoned { nonce });
    order.signs = Default::default();
    state::put_order(id, order.clone());
    step_advanced(host, id, &order);
    open_orders(host, &order.route, Some(gas_wallet));
    load_order(id)
}
