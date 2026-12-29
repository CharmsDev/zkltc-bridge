use std::collections::BTreeSet;

use bitcoin::{OutPoint, ScriptBuf, Transaction, consensus, hashes::Hash};

use super::{
    Error, Guard, Host, Lock, MAX_SCROLL_INPUTS, Wallet, apps, audit, charge, current_inputs,
    deposit_path, load_order, load_route, lock_eth_reserve, pins, rejected,
    require_fresh_implementation, require_relayer, sign_batches, step_advanced, token,
    treasury_script, waiting, wallet_key, wrong_step,
};
use crate::{
    audit::AuditEvent,
    calls::{CertifyProofs, FinalityProof},
    ecdsa::DerivationPath,
    fees::BEAM_DUST,
    ltc::{self, LockRules, LtcVariant, UnlockRules, ZkltcApps},
    model::{
        DepositAddress, DepositId, DepositState, Destination, EthFinal, LtcFinal, LtcInputSig,
        LtcOutPoint, LtcSignature, LtcSigned, LtcUtxo, Order, OrderId, PublicKey, Route, Step,
        ToEthStep, ToLtcStep, UtxoState,
    },
    state,
};

/// What the order allows its lock to do. `deposits` are the order's deposit outpoints and
/// amounts. The miner fee may use the fee less the Ethereum gas already authorized and the gas
/// the claim was priced at, so the claim can still sign.
pub fn lock_rules(
    order: &Order,
    route: &Route,
    deposits: &[(LtcOutPoint, u64)],
    treasury_key: &PublicKey,
    feerate_kvb: u64,
    eth_reserve: u64,
    apps: ZkltcApps,
) -> Result<LockRules, Error> {
    let placeholder = match &order.step {
        Step::ToEth(ToEthStep::Lock {
            placeholder,
            lock: None,
            ..
        })
        | Step::ToEth(ToEthStep::Recover { placeholder, .. }) => placeholder,
        _ => return Err(wrong_step(order)),
    };
    let DepositAddress::Litecoin(script) = &route.deposit else {
        return Err(Error::Rejected(
            "the route takes Ethereum deposits".to_string(),
        ));
    };
    Ok(LockRules {
        deposits: deposits
            .iter()
            .map(|(outpoint, value)| {
                (
                    OutPoint::from(*outpoint),
                    *value,
                    ScriptBuf::from_bytes(script.clone()),
                )
            })
            .collect(),
        treasury: treasury_script(treasury_key),
        net: order.net,
        fee: order.fee,
        dust: BEAM_DUST,
        fee_remaining: order
            .fee
            .saturating_sub(order.authorized.eth_litoshis)
            .saturating_sub(eth_reserve),
        feerate_kvb,
        placeholder: placeholder.utxo_id(),
        apps,
    })
}

/// What the order allows its unlock to do. `anchor_value` is the reserved anchor's value.
pub fn unlock_rules(
    order: &Order,
    route: &Route,
    anchor_value: u64,
    treasury_key: &PublicKey,
    feerate_kvb: u64,
    apps: ZkltcApps,
) -> Result<UnlockRules, Error> {
    let Step::ToLtc(ToLtcStep::Unlock { anchor, .. }) = &order.step else {
        return Err(wrong_step(order));
    };
    let Destination::Litecoin(dest) = &route.dest else {
        return Err(Error::Rejected("the route pays Ethereum".to_string()));
    };
    Ok(UnlockRules {
        anchor: (OutPoint::from(*anchor), anchor_value),
        treasury: treasury_script(treasury_key),
        dest: ScriptBuf::from_bytes(dest.clone()),
        gross: order.gross,
        net: order.net,
        fee: order.fee,
        fee_remaining: order.fee.saturating_sub(order.authorized.eth_litoshis),
        feerate_kvb,
        apps,
        max_scroll_inputs: MAX_SCROLL_INPUTS,
    })
}

fn deposit_values(order: &Order) -> Result<Vec<(LtcOutPoint, u64)>, Error> {
    order
        .deposits
        .iter()
        .map(|id| match (id, state::deposit(id)) {
            (DepositId::Ltc(outpoint), Some(deposit)) => Ok((*outpoint, deposit.amount)),
            _ => Err(Error::NotFound(format!("Litecoin deposit {id:?}"))),
        })
        .collect()
}

fn variants(step: &Step) -> Option<&Vec<LtcSigned>> {
    match step {
        Step::ToEth(ToEthStep::Lock { variants, .. } | ToEthStep::Recover { variants, .. })
        | Step::ToLtc(ToLtcStep::Unlock { variants, .. } | ToLtcStep::Delivered { variants, .. }) => {
            Some(variants)
        }
        _ => None,
    }
}

fn variants_mut(step: &mut Step) -> Option<&mut Vec<LtcSigned>> {
    match step {
        Step::ToEth(ToEthStep::Lock { variants, .. } | ToEthStep::Recover { variants, .. })
        | Step::ToLtc(ToLtcStep::Unlock { variants, .. }) => Some(variants),
        _ => None,
    }
}

/// Whether `new` pays a higher fee rate than `prev`.
fn raises_rate(prev: &LtcSigned, new: &LtcVariant) -> bool {
    u128::from(new.miner_fee) * u128::from(prev.vsize_bound)
        > u128::from(prev.miner_fee) * u128::from(new.vsize_bound)
}

/// Records `variant` of `tx` as the step's next variant to sign, with its miner fee authorized.
fn record_variant(
    id: OrderId,
    order: &mut Order,
    txid: [u8; 32],
    variant: &LtcVariant,
    dust: u64,
    now: u64,
) {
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
        scroll_inputs: variant
            .scroll_inputs
            .iter()
            .copied()
            .map(LtcOutPoint::from)
            .collect(),
        signed_at: now,
    };
    if let Some(variants) = variants_mut(&mut order.step) {
        variants.push(signed);
    }
    let before = order.authorized;
    order.authorized.ltc_miner = order.authorized.ltc_miner.max(variant.miner_fee);
    order.authorized.dust = dust;
    order.signs.record(now);
    let mut fee_state = state::fee_state();
    charge(&mut fee_state, &before, &order.authorized);
    state::set_fee_state(fee_state);
    state::put_order(id, order.clone());
}

/// The inputs of the step's recorded variant `txid`.
fn recorded_inputs(id: OrderId, txid: [u8; 32]) -> Result<Vec<LtcInputSig>, Error> {
    variants(&load_order(id)?.step)
        .and_then(|variants| variants.iter().find(|variant| variant.txid == txid))
        .map(|variant| variant.inputs.clone())
        .ok_or_else(|| Error::NotFound(format!("variant {}", hex::encode(txid))))
}

/// Signs the inputs of the recorded variant `txid` that have no signature yet, keeping each
/// batch's signatures as it returns, so a retry signs only what is still missing. Once every
/// input has a signature, puts each in its witness and records the variant's `raw`.
async fn sign_variant(
    host: &impl Host,
    id: OrderId,
    txid: [u8; 32],
    tx: &mut Transaction,
    path: &DerivationPath,
    key: &PublicKey,
) -> Result<Vec<u8>, Error> {
    let missing: Vec<[u8; 32]> = recorded_inputs(id, txid)?
        .iter()
        .filter(|input| input.signature.is_none())
        .map(|input| input.digest)
        .collect();
    sign_batches(host, Some(id), path, &missing, |returned| {
        keep_signatures(id, txid, returned)
    })
    .await?;
    for input in recorded_inputs(id, txid)? {
        let LtcSignature(signature) = input
            .signature
            .ok_or_else(|| Error::NotFound(format!("the signature of input {}", input.index)))?;
        ltc::set_p2wpkh_witness(tx, input.index as usize, &signature, &key.0).map_err(rejected)?;
    }
    let raw = consensus::serialize(tx);
    update_variant(id, txid, |variant| variant.raw = Some(raw.clone()));
    Ok(raw)
}

fn keep_signatures(id: OrderId, txid: [u8; 32], returned: &[([u8; 32], [u8; 64])]) {
    update_variant(id, txid, |variant| {
        for input in &mut variant.inputs {
            if let Some((_, signature)) =
                returned.iter().find(|(digest, _)| *digest == input.digest)
            {
                input.signature = Some(LtcSignature(*signature));
            }
        }
    });
}

/// Reloads the order and applies `update` to its recorded variant `txid`.
fn update_variant(id: OrderId, txid: [u8; 32], update: impl FnOnce(&mut LtcSigned)) {
    let Some(mut order) = state::order(id) else {
        return;
    };
    let Some(variant) = variants_mut(&mut order.step)
        .and_then(|variants| variants.iter_mut().find(|variant| variant.txid == txid))
    else {
        return;
    };
    update(variant);
    state::put_order(id, order);
}

/// Signs the lock `tx` with its off-chain `spell`. A transaction the step already recorded signs
/// the recorded inputs that still lack a signature; a new one must pass `check_lock`, raise the
/// fee rate, and fit the sign budget.
pub async fn sign_lock(
    host: &impl Host,
    id: OrderId,
    tx: Vec<u8>,
    spell: Vec<u8>,
) -> Result<Vec<u8>, Error> {
    require_relayer(host)?;
    let _guard = Guard::acquire(Lock::Order(id))?;
    let treasury = wallet_key(host, Wallet::Treasury).await?;
    let mut order = load_order(id)?;
    let route = load_route(&order.route)?;
    let recorded = match &order.step {
        Step::ToEth(ToEthStep::Lock {
            variants,
            lock: None,
            ..
        })
        | Step::ToEth(ToEthStep::Recover { variants, .. }) => variants.clone(),
        _ => return Err(wrong_step(&order)),
    };
    require_fresh_implementation(host.now())?;
    let mut tx = ltc::decode_tx(&tx).map_err(rejected)?;
    let txid = tx.compute_txid().to_byte_array();
    match recorded.iter().find(|variant| variant.txid == txid) {
        Some(LtcSigned { raw: Some(raw), .. }) => return Ok(raw.clone()),
        Some(_) => {}
        None => {
            let now = host.now();
            let fee_state = state::fee_state();
            let feerate = current_inputs(&fee_state, now)?.ltc_feerate_kvb;
            let eth_reserve = fee_state.bounds.map_or(0, |bounds| {
                lock_eth_reserve(&order, bounds.gas.placeholder, bounds.gas.claim)
            });
            let rules = lock_rules(
                &order,
                &route,
                &deposit_values(&order)?,
                &treasury,
                feerate,
                eth_reserve,
                apps(&token()?),
            )?;
            let variant = ltc::check_lock(&rules, &tx, &spell, &pins()?).map_err(rejected)?;
            if let Some(prev) = recorded.last()
                && !raises_rate(prev, &variant)
            {
                return Err(Error::Rejected(
                    "a new lock variant must raise the fee rate".to_string(),
                ));
            }
            order.signs.admit(now).map_err(waiting)?;
            record_variant(id, &mut order, txid, &variant, rules.dust, now);
        }
    }
    let path = deposit_path(&route.dest);
    sign_variant(host, id, txid, &mut tx, &path, &route.deposit_key).await
}

/// Signs the unlock `tx` with its off-chain `spell` and the transactions that created its scroll
/// inputs. A new variant must raise the fee rate above every recorded variant with the same set of
/// scroll inputs.
pub async fn sign_unlock(
    host: &impl Host,
    id: OrderId,
    tx: Vec<u8>,
    spell: Vec<u8>,
    scroll_txs: Vec<Vec<u8>>,
) -> Result<Vec<u8>, Error> {
    require_relayer(host)?;
    let _guard = Guard::acquire(Lock::Order(id))?;
    let treasury = wallet_key(host, Wallet::Treasury).await?;
    let mut order = load_order(id)?;
    let route = load_route(&order.route)?;
    let (anchor, recorded) = match &order.step {
        Step::ToLtc(ToLtcStep::Unlock {
            anchor, variants, ..
        }) => (*anchor, variants.clone()),
        _ => return Err(wrong_step(&order)),
    };
    let mut tx = ltc::decode_tx(&tx).map_err(rejected)?;
    let txid = tx.compute_txid().to_byte_array();
    match recorded.iter().find(|variant| variant.txid == txid) {
        Some(LtcSigned { raw: Some(raw), .. }) => return Ok(raw.clone()),
        Some(_) => {}
        None => {
            let now = host.now();
            let anchor_value = state::treasury_utxo(&anchor)
                .filter(|utxo| utxo.state == UtxoState::Reserved(id))
                .ok_or_else(|| Error::Rejected(format!("anchor {anchor} is not reserved")))?
                .value;
            let feerate = current_inputs(&state::fee_state(), now)?.ltc_feerate_kvb;
            let rules = unlock_rules(
                &order,
                &route,
                anchor_value,
                &treasury,
                feerate,
                apps(&token()?),
            )?;
            let variant =
                ltc::check_unlock(&rules, &tx, &spell, &scroll_txs, &pins()?).map_err(rejected)?;
            let scrolls: BTreeSet<OutPoint> = variant.scroll_inputs.iter().copied().collect();
            let outbids = recorded
                .iter()
                .filter(|prev| {
                    prev.scroll_inputs
                        .iter()
                        .copied()
                        .map(OutPoint::from)
                        .collect::<BTreeSet<_>>()
                        == scrolls
                })
                .all(|prev| raises_rate(prev, &variant));
            if !outbids {
                return Err(Error::Rejected(
                    "a new unlock variant must raise the fee rate above every variant with its scrolls"
                        .to_string(),
                ));
            }
            order.signs.admit(now).map_err(waiting)?;
            let dust = order.authorized.dust;
            record_variant(id, &mut order, txid, &variant, dust, now);
        }
    }
    sign_variant(
        host,
        id,
        txid,
        &mut tx,
        &DerivationPath::treasury(),
        &treasury,
    )
    .await
}

/// Credits output `vout` of a final transaction to the treasury when it pays the treasury and is
/// not yet credited.
fn credit_treasury_output(host: &impl Host, tx: &Transaction, vout: u32, treasury: &ScriptBuf) {
    let txid = tx.compute_txid().to_byte_array();
    let outpoint = LtcOutPoint { txid, vout };
    let Some(output) = tx.output.get(vout as usize) else {
        return;
    };
    if output.script_pubkey != *treasury || state::treasury_utxo(&outpoint).is_some() {
        return;
    }
    let amount = output.value.to_sat();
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
            vout,
            amount,
        },
    );
}

fn settle_unlock(
    host: &impl Host,
    anchor: LtcOutPoint,
    txid: [u8; 32],
    tx: &Transaction,
    treasury: &ScriptBuf,
) {
    if let Some(mut utxo) = state::treasury_utxo(&anchor) {
        utxo.state = UtxoState::Spent(txid);
        state::put_treasury_utxo(anchor, utxo);
    }
    credit_treasury_output(host, tx, 1, treasury);
}

fn settle_deposits(order: &Order, id: OrderId) {
    for deposit_id in &order.deposits {
        if let Some(mut deposit) = state::deposit(deposit_id) {
            deposit.state = DepositState::Settled(id);
            state::put_deposit(*deposit_id, deposit);
        }
    }
}

/// Settles a lock or unlock once `finality_litecoin` certifies one of its signed variants final:
/// a lock moves to Claim, settles the deposits, and credits its treasury output; an unlock that
/// is still in Unlock, or already Delivered after a 1-conf report, spends the anchor and credits
/// its treasury output.
pub async fn prove_ltc_final(
    host: &impl Host,
    id: OrderId,
    proof: FinalityProof,
) -> Result<Order, Error> {
    require_relayer(host)?;
    let _guard = Guard::acquire(Lock::Order(id))?;
    let treasury = treasury_script(&wallet_key(host, Wallet::Treasury).await?);
    let tx = ltc::decode_tx(&proof.tx).map_err(rejected)?;
    let txid = tx.compute_txid().to_byte_array();
    let signed = |order: &Order| {
        variants(&order.step).is_some_and(|variants| {
            variants
                .iter()
                .any(|variant| variant.txid == txid && variant.raw.is_some())
        })
    };
    let order = load_order(id)?;
    if variants(&order.step).is_none() {
        return Err(wrong_step(&order));
    }
    if !signed(&order) {
        return Err(Error::Rejected(
            "the transaction is not a signed variant of the step".to_string(),
        ));
    }
    let cert = host.certify_litecoin(&proof).await?;
    let mut order = load_order(id)?;
    if !signed(&order) {
        return Err(wrong_step(&order));
    }
    let done = LtcFinal {
        txid,
        block_height: cert.block_height,
        signature: cert.signature,
    };
    match order.step.clone() {
        Step::ToEth(ToEthStep::Lock {
            placeholder,
            proven_at: Some(proven_at),
            lock: None,
            ..
        })
        | Step::ToEth(ToEthStep::Recover {
            placeholder,
            proven_at: Some(proven_at),
            ..
        }) => {
            if let Step::ToEth(ToEthStep::Recover {
                variants, sweeps, ..
            }) = &order.step
            {
                for sweep in sweeps {
                    state::remove_recovery_sweep(&sweep.txid);
                }
                state::remove_recovery_conflict_from(id);
                if let Some(lock) = variants.iter().find(|variant| variant.txid == txid) {
                    let before = order.authorized;
                    order.authorized.ltc_miner = lock.miner_fee;
                    let mut fee_state = state::fee_state();
                    fee_state.totals.ltc_miner = fee_state.totals.ltc_miner.saturating_sub(
                        before.ltc_miner.saturating_sub(order.authorized.ltc_miner),
                    );
                    state::set_fee_state(fee_state);
                }
            }
            order.step = Step::ToEth(ToEthStep::Claim {
                placeholder,
                proven_at,
                lock: done,
                proof: None,
                nonce: None,
            });
            settle_deposits(&order, id);
            credit_treasury_output(host, &tx, 2, &treasury);
        }
        Step::ToEth(ToEthStep::Recover {
            placeholder,
            salt,
            nonce,
            proven_at: None,
            variants,
            placeholder_signs,
            survivors: _,
            sweeps,
            sweep_inputs: _,
        }) => {
            for sweep in &sweeps {
                state::remove_recovery_sweep(&sweep.txid);
            }
            state::remove_recovery_conflict_from(id);
            if let Some(lock) = variants.iter().find(|variant| variant.txid == txid) {
                let before = order.authorized;
                order.authorized.ltc_miner = lock.miner_fee;
                let mut fee_state = state::fee_state();
                fee_state.totals.ltc_miner = fee_state
                    .totals
                    .ltc_miner
                    .saturating_sub(before.ltc_miner.saturating_sub(order.authorized.ltc_miner));
                state::set_fee_state(fee_state);
            }
            order.step = Step::ToEth(ToEthStep::Lock {
                placeholder,
                salt,
                nonce,
                proven_at: None,
                variants,
                lock: Some(done),
                placeholder_signs,
            });
            settle_deposits(&order, id);
            credit_treasury_output(host, &tx, 2, &treasury);
        }
        Step::ToEth(ToEthStep::Lock {
            placeholder,
            salt,
            nonce,
            proven_at: None,
            variants,
            placeholder_signs,
            lock: None,
        }) => {
            order.step = Step::ToEth(ToEthStep::Lock {
                placeholder,
                salt,
                nonce,
                proven_at: None,
                variants,
                lock: Some(done),
                placeholder_signs,
            });
            settle_deposits(&order, id);
            credit_treasury_output(host, &tx, 2, &treasury);
        }
        Step::ToLtc(ToLtcStep::Unlock {
            anchor,
            beam,
            variants,
        }) => {
            order.step = Step::ToLtc(ToLtcStep::Delivered {
                unlock: txid,
                anchor,
                variants,
                beam,
                settled: Some(done),
            });
            settle_unlock(host, anchor, txid, &tx, &treasury);
        }
        Step::ToLtc(ToLtcStep::Delivered {
            unlock,
            anchor,
            variants,
            beam,
            settled: None,
        }) => {
            order.step = Step::ToLtc(ToLtcStep::Delivered {
                unlock,
                anchor,
                variants,
                beam,
                settled: Some(done),
            });
            settle_unlock(host, anchor, txid, &tx, &treasury);
        }
        Step::ToLtc(ToLtcStep::Delivered {
            settled: Some(_), ..
        }) => return Ok(order),
        _ => return Err(wrong_step(&order)),
    }
    order.signs = Default::default();
    state::put_order(id, order.clone());
    step_advanced(host, id, &order);
    Ok(order)
}

/// Moves a beam-out to Unlock once `scrolls_ethereum` certifies its Ethereum transaction final.
/// Anyone can execute the beam-out with its Spend signature, so the step waits until the gas
/// wallet's nonce for it confirms: the step keeps the nonce until then, and the relayer can
/// replace it.
pub async fn certify_beam_out(
    host: &impl Host,
    id: OrderId,
    proofs: Option<CertifyProofs>,
) -> Result<Order, Error> {
    require_relayer(host)?;
    let _guard = Guard::acquire(Lock::Order(id))?;
    let order = load_order(id)?;
    let Step::ToLtc(ToLtcStep::BeamOut { tx_id, nonce, .. }) = order.step else {
        return Err(wrong_step(&order));
    };
    if let Some(nonce) = nonce
        && nonce >= state::eth_state().confirmed_nonce
    {
        return Err(Error::Waiting(format!(
            "the beam-out's gas wallet nonce {nonce} is not confirmed"
        )));
    }
    let signature = host.certify_beam_out(&tx_id, proofs.as_ref()).await?;
    let mut order = load_order(id)?;
    let Step::ToLtc(ToLtcStep::BeamOut { anchor, .. }) = order.step else {
        return Err(wrong_step(&order));
    };
    order.step = Step::ToLtc(ToLtcStep::Unlock {
        anchor,
        beam: EthFinal { signature },
        variants: vec![],
    });
    order.signs = Default::default();
    settle_deposits(&order, id);
    state::put_order(id, order.clone());
    step_advanced(host, id, &order);
    Ok(order)
}
