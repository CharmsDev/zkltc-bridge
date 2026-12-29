use candid::{CandidType, Deserialize};

use super::{
    Error, Guard, Host, Lock, Wallet, audit, chain, charge, claim_cost, current_inputs,
    deposit_path, gas_wallet_address, load_order, load_route, pins, prove_pinned, rejected,
    remaining_lock_cost, require_fresh_implementation, require_relayer, sign_digest, step_advanced,
    token, unlock_cost, waiting, wallet_key, wrong_step,
};
use crate::{
    audit::AuditEvent,
    budget::SignBudget,
    config,
    ecdsa::DerivationPath,
    eth::{self, Eip1559, EthAddress, EthUtxoRef, Head, Kind, VerifierKey},
    gas::{self, CANCEL_GAS, EthFees},
    light::{self, EthProofs, ProvenState},
    model::{
        DepositId, Destination, EthState, EthTxRef, EthVariant, ImplementationProof, LtcOutPoint,
        LtcSigned, Order, OrderId, Route, SpendSignature, Step, ToEthStep, ToLtcStep,
    },
    state,
};

/// A signed gas wallet transaction, ready for `eth_sendRawTransaction`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SignedEth {
    pub nonce: u64,
    pub raw: Vec<u8>,
}

/// The transaction an order step sends and what later steps still need from the fee.
struct OrderCall {
    call: Vec<u8>,
    gas_limit: u64,
    nonce: Option<u64>,
    reserve: u64,
}

enum Plan {
    Signed(Vec<u8>),
    Sign { tx: Eip1559, digest: [u8; 32] },
}

fn gas_tx(nonce: u64, fees: &EthFees, gas_limit: u64, to: EthAddress, data: Vec<u8>) -> Eip1559 {
    Eip1559 {
        chain_id: chain().0,
        nonce,
        max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
        max_fee_per_gas: fees.max_fee_per_gas,
        gas_limit,
        to,
        data,
    }
}

/// The fees a new transaction at the entry's nonce must replace: each fee's maximum over every
/// variant and cancel signed there.
fn stuck_fees(entry: &EthTxRef) -> Option<EthFees> {
    gas::highest(
        entry
            .variants
            .iter()
            .chain(&entry.cancels)
            .map(|variant| variant.fees),
    )
}

fn step_nonce(step: &mut Step) -> Option<&mut Option<u64>> {
    match step {
        Step::ToEth(ToEthStep::Lock {
            nonce,
            proven_at: None,
            ..
        })
        | Step::ToEth(ToEthStep::Recover {
            nonce,
            proven_at: None,
            ..
        })
        | Step::ToEth(ToEthStep::Claim { nonce, .. })
        | Step::ToEth(ToEthStep::Abandoned { nonce })
        | Step::ToLtc(ToLtcStep::BeamOut { nonce, .. }) => Some(nonce),
        _ => None,
    }
}

fn placeholder_budget(order: &mut Order) -> Option<&mut SignBudget> {
    match &mut order.step {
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
        ) => Some(placeholder_signs),
        _ => None,
    }
}

fn admit_eth_sign(order: &mut Order, now: u64) -> Result<(), Error> {
    if let Some(budget) = placeholder_budget(order) {
        budget.admit(now).map_err(waiting)
    } else {
        order.signs.admit(now).map_err(waiting)
    }
}

fn eth_sign_due(order: &mut Order, now: u64) -> bool {
    if let Some(budget) = placeholder_budget(order) {
        budget.admit(now).is_ok()
    } else {
        order.signs.admit(now).is_ok()
    }
}

fn record_eth_sign(order: &mut Order, now: u64) {
    if let Some(budget) = placeholder_budget(order) {
        budget.record(now);
    } else {
        order.signs.record(now);
    }
}

fn claim_spell(
    order: &Order,
    route: &Route,
    placeholder: EthUtxoRef,
) -> Result<eth::EthSpell, Error> {
    let Destination::Ethereum(dest) = route.dest else {
        return Err(Error::Rejected("the route pays Litecoin".to_string()));
    };
    Ok(eth::claim_spell(&token()?, placeholder, dest, order.net))
}

/// The pinned implementation's `ETH_VERIFIER_PUBKEY`, which claim proofs verify under.
fn verifier() -> Result<VerifierKey, Error> {
    config::read(|config| config.implementation)
        .map(|pin| pin.eth_verifier_pubkey)
        .ok_or_else(|| Error::Waiting("no implementation and verifier key are pinned".to_string()))
}

fn beam_out_spell(order: &Order, anchor_hash: [u8; 32]) -> Result<eth::EthSpell, Error> {
    let inputs = order
        .deposits
        .iter()
        .map(|id| match (id, state::deposit(id)) {
            (DepositId::Eth(utxo), Some(deposit)) => Ok((*utxo, deposit.amount)),
            _ => Err(Error::NotFound(format!("Ethereum deposit {id:?}"))),
        })
        .collect::<Result<Vec<_>, _>>()?;
    eth::beam_out_spell(&token()?, &inputs, anchor_hash).map_err(rejected)
}

/// The calldata and gas limit of the order's current Ethereum step. A claim about to take a nonce
/// checks its stored proof's BIP-340 part again, under the key pinned now, since a controller may
/// have pinned another implementation since the proof was stored.
fn order_call(
    order: &Order,
    route: &Route,
    gas_wallet: EthAddress,
    now: u64,
) -> Result<OrderCall, Error> {
    let gas = state::fee_state()
        .bounds
        .ok_or_else(|| Error::Waiting("fee bounds are unset".to_string()))?
        .gas;
    match &order.step {
        Step::ToEth(
            ToEthStep::Lock {
                salt,
                nonce,
                proven_at: None,
                ..
            }
            | ToEthStep::Recover {
                salt,
                nonce,
                proven_at: None,
                ..
            },
        ) => Ok(OrderCall {
            call: eth::transact_calldata(&eth::placeholder_spell(gas_wallet), *salt, &[], &[]),
            gas_limit: gas.placeholder,
            nonce: *nonce,
            reserve: remaining_lock_cost(order).saturating_add(claim_cost(order, gas.claim)),
        }),
        Step::ToEth(ToEthStep::Claim {
            placeholder,
            proof,
            nonce,
            ..
        }) => {
            let proof = proof
                .as_ref()
                .ok_or_else(|| Error::Waiting("the claim needs its spell proof".to_string()))?;
            let spell = claim_spell(order, route, *placeholder)?;
            if nonce.is_none() {
                let (chain_id, proxy) = chain();
                eth::check_claim_signature(proof, &spell, &verifier()?, chain_id, proxy).map_err(
                    |err| Error::Waiting(format!("{err}; the claim needs a new spell proof")),
                )?;
            }
            Ok(OrderCall {
                call: eth::transact_calldata(&spell, [0; 32], proof, &[]),
                gas_limit: gas.claim,
                nonce: *nonce,
                reserve: 0,
            })
        }
        Step::ToLtc(ToLtcStep::BeamOut {
            anchor,
            spend_sig,
            nonce,
            ..
        }) => {
            require_fresh_implementation(now)?;
            let SpendSignature(signature) = spend_sig
                .ok_or_else(|| Error::Waiting("the Spend signature is outstanding".to_string()))?;
            let per_input = gas
                .beam_out_per_input
                .saturating_mul(order.deposits.len() as u64);
            Ok(OrderCall {
                call: eth::transact_calldata(
                    &beam_out_spell(order, super::beam_dest_hash(anchor))?,
                    [0; 32],
                    &[],
                    &[signature],
                ),
                gas_limit: gas.beam_out_base.saturating_add(per_input),
                nonce: *nonce,
                reserve: unlock_cost(order),
            })
        }
        _ => Err(wrong_step(order)),
    }
}

/// Signs the order's Ethereum transaction: the placeholder, the claim (with `proof` the first
/// time), or the beam-out. A step without a nonce gets the next one if its fee covers the gas at
/// the current fee inputs. A step with an unconfirmed nonce gets a replacement when fees rose 10%
/// and the sign budget admits one; otherwise the call returns the latest signed variant.
pub async fn sign_eth(
    host: &impl Host,
    id: OrderId,
    proof: Option<Vec<u8>>,
) -> Result<SignedEth, Error> {
    require_relayer(host)?;
    let _guard = Guard::acquire(Lock::Order(id))?;
    let gas_key = wallet_key(host, Wallet::Gas).await?;
    let gas_wallet = gas_wallet_address(&gas_key)?;
    let route = load_route(&load_order(id)?.route)?;
    sign_spend(host, id, &route).await?;
    let mut order = load_order(id)?;
    if let Some(proof) = proof {
        store_claim_proof(id, &mut order, &route, proof)?;
    }
    let now = host.now();
    let call = order_call(&order, &route, gas_wallet, now)?;
    let (nonce, plan) = match call.nonce {
        None => assign(id, &mut order, call, now)?,
        Some(nonce) => (nonce, resume(id, &mut order, &call, nonce, now)?),
    };
    let (tx, digest) = match plan {
        Plan::Signed(raw) => return Ok(SignedEth { nonce, raw }),
        Plan::Sign { tx, digest } => (tx, digest),
    };
    let signature = sign_digest(host, Some(id), &DerivationPath::gas_wallet(), digest).await?;
    let raw =
        tx.encode_signed(&eth::recoverable(&digest, &signature, &gas_key.0).map_err(rejected)?);
    commit_raw(nonce, digest, &raw);
    Ok(SignedEth { nonce, raw })
}

/// Signs the beam-out's `Spend(txId)` once with the route's deposit key.
async fn sign_spend(host: &impl Host, id: OrderId, route: &Route) -> Result<(), Error> {
    let order = load_order(id)?;
    let Step::ToLtc(ToLtcStep::BeamOut {
        tx_id,
        spend_sig: None,
        ..
    }) = order.step
    else {
        return Ok(());
    };
    require_fresh_implementation(host.now())?;
    let (chain_id, proxy) = chain();
    let digest = eth::spend_digest(chain_id, proxy, &tx_id);
    let signature = sign_digest(host, Some(id), &deposit_path(&route.dest), digest).await?;
    let signature =
        eth::recoverable(&digest, &signature, &route.deposit_key.0).map_err(rejected)?;
    let mut order = load_order(id)?;
    if let Step::ToLtc(ToLtcStep::BeamOut {
        spend_sig: slot @ None,
        ..
    }) = &mut order.step
    {
        *slot = Some(SpendSignature(eth::spend_signature(&signature)));
        state::put_order(id, order);
    }
    Ok(())
}

/// Checks and stores the claim's spell proof, replacing a stored one while the claim holds no
/// nonce. A nonce clears only after it passed without the claim, so no claim signed with the old
/// proof is outstanding. While the claim holds a nonce, its proof stays.
fn store_claim_proof(
    id: OrderId,
    order: &mut Order,
    route: &Route,
    proof: Vec<u8>,
) -> Result<(), Error> {
    let spell = match &order.step {
        Step::ToEth(ToEthStep::Claim {
            placeholder,
            nonce: None,
            ..
        }) => claim_spell(order, route, *placeholder)?,
        _ => return Ok(()),
    };
    let pins = pins()?;
    let verifier = verifier()?;
    let (chain_id, proxy) = chain();
    eth::check_claim_proof(
        &proof,
        &spell,
        &pins.spell_vk,
        &pins.falcon_pubkey,
        &verifier,
        chain_id,
        proxy,
    )
    .map_err(rejected)?;
    if let Step::ToEth(ToEthStep::Claim { proof: slot, .. }) = &mut order.step {
        *slot = Some(proof);
    }
    state::put_order(id, order.clone());
    Ok(())
}

/// Gives the step the next nonce and records the variant to sign.
fn assign(id: OrderId, order: &mut Order, call: OrderCall, now: u64) -> Result<(u64, Plan), Error> {
    let mut fee_state = state::fee_state();
    let fees = EthFees::from(&current_inputs(&fee_state, now)?);
    let cost = gas::authorized(call.gas_limit, &[fees], order.inputs.litoshis_per_eth);
    if cost.saturating_add(call.reserve) > order.fee_remaining() {
        return Err(Error::Waiting(
            "the order's fee does not cover the gas at the current fee inputs".to_string(),
        ));
    }
    admit_eth_sign(order, now)?;
    let nonce = gas::next_nonce(state::eth_state().confirmed_nonce, state::highest_nonce())
        .map_err(waiting)?;
    let tx = gas_tx(nonce, &fees, call.gas_limit, chain().1, call.call.clone());
    let digest = tx.signing_hash();
    state::put_gas_entry(
        nonce,
        EthTxRef {
            order: id,
            call: call.call,
            gas_limit: call.gas_limit,
            variants: vec![EthVariant {
                fees,
                digest,
                raw: None,
                signed_at: now,
            }],
            cancels: vec![],
        },
    );
    let before = order.authorized;
    order.authorized.eth_litoshis = order.authorized.eth_litoshis.saturating_add(cost);
    record_eth_sign(order, now);
    if let Some(slot) = step_nonce(&mut order.step) {
        *slot = Some(nonce);
    }
    charge(&mut fee_state, &before, &order.authorized);
    state::set_fee_state(fee_state);
    state::put_order(id, order.clone());
    Ok((nonce, Plan::Sign { tx, digest }))
}

/// Retries an outstanding variant, signs a replacement, or returns the latest signed variant.
fn resume(
    id: OrderId,
    order: &mut Order,
    call: &OrderCall,
    nonce: u64,
    now: u64,
) -> Result<Plan, Error> {
    let mut entry =
        state::gas_entry(nonce).ok_or_else(|| Error::NotFound(format!("nonce {nonce}")))?;
    if nonce < state::eth_state().confirmed_nonce {
        return Err(Error::Waiting(format!(
            "nonce {nonce} is confirmed; prove the order's transaction"
        )));
    }
    let (proxy, gas_limit) = (chain().1, entry.gas_limit);
    let tx_for = |fees: &EthFees| gas_tx(nonce, fees, gas_limit, proxy, entry.call.clone());
    let last = entry
        .variants
        .last()
        .ok_or_else(|| Error::NotFound(format!("variants at nonce {nonce}")))?
        .clone();
    let Some(raw) = last.raw else {
        let tx = tx_for(&last.fees);
        if tx.signing_hash() != last.digest {
            return Err(Error::Rejected(
                "the recorded digest does not match".to_string(),
            ));
        }
        return Ok(Plan::Sign {
            tx,
            digest: last.digest,
        });
    };
    let mut fee_state = state::fee_state();
    let stuck = stuck_fees(&entry).unwrap_or(last.fees);
    let replacement = current_inputs(&fee_state, now)
        .ok()
        .map(|inputs| EthFees::from(&inputs))
        .filter(|fees| gas::replacement_ok(&stuck, fees));
    if let Some(fees) = replacement
        && eth_sign_due(order, now)
    {
        let rate = order.inputs.litoshis_per_eth;
        let mut all: Vec<EthFees> = entry.variants.iter().map(|variant| variant.fees).collect();
        let before_cost = gas::authorized(gas_limit, &all, rate);
        all.push(fees);
        let delta = gas::authorized(gas_limit, &all, rate).saturating_sub(before_cost);
        if delta.saturating_add(call.reserve) <= order.fee_remaining() {
            let tx = tx_for(&fees);
            let digest = tx.signing_hash();
            entry.variants.push(EthVariant {
                fees,
                digest,
                raw: None,
                signed_at: now,
            });
            state::put_gas_entry(nonce, entry);
            let before = order.authorized;
            order.authorized.eth_litoshis = order.authorized.eth_litoshis.saturating_add(delta);
            record_eth_sign(order, now);
            charge(&mut fee_state, &before, &order.authorized);
            state::set_fee_state(fee_state);
            state::put_order(id, order.clone());
            return Ok(Plan::Sign { tx, digest });
        }
    }
    Ok(Plan::Signed(raw))
}

/// Stores the signed bytes of the variant or cancel at `nonce` whose digest is `digest`.
fn commit_raw(nonce: u64, digest: [u8; 32], raw: &[u8]) {
    let Some(mut entry) = state::gas_entry(nonce) else {
        return;
    };
    if let Some(variant) = entry
        .variants
        .iter_mut()
        .chain(entry.cancels.iter_mut())
        .find(|variant| variant.digest == digest && variant.raw.is_none())
    {
        variant.raw = Some(raw.to_vec());
        state::put_gas_entry(nonce, entry);
    }
}

/// Signs a cancel for an unconfirmed nonce: a zero-value transfer from the gas wallet to itself.
/// The treasury, not the order, pays for it, at the order's frozen `litoshis_per_eth`. A
/// controller's cancel may pass `MAX_CANCELS` and is audited.
pub async fn cancel_eth(host: &impl Host, nonce: u64) -> Result<SignedEth, Error> {
    require_relayer(host)?;
    let order = state::gas_entry(nonce)
        .ok_or_else(|| Error::NotFound(format!("nonce {nonce}")))?
        .order;
    let _guard = Guard::acquire(Lock::Order(order))?;
    let gas_key = wallet_key(host, Wallet::Gas).await?;
    let gas_wallet = gas_wallet_address(&gas_key)?;
    let now = host.now();
    let mut entry =
        state::gas_entry(nonce).ok_or_else(|| Error::NotFound(format!("nonce {nonce}")))?;
    if nonce < state::eth_state().confirmed_nonce {
        return Err(Error::Rejected(format!("nonce {nonce} is confirmed")));
    }
    let mut holder = load_order(order)?;
    if step_nonce(&mut holder.step).copied() != Some(Some(nonce)) {
        return Err(Error::Rejected(format!(
            "order {order} no longer holds nonce {nonce}"
        )));
    }
    let tx_for = |fees: &EthFees| gas_tx(nonce, fees, CANCEL_GAS, gas_wallet, vec![]);
    let (tx, digest) = match entry.cancels.last() {
        Some(last) if last.raw.is_none() => (tx_for(&last.fees), last.digest),
        _ => {
            let first = entry
                .variants
                .first()
                .ok_or_else(|| Error::NotFound(format!("variants at nonce {nonce}")))?;
            let cancels_at: Vec<u64> = entry
                .cancels
                .iter()
                .map(|cancel| cancel.signed_at)
                .collect();
            let controller = host.is_controller(&host.caller());
            gas::cancel_allowed(first.signed_at, &cancels_at, now, controller).map_err(waiting)?;
            let mut fee_state = state::fee_state();
            let inputs = current_inputs(&fee_state, now)?;
            let stuck = stuck_fees(&entry)
                .ok_or_else(|| Error::NotFound(format!("variants at nonce {nonce}")))?;
            let fees = gas::cancel_fees(&stuck, &EthFees::from(&inputs)).map_err(waiting)?;
            let tx = tx_for(&fees);
            let digest = tx.signing_hash();
            let rate = holder.inputs.litoshis_per_eth;
            let mut all: Vec<EthFees> = entry.cancels.iter().map(|cancel| cancel.fees).collect();
            let before = gas::authorized(CANCEL_GAS, &all, rate);
            all.push(fees);
            let after = gas::authorized(CANCEL_GAS, &all, rate);
            entry.cancels.push(EthVariant {
                fees,
                digest,
                raw: None,
                signed_at: now,
            });
            state::put_gas_entry(nonce, entry);
            fee_state.totals.cancel_gas = fee_state
                .totals
                .cancel_gas
                .saturating_add(after.saturating_sub(before));
            state::set_fee_state(fee_state);
            if controller {
                audit(
                    host,
                    AuditEvent::ControllerAction {
                        detail: format!("cancel_eth {nonce}"),
                    },
                );
            }
            (tx, digest)
        }
    };
    let signature = sign_digest(host, None, &DerivationPath::gas_wallet(), digest).await?;
    let raw =
        tx.encode_signed(&eth::recoverable(&digest, &signature, &gas_key.0).map_err(rejected)?);
    commit_raw(nonce, digest, &raw);
    Ok(SignedEth { nonce, raw })
}

/// The gas wallet's account nonce in `proven`, when the proof covers the account.
fn gas_nonce(proven: &ProvenState, gas_wallet: EthAddress) -> Option<u64> {
    proven
        .accounts
        .get(&gas_wallet.bytes())
        .map(|account| account.map_or(0, |account| account.nonce))
}

/// Records the gas wallet nonce a proof shows, when its block is newer than the last one.
fn observe_gas_nonce(host: &impl Host, proven: &ProvenState, gas_wallet: EthAddress) {
    let Some(nonce) = gas_nonce(proven, gas_wallet) else {
        return;
    };
    let mut eth_state = state::eth_state();
    if proven.block_number > eth_state.confirmed_block {
        eth_state.confirmed_nonce = nonce;
        eth_state.confirmed_block = proven.block_number;
        state::set_eth_state(eth_state);
        audit(
            host,
            AuditEvent::NonceConfirmed {
                nonce,
                block: proven.block_number,
            },
        );
    }
}

/// The head of the proxy's UTXO `tx_id:0` in `proven`. `None` for a missing or spent UTXO.
fn proven_head(
    proven: &ProvenState,
    proxy: EthAddress,
    tx_id: &[u8; 32],
) -> Result<Option<Head>, Error> {
    let slots = eth::head_slots(&eth::utxo_key(tx_id, 0));
    let mut words = [[0; 32]; 3];
    for (word, slot) in words.iter_mut().zip(slots) {
        *word = *proven
            .slots
            .get(&(proxy.bytes(), slot))
            .ok_or_else(|| Error::Rejected("the proof lacks the placeholder's head".to_string()))?;
    }
    eth::decode_head(&words).map_err(rejected)
}

enum Outcome {
    Advance(Step),
    ProvePlaceholder {
        placeholder: EthUtxoRef,
        salt: [u8; 32],
        variants: Vec<LtcSigned>,
        placeholder_signs: SignBudget,
        proven_at: u64,
    },
    ProveRecoverPlaceholder {
        placeholder: EthUtxoRef,
        salt: [u8; 32],
        variants: Vec<LtcSigned>,
        placeholder_signs: SignBudget,
        proven_at: u64,
        survivors: Vec<LtcOutPoint>,
        sweeps: Vec<LtcSigned>,
        sweep_inputs: Vec<Vec<LtcOutPoint>>,
    },
    ClearNonce,
    Unchanged,
}

/// What a finalized block says about the order's Ethereum step. A nonce clears only when the gas
/// wallet's nonce passed it at that block and the step's transaction did not take effect.
fn eth_outcome(
    order: &Order,
    route: &Route,
    proven: &ProvenState,
    gas_wallet: EthAddress,
) -> Result<Outcome, Error> {
    let (_, proxy) = chain();
    let block = proven.block_number;
    let passed = |nonce: &Option<u64>| matches!((nonce, gas_nonce(proven, gas_wallet)), (Some(nonce), Some(at)) if at > *nonce);
    match &order.step {
        Step::ToEth(ToEthStep::Lock {
            placeholder,
            salt,
            nonce,
            proven_at: None,
            variants,
            lock,
            placeholder_signs,
        }) => match proven_head(proven, proxy, &placeholder.tx_id)? {
            Some(head)
                if head.owner == gas_wallet
                    && head.kind == Kind::Empty
                    && head.tx_id == placeholder.tx_id
                    && head.index == 0 =>
            {
                if let Some(done) = lock {
                    Ok(Outcome::Advance(Step::ToEth(ToEthStep::Claim {
                        placeholder: *placeholder,
                        proven_at: block,
                        lock: done.clone(),
                        proof: None,
                        nonce: None,
                    })))
                } else {
                    Ok(Outcome::ProvePlaceholder {
                        placeholder: *placeholder,
                        salt: *salt,
                        variants: variants.clone(),
                        placeholder_signs: *placeholder_signs,
                        proven_at: block,
                    })
                }
            }
            None if passed(nonce) => Ok(Outcome::ClearNonce),
            _ => Ok(Outcome::Unchanged),
        },
        Step::ToEth(ToEthStep::Lock {
            proven_at: Some(_), ..
        })
        | Step::ToEth(ToEthStep::Recover {
            proven_at: Some(_), ..
        }) => Ok(Outcome::Unchanged),
        Step::ToEth(ToEthStep::Recover {
            placeholder,
            salt,
            nonce,
            proven_at: None,
            variants,
            placeholder_signs,
            survivors,
            sweeps,
            sweep_inputs,
        }) => match proven_head(proven, proxy, &placeholder.tx_id)? {
            Some(head)
                if head.owner == gas_wallet
                    && head.kind == Kind::Empty
                    && head.tx_id == placeholder.tx_id
                    && head.index == 0 =>
            {
                Ok(Outcome::ProveRecoverPlaceholder {
                    placeholder: *placeholder,
                    salt: *salt,
                    variants: variants.clone(),
                    placeholder_signs: *placeholder_signs,
                    proven_at: block,
                    survivors: survivors.clone(),
                    sweeps: sweeps.clone(),
                    sweep_inputs: sweep_inputs.clone(),
                })
            }
            None if passed(nonce) => Ok(Outcome::ClearNonce),
            _ => Ok(Outcome::Unchanged),
        },
        Step::ToEth(ToEthStep::Claim {
            placeholder,
            proven_at,
            lock,
            nonce,
            proof,
        }) => {
            let live = proven_head(proven, proxy, &placeholder.tx_id)?.is_some();
            if !live && block > *proven_at {
                Ok(Outcome::Advance(Step::ToEth(ToEthStep::Delivered {
                    placeholder: *placeholder,
                    claim: {
                        let (chain_id, proxy) = chain();
                        EthUtxoRef {
                            tx_id: claim_spell(order, route, *placeholder)?
                                .tx_id(chain_id, proxy, None),
                            index: 0,
                        }
                    },
                    lock: lock.clone(),
                    nonce: *nonce,
                    proof: proof.clone(),
                    proven_at: *proven_at,
                    tx_hash: [0; 32],
                    settled_at: Some(block),
                })))
            } else if live && passed(nonce) {
                Ok(Outcome::ClearNonce)
            } else {
                Ok(Outcome::Unchanged)
            }
        }
        Step::ToEth(ToEthStep::Delivered {
            placeholder,
            claim,
            lock,
            nonce,
            proof,
            proven_at,
            tx_hash,
            settled_at: None,
        }) => {
            let live = proven_head(proven, proxy, &placeholder.tx_id)?.is_some();
            if !live && block > *proven_at {
                Ok(Outcome::Advance(Step::ToEth(ToEthStep::Delivered {
                    placeholder: *placeholder,
                    claim: *claim,
                    lock: lock.clone(),
                    nonce: *nonce,
                    proof: proof.clone(),
                    proven_at: *proven_at,
                    tx_hash: *tx_hash,
                    settled_at: Some(block),
                })))
            } else if live && passed(nonce) {
                Ok(Outcome::Advance(Step::ToEth(ToEthStep::Claim {
                    placeholder: *placeholder,
                    proven_at: *proven_at,
                    lock: lock.clone(),
                    proof: None,
                    nonce: None,
                })))
            } else {
                Ok(Outcome::Unchanged)
            }
        }
        Step::ToLtc(ToLtcStep::BeamOut { tx_id, nonce, .. }) => {
            let source = proven
                .slots
                .get(&(proxy.bytes(), eth::beam_source_slot(tx_id)))
                .ok_or_else(|| {
                    Error::Rejected("the proof lacks the beam-out's source".to_string())
                })?;
            if *source == [0; 32] && passed(nonce) {
                Ok(Outcome::ClearNonce)
            } else {
                Ok(Outcome::Unchanged)
            }
        }
        Step::ToEth(ToEthStep::Abandoned { nonce }) => {
            if passed(nonce) {
                Ok(Outcome::ClearNonce)
            } else {
                Ok(Outcome::Unchanged)
            }
        }
        Step::ToEth(ToEthStep::Delivered {
            settled_at: Some(_),
            ..
        })
        | Step::ToLtc(ToLtcStep::Unlock { .. } | ToLtcStep::Delivered { .. }) => {
            Ok(Outcome::Unchanged)
        }
    }
}

/// Applies what one finalized block proves about the order: the placeholder exists (to Lock), a
/// delivered claim's placeholder is spent (settlement), or the step's nonce confirmed without its
/// transaction taking effect (the nonce clears and the same calldata signs again at a new one).
/// A cleared nonce keeps the gas it authorized. A block does not show whether a cancel or the
/// step's own reverted transaction took the nonce, and the gas wallet paid for either.
pub async fn prove_eth(host: &impl Host, id: OrderId, proofs: EthProofs) -> Result<Order, Error> {
    require_relayer(host)?;
    let _guard = Guard::acquire(Lock::Order(id))?;
    let gas_wallet = gas_wallet_address(&wallet_key(host, Wallet::Gas).await?)?;
    let proven = prove_pinned(&proofs)?;
    observe_gas_nonce(host, &proven, gas_wallet);
    let mut order = load_order(id)?;
    let route = load_route(&order.route)?;
    match eth_outcome(&order, &route, &proven, gas_wallet)? {
        Outcome::Advance(step) => {
            order.step = step;
            order.signs = Default::default();
            state::put_order(id, order.clone());
            step_advanced(host, id, &order);
        }
        Outcome::ProvePlaceholder {
            placeholder,
            salt,
            variants,
            placeholder_signs,
            proven_at,
        } => {
            order.step = Step::ToEth(ToEthStep::Lock {
                placeholder,
                salt,
                nonce: None,
                proven_at: Some(proven_at),
                variants,
                lock: None,
                placeholder_signs,
            });
            state::put_order(id, order.clone());
        }
        Outcome::ProveRecoverPlaceholder {
            placeholder,
            salt,
            variants,
            placeholder_signs,
            proven_at,
            survivors,
            sweeps,
            sweep_inputs,
        } => {
            order.step = Step::ToEth(ToEthStep::Recover {
                placeholder,
                salt,
                nonce: None,
                proven_at: Some(proven_at),
                variants,
                placeholder_signs,
                survivors,
                sweeps,
                sweep_inputs,
            });
            state::put_order(id, order.clone());
        }
        Outcome::ClearNonce => {
            if let Some(nonce) = step_nonce(&mut order.step) {
                *nonce = None;
            }
            state::put_order(id, order.clone());
        }
        Outcome::Unchanged => {}
    }
    Ok(order)
}

/// Records the proxy's implementation slot at a finalized block newer than the last proof.
pub async fn prove_implementation(host: &impl Host, proofs: EthProofs) -> Result<EthState, Error> {
    require_relayer(host)?;
    let gas_wallet = gas_wallet_address(&wallet_key(host, Wallet::Gas).await?)?;
    let proven = state::light(|client| light::prove(client, &proofs)).map_err(rejected)?;
    observe_gas_nonce(host, &proven, gas_wallet);
    let (_, proxy) = chain();
    let slot = *proven
        .slots
        .get(&(proxy.bytes(), eth::IMPLEMENTATION_SLOT))
        .ok_or_else(|| Error::Rejected("the proof lacks the implementation slot".to_string()))?;
    let mut eth_state = state::eth_state();
    let block = proven.block_number;
    if eth_state
        .implementation
        .is_none_or(|previous| block > previous.block)
    {
        eth_state.implementation = Some(ImplementationProof { block, slot });
        state::set_eth_state(eth_state);
        let mut implementation = [0; 20];
        implementation.copy_from_slice(&slot[12..]);
        audit(
            host,
            AuditEvent::ImplementationProved {
                block,
                implementation,
            },
        );
    }
    Ok(state::eth_state())
}
