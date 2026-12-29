//! The one action a tick takes for an order or a gas wallet nonce, as a pure function of what the
//! canister and the chains show.

use std::fmt;

use crate::{
    bridge::types::{
        EthFees, EthTxRef, EthUtxoRef, LtcSigned, Order, SignBudget, Step, ToEthStep, ToLtcStep,
    },
    finality,
    litecoin::display_hex,
};

use super::rules::{self, BudgetWait};

/// What a signed Litecoin variant's transaction is doing on chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VariantStatus {
    /// Some input still lacks its threshold signature, so there are no bytes to broadcast.
    Partial,
    Mempool,
    Confirmed {
        height: u64,
    },
    /// Neither confirmed nor in the mempool, and no other transaction spends its inputs.
    Dropped,
    /// Another transaction spends one of its inputs.
    Dead,
}

/// What the canister and the chains show beyond the order itself.
#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    /// Unix seconds, by the relayer's clock.
    pub now: u64,
    pub confirmed_nonce: u64,
    /// `finality_litecoin`'s tip height.
    pub ltc_tip: u64,
    /// One status per variant of a `Lock` or `Unlock` step, in the step's order.
    pub variants: &'a [VariantStatus],
    /// The gas wallet has fewer than `MAX_IN_FLIGHT` unconfirmed nonces.
    pub free_nonce: bool,
    /// A claim carrying the stored proof was mined and failed, which is why its nonce cleared.
    pub claim_failed: bool,
    /// Hash of a signed claim variant that has at least one confirmation, if any.
    pub claim_included: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    Wait(Wait),
    /// `sign_eth(id, None)`, then broadcast.
    SignEth,
    /// Prove the claim spell, then `sign_eth(id, Some(proof))` and broadcast.
    ProveClaim,
    /// `prove_eth` with proofs of `head[utxo]`.
    ProveEth {
        utxo: EthUtxoRef,
    },
    /// `prove_eth` with a proof of `beamSource[tx_id]`, then `certify_beam_out`.
    CertifyBeamOut {
        tx_id: [u8; 32],
    },
    /// `prove_ltc_final` for the final variant `txid`.
    ProveFinal {
        txid: [u8; 32],
    },
    /// Rebroadcast variant `txid`. With `replace`, a refusal builds a new variant.
    Rebroadcast {
        txid: [u8; 32],
        replace: bool,
    },
    /// Sign the partly signed newest variant `txid` again with its kept unsigned bytes, then
    /// broadcast it.
    FinishVariant {
        txid: [u8; 32],
    },
    /// Build, publish, sign, and broadcast a new lock or unlock variant.
    NewVariant,
    /// `report_delivered` for the included delivery transaction `tx`.
    ReportDelivered {
        tx: [u8; 32],
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    Delivered,
    /// The step's transaction at `nonce` is not mined yet. The gas loop keeps it moving.
    Mined {
        nonce: u64,
    },
    /// Variant `txid` confirmed at `height` and is not yet final.
    Final {
        txid: [u8; 32],
        height: u64,
    },
    SignBudget(BudgetWait),
    /// Every gas wallet nonce is in flight.
    Nonce,
    /// A recovery sweep is signed; the recovery loop watches it.
    Recovery,
}

#[cfg(test)]
pub fn decide(order: &Order, facts: &Facts) -> Plan {
    plans(order, facts)
        .into_iter()
        .next()
        .unwrap_or(Plan::Wait(Wait::Delivered))
}

/// Every action a tick takes for `order`. A Lock order drives the placeholder and the Litecoin
/// lock together until the placeholder is proved.
pub fn plans(order: &Order, facts: &Facts) -> Vec<Plan> {
    match &order.step {
        Step::ToEth(step) => match step {
            ToEthStep::Lock {
                placeholder,
                nonce,
                proven_at,
                variants,
                lock,
                placeholder_signs,
                ..
            } => {
                let mut out = Vec::new();
                if proven_at.is_none() {
                    out.push(eth_step(
                        *nonce,
                        facts,
                        placeholder_signs,
                        Plan::SignEth,
                        Plan::ProveEth { utxo: *placeholder },
                    ));
                }
                if lock.is_none() {
                    out.push(ltc_step(order, variants, facts));
                } else if proven_at.is_some() {
                    out.push(Plan::Wait(Wait::Delivered));
                }
                let live: Vec<Plan> = out
                    .into_iter()
                    .filter(|plan| *plan != Plan::Wait(Wait::Delivered))
                    .collect();
                if live.is_empty() {
                    vec![Plan::Wait(Wait::Delivered)]
                } else {
                    live
                }
            }
            ToEthStep::Recover {
                placeholder,
                nonce,
                proven_at,
                variants,
                sweeps,
                placeholder_signs,
                ..
            } => {
                let mut out = Vec::new();
                if proven_at.is_none() {
                    out.push(eth_step(
                        *nonce,
                        facts,
                        placeholder_signs,
                        Plan::SignEth,
                        Plan::ProveEth { utxo: *placeholder },
                    ));
                }
                if sweeps.iter().any(|sweep| sweep.raw.is_some()) {
                    out.push(Plan::Wait(Wait::Recovery));
                } else {
                    out.push(ltc_step(order, variants, facts));
                }
                let live: Vec<Plan> = out
                    .into_iter()
                    .filter(|plan| *plan != Plan::Wait(Wait::Delivered))
                    .collect();
                if live.is_empty() {
                    vec![Plan::Wait(Wait::Recovery)]
                } else {
                    live
                }
            }
            ToEthStep::Claim {
                placeholder,
                proof,
                nonce,
                ..
            } => {
                if let Some(tx) = facts.claim_included {
                    return vec![Plan::ReportDelivered { tx }];
                }
                let sign = if proof.is_none() || facts.claim_failed {
                    Plan::ProveClaim
                } else {
                    Plan::SignEth
                };
                vec![eth_step(
                    *nonce,
                    facts,
                    &order.signs,
                    sign,
                    Plan::ProveEth { utxo: *placeholder },
                )]
            }
            ToEthStep::Delivered {
                placeholder,
                settled_at,
                ..
            } => {
                if settled_at.is_none() {
                    vec![Plan::ProveEth { utxo: *placeholder }]
                } else {
                    vec![Plan::Wait(Wait::Delivered)]
                }
            }
            ToEthStep::Abandoned { nonce } => vec![match nonce {
                Some(nonce) if *nonce < facts.confirmed_nonce => Plan::ProveEth {
                    utxo: EthUtxoRef {
                        tx_id: order.route.0,
                        index: 0,
                    },
                },
                Some(nonce) => Plan::Wait(Wait::Mined { nonce: *nonce }),
                None => Plan::Wait(Wait::Delivered),
            }],
        },
        Step::ToLtc(step) => match step {
            ToLtcStep::BeamOut { tx_id, nonce, .. } => vec![eth_step(
                *nonce,
                facts,
                &order.signs,
                Plan::SignEth,
                Plan::CertifyBeamOut { tx_id: *tx_id },
            )],
            ToLtcStep::Unlock { variants, .. } => vec![unlock_step(order, variants, facts)],
            ToLtcStep::Delivered {
                unlock,
                variants,
                settled,
                ..
            } => vec![delivered_unlock(
                *unlock,
                variants,
                facts,
                settled.is_some(),
            )],
        },
    }
}

/// An Ethereum step: sign while it holds no nonce, prove once its nonce confirmed, and otherwise
/// leave it to the gas loop.
fn eth_step(
    nonce: Option<u64>,
    facts: &Facts,
    signs: &SignBudget,
    sign: Plan,
    prove: Plan,
) -> Plan {
    match nonce {
        Some(nonce) if nonce < facts.confirmed_nonce => prove,
        Some(nonce) => Plan::Wait(Wait::Mined { nonce }),
        None => match rules::sign_due(signs, facts.now) {
            Err(wait) => Plan::Wait(Wait::SignBudget(wait)),
            Ok(()) if !facts.free_nonce => Plan::Wait(Wait::Nonce),
            Ok(()) => sign,
        },
    }
}

/// An unlock: report delivery once any signed variant has one confirmation, otherwise the same
/// replacement path as a lock.
fn unlock_step(order: &Order, variants: &[LtcSigned], facts: &Facts) -> Plan {
    if let Some((variant, _)) =
        variants
            .iter()
            .zip(facts.variants)
            .rev()
            .find_map(|(variant, status)| match status {
                VariantStatus::Confirmed { height } => Some((variant, *height)),
                _ => None,
            })
    {
        return Plan::ReportDelivered { tx: variant.txid };
    }
    ltc_step(order, variants, facts)
}

/// After a 1-conf unlock report: rebroadcast the included variant if a reorg dropped it, and
/// settle once any signed variant is final.
fn delivered_unlock(
    included: [u8; 32],
    variants: &[LtcSigned],
    facts: &Facts,
    settled: bool,
) -> Plan {
    if settled {
        return Plan::Wait(Wait::Delivered);
    }
    let statuses = || variants.iter().zip(facts.variants).rev();
    if let Some((variant, height)) = statuses().find_map(|(variant, status)| match status {
        VariantStatus::Confirmed { height } => Some((variant, *height)),
        _ => None,
    }) {
        return if finality::is_final(height, facts.ltc_tip) {
            Plan::ProveFinal { txid: variant.txid }
        } else {
            Plan::Wait(Wait::Final {
                txid: variant.txid,
                height,
            })
        };
    }
    Plan::Rebroadcast {
        txid: included,
        replace: false,
    }
}

/// A Litecoin step: prove a final variant, wait on a confirmed one, rebroadcast a pending one,
/// finish signing a partly signed newest one, rebroadcast a dropped one, replacing it when the
/// budget admits it, and otherwise sign a new variant when the budget admits it.
fn ltc_step(order: &Order, variants: &[LtcSigned], facts: &Facts) -> Plan {
    let statuses = || variants.iter().zip(facts.variants).rev();
    if let Some((variant, height)) = statuses().find_map(|(variant, status)| match status {
        VariantStatus::Confirmed { height } => Some((variant, *height)),
        _ => None,
    }) {
        return if finality::is_final(height, facts.ltc_tip) {
            Plan::ProveFinal { txid: variant.txid }
        } else {
            Plan::Wait(Wait::Final {
                txid: variant.txid,
                height,
            })
        };
    }
    let newest = |wanted: VariantStatus| {
        statuses()
            .find(|(_, status)| **status == wanted)
            .map(|(variant, _)| variant.txid)
    };
    if let Some(txid) = newest(VariantStatus::Mempool) {
        return Plan::Rebroadcast {
            txid,
            replace: false,
        };
    }
    if let Some((variant, VariantStatus::Partial)) = statuses().next() {
        return Plan::FinishVariant { txid: variant.txid };
    }
    let budget = rules::sign_due(&order.signs, facts.now);
    if let Some(txid) = newest(VariantStatus::Dropped) {
        return Plan::Rebroadcast {
            txid,
            replace: budget.is_ok(),
        };
    }
    match budget {
        Ok(()) => Plan::NewVariant,
        Err(wait) => Plan::Wait(Wait::SignBudget(wait)),
    }
}

/// What the gas loop does at one unconfirmed nonce, beyond rebroadcasting its newest signed
/// variant and cancel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GasPlan {
    /// Rebroadcast only.
    Rebroadcast,
    /// `sign_eth` for the holder: finishes an unsigned newest variant, or signs a replacement.
    /// `or_cancel` cancels instead when the canister returns no replacement.
    SignEth { or_cancel: bool },
    /// `cancel_eth`: finishes an unsigned newest cancel, or signs a new one.
    Cancel,
}

/// What the gas loop does at an unconfirmed nonce. `holder_signs` is the holder's sign budget
/// check; `holds` says whether the order still holds the nonce; `current` is the canister's
/// current fee inputs as Ethereum fees.
pub fn gas_plan(
    entry: &EthTxRef,
    holds: bool,
    holder_signs: Result<(), BudgetWait>,
    current: Option<&EthFees>,
    now: u64,
) -> GasPlan {
    if entry
        .cancels
        .last()
        .is_some_and(|cancel| cancel.raw.is_none())
    {
        return GasPlan::Cancel;
    }
    if !holds {
        return GasPlan::Rebroadcast;
    }
    if entry
        .variants
        .last()
        .is_some_and(|variant| variant.raw.is_none())
    {
        return GasPlan::SignEth { or_cancel: false };
    }
    let outbids = match (rules::stuck_fees(entry), current) {
        (Some(stuck), Some(current)) => rules::replacement_ok(&stuck, current),
        _ => false,
    };
    let cancel = outbids && rules::cancel_due(entry, now);
    match (outbids, holder_signs) {
        (true, Ok(())) => GasPlan::SignEth { or_cancel: cancel },
        _ if cancel => GasPlan::Cancel,
        _ => GasPlan::Rebroadcast,
    }
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wait(wait) => write!(f, "wait: {wait}"),
            Self::SignEth => f.write_str("sign_eth"),
            Self::ProveClaim => f.write_str("prove the claim and sign_eth"),
            Self::ProveEth { utxo } => write!(
                f,
                "prove_eth head[0x{}:{}]",
                hex::encode(utxo.tx_id),
                utxo.index
            ),
            Self::CertifyBeamOut { tx_id } => {
                write!(f, "prove_eth and certify_beam_out 0x{}", hex::encode(tx_id))
            }
            Self::ProveFinal { txid } => write!(f, "prove_ltc_final {}", display_hex(txid)),
            Self::Rebroadcast { txid, replace } => {
                write!(f, "rebroadcast {}", display_hex(txid))?;
                if *replace {
                    f.write_str(", replacing it if refused")?;
                }
                Ok(())
            }
            Self::FinishVariant { txid } => write!(f, "finish signing {}", display_hex(txid)),
            Self::NewVariant => f.write_str("sign a new variant"),
            Self::ReportDelivered { tx } => {
                write!(f, "report_delivered {}", display_hex(tx))
            }
        }
    }
}

impl fmt::Display for Wait {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Delivered => f.write_str("delivered"),
            Self::Mined { nonce } => write!(f, "nonce {nonce} is not mined"),
            Self::Final { txid, height } => {
                write!(
                    f,
                    "{} confirmed at {height}, not yet final",
                    display_hex(txid)
                )
            }
            Self::SignBudget(BudgetWait::Exhausted) => {
                f.write_str("the sign budget is spent until a controller resets it")
            }
            Self::SignBudget(BudgetWait::TooSoon { at }) => {
                write!(f, "the next variant can be signed from {at}")
            }
            Self::Nonce => f.write_str("every gas wallet nonce is in flight"),
            Self::Recovery => f.write_str("a recovery sweep is signed"),
        }
    }
}

impl fmt::Display for GasPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rebroadcast => f.write_str("rebroadcast"),
            Self::SignEth { or_cancel: false } => f.write_str("sign_eth"),
            Self::SignEth { or_cancel: true } => f.write_str("sign_eth, else cancel_eth"),
            Self::Cancel => f.write_str("cancel_eth"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::types::{
        Authorized, EthFinal, EthVariant, FeeInputs, LtcFinal, LtcOutPoint, RouteId, SignBudget,
    };

    const NOW: u64 = 10_000;
    const CONFIRMED: u64 = 5;
    const TIP: u64 = 1_000;
    const TX_ID: [u8; 32] = [0x70; 32];
    const PLACEHOLDER: EthUtxoRef = EthUtxoRef {
        tx_id: TX_ID,
        index: 0,
    };

    fn order(step: Step, signs: SignBudget) -> Order {
        Order {
            route: RouteId([1; 32]),
            deposits: vec![],
            gross: 1_000_000,
            fee: 10_000,
            net: 990_000,
            step,
            signs,
            authorized: Authorized::default(),
            inputs: FeeInputs {
                ltc_feerate_kvb: 1_000,
                eth_max_fee_per_gas: 1,
                eth_priority_fee_per_gas: 1,
                litoshis_per_eth: 1,
                proving: 0,
            },
            opened_at: 0,
        }
    }

    fn facts(variants: &[VariantStatus]) -> Facts<'_> {
        Facts {
            now: NOW,
            confirmed_nonce: CONFIRMED,
            ltc_tip: TIP,
            variants,
            free_nonce: true,
            claim_failed: false,
            claim_included: None,
        }
    }

    fn signed(n: u8) -> LtcSigned {
        LtcSigned {
            txid: [n; 32],
            raw: Some(vec![n]),
            inputs: vec![],
            miner_fee: 1_000,
            vsize_bound: 300,
            scroll_inputs: vec![],
            signed_at: 0,
        }
    }

    const FRESH: SignBudget = SignBudget {
        variants: 0,
        last_signed_at: 0,
    };
    const DUE: SignBudget = SignBudget {
        variants: 3,
        last_signed_at: NOW - 600,
    };
    const TOO_SOON: SignBudget = SignBudget {
        variants: 3,
        last_signed_at: NOW - 599,
    };
    const SPENT: SignBudget = SignBudget {
        variants: 8,
        last_signed_at: 0,
    };

    fn placeholder(nonce: Option<u64>) -> Step {
        Step::ToEth(ToEthStep::Lock {
            placeholder: PLACEHOLDER,
            salt: [0; 32],
            nonce,
            proven_at: None,
            variants: vec![],
            lock: None,
            placeholder_signs: FRESH,
        })
    }

    fn claim(proof: Option<Vec<u8>>, nonce: Option<u64>) -> Step {
        Step::ToEth(ToEthStep::Claim {
            placeholder: PLACEHOLDER,
            proven_at: 0,
            lock: LtcFinal {
                txid: [3; 32],
                block_height: 10,
                signature: vec![],
            },
            proof,
            nonce,
        })
    }

    fn beam_out(nonce: Option<u64>) -> Step {
        Step::ToLtc(ToLtcStep::BeamOut {
            anchor: LtcOutPoint {
                txid: [4; 32],
                vout: 2,
            },
            tx_id: TX_ID,
            spend_sig: None,
            nonce,
        })
    }

    fn lock(variants: Vec<LtcSigned>) -> Step {
        Step::ToEth(ToEthStep::Lock {
            placeholder: PLACEHOLDER,
            salt: [0; 32],
            nonce: None,
            proven_at: Some(0),
            variants,
            lock: None,
            placeholder_signs: SignBudget::default(),
        })
    }

    fn unlock(variants: Vec<LtcSigned>) -> Step {
        Step::ToLtc(ToLtcStep::Unlock {
            anchor: LtcOutPoint {
                txid: [4; 32],
                vout: 2,
            },
            beam: EthFinal { signature: vec![] },
            variants,
        })
    }

    #[test]
    fn ethereum_steps_by_nonce_relation() {
        let prove_placeholder = Plan::ProveEth { utxo: PLACEHOLDER };
        let certify = Plan::CertifyBeamOut { tx_id: TX_ID };
        let mined = |nonce| Plan::Wait(Wait::Mined { nonce });
        let cases = [
            ("placeholder unsigned", placeholder(None), Plan::SignEth),
            (
                "placeholder below confirmed",
                placeholder(Some(4)),
                prove_placeholder.clone(),
            ),
            ("placeholder at confirmed", placeholder(Some(5)), mined(5)),
            (
                "placeholder above confirmed",
                placeholder(Some(6)),
                mined(6),
            ),
            ("claim without proof", claim(None, None), Plan::ProveClaim),
            (
                "claim with proof",
                claim(Some(vec![1]), None),
                Plan::SignEth,
            ),
            (
                "claim below confirmed",
                claim(Some(vec![1]), Some(4)),
                prove_placeholder.clone(),
            ),
            (
                "claim at confirmed",
                claim(Some(vec![1]), Some(5)),
                mined(5),
            ),
            (
                "claim above confirmed",
                claim(Some(vec![1]), Some(6)),
                mined(6),
            ),
            ("beam-out unsigned", beam_out(None), Plan::SignEth),
            (
                "beam-out below confirmed",
                beam_out(Some(4)),
                certify.clone(),
            ),
            ("beam-out at confirmed", beam_out(Some(5)), mined(5)),
            ("beam-out above confirmed", beam_out(Some(6)), mined(6)),
            (
                "to-eth delivered",
                Step::ToEth(ToEthStep::Delivered {
                    claim: PLACEHOLDER,
                    placeholder: PLACEHOLDER,
                    lock: LtcFinal {
                        txid: [3; 32],
                        block_height: 10,
                        signature: vec![],
                    },
                    nonce: None,
                    proof: None,
                    proven_at: 0,
                    tx_hash: [0; 32],
                    settled_at: Some(0),
                }),
                Plan::Wait(Wait::Delivered),
            ),
            (
                "to-ltc delivered",
                Step::ToLtc(ToLtcStep::Delivered {
                    unlock: [5; 32],
                    anchor: LtcOutPoint {
                        txid: [4; 32],
                        vout: 2,
                    },
                    variants: vec![],
                    beam: EthFinal { signature: vec![] },
                    settled: Some(LtcFinal {
                        txid: [5; 32],
                        block_height: 1,
                        signature: vec![],
                    }),
                }),
                Plan::Wait(Wait::Delivered),
            ),
        ];
        for (name, step, plan) in cases {
            assert_eq!(decide(&order(step, FRESH), &facts(&[])), plan, "{name}");
        }
        assert_eq!(
            plans(&order(placeholder(None), FRESH), &facts(&[])),
            vec![Plan::SignEth, Plan::NewVariant]
        );
    }

    #[test]
    fn a_failed_claim_is_proven_again() {
        let step = claim(Some(vec![1]), None);
        let failed = Facts {
            claim_failed: true,
            ..facts(&[])
        };
        assert_eq!(decide(&order(step, FRESH), &failed), Plan::ProveClaim);
    }

    #[test]
    fn unsigned_ethereum_steps_wait_for_the_budget_and_a_nonce() {
        let steps = [
            placeholder(None),
            claim(None, None),
            claim(Some(vec![1]), None),
            beam_out(None),
        ];
        for step in steps {
            let with_budget = |signs| {
                let mut order = order(step.clone(), signs);
                if let Step::ToEth(ToEthStep::Lock {
                    placeholder_signs, ..
                }) = &mut order.step
                {
                    *placeholder_signs = signs;
                }
                order
            };
            let at = |signs| decide(&with_budget(signs), &facts(&[]));
            assert_ne!(at(DUE), Plan::Wait(Wait::Nonce), "{step:?}");
            assert_eq!(
                at(TOO_SOON),
                Plan::Wait(Wait::SignBudget(BudgetWait::TooSoon { at: NOW + 1 })),
                "{step:?}"
            );
            assert_eq!(
                at(SPENT),
                Plan::Wait(Wait::SignBudget(BudgetWait::Exhausted)),
                "{step:?}"
            );
            let busy = Facts {
                free_nonce: false,
                ..facts(&[])
            };
            assert_eq!(
                decide(&with_budget(DUE), &busy),
                Plan::Wait(Wait::Nonce),
                "{step:?}"
            );
        }
    }

    #[test]
    fn a_held_nonce_ignores_the_budget() {
        for step in [
            placeholder(Some(4)),
            claim(Some(vec![1]), Some(4)),
            beam_out(Some(4)),
        ] {
            let plan = decide(&order(step.clone(), SPENT), &facts(&[]));
            assert!(
                matches!(plan, Plan::ProveEth { .. } | Plan::CertifyBeamOut { .. }),
                "{step:?}: {plan:?}"
            );
        }
    }

    #[test]
    fn litecoin_steps_by_variant_status_and_budget() {
        use VariantStatus::*;
        let final_height = TIP - 24;
        let pending_height = TIP - 23;
        let txid = |n: u8| [n; 32];
        let cases: Vec<(&str, Vec<VariantStatus>, SignBudget, Plan)> = vec![
            ("no variant", vec![], FRESH, Plan::NewVariant),
            (
                "partial variant, budget due",
                vec![Partial],
                DUE,
                Plan::FinishVariant { txid: txid(0) },
            ),
            (
                "partial variant, budget spent",
                vec![Partial],
                SPENT,
                Plan::FinishVariant { txid: txid(0) },
            ),
            (
                "partial newest variant beats dropped",
                vec![Dropped, Partial],
                TOO_SOON,
                Plan::FinishVariant { txid: txid(1) },
            ),
            (
                "an older partial variant is left",
                vec![Partial, Dead],
                TOO_SOON,
                Plan::Wait(Wait::SignBudget(BudgetWait::TooSoon { at: NOW + 1 })),
            ),
            (
                "mempool beats partial",
                vec![Mempool, Partial],
                DUE,
                Plan::Rebroadcast {
                    txid: txid(0),
                    replace: false,
                },
            ),
            (
                "dead variant, budget due",
                vec![Dead],
                DUE,
                Plan::NewVariant,
            ),
            (
                "dead variant, budget spent",
                vec![Dead],
                SPENT,
                Plan::Wait(Wait::SignBudget(BudgetWait::Exhausted)),
            ),
            (
                "mempool variant",
                vec![Mempool],
                DUE,
                Plan::Rebroadcast {
                    txid: txid(0),
                    replace: false,
                },
            ),
            (
                "newest mempool variant wins",
                vec![Mempool, Dead, Mempool],
                DUE,
                Plan::Rebroadcast {
                    txid: txid(2),
                    replace: false,
                },
            ),
            (
                "dropped variant, budget due",
                vec![Dead, Dropped],
                DUE,
                Plan::Rebroadcast {
                    txid: txid(1),
                    replace: true,
                },
            ),
            (
                "dropped variant, too soon",
                vec![Dropped],
                TOO_SOON,
                Plan::Rebroadcast {
                    txid: txid(0),
                    replace: false,
                },
            ),
            (
                "mempool beats dropped",
                vec![Mempool, Dropped],
                DUE,
                Plan::Rebroadcast {
                    txid: txid(0),
                    replace: false,
                },
            ),
            (
                "confirmed, not final",
                vec![
                    Dead,
                    Confirmed {
                        height: pending_height,
                    },
                ],
                DUE,
                Plan::Wait(Wait::Final {
                    txid: txid(1),
                    height: pending_height,
                }),
            ),
            (
                "confirmed and final",
                vec![
                    Confirmed {
                        height: final_height,
                    },
                    Partial,
                ],
                SPENT,
                Plan::ProveFinal { txid: txid(0) },
            ),
            (
                "confirmed beats mempool",
                vec![
                    Mempool,
                    Confirmed {
                        height: final_height,
                    },
                ],
                DUE,
                Plan::ProveFinal { txid: txid(1) },
            ),
        ];
        for (name, statuses, signs, plan) in cases {
            let variants: Vec<LtcSigned> = (0..statuses.len() as u8).map(signed).collect();
            assert_eq!(
                decide(&order(lock(variants.clone()), signs), &facts(&statuses)),
                plan,
                "lock {name}"
            );
            let unlock_plan = match &plan {
                Plan::Wait(Wait::Final { txid, .. }) | Plan::ProveFinal { txid } => {
                    Plan::ReportDelivered { tx: *txid }
                }
                other => other.clone(),
            };
            assert_eq!(
                decide(&order(unlock(variants), signs), &facts(&statuses)),
                unlock_plan,
                "unlock {name}"
            );
        }
    }

    #[test]
    fn a_confirmed_claim_reports_delivery() {
        let facts = Facts {
            claim_included: Some([0xab; 32]),
            ..facts(&[])
        };
        assert_eq!(
            decide(&order(claim(Some(vec![1]), Some(5)), FRESH), &facts),
            Plan::ReportDelivered { tx: [0xab; 32] }
        );
    }

    #[test]
    fn a_delivered_unlock_rebroadcasts_the_included_variant_after_a_reorg() {
        let step = Step::ToLtc(ToLtcStep::Delivered {
            unlock: [1; 32],
            anchor: LtcOutPoint {
                txid: [4; 32],
                vout: 2,
            },
            variants: vec![signed(1)],
            beam: EthFinal { signature: vec![] },
            settled: None,
        });
        assert_eq!(
            decide(&order(step, FRESH), &facts(&[VariantStatus::Dropped])),
            Plan::Rebroadcast {
                txid: [1; 32],
                replace: false,
            }
        );
    }

    fn eth_variant(fees: u128, raw: bool, signed_at: u64) -> EthVariant {
        EthVariant {
            fees: EthFees {
                max_fee_per_gas: fees,
                max_priority_fee_per_gas: fees,
            },
            digest: [0; 32],
            raw: raw.then(|| vec![1]),
            signed_at,
        }
    }

    fn entry(variants: Vec<EthVariant>, cancels: Vec<EthVariant>) -> EthTxRef {
        EthTxRef {
            order: 0,
            call: vec![],
            gas_limit: 60_000,
            variants,
            cancels,
        }
    }

    #[test]
    fn gas_plans() {
        let up = EthFees {
            max_fee_per_gas: 110,
            max_priority_fee_per_gas: 110,
        };
        let flat = EthFees {
            max_fee_per_gas: 109,
            max_priority_fee_per_gas: 109,
        };
        let old = NOW - 1_800;
        let recent = NOW - 1_799;
        let due = Ok(());
        let spent = Err(BudgetWait::Exhausted);
        let cases = [
            (
                "unsigned cancel",
                entry(
                    vec![eth_variant(100, true, old)],
                    vec![eth_variant(110, false, old)],
                ),
                true,
                due,
                Some(up),
                GasPlan::Cancel,
            ),
            (
                "unsigned cancel after the holder moved on",
                entry(
                    vec![eth_variant(100, true, old)],
                    vec![eth_variant(110, false, old)],
                ),
                false,
                due,
                None,
                GasPlan::Cancel,
            ),
            (
                "holder moved on",
                entry(vec![eth_variant(100, true, old)], vec![]),
                false,
                due,
                Some(up),
                GasPlan::Rebroadcast,
            ),
            (
                "unsigned variant",
                entry(vec![eth_variant(100, false, old)], vec![]),
                true,
                spent,
                None,
                GasPlan::SignEth { or_cancel: false },
            ),
            (
                "fees flat",
                entry(vec![eth_variant(100, true, old)], vec![]),
                true,
                due,
                Some(flat),
                GasPlan::Rebroadcast,
            ),
            (
                "stale fee inputs",
                entry(vec![eth_variant(100, true, old)], vec![]),
                true,
                due,
                None,
                GasPlan::Rebroadcast,
            ),
            (
                "fees up, recent",
                entry(vec![eth_variant(100, true, recent)], vec![]),
                true,
                due,
                Some(up),
                GasPlan::SignEth { or_cancel: false },
            ),
            (
                "fees up, old",
                entry(vec![eth_variant(100, true, old)], vec![]),
                true,
                due,
                Some(up),
                GasPlan::SignEth { or_cancel: true },
            ),
            (
                "fees up, old, budget spent",
                entry(vec![eth_variant(100, true, old)], vec![]),
                true,
                spent,
                Some(up),
                GasPlan::Cancel,
            ),
            (
                "fees up, recent, budget spent",
                entry(vec![eth_variant(100, true, recent)], vec![]),
                true,
                spent,
                Some(up),
                GasPlan::Rebroadcast,
            ),
            (
                "a cancel raised the stuck fees",
                entry(
                    vec![eth_variant(90, true, old)],
                    vec![eth_variant(101, true, old)],
                ),
                true,
                due,
                Some(up),
                GasPlan::Rebroadcast,
            ),
        ];
        for (name, entry, holds, signs, current, plan) in cases {
            assert_eq!(
                gas_plan(&entry, holds, signs, current.as_ref(), NOW),
                plan,
                "{name}"
            );
        }
    }
}
