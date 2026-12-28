//! The canister's fee, sign budget, gas wallet, and transaction size rules, mirrored so a tick
//! builds what the canister accepts and skips calls it would refuse. Each mirror names the
//! canister function it follows; the canister stays the judge.

use bitcoin::Script;
use charms_client::scrolls::SCROLLS_WITNESS_WEIGHT_UNITS;

use crate::{
    bridge::types::{
        EthFees, EthTxRef, FeeBounds, FeeInputs, LtcOutPoint, LtcSigned, Order, Posted, SignBudget,
        Step, ToEthStep,
    },
    prover::build::dust_limit,
};

/// `budget::MAX_VARIANTS`.
pub const MAX_VARIANTS: u8 = 8;
/// `budget::MIN_INTERVAL_SECS`.
pub const MIN_SIGN_INTERVAL_SECS: u64 = 600;
/// `gas::MAX_IN_FLIGHT`.
pub const MAX_IN_FLIGHT: u64 = 4;
/// `gas::CANCEL_AFTER_SECS`.
pub const CANCEL_AFTER_SECS: u64 = 1_800;
/// `gas::MAX_CANCELS`.
pub const MAX_CANCELS: usize = 3;
/// `fees::BEAM_DUST`, the treasury output a lock leaves behind its beamed charms.
pub const BEAM_DUST: u64 = 2_940;
/// `fees::SCROLL_DUST`, the dust limit of the P2TR rest scroll.
pub const SCROLL_DUST: u64 = 3_300;
/// `orders::MAX_SCROLL_INPUTS`.
pub const MAX_SCROLL_INPUTS: usize = 16;

/// `ltc::P2WPKH_WITNESS_WEIGHT`.
const P2WPKH_WITNESS_WEIGHT: u64 = 108;
const P2WPKH_SCRIPT_LEN: usize = 22;
const P2TR_SCRIPT_LEN: usize = 34;
/// `OP_RETURN`, then the pushes of the spell marker and the 32-byte commitment.
const COMMITMENT_SCRIPT_LEN: usize = 1 + 1 + 4 + 1 + 32;
/// Posted inputs are refreshed once `max_age_secs / REPOST_AGE_DIVISOR` old.
const REPOST_AGE_DIVISOR: u64 = 2;
/// A posted input is refreshed once the market moves it by this many percent.
const REPOST_MOVE_PERCENT: u128 = 10;

/// `fees::clamp`.
pub fn clamp(inputs: &FeeInputs, bounds: &FeeBounds) -> FeeInputs {
    let (min, max) = (&bounds.min, &bounds.max);
    let eth_max_fee_per_gas = within(
        inputs.eth_max_fee_per_gas,
        min.eth_max_fee_per_gas,
        max.eth_max_fee_per_gas,
    );
    FeeInputs {
        ltc_feerate_kvb: within(
            inputs.ltc_feerate_kvb,
            min.ltc_feerate_kvb,
            max.ltc_feerate_kvb,
        ),
        eth_max_fee_per_gas,
        eth_priority_fee_per_gas: within(
            inputs.eth_priority_fee_per_gas,
            min.eth_priority_fee_per_gas,
            max.eth_priority_fee_per_gas,
        )
        .min(eth_max_fee_per_gas),
        litoshis_per_eth: within(
            inputs.litoshis_per_eth,
            min.litoshis_per_eth,
            max.litoshis_per_eth,
        ),
        proving: within(inputs.proving, min.proving, max.proving),
    }
}

/// `fees::current`: the clamped posted inputs, unless they are older than `max_age_secs`.
pub fn current(posted: Option<&Posted>, bounds: &FeeBounds, now: u64) -> Option<FeeInputs> {
    posted
        .filter(|posted| now.saturating_sub(posted.at) <= bounds.max_age_secs)
        .map(|posted| clamp(&posted.inputs, bounds))
}

/// Whether to post `fresh`, already clamped: nothing is posted, the posted inputs are
/// `max_age_secs / REPOST_AGE_DIVISOR` old, or the market moved one of them by
/// `REPOST_MOVE_PERCENT`.
pub fn fee_post_due(
    posted: Option<&Posted>,
    bounds: &FeeBounds,
    fresh: &FeeInputs,
    now: u64,
) -> bool {
    let Some(posted) = posted else {
        return true;
    };
    if now.saturating_sub(posted.at) >= bounds.max_age_secs / REPOST_AGE_DIVISOR {
        return true;
    }
    let old = clamp(&posted.inputs, bounds);
    let moved =
        |old: u128, new: u128| old != new && old.abs_diff(new) * 100 >= old * REPOST_MOVE_PERCENT;
    moved(old.ltc_feerate_kvb.into(), fresh.ltc_feerate_kvb.into())
        || moved(old.eth_max_fee_per_gas, fresh.eth_max_fee_per_gas)
        || moved(old.eth_priority_fee_per_gas, fresh.eth_priority_fee_per_gas)
        || moved(old.litoshis_per_eth.into(), fresh.litoshis_per_eth.into())
        || moved(old.proving.into(), fresh.proving.into())
}

/// Why the order's step cannot sign a new variant now, after `SignBudget::admit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetWait {
    /// The step signed `MAX_VARIANTS` and waits for a controller reset.
    Exhausted,
    /// The next variant can be signed from `at`.
    TooSoon { at: u64 },
}

/// `SignBudget::admit`.
pub fn sign_due(signs: &SignBudget, now: u64) -> Result<(), BudgetWait> {
    if signs.variants >= MAX_VARIANTS {
        return Err(BudgetWait::Exhausted);
    }
    let at = signs.last_signed_at.saturating_add(MIN_SIGN_INTERVAL_SECS);
    if signs.variants > 0 && now < at {
        return Err(BudgetWait::TooSoon { at });
    }
    Ok(())
}

/// `gas::replacement_ok`: both fees rise by 10%, and by at least one wei.
pub fn replacement_ok(prev: &EthFees, new: &EthFees) -> bool {
    let bumped = |prev: u128, new: u128| {
        prev.checked_mul(110)
            .is_some_and(|scaled| new >= scaled.div_ceil(100).max(prev + 1))
    };
    bumped(prev.max_fee_per_gas, new.max_fee_per_gas)
        && bumped(prev.max_priority_fee_per_gas, new.max_priority_fee_per_gas)
}

/// `stuck_fees`: each fee's maximum over every variant and cancel at the nonce.
pub fn stuck_fees(entry: &EthTxRef) -> Option<EthFees> {
    entry
        .variants
        .iter()
        .chain(&entry.cancels)
        .map(|variant| variant.fees)
        .reduce(|a, b| EthFees {
            max_fee_per_gas: a.max_fee_per_gas.max(b.max_fee_per_gas),
            max_priority_fee_per_gas: a.max_priority_fee_per_gas.max(b.max_priority_fee_per_gas),
        })
}

/// `gas::cancel_allowed` for a relayer: fewer than `MAX_CANCELS` cancels, and `CANCEL_AFTER_SECS`
/// since the first variant and since the last cancel.
pub fn cancel_due(entry: &EthTxRef, now: u64) -> bool {
    let Some(first) = entry.variants.first() else {
        return false;
    };
    let at = entry
        .cancels
        .iter()
        .map(|cancel| cancel.signed_at)
        .fold(first.signed_at, u64::max)
        .saturating_add(CANCEL_AFTER_SECS);
    entry.cancels.len() < MAX_CANCELS && now >= at
}

/// `ltc::vsize_bound` of a transaction with `p2wpkh_inputs` P2WPKH inputs, then `scroll_inputs`
/// scroll inputs, paying scripts of `output_lens` bytes.
fn vsize_bound(p2wpkh_inputs: usize, scroll_inputs: usize, output_lens: &[usize]) -> u64 {
    let inputs = p2wpkh_inputs + scroll_inputs;
    let outputs: usize = output_lens
        .iter()
        .map(|len| 8 + compact_size_len(*len) + len)
        .sum();
    let base = 4
        + compact_size_len(inputs)
        + 41 * inputs
        + compact_size_len(output_lens.len())
        + outputs
        + 4;
    let witness = p2wpkh_inputs as u64 * P2WPKH_WITNESS_WEIGHT
        + scroll_inputs as u64 * SCROLLS_WITNESS_WEIGHT_UNITS;
    (base as u64 * 4 + 2 + witness).div_ceil(4)
}

/// The `vsize_bound` `check_lock` computes for a lock spending `n_deposits` deposits: the beam
/// dust, scroll, treasury, and commitment outputs.
pub fn lock_vsize(n_deposits: usize) -> u64 {
    vsize_bound(
        n_deposits,
        0,
        &[
            P2WPKH_SCRIPT_LEN,
            P2TR_SCRIPT_LEN,
            P2WPKH_SCRIPT_LEN,
            COMMITMENT_SCRIPT_LEN,
        ],
    )
}

/// The `vsize_bound` `check_unlock` computes for an unlock spending the anchor and `n_scrolls`
/// scrolls: the payout to a `dest_len`-byte script, the treasury, the rest scroll when `rest`,
/// and the commitment.
pub fn unlock_vsize(n_scrolls: usize, dest_len: usize, rest: bool) -> u64 {
    let mut outputs = vec![dest_len, P2WPKH_SCRIPT_LEN];
    if rest {
        outputs.push(P2TR_SCRIPT_LEN);
    }
    outputs.push(COMMITMENT_SCRIPT_LEN);
    vsize_bound(1, n_scrolls, &outputs)
}

/// `fees::eth_cost_litoshis`.
pub fn eth_cost_litoshis(gas: u64, max_fee_per_gas: u128, litoshis_per_eth: u64) -> u64 {
    let scaled = u128::from(gas)
        .saturating_mul(max_fee_per_gas)
        .saturating_mul(u128::from(litoshis_per_eth));
    saturate(scaled.div_ceil(1_000_000_000_000_000_000))
}

/// The most `capped_miner_fee` accepts: the fee rate over `vsize`, within `budget`.
fn miner_fee_cap(vsize: u64, feerate_kvb: u64, budget: u64) -> u64 {
    saturate((u128::from(vsize) * u128::from(feerate_kvb)).div_ceil(1_000)).min(budget)
}

/// `raises_rate`: `miner_fee` over `vsize` pays a higher fee rate than `prev`.
fn raises_rate(prev: &LtcSigned, miner_fee: u64, vsize: u64) -> bool {
    u128::from(miner_fee) * u128::from(prev.vsize_bound)
        > u128::from(prev.miner_fee) * u128::from(vsize)
}

/// Whether the placeholder is still unproven, so a later attempt may still need gas.
fn placeholder_unproven(order: &Order) -> bool {
    matches!(
        &order.step,
        Step::ToEth(
            ToEthStep::Lock {
                proven_at: None,
                ..
            } | ToEthStep::Recover {
                proven_at: None,
                ..
            }
        )
    )
}

/// The miner fee of the order's next lock: the most `check_lock` accepts at `feerate_kvb`, within
/// the fee left after the Ethereum gas, the claim, and the beam dust, and leaving a treasury
/// output above dust. `None` when that fee does not raise the rate over the last variant.
pub fn lock_miner_fee(
    order: &Order,
    variants: &[LtcSigned],
    treasury_script: &[u8],
    feerate_kvb: u64,
    claim_gas: u64,
    placeholder_gas: u64,
) -> Option<u64> {
    let claim = eth_cost_litoshis(
        claim_gas,
        order.inputs.eth_max_fee_per_gas,
        order.inputs.litoshis_per_eth,
    );
    let placeholder = if placeholder_unproven(order) {
        eth_cost_litoshis(
            placeholder_gas,
            order.inputs.eth_max_fee_per_gas,
            order.inputs.litoshis_per_eth,
        )
    } else {
        0
    };
    let budget = order
        .fee
        .saturating_sub(order.authorized.eth_litoshis)
        .saturating_sub(claim)
        .saturating_sub(placeholder)
        .saturating_sub(BEAM_DUST);
    let rest_floor = order
        .fee
        .checked_sub(BEAM_DUST)?
        .checked_sub(dust_limit(Script::from_bytes(treasury_script)))?;
    let vsize = lock_vsize(order.deposits.len());
    let fee = miner_fee_cap(vsize, feerate_kvb, budget.min(rest_floor));
    let raises = variants
        .last()
        .is_none_or(|prev| raises_rate(prev, fee, vsize));
    (fee > 0 && raises).then_some(fee)
}

/// The miner fee of the order's next unlock over `scrolls`: the most `check_unlock` accepts at
/// `feerate_kvb`, within the fee left after the Ethereum gas. `None` when that fee does not
/// raise the rate over every variant with the same scrolls.
pub fn unlock_miner_fee(
    order: &Order,
    variants: &[LtcSigned],
    scrolls: &[LtcOutPoint],
    vsize: u64,
    feerate_kvb: u64,
) -> Option<u64> {
    let budget = order.fee.saturating_sub(order.authorized.eth_litoshis);
    let fee = miner_fee_cap(vsize, feerate_kvb, budget);
    let mut same: Vec<LtcOutPoint> = scrolls.to_vec();
    same.sort();
    let raises = variants
        .iter()
        .filter(|prev| {
            let mut theirs = prev.scroll_inputs.clone();
            theirs.sort();
            theirs == same
        })
        .all(|prev| raises_rate(prev, fee, vsize));
    (fee > 0 && raises).then_some(fee)
}

/// `max` wins over `min`, so inverted bounds clamp as the canister clamps them instead of
/// panicking as `Ord::clamp` does.
fn within<T: Ord>(value: T, min: T, max: T) -> T {
    value.max(min).min(max)
}

const fn compact_size_len(n: usize) -> usize {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

fn saturate(value: u128) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use zkltc_bridge::{
        budget::SignBudget as CanisterBudget,
        fees as canister_fees,
        gas::{self as canister_gas, EthFees as CanisterFees},
    };

    use super::*;
    use crate::bridge::types::{
        Authorized, DepositId, EthUtxoRef, EthVariant, GasLimits, Step, ToEthStep,
    };

    const INPUTS: FeeInputs = FeeInputs {
        ltc_feerate_kvb: 10_000,
        eth_max_fee_per_gas: 2_000_000_000,
        eth_priority_fee_per_gas: 100_000_000,
        litoshis_per_eth: 4_000_000_000,
        proving: 25_000,
    };

    const BOUNDS: FeeBounds = FeeBounds {
        min: FeeInputs {
            ltc_feerate_kvb: 1_000,
            eth_max_fee_per_gas: 100_000_000,
            eth_priority_fee_per_gas: 1_000_000,
            litoshis_per_eth: 1_000_000_000,
            proving: 10_000,
        },
        max: FeeInputs {
            ltc_feerate_kvb: 100_000,
            eth_max_fee_per_gas: 100_000_000_000,
            eth_priority_fee_per_gas: 5_000_000_000,
            litoshis_per_eth: 10_000_000_000,
            proving: 1_000_000,
        },
        gas: GasLimits {
            placeholder: 60_000,
            claim: 340_000,
            beam_out_base: 120_000,
            beam_out_per_input: 25_000,
        },
        max_age_secs: 600,
        quote_ttl_secs: 900,
    };

    fn to_canister(inputs: &FeeInputs) -> canister_fees::FeeInputs {
        canister_fees::FeeInputs {
            ltc_feerate_kvb: inputs.ltc_feerate_kvb,
            eth_max_fee_per_gas: inputs.eth_max_fee_per_gas,
            eth_priority_fee_per_gas: inputs.eth_priority_fee_per_gas,
            litoshis_per_eth: inputs.litoshis_per_eth,
            proving: inputs.proving,
        }
    }

    fn canister_bounds(bounds: &FeeBounds) -> canister_fees::FeeBounds {
        canister_fees::FeeBounds {
            min: to_canister(&bounds.min),
            max: to_canister(&bounds.max),
            gas: canister_fees::GasLimits {
                placeholder: bounds.gas.placeholder,
                claim: bounds.gas.claim,
                beam_out_base: bounds.gas.beam_out_base,
                beam_out_per_input: bounds.gas.beam_out_per_input,
            },
            max_age_secs: bounds.max_age_secs,
            quote_ttl_secs: bounds.quote_ttl_secs,
        }
    }

    #[test]
    fn clamping_matches_the_canister() {
        let cases = [
            INPUTS,
            FeeInputs {
                ltc_feerate_kvb: 0,
                eth_max_fee_per_gas: 0,
                eth_priority_fee_per_gas: 0,
                litoshis_per_eth: 0,
                proving: 0,
            },
            FeeInputs {
                ltc_feerate_kvb: u64::MAX,
                eth_max_fee_per_gas: u128::MAX,
                eth_priority_fee_per_gas: u128::MAX,
                litoshis_per_eth: u64::MAX,
                proving: u64::MAX,
            },
            FeeInputs {
                eth_max_fee_per_gas: 200_000_000,
                eth_priority_fee_per_gas: 3_000_000_000,
                ..INPUTS
            },
        ];
        let inverted = FeeBounds {
            min: FeeInputs {
                proving: 2_000_000,
                ..BOUNDS.min
            },
            ..BOUNDS
        };
        for bounds in [BOUNDS, inverted] {
            for inputs in cases {
                assert_eq!(
                    to_canister(&clamp(&inputs, &bounds)),
                    canister_fees::clamp(&to_canister(&inputs), &canister_bounds(&bounds)),
                    "{inputs:?} in {bounds:?}"
                );
            }
        }
    }

    #[test]
    fn current_inputs_go_stale_after_max_age() {
        let posted = Posted {
            inputs: INPUTS,
            at: 1_000,
        };
        assert_eq!(current(Some(&posted), &BOUNDS, 1_600), Some(INPUTS));
        assert_eq!(current(Some(&posted), &BOUNDS, 1_601), None);
        assert_eq!(current(None, &BOUNDS, 0), None);
    }

    #[test]
    fn posts_when_missing_half_stale_or_moved() {
        let posted = Posted {
            inputs: INPUTS,
            at: 1_000,
        };
        let cases = [
            ("nothing posted", None, INPUTS, 1_000, true),
            ("fresh and unchanged", Some(&posted), INPUTS, 1_299, false),
            ("half of max age", Some(&posted), INPUTS, 1_300, true),
            (
                "fee rate up 9%",
                Some(&posted),
                FeeInputs {
                    ltc_feerate_kvb: 10_900,
                    ..INPUTS
                },
                1_000,
                false,
            ),
            (
                "fee rate up 10%",
                Some(&posted),
                FeeInputs {
                    ltc_feerate_kvb: 11_000,
                    ..INPUTS
                },
                1_000,
                true,
            ),
            (
                "gas down 10%",
                Some(&posted),
                FeeInputs {
                    eth_max_fee_per_gas: 1_800_000_000,
                    ..INPUTS
                },
                1_000,
                true,
            ),
            (
                "price up 10%",
                Some(&posted),
                FeeInputs {
                    litoshis_per_eth: 4_400_000_000,
                    ..INPUTS
                },
                1_000,
                true,
            ),
        ];
        for (name, posted, fresh, now, due) in cases {
            assert_eq!(fee_post_due(posted, &BOUNDS, &fresh, now), due, "{name}");
        }
        let free = FeeBounds {
            min: FeeInputs {
                proving: 0,
                ..BOUNDS.min
            },
            ..BOUNDS
        };
        let unpaid = Posted {
            inputs: FeeInputs {
                proving: 0,
                ..INPUTS
            },
            at: 1_000,
        };
        assert!(
            !fee_post_due(Some(&unpaid), &free, &unpaid.inputs, 1_000),
            "an input held at zero"
        );
        assert!(
            fee_post_due(Some(&unpaid), &free, &INPUTS, 1_000),
            "an input rising from zero"
        );
    }

    #[test]
    fn sign_budget_matches_the_canister() {
        for (variants, last_signed_at, now) in [
            (0, 0, 0),
            (1, 1_000, 1_599),
            (1, 1_000, 1_600),
            (7, 1_000, 5_000),
            (8, 1_000, 5_000),
            (255, 0, u64::MAX),
        ] {
            let ours = sign_due(
                &SignBudget {
                    variants,
                    last_signed_at,
                },
                now,
            );
            let theirs = CanisterBudget {
                variants,
                last_signed_at,
            }
            .admit(now);
            assert_eq!(
                ours.is_ok(),
                theirs.is_ok(),
                "{variants} {last_signed_at} {now}"
            );
        }
        assert_eq!(
            sign_due(
                &SignBudget {
                    variants: 1,
                    last_signed_at: 1_000
                },
                1_001
            ),
            Err(BudgetWait::TooSoon { at: 1_600 })
        );
        assert_eq!(
            sign_due(
                &SignBudget {
                    variants: 8,
                    last_signed_at: 0
                },
                u64::MAX
            ),
            Err(BudgetWait::Exhausted)
        );
    }

    #[test]
    fn replacement_matches_the_canister() {
        let fees = |max, priority| EthFees {
            max_fee_per_gas: max,
            max_priority_fee_per_gas: priority,
        };
        let canister = |fees: EthFees| CanisterFees {
            max_fee_per_gas: fees.max_fee_per_gas,
            max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
        };
        let prev = fees(100, 10);
        for new in [
            fees(110, 11),
            fees(109, 11),
            fees(110, 10),
            fees(1_000, 1_000),
            fees(0, 0),
        ] {
            assert_eq!(
                replacement_ok(&prev, &new),
                canister_gas::replacement_ok(&canister(prev), &canister(new)),
                "{new:?}"
            );
        }
        assert!(replacement_ok(&fees(0, 0), &fees(1, 1)));
        assert!(!replacement_ok(&fees(u128::MAX, 0), &fees(u128::MAX, 1)));
    }

    fn variant(fees: u128, signed_at: u64) -> EthVariant {
        EthVariant {
            fees: EthFees {
                max_fee_per_gas: fees,
                max_priority_fee_per_gas: fees / 10,
            },
            digest: [0; 32],
            raw: Some(vec![1]),
            signed_at,
        }
    }

    fn entry(variants: Vec<EthVariant>, cancels: Vec<EthVariant>) -> EthTxRef {
        EthTxRef {
            order: 0,
            call: vec![],
            gas_limit: 21_000,
            variants,
            cancels,
        }
    }

    #[test]
    fn cancels_wait_from_the_first_variant_and_the_last_cancel() {
        let cases = [
            ("no variant", entry(vec![], vec![]), 10_000, false),
            (
                "first variant too recent",
                entry(vec![variant(1, 1_000)], vec![]),
                2_799,
                false,
            ),
            (
                "first variant old enough",
                entry(vec![variant(1, 1_000)], vec![]),
                2_800,
                true,
            ),
            (
                "a later replacement does not restart the wait",
                entry(vec![variant(1, 1_000), variant(2, 2_700)], vec![]),
                2_800,
                true,
            ),
            (
                "the last cancel restarts the wait",
                entry(vec![variant(1, 1_000)], vec![variant(2, 2_800)]),
                4_599,
                false,
            ),
            (
                "after the last cancel",
                entry(vec![variant(1, 1_000)], vec![variant(2, 2_800)]),
                4_600,
                true,
            ),
            (
                "cancels exhausted",
                entry(
                    vec![variant(1, 0)],
                    vec![variant(2, 0), variant(3, 0), variant(4, 0)],
                ),
                u64::MAX,
                false,
            ),
        ];
        for (name, entry, now, due) in cases {
            assert_eq!(cancel_due(&entry, now), due, "{name}");
        }
    }

    #[test]
    fn stuck_fees_take_each_maximum_over_variants_and_cancels() {
        let mut entry = entry(
            vec![variant(100, 0), variant(300, 0)],
            vec![variant(200, 0)],
        );
        entry.cancels[0].fees.max_priority_fee_per_gas = 90;
        assert_eq!(
            stuck_fees(&entry),
            Some(EthFees {
                max_fee_per_gas: 300,
                max_priority_fee_per_gas: 90,
            })
        );
    }

    #[test]
    fn lock_vsize_matches_the_canister_fee_model() {
        for n in [1, 2, 3, 32, 253] {
            assert_eq!(lock_vsize(n), canister_fees::lock_vsize(n), "{n} deposits");
        }
    }

    #[test]
    fn unlock_vsize_matches_the_canister_fee_model_for_a_p2tr_payout() {
        for n in [0, 1, 2, 16] {
            assert_eq!(
                unlock_vsize(n, P2TR_SCRIPT_LEN, true),
                canister_fees::unlock_vsize(n),
                "{n} scrolls"
            );
        }
        assert!(unlock_vsize(2, P2WPKH_SCRIPT_LEN, false) < unlock_vsize(2, P2TR_SCRIPT_LEN, true));
    }

    #[test]
    fn dust_limits_match_litecoin_core() {
        let dust = |script: Vec<u8>| dust_limit(Script::from_bytes(&script));
        assert_eq!(dust([[0x00, 0x14].as_slice(), &[7; 20]].concat()), 2_940);
        assert_eq!(
            dust([[0x51, 0x20].as_slice(), &[7; 32]].concat()),
            SCROLL_DUST
        );
    }

    fn treasury_script() -> Vec<u8> {
        [[0x00, 0x14].as_slice(), &[0x22; 20]].concat()
    }

    fn lock_order(fee: u64, eth_litoshis: u64, deposits: usize) -> Order {
        Order {
            route: crate::bridge::types::RouteId([1; 32]),
            deposits: (0..deposits as u32)
                .map(|vout| {
                    DepositId::Ltc(LtcOutPoint {
                        txid: [9; 32],
                        vout,
                    })
                })
                .collect(),
            gross: 100_000_000,
            fee,
            net: 100_000_000 - fee,
            step: Step::ToEth(ToEthStep::Lock {
                placeholder: EthUtxoRef {
                    tx_id: [7; 32],
                    index: 0,
                },
                salt: [0; 32],
                nonce: None,
                proven_at: Some(0),
                lock: None,
                placeholder_signs: SignBudget::default(),
                variants: vec![],
            }),
            signs: SignBudget::default(),
            authorized: Authorized {
                eth_litoshis,
                ..Authorized::default()
            },
            inputs: FeeInputs {
                eth_max_fee_per_gas: 1_000_000_000,
                litoshis_per_eth: 1_000_000_000,
                ..INPUTS
            },
            opened_at: 0,
        }
    }

    fn signed(miner_fee: u64, vsize_bound: u64, scroll_inputs: Vec<LtcOutPoint>) -> LtcSigned {
        LtcSigned {
            txid: [miner_fee as u8; 32],
            raw: None,
            inputs: vec![],
            miner_fee,
            vsize_bound,
            scroll_inputs,
            signed_at: 0,
        }
    }

    #[test]
    fn lock_miner_fee_takes_the_rate_cap_within_the_budget() {
        // The claim's 340,000 gas at 1 gwei and 10 LTC/ETH is 340,000 litoshis.
        let vsize = lock_vsize(2);
        assert_eq!(vsize, 300);
        let order = lock_order(800_000, 100_000, 2);
        let claim_gas = 340_000;
        let cases = [
            ("rate cap", 10_000, vec![], Some(3_000)),
            ("rate cap rounds up", 10_001, vec![], Some(3_001)),
            (
                "budget cap",
                10_000_000,
                vec![],
                Some(800_000 - 100_000 - 340_000 - BEAM_DUST),
            ),
            (
                "raises the rate over the last variant",
                10_000,
                vec![signed(2_000, 300, vec![])],
                Some(3_000),
            ),
            (
                "cannot raise the rate",
                10_000,
                vec![signed(9_000, 300, vec![]), signed(3_000, 300, vec![])],
                None,
            ),
            (
                "only the last variant counts",
                10_000,
                vec![signed(9_000, 300, vec![]), signed(2_999, 300, vec![])],
                Some(3_000),
            ),
        ];
        for (name, feerate, variants, fee) in cases {
            assert_eq!(
                lock_miner_fee(&order, &variants, &treasury_script(), feerate, claim_gas, 0,),
                fee,
                "{name}"
            );
        }
    }

    #[test]
    fn lock_miner_fee_reserves_placeholder_retry_gas() {
        let mut order = lock_order(800_000, 100_000, 2);
        match &mut order.step {
            Step::ToEth(ToEthStep::Lock {
                nonce, proven_at, ..
            }) => {
                *nonce = None;
                *proven_at = None;
            }
            other => panic!("lock order is at {other:?}"),
        }
        let claim_gas = 340_000;
        let placeholder_gas = 200_000;
        assert_eq!(
            lock_miner_fee(
                &order,
                &[],
                &treasury_script(),
                10_000_000,
                claim_gas,
                placeholder_gas,
            ),
            Some(800_000 - 100_000 - 340_000 - 200_000 - BEAM_DUST)
        );
        match &mut order.step {
            Step::ToEth(ToEthStep::Lock { nonce, .. }) => *nonce = Some(0),
            other => panic!("lock order is at {other:?}"),
        }
        assert_eq!(
            lock_miner_fee(
                &order,
                &[],
                &treasury_script(),
                10_000_000,
                claim_gas,
                placeholder_gas,
            ),
            Some(800_000 - 100_000 - 340_000 - 200_000 - BEAM_DUST)
        );
    }

    #[test]
    fn lock_miner_fee_leaves_a_treasury_rest_above_dust() {
        let order = lock_order(10_000, 0, 1);
        let fee = lock_miner_fee(&order, &[], &treasury_script(), 1_000_000, 0, 0).unwrap();
        assert_eq!(fee, 10_000 - BEAM_DUST - 2_940);
        assert_eq!(
            lock_miner_fee(
                &lock_order(5_000, 0, 1),
                &[],
                &treasury_script(),
                1_000_000,
                0,
                0,
            ),
            None
        );
    }

    #[test]
    fn unlock_miner_fee_outbids_every_variant_with_the_same_scrolls() {
        let order = lock_order(500_000, 100_000, 1);
        let a = LtcOutPoint {
            txid: [1; 32],
            vout: 1,
        };
        let b = LtcOutPoint {
            txid: [2; 32],
            vout: 1,
        };
        let vsize = unlock_vsize(2, P2WPKH_SCRIPT_LEN, true);
        let cap = (vsize * 10_000).div_ceil(1_000);
        let cases = [
            ("no variants", vec![], Some(cap)),
            (
                "a variant over other scrolls does not bind",
                vec![signed(u64::MAX / 1_000, vsize, vec![a])],
                Some(cap),
            ),
            (
                "same scrolls in another order bind",
                vec![signed(cap, vsize, vec![b, a])],
                None,
            ),
            (
                "outbids a cheaper variant with the same scrolls",
                vec![signed(cap - 1, vsize, vec![a, b])],
                Some(cap),
            ),
        ];
        for (name, variants, fee) in cases {
            assert_eq!(
                unlock_miner_fee(&order, &variants, &[a, b], vsize, 10_000),
                fee,
                "{name}"
            );
        }
        assert_eq!(
            unlock_miner_fee(&order, &[], &[a, b], vsize, 100_000_000),
            Some(400_000)
        );
    }
}
