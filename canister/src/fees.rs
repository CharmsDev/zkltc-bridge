//! Fee inputs, their bounds, and the fee an order charges.
//!
//! Amounts are litoshis and times are seconds. Intermediate math is `u128` and rounds up. A cost
//! past `u64::MAX` saturates, which prices an impossible order instead of wrapping to a cheap one.

use std::fmt;

use candid::{CandidType, Deserialize};
use charms_client::{
    scrolls::SCROLLS_WITNESS_WEIGHT_UNITS,
    utxo_tx::{SPELL_COMMITMENT_LEN, SPELL_MARKER},
};

/// Fee inputs the relayer posts. `ltc_feerate_kvb` is litoshis per 1,000 vB, the Ethereum fees
/// are wei per gas, and `proving` is the litoshis one order spends on teeVM and cycles.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeInputs {
    pub ltc_feerate_kvb: u64,
    pub eth_max_fee_per_gas: u128,
    pub eth_priority_fee_per_gas: u128,
    pub litoshis_per_eth: u64,
    pub proving: u64,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasLimits {
    pub placeholder: u64,
    pub claim: u64,
    pub beam_out_base: u64,
    pub beam_out_per_input: u64,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeBounds {
    pub min: FeeInputs,
    pub max: FeeInputs,
    pub gas: GasLimits,
    pub max_age_secs: u64,
    pub quote_ttl_secs: u64,
}

/// Fee inputs as the relayer posted them, stamped with the canister's time.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Posted {
    pub inputs: FeeInputs,
    pub at: u64,
}

/// The fee rule a route shows for one deposit at the current fee inputs. It binds nothing: an
/// order prices with the inputs current when it opens. `expires_at` is when to ask again.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quote {
    pub inputs: FeeInputs,
    pub pricing: Pricing,
    pub expires_at: u64,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    ToEth,
    ToLtc,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pricing {
    pub total_cost: u64,
    pub fee_floor: u64,
    pub tier1_threshold: u64,
    pub tier2_threshold: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeError {
    InvertedBounds(&'static str),
    ZeroBound(&'static str),
    Stale,
}

impl fmt::Display for FeeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvertedBounds(field) => write!(f, "fee bound {field}: min exceeds max"),
            Self::ZeroBound(field) => write!(f, "fee bound {field} must be positive"),
            Self::Stale => f.write_str("no fee inputs were posted within max_age_secs"),
        }
    }
}

/// Litecoin Core's dust threshold for the P2WPKH output a lock leaves behind its beamed charms.
pub const BEAM_DUST: u64 = 2_940;
/// Litecoin Core's dust threshold for the P2TR scroll that holds a lock's `net`.
pub const SCROLL_DUST: u64 = 3_300;
/// Scroll inputs the fee assumes for an unlock. The unlock check uses the real transaction.
pub const UNLOCK_FEE_SCROLLS: usize = 2;

const WEI_PER_ETH: u128 = 1_000_000_000_000_000_000;
const FLOOR_PER_COST: u64 = 5;
const TIER2_FEE_PER_MILLE: u128 = 5;
const TIER3_FEE_PER_MYRIAD: u128 = 25;
/// The amount whose 0.5% fee equals the floor.
const TIER1_PER_COST: u64 = 1_000;
/// The amount whose 0.5% fee equals twice the floor.
const TIER2_PER_COST: u64 = 2_000;

/// Outpoint, empty `scriptSig`, and sequence.
const INPUT_BASE_WU: u128 = 4 * (36 + 1 + 4);
/// Item count, then a signature and a compressed key, each with its length. A low-S DER
/// signature is at most 71 bytes, plus the sighash byte.
const P2WPKH_INPUT_WU: u128 = INPUT_BASE_WU + 1 + (1 + 72) + (1 + 33);
const SCROLL_INPUT_WU: u128 = INPUT_BASE_WU + SCROLLS_WITNESS_WEIGHT_UNITS as u128;
const P2WPKH_OUTPUT_WU: u128 = output_wu(22);
/// P2TR, the same length as P2WSH, the longest payout script a route accepts.
const P2TR_OUTPUT_WU: u128 = output_wu(34);
/// `OP_RETURN`, then the pushes of the marker and the commitment.
const COMMITMENT_OUTPUT_WU: u128 = output_wu(1 + 1 + SPELL_MARKER.len() + 1 + SPELL_COMMITMENT_LEN);

pub const P2WPKH_INPUT_VSIZE: u64 = P2WPKH_INPUT_WU.div_ceil(4) as u64;

impl FeeBounds {
    /// Each min is at most its max. The fee rates, the exchange rate, and the gas limits have
    /// positive minimums, since a zero prices a network fee at nothing.
    pub fn check(&self) -> Result<(), FeeError> {
        let (min, max, gas) = (&self.min, &self.max, &self.gas);
        positive("ltc_feerate_kvb", min.ltc_feerate_kvb.into())?;
        positive("eth_max_fee_per_gas", min.eth_max_fee_per_gas)?;
        positive("litoshis_per_eth", min.litoshis_per_eth.into())?;
        positive("gas.placeholder", gas.placeholder.into())?;
        positive("gas.claim", gas.claim.into())?;
        positive("gas.beam_out_base", gas.beam_out_base.into())?;
        positive("gas.beam_out_per_input", gas.beam_out_per_input.into())?;
        ordered("ltc_feerate_kvb", min.ltc_feerate_kvb, max.ltc_feerate_kvb)?;
        ordered(
            "eth_max_fee_per_gas",
            min.eth_max_fee_per_gas,
            max.eth_max_fee_per_gas,
        )?;
        ordered(
            "eth_priority_fee_per_gas",
            min.eth_priority_fee_per_gas,
            max.eth_priority_fee_per_gas,
        )?;
        ordered(
            "litoshis_per_eth",
            min.litoshis_per_eth,
            max.litoshis_per_eth,
        )?;
        ordered("proving", min.proving, max.proving)
    }
}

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
        // EIP-1559 rejects a priority fee above the max fee.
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

/// The clamped posted inputs, unless they are older than `max_age_secs` or were never posted.
pub fn current(
    posted: Option<&Posted>,
    bounds: &FeeBounds,
    now: u64,
) -> Result<FeeInputs, FeeError> {
    match posted {
        Some(posted) if now.saturating_sub(posted.at) <= bounds.max_age_secs => {
            Ok(clamp(&posted.inputs, bounds))
        }
        _ => Err(FeeError::Stale),
    }
}

pub fn quote(
    direction: Direction,
    posted: Option<&Posted>,
    bounds: &FeeBounds,
    now: u64,
) -> Result<Quote, FeeError> {
    let inputs = current(posted, bounds, now)?;
    Ok(Quote {
        inputs,
        pricing: pricing(total_cost(direction, 1, &inputs, &bounds.gas)),
        expires_at: now.saturating_add(bounds.quote_ttl_secs),
    })
}

/// Upper bound on a lock's virtual size: `n_inputs` deposit inputs, then the dust, scroll,
/// treasury, and spell commitment outputs.
pub fn lock_vsize(n_inputs: usize) -> u64 {
    let n = n_inputs as u128;
    vbytes(
        overhead_wu(n, 4)
            + n * P2WPKH_INPUT_WU
            + P2WPKH_OUTPUT_WU
            + P2TR_OUTPUT_WU
            + P2WPKH_OUTPUT_WU
            + COMMITMENT_OUTPUT_WU,
    )
}

/// Upper bound on an unlock's virtual size: the anchor and `n_scrolls` scroll inputs, then the
/// payout, treasury, rest scroll, and spell commitment outputs.
pub fn unlock_vsize(n_scrolls: usize) -> u64 {
    let n = n_scrolls as u128;
    vbytes(
        overhead_wu(n + 1, 4)
            + P2WPKH_INPUT_WU
            + n * SCROLL_INPUT_WU
            + P2TR_OUTPUT_WU
            + P2WPKH_OUTPUT_WU
            + P2TR_OUTPUT_WU
            + COMMITMENT_OUTPUT_WU,
    )
}

pub fn ltc_fee(vsize: u64, feerate_kvb: u64) -> u64 {
    saturate((u128::from(vsize) * u128::from(feerate_kvb)).div_ceil(1_000))
}

pub fn eth_cost_litoshis(gas: u64, max_fee_per_gas: u128, litoshis_per_eth: u64) -> u64 {
    // Saturating is exact here: a product past u128::MAX is past u64::MAX litoshis after the
    // division, and a later zero factor still yields zero.
    let scaled = u128::from(gas)
        .saturating_mul(max_fee_per_gas)
        .saturating_mul(u128::from(litoshis_per_eth));
    saturate(scaled.div_ceil(WEI_PER_ETH))
}

pub fn total_cost(
    direction: Direction,
    n_inputs: usize,
    inputs: &FeeInputs,
    gas: &GasLimits,
) -> u64 {
    let (ltc, gas_units) = match direction {
        Direction::ToEth => (
            u128::from(ltc_fee(lock_vsize(n_inputs), inputs.ltc_feerate_kvb))
                + u128::from(BEAM_DUST),
            gas.placeholder.checked_add(gas.claim),
        ),
        Direction::ToLtc => (
            u128::from(ltc_fee(
                unlock_vsize(UNLOCK_FEE_SCROLLS),
                inputs.ltc_feerate_kvb,
            )),
            u64::try_from(n_inputs)
                .ok()
                .and_then(|n| gas.beam_out_per_input.checked_mul(n))
                .and_then(|per_input| per_input.checked_add(gas.beam_out_base)),
        ),
    };
    let Some(gas_units) = gas_units else {
        return u64::MAX;
    };
    let eth = eth_cost_litoshis(
        gas_units,
        inputs.eth_max_fee_per_gas,
        inputs.litoshis_per_eth,
    );
    saturate(ltc + u128::from(eth) + u128::from(inputs.proving))
}

pub fn pricing(total_cost: u64) -> Pricing {
    Pricing {
        total_cost,
        fee_floor: total_cost.saturating_mul(FLOOR_PER_COST),
        tier1_threshold: total_cost.saturating_mul(TIER1_PER_COST),
        tier2_threshold: total_cost.saturating_mul(TIER2_PER_COST),
    }
}

/// Tiered fee for gross `amount`. Below `tier1_threshold` the fee is the flat floor. From
/// `tier1_threshold` through `tier2_threshold` it is `ceil(amount * 0.5%)`. Above
/// `tier2_threshold` it is twice the floor plus `ceil((amount - tier2_threshold) * 0.25%)`.
/// Every accepted fee is at least the floor. `None` when the fee would exceed the amount.
pub fn fee(amount: u64, p: &Pricing) -> Option<u64> {
    let scheduled = if amount < p.tier1_threshold {
        p.fee_floor
    } else if amount <= p.tier2_threshold {
        ceil_share(amount, TIER2_FEE_PER_MILLE, 1_000)
    } else {
        let excess = amount.saturating_sub(p.tier2_threshold);
        p.fee_floor.saturating_mul(2).saturating_add(ceil_share(
            excess,
            TIER3_FEE_PER_MYRIAD,
            10_000,
        ))
    };
    let fee = scheduled.max(p.fee_floor);
    (fee <= amount).then_some(fee)
}

fn ceil_share(amount: u64, numerator: u128, denominator: u128) -> u64 {
    saturate((u128::from(amount) * numerator).div_ceil(denominator))
}

fn positive(field: &'static str, value: u128) -> Result<(), FeeError> {
    if value == 0 {
        Err(FeeError::ZeroBound(field))
    } else {
        Ok(())
    }
}

fn ordered<T: Ord>(field: &'static str, min: T, max: T) -> Result<(), FeeError> {
    if min > max {
        Err(FeeError::InvertedBounds(field))
    } else {
        Ok(())
    }
}

fn within<T: Ord>(value: T, min: T, max: T) -> T {
    value.max(min).min(max)
}

/// Version, locktime, the input and output counts, and the segwit marker and flag.
fn overhead_wu(inputs: u128, outputs: u128) -> u128 {
    4 * (4 + 4 + compact_size_len(inputs) + compact_size_len(outputs)) + 2
}

const fn compact_size_len(n: u128) -> u128 {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

const fn output_wu(script_len: usize) -> u128 {
    4 * (8 + 1 + script_len as u128)
}

fn vbytes(weight: u128) -> u64 {
    saturate(weight.div_ceil(4))
}

fn saturate(value: u128) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::U256;
    use bitcoin::{
        Amount, OutPoint, PubkeyHash, ScriptBuf, ScriptHash, Sequence, Transaction, TxIn, TxOut,
        WPubkeyHash, WScriptHash, Witness,
        absolute::LockTime,
        hashes::Hash,
        secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey, ecdsa::Signature},
        transaction::Version,
    };
    use charms_client::{
        scrolls::{scrolls_p2tr_script_pubkey, scrolls_witness},
        utxo_tx::spell_commitment_op_return,
    };
    use proptest::prelude::*;

    use super::*;

    const INPUTS: FeeInputs = FeeInputs {
        ltc_feerate_kvb: 10_000,
        eth_max_fee_per_gas: 2_000_000_000,
        eth_priority_fee_per_gas: 100_000_000,
        litoshis_per_eth: 4_000_000_000,
        proving: 25_000,
    };

    const GAS: GasLimits = GasLimits {
        placeholder: 60_000,
        claim: 340_000,
        beam_out_base: 120_000,
        beam_out_per_input: 25_000,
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
        gas: GAS,
        max_age_secs: 600,
        quote_ttl_secs: 900,
    };

    #[test]
    fn reproduces_the_design_example() {
        let p = pricing(20_000);
        assert_eq!(
            p,
            Pricing {
                total_cost: 20_000,
                fee_floor: 100_000,
                tier1_threshold: 20_000_000,
                tier2_threshold: 40_000_000,
            }
        );
        assert_eq!(fee(100_000_000, &p), Some(350_000));
        assert_eq!(fee(20_000_000, &p), Some(100_000));
        assert_eq!(fee(40_000_000, &p), Some(200_000));
        assert_eq!(fee(10_000_000, &p), Some(100_000));
    }

    #[test]
    fn charges_the_flat_floor_below_the_first_tier() {
        let p = pricing(20_000);
        assert_eq!(fee(99_999, &p), None);
        assert_eq!(fee(100_000, &p), Some(100_000));
        assert_eq!(fee(19_999_999, &p), Some(100_000));
    }

    #[test]
    fn is_continuous_at_both_breakpoints() {
        let p = pricing(20_000);
        assert_eq!(fee(p.tier1_threshold - 1, &p), fee(p.tier1_threshold, &p));
        assert_eq!(fee(p.tier2_threshold, &p), Some(200_000));
        assert_eq!(fee(p.tier2_threshold + 1, &p), Some(200_001));
    }

    #[test]
    fn rounds_the_share_up() {
        assert_eq!(fee(20_000_001, &pricing(20_000)), Some(100_001));
        assert_eq!(fee(40_000_001, &pricing(20_000)), Some(200_001));
    }

    #[test]
    fn charges_the_floor_when_it_exceeds_the_share() {
        // A saturated tier admits u64::MAX, whose 0.5% share is below a floor of u64::MAX / 2.
        let p = pricing(u64::MAX / 10);
        assert_eq!(p.tier1_threshold, u64::MAX);
        assert_eq!(fee(u64::MAX, &p), Some(p.fee_floor));
        assert!(p.fee_floor > u64::MAX / 200 + 1);
    }

    #[test]
    fn refuses_a_fee_above_the_amount() {
        let p = Pricing {
            total_cost: 0,
            fee_floor: 1_001,
            tier1_threshold: u64::MAX,
            tier2_threshold: u64::MAX,
        };
        assert_eq!(fee(1_000, &p), None);
        assert_eq!(fee(1_001, &p), Some(1_001));
    }

    #[test]
    fn accepts_an_amount_below_the_old_minimum() {
        let p = pricing(20_000);
        assert!(p.tier1_threshold > 10_000_000);
        assert_eq!(fee(10_000_000, &p), Some(p.fee_floor));
    }

    #[test]
    fn a_zero_cost_can_charge_the_whole_amount() {
        let p = pricing(0);
        assert_eq!(fee(1, &p), Some(1));
    }

    #[test]
    fn prices_a_lock_order() {
        // 232 vB at 10 lit/vB, the dust, 400,000 gas at 2 gwei and 40 LTC/ETH, and proving.
        assert_eq!(
            total_cost(Direction::ToEth, 1, &INPUTS, &GAS),
            2_320 + 2_940 + 3_200_000 + 25_000
        );
        // Two more deposit inputs add 136 vB.
        assert_eq!(
            total_cost(Direction::ToEth, 3, &INPUTS, &GAS),
            3_680 + 2_940 + 3_200_000 + 25_000
        );
    }

    #[test]
    fn prices_an_unlock_order() {
        // 393 vB at 10 lit/vB, 170,000 gas at 2 gwei and 40 LTC/ETH, and proving.
        assert_eq!(
            total_cost(Direction::ToLtc, 2, &INPUTS, &GAS),
            3_930 + 1_360_000 + 25_000
        );
        // Each beam-out input adds 25,000 gas.
        assert_eq!(
            total_cost(Direction::ToLtc, 3, &INPUTS, &GAS),
            3_930 + 1_560_000 + 25_000
        );
    }

    #[test]
    fn rounds_network_fees_up() {
        assert_eq!(ltc_fee(1, 1), 1);
        assert_eq!(eth_cost_litoshis(1, 1, 1), 1);
    }

    #[test]
    fn network_fees_saturate_instead_of_wrapping() {
        assert_eq!(eth_cost_litoshis(2, 1 << 127, 1), u64::MAX);
        assert_eq!(eth_cost_litoshis(2, 1 << 64, 1 << 63), u64::MAX);
        assert_eq!(eth_cost_litoshis(u64::MAX, u128::MAX, 0), 0);
        assert_eq!(ltc_fee(u64::MAX, u64::MAX), u64::MAX);
    }

    #[test]
    fn pricing_saturates() {
        let p = pricing(u64::MAX);
        assert_eq!(
            p,
            Pricing {
                total_cost: u64::MAX,
                fee_floor: u64::MAX,
                tier1_threshold: u64::MAX,
                tier2_threshold: u64::MAX,
            }
        );
        assert_eq!(fee(u64::MAX, &p), Some(u64::MAX));
    }

    #[test]
    fn prices_overflowing_gas_as_impossible() {
        let cheap = FeeInputs {
            ltc_feerate_kvb: 0,
            eth_max_fee_per_gas: 1,
            eth_priority_fee_per_gas: 0,
            litoshis_per_eth: 1,
            proving: 0,
        };
        let placeholder = GasLimits {
            placeholder: u64::MAX,
            claim: 1,
            ..GAS
        };
        assert_eq!(
            total_cost(Direction::ToEth, 1, &cheap, &placeholder),
            u64::MAX
        );
        let per_input = GasLimits {
            beam_out_per_input: u64::MAX / 2 + 1,
            ..GAS
        };
        assert_eq!(
            total_cost(Direction::ToLtc, 2, &cheap, &per_input),
            u64::MAX
        );
        assert!(total_cost(Direction::ToLtc, 1, &cheap, &per_input) < u64::MAX);
    }

    #[test]
    fn vsize_bounds_saturate() {
        assert_eq!(lock_vsize(usize::MAX), u64::MAX);
        assert_eq!(unlock_vsize(usize::MAX), u64::MAX);
    }

    #[test]
    fn clamps_each_input_to_its_bounds() {
        let low = FeeInputs {
            ltc_feerate_kvb: 0,
            eth_max_fee_per_gas: 0,
            eth_priority_fee_per_gas: 0,
            litoshis_per_eth: 0,
            proving: 0,
        };
        assert_eq!(clamp(&low, &BOUNDS), BOUNDS.min);
        let high = FeeInputs {
            ltc_feerate_kvb: u64::MAX,
            eth_max_fee_per_gas: u128::MAX,
            eth_priority_fee_per_gas: u128::MAX,
            litoshis_per_eth: u64::MAX,
            proving: u64::MAX,
        };
        assert_eq!(clamp(&high, &BOUNDS), BOUNDS.max);
        assert_eq!(clamp(&INPUTS, &BOUNDS), INPUTS);
    }

    #[test]
    fn caps_the_priority_fee_at_the_max_fee() {
        let inputs = FeeInputs {
            eth_max_fee_per_gas: 200_000_000,
            eth_priority_fee_per_gas: 3_000_000_000,
            ..INPUTS
        };
        let clamped = clamp(&inputs, &BOUNDS);
        assert_eq!(clamped.eth_max_fee_per_gas, 200_000_000);
        assert_eq!(clamped.eth_priority_fee_per_gas, 200_000_000);
    }

    #[test]
    fn rejects_inverted_bounds() {
        assert_eq!(BOUNDS.check(), Ok(()));
        let max = BOUNDS.max;
        let cases = [
            (
                "ltc_feerate_kvb",
                FeeInputs {
                    ltc_feerate_kvb: 0,
                    ..max
                },
            ),
            (
                "eth_max_fee_per_gas",
                FeeInputs {
                    eth_max_fee_per_gas: 0,
                    ..max
                },
            ),
            (
                "eth_priority_fee_per_gas",
                FeeInputs {
                    eth_priority_fee_per_gas: 0,
                    ..max
                },
            ),
            (
                "litoshis_per_eth",
                FeeInputs {
                    litoshis_per_eth: 0,
                    ..max
                },
            ),
            ("proving", FeeInputs { proving: 0, ..max }),
        ];
        for (field, max) in cases {
            let bounds = FeeBounds { max, ..BOUNDS };
            assert_eq!(bounds.check(), Err(FeeError::InvertedBounds(field)));
            // Clamping inverted bounds still returns without a panic.
            clamp(&INPUTS, &bounds);
        }
    }

    #[test]
    fn rejects_zero_fee_rate_and_gas_minimums() {
        let min = BOUNDS.min;
        let inputs = [
            (
                "ltc_feerate_kvb",
                FeeInputs {
                    ltc_feerate_kvb: 0,
                    ..min
                },
            ),
            (
                "eth_max_fee_per_gas",
                FeeInputs {
                    eth_max_fee_per_gas: 0,
                    ..min
                },
            ),
            (
                "litoshis_per_eth",
                FeeInputs {
                    litoshis_per_eth: 0,
                    ..min
                },
            ),
        ];
        for (field, min) in inputs {
            let bounds = FeeBounds { min, ..BOUNDS };
            assert_eq!(bounds.check(), Err(FeeError::ZeroBound(field)));
        }
        let gas = [
            (
                "gas.placeholder",
                GasLimits {
                    placeholder: 0,
                    ..GAS
                },
            ),
            ("gas.claim", GasLimits { claim: 0, ..GAS }),
            (
                "gas.beam_out_base",
                GasLimits {
                    beam_out_base: 0,
                    ..GAS
                },
            ),
            (
                "gas.beam_out_per_input",
                GasLimits {
                    beam_out_per_input: 0,
                    ..GAS
                },
            ),
        ];
        for (field, gas) in gas {
            let bounds = FeeBounds { gas, ..BOUNDS };
            assert_eq!(bounds.check(), Err(FeeError::ZeroBound(field)));
        }
        let free = FeeInputs {
            eth_priority_fee_per_gas: 0,
            proving: 0,
            ..min
        };
        assert_eq!(
            FeeBounds {
                min: free,
                ..BOUNDS
            }
            .check(),
            Ok(())
        );
    }

    #[test]
    fn stale_inputs_block() {
        let posted = Posted {
            inputs: INPUTS,
            at: 1_000,
        };
        assert_eq!(current(Some(&posted), &BOUNDS, 1_600), Ok(INPUTS));
        assert_eq!(current(Some(&posted), &BOUNDS, 1_601), Err(FeeError::Stale));
        assert_eq!(current(None, &BOUNDS, 0), Err(FeeError::Stale));
    }

    #[test]
    fn current_inputs_are_clamped() {
        let posted = Posted {
            inputs: FeeInputs {
                proving: u64::MAX,
                ..INPUTS
            },
            at: 1_000,
        };
        assert_eq!(
            current(Some(&posted), &BOUNDS, 1_000).map(|i| i.proving),
            Ok(BOUNDS.max.proving)
        );
    }

    #[test]
    fn a_quote_prices_one_deposit_at_the_current_inputs() {
        let first = Posted {
            inputs: INPUTS,
            at: 1_000,
        };
        assert_eq!(
            quote(Direction::ToEth, Some(&first), &BOUNDS, 1_000),
            Ok(Quote {
                inputs: INPUTS,
                pricing: pricing(2_320 + 2_940 + 3_200_000 + 25_000),
                expires_at: 1_900,
            })
        );
    }

    #[test]
    fn quoting_needs_fresh_inputs() {
        assert_eq!(
            quote(Direction::ToLtc, None, &BOUNDS, 1_000),
            Err(FeeError::Stale)
        );
    }

    /// The longest low-S DER signature: `r` has its top bit set, so DER pads it to 33 bytes, and
    /// `s` is the largest low value, `(n - 1) / 2`, which needs no pad.
    fn longest_low_s_signature() -> Vec<u8> {
        let mut compact = [0; 64];
        compact[0] = 0x80;
        compact[32..].copy_from_slice(
            &hex::decode("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0")
                .unwrap(),
        );
        let sig = Signature::from_compact(&compact).unwrap();
        let mut normalized = sig;
        normalized.normalize_s();
        assert_eq!(normalized, sig, "s is already low");
        let mut der = sig.serialize_der().to_vec();
        assert_eq!(der.len(), 71);
        der.push(0x01);
        der
    }

    fn secret() -> SecretKey {
        SecretKey::from_slice(&[7; 32]).unwrap()
    }

    fn scroll_key() -> XOnlyPublicKey {
        Keypair::from_secret_key(&Secp256k1::new(), &secret())
            .x_only_public_key()
            .0
    }

    fn deposit_input() -> TxIn {
        let pubkey = PublicKey::from_secret_key(&Secp256k1::new(), &secret()).serialize();
        TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::from_slice(&[longest_low_s_signature(), pubkey.to_vec()]),
        }
    }

    fn scroll_input() -> TxIn {
        TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: scrolls_witness(&[0; 64], &scroll_key()),
        }
    }

    fn output(script_pubkey: ScriptBuf) -> TxOut {
        TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey,
        }
    }

    fn treasury() -> TxOut {
        output(ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros()))
    }

    fn scroll() -> TxOut {
        output(scrolls_p2tr_script_pubkey(&scroll_key()))
    }

    fn commitment() -> TxOut {
        TxOut {
            value: Amount::ZERO,
            script_pubkey: spell_commitment_op_return(b"spell"),
        }
    }

    fn vsize(input: Vec<TxIn>, output: Vec<TxOut>) -> u64 {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input,
            output,
        };
        tx.vsize() as u64
    }

    fn lock(n_inputs: usize) -> u64 {
        vsize(
            vec![deposit_input(); n_inputs],
            vec![treasury(), scroll(), treasury(), commitment()],
        )
    }

    fn unlock(n_scrolls: usize, payout: ScriptBuf, rest: bool) -> u64 {
        let mut input = vec![deposit_input()];
        input.extend(vec![scroll_input(); n_scrolls]);
        let mut outputs = vec![output(payout), treasury()];
        if rest {
            outputs.push(scroll());
        }
        outputs.push(commitment());
        vsize(input, outputs)
    }

    #[test]
    fn lock_vsize_is_the_largest_signed_lock() {
        for n in [1, 2, 32, 253] {
            assert_eq!(lock_vsize(n), lock(n), "{n} inputs");
        }
    }

    #[test]
    fn a_deposit_input_costs_its_vsize() {
        assert_eq!(P2WPKH_INPUT_VSIZE, 68);
        assert_eq!(lock(2) - lock(1), P2WPKH_INPUT_VSIZE);
    }

    #[test]
    fn unlock_vsize_is_the_largest_signed_unlock() {
        let p2wsh = ScriptBuf::new_p2wsh(&WScriptHash::all_zeros());
        for n in [0, 1, 2, 16] {
            assert_eq!(
                unlock_vsize(n),
                unlock(n, p2wsh.clone(), true),
                "{n} scrolls"
            );
        }
    }

    #[test]
    fn every_payout_script_fits_the_unlock_bound() {
        let payouts = [
            ScriptBuf::new_p2pkh(&PubkeyHash::all_zeros()),
            ScriptBuf::new_p2sh(&ScriptHash::all_zeros()),
            ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros()),
            ScriptBuf::new_p2wsh(&WScriptHash::all_zeros()),
            scrolls_p2tr_script_pubkey(&scroll_key()),
        ];
        for payout in payouts {
            for rest in [false, true] {
                assert!(
                    unlock(2, payout.clone(), rest) <= unlock_vsize(2),
                    "{payout}"
                );
            }
        }
    }

    fn eth_cost_exact(gas: u64, max_fee_per_gas: u128, litoshis_per_eth: u64) -> u64 {
        let wei = U256::from(gas) * U256::from(max_fee_per_gas) * U256::from(litoshis_per_eth);
        wei.div_ceil(U256::from(WEI_PER_ETH)).saturating_to()
    }

    fn small_or_any_u64() -> impl Strategy<Value = u64> {
        prop_oneof![0..=10_000_000_000u64, any::<u64>(), Just(u64::MAX)]
    }

    fn small_or_any_u128() -> impl Strategy<Value = u128> {
        prop_oneof![0..=1_000_000_000_000u128, any::<u128>(), Just(u128::MAX)]
    }

    fn fee_inputs() -> impl Strategy<Value = FeeInputs> {
        (
            small_or_any_u64(),
            small_or_any_u128(),
            small_or_any_u128(),
            small_or_any_u64(),
            small_or_any_u64(),
        )
            .prop_map(|(ltc, max_fee, priority, rate, proving)| FeeInputs {
                ltc_feerate_kvb: ltc,
                eth_max_fee_per_gas: max_fee,
                eth_priority_fee_per_gas: priority,
                litoshis_per_eth: rate,
                proving,
            })
    }

    fn gas_limits() -> impl Strategy<Value = GasLimits> {
        (
            small_or_any_u64(),
            small_or_any_u64(),
            small_or_any_u64(),
            small_or_any_u64(),
        )
            .prop_map(|(placeholder, claim, base, per_input)| GasLimits {
                placeholder,
                claim,
                beam_out_base: base,
                beam_out_per_input: per_input,
            })
    }

    fn direction() -> impl Strategy<Value = Direction> {
        prop_oneof![Just(Direction::ToEth), Just(Direction::ToLtc)]
    }

    fn plus(a: &FeeInputs, b: &FeeInputs) -> FeeInputs {
        FeeInputs {
            ltc_feerate_kvb: a.ltc_feerate_kvb.saturating_add(b.ltc_feerate_kvb),
            eth_max_fee_per_gas: a.eth_max_fee_per_gas.saturating_add(b.eth_max_fee_per_gas),
            eth_priority_fee_per_gas: a
                .eth_priority_fee_per_gas
                .saturating_add(b.eth_priority_fee_per_gas),
            litoshis_per_eth: a.litoshis_per_eth.saturating_add(b.litoshis_per_eth),
            proving: a.proving.saturating_add(b.proving),
        }
    }

    fn plus_gas(a: &GasLimits, b: &GasLimits) -> GasLimits {
        GasLimits {
            placeholder: a.placeholder.saturating_add(b.placeholder),
            claim: a.claim.saturating_add(b.claim),
            beam_out_base: a.beam_out_base.saturating_add(b.beam_out_base),
            beam_out_per_input: a.beam_out_per_input.saturating_add(b.beam_out_per_input),
        }
    }

    proptest! {
        #[test]
        fn fee_meets_the_floor_and_leaves_the_net(
            cost in small_or_any_u64(),
            extra in small_or_any_u64(),
        ) {
            let p = pricing(cost);
            let amount = p.fee_floor.saturating_add(extra);
            let Some(fee) = fee(amount, &p) else {
                prop_assert!(p.fee_floor > amount);
                return Ok(());
            };
            prop_assert!(fee >= p.fee_floor);
            prop_assert!(fee <= amount);
            let net = amount.checked_sub(fee).expect("the fee is within the amount");
            prop_assert_eq!(net + fee, amount);
        }

        #[test]
        fn accepted_fees_are_strictly_below_the_amount_when_net_is_positive(
            cost in 1..=u64::MAX / 10,
            extra in 1..=1_000_000_000u64,
        ) {
            let p = pricing(cost);
            let amount = p.fee_floor.saturating_add(extra);
            let fee = fee(amount, &p).expect("an amount above the floor pays a fee");
            prop_assert!(fee < amount);
        }

        #[test]
        fn amounts_below_the_floor_pay_nothing(
            cost in small_or_any_u64(),
            below in 1..=u64::MAX,
        ) {
            let p = pricing(cost);
            prop_assume!(p.fee_floor > 0);
            prop_assert_eq!(fee(p.fee_floor.saturating_sub(below), &p), None);
        }

        #[test]
        fn amounts_below_the_old_minimum_can_still_pay(
            cost in 1..=1_000_000u64,
        ) {
            let p = pricing(cost);
            prop_assume!(p.fee_floor < p.tier1_threshold);
            let amount = p.tier1_threshold - 1;
            prop_assert_eq!(fee(amount, &p), Some(p.fee_floor));
        }

        #[test]
        fn fee_is_continuous_at_the_breakpoints(
            cost in 1..=u64::MAX / 2_000,
        ) {
            let p = pricing(cost);
            prop_assert_eq!(fee(p.tier1_threshold - 1, &p), fee(p.tier1_threshold, &p));
            prop_assert_eq!(fee(p.tier1_threshold, &p), Some(p.fee_floor));
            prop_assert_eq!(
                fee(p.tier2_threshold, &p),
                Some(p.fee_floor.saturating_mul(2))
            );
            prop_assert_eq!(
                fee(p.tier2_threshold + 1, &p),
                Some(p.fee_floor.saturating_mul(2).saturating_add(1))
            );
        }

        #[test]
        fn fee_is_monotone_in_the_amount(
            cost in small_or_any_u64(),
            a in small_or_any_u64(),
            b in small_or_any_u64(),
        ) {
            let p = pricing(cost);
            let (low, high) = (a.min(b), a.max(b));
            match (fee(low, &p), fee(high, &p)) {
                (Some(low_fee), Some(high_fee)) => prop_assert!(low_fee <= high_fee),
                (Some(_), None) => prop_assert!(false, "a larger amount dropped a payable fee"),
                (None, _) => {}
            }
        }

        #[test]
        fn accepted_margin_is_at_least_eighty_percent(
            cost in small_or_any_u64(),
            amount in small_or_any_u64(),
        ) {
            let p = pricing(cost);
            if let Some(fee) = fee(amount, &p) {
                prop_assert!(fee >= p.fee_floor);
                prop_assert!(fee >= cost.saturating_mul(5) || p.fee_floor == u64::MAX);
            }
        }

        #[test]
        fn eth_cost_is_exact(
            gas in small_or_any_u64(),
            max_fee in small_or_any_u128(),
            rate in small_or_any_u64(),
        ) {
            prop_assert_eq!(eth_cost_litoshis(gas, max_fee, rate), eth_cost_exact(gas, max_fee, rate));
        }

        #[test]
        fn total_cost_never_falls_when_an_input_rises(
            direction in direction(),
            n in 0..=64usize,
            extra_n in 0..=64usize,
            inputs in fee_inputs(),
            extra in fee_inputs(),
            gas in gas_limits(),
            extra_gas in gas_limits(),
        ) {
            let base = total_cost(direction, n, &inputs, &gas);
            prop_assert!(base >= inputs.proving);
            prop_assert!(
                base <= total_cost(direction, n + extra_n, &plus(&inputs, &extra), &plus_gas(&gas, &extra_gas))
            );
        }

        #[test]
        fn clamped_inputs_stay_within_bounds(inputs in fee_inputs()) {
            let c = clamp(&inputs, &BOUNDS);
            prop_assert_eq!(c, clamp(&c, &BOUNDS));
            prop_assert!(c.eth_priority_fee_per_gas <= c.eth_max_fee_per_gas);
            prop_assert!((BOUNDS.min.ltc_feerate_kvb..=BOUNDS.max.ltc_feerate_kvb).contains(&c.ltc_feerate_kvb));
            prop_assert!((BOUNDS.min.eth_max_fee_per_gas..=BOUNDS.max.eth_max_fee_per_gas).contains(&c.eth_max_fee_per_gas));
            prop_assert!((BOUNDS.min.litoshis_per_eth..=BOUNDS.max.litoshis_per_eth).contains(&c.litoshis_per_eth));
            prop_assert!((BOUNDS.min.proving..=BOUNDS.max.proving).contains(&c.proving));
        }
    }
}
