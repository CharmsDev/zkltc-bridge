//! Gas wallet nonce rules: the in-flight cap, replacements, and cancels.
//!
//! Times are seconds.

use std::fmt;

use candid::{CandidType, Deserialize};

use crate::fees::{FeeInputs, eth_cost_litoshis};

pub const MAX_IN_FLIGHT: u64 = 4;
pub const CANCEL_AFTER_SECS: u64 = 1_800;
pub const MAX_CANCELS: usize = 3;
pub const CANCEL_GAS: u64 = 21_000;

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthFees {
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
}

impl From<&FeeInputs> for EthFees {
    fn from(inputs: &FeeInputs) -> Self {
        Self {
            max_fee_per_gas: inputs.eth_max_fee_per_gas,
            max_priority_fee_per_gas: inputs.eth_priority_fee_per_gas,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GasError {
    InFlight,
    NonceExhausted,
    Underpriced,
    CancelTooEarly { at: u64 },
    CancelsExhausted,
}

impl fmt::Display for GasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InFlight => write!(
                f,
                "{MAX_IN_FLIGHT} gas wallet nonces are already unconfirmed"
            ),
            Self::NonceExhausted => f.write_str("the gas wallet nonce is exhausted"),
            Self::Underpriced => {
                f.write_str("each fee must rise 10% above the stuck transaction's")
            }
            Self::CancelTooEarly { at } => write!(f, "a cancel is allowed from {at}"),
            Self::CancelsExhausted => write!(f, "the nonce already has {MAX_CANCELS} cancels"),
        }
    }
}

/// The nonce of the next gas wallet transaction. `confirmed` is the account nonce at a finalized
/// block, so every nonce below it is confirmed.
pub fn next_nonce(confirmed: u64, highest_assigned: Option<u64>) -> Result<u64, GasError> {
    let next = match highest_assigned {
        Some(highest) => highest
            .checked_add(1)
            .ok_or(GasError::NonceExhausted)?
            .max(confirmed),
        None => confirmed,
    };
    if next - confirmed < MAX_IN_FLIGHT {
        Ok(next)
    } else {
        Err(GasError::InFlight)
    }
}

/// Geth's replacement rule: both fees rise by at least 10% and by at least 1 wei.
pub fn replacement_ok(prev: &EthFees, new: &EthFees) -> bool {
    let bumped = |prev: u128, new: u128| {
        prev.checked_mul(110)
            .is_some_and(|scaled| new >= scaled.div_ceil(100).max(prev + 1))
    };
    bumped(prev.max_fee_per_gas, new.max_fee_per_gas)
        && bumped(prev.max_priority_fee_per_gas, new.max_priority_fee_per_gas)
}

/// Each fee's maximum over `fees`. Any transaction signed at a nonce can be the one a mempool
/// holds, so a new one there must outbid this.
pub fn highest(fees: impl IntoIterator<Item = EthFees>) -> Option<EthFees> {
    fees.into_iter().reduce(|a, b| EthFees {
        max_fee_per_gas: a.max_fee_per_gas.max(b.max_fee_per_gas),
        max_priority_fee_per_gas: a.max_priority_fee_per_gas.max(b.max_priority_fee_per_gas),
    })
}

/// The current fees, if they replace `stuck`, the highest fees at the nonce.
pub fn cancel_fees(stuck: &EthFees, current: &EthFees) -> Result<EthFees, GasError> {
    if replacement_ok(stuck, current) {
        Ok(*current)
    } else {
        Err(GasError::Underpriced)
    }
}

/// A nonce first signed at `first_signed_at` takes a cancel once it is unconfirmed for
/// `CANCEL_AFTER_SECS`, then more, each `CANCEL_AFTER_SECS` after the last. A relayer gets at
/// most `MAX_CANCELS`. A controller has no cap, so a long fee spike cannot block the gas wallet's
/// nonces for good.
pub fn cancel_allowed(
    first_signed_at: u64,
    cancels_at: &[u64],
    now: u64,
    controller: bool,
) -> Result<(), GasError> {
    if !controller && cancels_at.len() >= MAX_CANCELS {
        return Err(GasError::CancelsExhausted);
    }
    let at = cancels_at
        .iter()
        .copied()
        .fold(first_signed_at, u64::max)
        .saturating_add(CANCEL_AFTER_SECS);
    if now < at {
        Err(GasError::CancelTooEarly { at })
    } else {
        Ok(())
    }
}

/// Litoshis a nonce authorizes. Only one variant at a nonce confirms, so it counts the highest
/// once.
pub fn authorized(gas_limit: u64, variants: &[EthFees], litoshis_per_eth: u64) -> u64 {
    variants
        .iter()
        .map(|fees| fees.max_fee_per_gas)
        .max()
        .map_or(0, |fee| eth_cost_litoshis(gas_limit, fee, litoshis_per_eth))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fees(max_fee_per_gas: u128, max_priority_fee_per_gas: u128) -> EthFees {
        EthFees {
            max_fee_per_gas,
            max_priority_fee_per_gas,
        }
    }

    #[test]
    fn assigns_the_next_nonce() {
        assert_eq!(next_nonce(5, None), Ok(5));
        assert_eq!(next_nonce(5, Some(4)), Ok(5));
        assert_eq!(next_nonce(5, Some(5)), Ok(6));
        assert_eq!(next_nonce(9, Some(5)), Ok(9));
    }

    #[test]
    fn caps_unconfirmed_nonces_at_four() {
        assert_eq!(next_nonce(5, Some(7)), Ok(8));
        assert_eq!(next_nonce(5, Some(8)), Err(GasError::InFlight));
        assert_eq!(next_nonce(5, Some(100)), Err(GasError::InFlight));
    }

    #[test]
    fn the_last_nonce_does_not_wrap() {
        assert_eq!(next_nonce(0, Some(u64::MAX)), Err(GasError::NonceExhausted));
        assert_eq!(next_nonce(u64::MAX, Some(u64::MAX - 1)), Ok(u64::MAX));
    }

    #[test]
    fn a_replacement_raises_both_fees_by_10_percent() {
        let prev = fees(100, 10);
        assert!(replacement_ok(&prev, &fees(110, 11)));
        assert!(!replacement_ok(&prev, &fees(109, 11)));
        assert!(!replacement_ok(&prev, &fees(110, 10)));
        assert!(!replacement_ok(&prev, &prev));
    }

    #[test]
    fn the_replacement_threshold_rounds_up() {
        let prev = fees(101, 21);
        assert!(!replacement_ok(&prev, &fees(111, 24)));
        assert!(!replacement_ok(&prev, &fees(112, 23)));
        assert!(replacement_ok(&prev, &fees(112, 24)));
    }

    #[test]
    fn a_zero_fee_replacement_still_rises() {
        assert!(!replacement_ok(&fees(0, 0), &fees(0, 0)));
        assert!(!replacement_ok(&fees(1, 0), &fees(2, 0)));
        assert!(replacement_ok(&fees(1, 0), &fees(2, 1)));
    }

    #[test]
    fn huge_fees_have_no_replacement() {
        let prev = fees(u128::MAX, 1);
        assert!(!replacement_ok(&prev, &fees(u128::MAX, u128::MAX)));
    }

    #[test]
    fn the_highest_fees_take_each_component_from_any_transaction() {
        assert_eq!(highest([]), None);
        assert_eq!(
            highest([fees(1_000, 300), fees(2_000, 100), fees(1_500, 200)]),
            Some(fees(2_000, 300))
        );
    }

    #[test]
    fn a_cancel_uses_current_fees_that_replace_the_stuck_variant() {
        let stuck = fees(1_000, 100);
        assert_eq!(cancel_fees(&stuck, &fees(1_100, 110)), Ok(fees(1_100, 110)));
        assert_eq!(
            cancel_fees(&stuck, &fees(1_099, 110)),
            Err(GasError::Underpriced)
        );
    }

    #[test]
    fn the_first_cancel_waits_30_minutes() {
        assert_eq!(
            cancel_allowed(1_000, &[], 2_799, false),
            Err(GasError::CancelTooEarly { at: 2_800 })
        );
        assert_eq!(cancel_allowed(1_000, &[], 2_800, false), Ok(()));
    }

    #[test]
    fn cancels_are_30_minutes_apart() {
        assert_eq!(
            cancel_allowed(1_000, &[4_000, 2_800], 5_799, false),
            Err(GasError::CancelTooEarly { at: 5_800 })
        );
        assert_eq!(cancel_allowed(1_000, &[2_800, 4_000], 5_800, false), Ok(()));
    }

    #[test]
    fn a_relayer_cancels_a_nonce_at_most_three_times() {
        assert_eq!(
            cancel_allowed(0, &[1_800, 3_600, 5_400], u64::MAX, false),
            Err(GasError::CancelsExhausted)
        );
    }

    #[test]
    fn a_controller_cancels_past_three_still_30_minutes_apart() {
        assert_eq!(
            cancel_allowed(0, &[1_800, 3_600, 5_400], 7_200, true),
            Ok(())
        );
        assert_eq!(
            cancel_allowed(0, &[1_800, 3_600, 5_400], 7_199, true),
            Err(GasError::CancelTooEarly { at: 7_200 })
        );
    }

    #[test]
    fn cancel_timing_saturates() {
        assert_eq!(
            cancel_allowed(u64::MAX - 1, &[], u64::MAX - 1, false),
            Err(GasError::CancelTooEarly { at: u64::MAX })
        );
        assert_eq!(cancel_allowed(u64::MAX - 1, &[], u64::MAX, false), Ok(()));
    }

    #[test]
    fn a_nonce_authorizes_its_highest_variant_once() {
        // At 1e9 litoshis per ETH, a litoshi buys one gas at 1 gwei.
        let rate = 1_000_000_000;
        let variants = [
            fees(100_000_000_000, 1),
            fees(300_000_000_000, 3),
            fees(200_000_000_000, 2),
        ];
        assert_eq!(authorized(21_000, &variants, rate), 21_000 * 300);
        assert_eq!(authorized(21_000, &[], rate), 0);
        assert_eq!(
            authorized(u64::MAX, &[fees(u128::MAX, 0)], u64::MAX),
            u64::MAX
        );
    }

    #[test]
    fn eth_fees_come_from_fee_inputs() {
        let inputs = FeeInputs {
            ltc_feerate_kvb: 1,
            eth_max_fee_per_gas: 2,
            eth_priority_fee_per_gas: 3,
            litoshis_per_eth: 4,
            proving: 5,
        };
        assert_eq!(EthFees::from(&inputs), fees(2, 3));
    }
}
