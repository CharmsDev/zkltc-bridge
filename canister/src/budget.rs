//! The bound on how many variants one order step signs.
//!
//! Times are seconds.

use std::fmt;

use candid::{CandidType, Deserialize};

pub const MAX_VARIANTS: u8 = 8;
pub const MIN_INTERVAL_SECS: u64 = 600;

/// A step starts with the default budget, and a controller reset restores it.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignBudget {
    pub variants: u8,
    pub last_signed_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetError {
    Exhausted,
    TooSoon { at: u64 },
}

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted => write!(
                f,
                "the step signed {MAX_VARIANTS} variants and waits for a controller reset"
            ),
            Self::TooSoon { at } => write!(f, "the next variant can be signed from {at}"),
        }
    }
}

impl SignBudget {
    pub fn admit(&self, now: u64) -> Result<(), BudgetError> {
        if self.variants >= MAX_VARIANTS {
            return Err(BudgetError::Exhausted);
        }
        let at = self.last_signed_at.saturating_add(MIN_INTERVAL_SECS);
        if self.variants > 0 && now < at {
            return Err(BudgetError::TooSoon { at });
        }
        Ok(())
    }

    pub fn record(&mut self, now: u64) {
        self.variants = self.variants.saturating_add(1);
        self.last_signed_at = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_variant_signs_at_once() {
        assert_eq!(SignBudget::default().admit(0), Ok(()));
    }

    #[test]
    fn variants_are_10_minutes_apart() {
        let mut budget = SignBudget::default();
        budget.record(1_000);
        assert_eq!(budget.admit(1_599), Err(BudgetError::TooSoon { at: 1_600 }));
        assert_eq!(budget.admit(1_600), Ok(()));
    }

    #[test]
    fn a_step_signs_at_most_8_variants() {
        let mut budget = SignBudget::default();
        let mut now = 0;
        for _ in 0..MAX_VARIANTS {
            assert_eq!(budget.admit(now), Ok(()));
            budget.record(now);
            now += MIN_INTERVAL_SECS;
        }
        assert_eq!(budget.admit(u64::MAX), Err(BudgetError::Exhausted));
    }

    #[test]
    fn recording_saturates() {
        let mut budget = SignBudget {
            variants: u8::MAX,
            last_signed_at: u64::MAX,
        };
        budget.record(7);
        assert_eq!(
            budget,
            SignBudget {
                variants: u8::MAX,
                last_signed_at: 7,
            }
        );
        assert_eq!(budget.admit(u64::MAX), Err(BudgetError::Exhausted));
    }

    #[test]
    fn the_interval_saturates() {
        let budget = SignBudget {
            variants: 1,
            last_signed_at: u64::MAX - 1,
        };
        assert_eq!(
            budget.admit(u64::MAX - 1),
            Err(BudgetError::TooSoon { at: u64::MAX })
        );
    }
}
