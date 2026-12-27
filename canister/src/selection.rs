//! Largest-first selection of the deposits an order spends.

use crate::fees::{self, Direction, FeeInputs, GasLimits, Pricing};

/// Keeps a beam-out under the 64-input limit of `CharmsApply._checkShape` with room for gas, and
/// a lock far below Litecoin's 100 kvB standard size.
pub const MAX_ORDER_DEPOSITS: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate<K> {
    pub id: K,
    pub amount: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection<K> {
    pub ids: Vec<K>,
    pub gross: u64,
    pub fee: u64,
    pub net: u64,
    pub pricing: Pricing,
}

/// The longest largest-first prefix of `held`, up to `MAX_ORDER_DEPOSITS`, whose sum pays the
/// tiered fee for its own input count and leaves at least `min_net`. Ties go to the smaller `id`.
/// A Litecoin output worth no more than the fee to spend it stays out.
pub fn select<K: Ord + Clone>(
    held: &[Candidate<K>],
    direction: Direction,
    inputs: &FeeInputs,
    gas: &GasLimits,
    min_net: u64,
) -> Option<Selection<K>> {
    let spend_fee = fees::ltc_fee(fees::P2WPKH_INPUT_VSIZE, inputs.ltc_feerate_kvb);
    let mut candidates: Vec<&Candidate<K>> = held
        .iter()
        .filter(|c| match direction {
            Direction::ToEth => c.amount > spend_fee,
            Direction::ToLtc => true,
        })
        .collect();
    candidates.sort_by(|a, b| b.amount.cmp(&a.amount).then_with(|| a.id.cmp(&b.id)));
    candidates.truncate(MAX_ORDER_DEPOSITS);
    let sums: Vec<u64> = candidates
        .iter()
        .scan(0u64, |sum, c| {
            *sum = sum.checked_add(c.amount)?;
            Some(*sum)
        })
        .collect();
    sums.iter().enumerate().rev().find_map(|(last, &gross)| {
        let n = last + 1;
        let pricing = fees::pricing(fees::total_cost(direction, n, inputs, gas));
        let fee = fees::fee(gross, &pricing)?;
        let net = gross - fee;
        (net >= min_net).then_some(Selection {
            ids: candidates[..n].iter().map(|c| c.id.clone()).collect(),
            gross,
            fee,
            net,
            pricing,
        })
    })
}

#[cfg(test)]
mod tests {
    use proptest::{collection::vec, prelude::*};

    use super::*;

    /// A spend fee of 680 litoshis per Litecoin input and 1 litoshi per gas. A lock prices
    /// `4,580 + 680 n` and an unlock `4,930 + 100 n`.
    const INPUTS: FeeInputs = FeeInputs {
        ltc_feerate_kvb: 10_000,
        eth_max_fee_per_gas: 1_000_000_000,
        eth_priority_fee_per_gas: 0,
        litoshis_per_eth: 1_000_000_000,
        proving: 0,
    };

    const GAS: GasLimits = GasLimits {
        placeholder: 0,
        claim: 0,
        beam_out_base: 1_000,
        beam_out_per_input: 100,
    };

    fn held(amounts: &[u64]) -> Vec<Candidate<u32>> {
        (0..)
            .zip(amounts)
            .map(|(id, &amount)| Candidate { id, amount })
            .collect()
    }

    fn ids(amounts: &[u64], direction: Direction) -> Option<Vec<u32>> {
        select(&held(amounts), direction, &INPUTS, &GAS, 0).map(|s| s.ids)
    }

    #[test]
    fn reproduces_the_design_example() {
        let inputs = FeeInputs {
            ltc_feerate_kvb: 0,
            eth_max_fee_per_gas: 0,
            proving: 20_000,
            ..INPUTS
        };
        assert_eq!(
            select(&held(&[100_000_000]), Direction::ToLtc, &inputs, &GAS, 0),
            Some(Selection {
                ids: vec![0],
                gross: 100_000_000,
                fee: 350_000,
                net: 99_650_000,
                pricing: Pricing {
                    total_cost: 20_000,
                    fee_floor: 100_000,
                    tier1_threshold: 20_000_000,
                    tier2_threshold: 40_000_000,
                },
            })
        );
    }

    #[test]
    fn takes_the_longest_prefix_that_still_pays_its_own_fee() {
        assert_eq!(
            select(
                &held(&[5_100_000, 40_000, 10_000]),
                Direction::ToLtc,
                &INPUTS,
                &GAS,
                0
            ),
            Some(Selection {
                ids: vec![0, 1, 2],
                gross: 5_150_000,
                fee: 26_150,
                net: 5_123_850,
                pricing: fees::pricing(5_230),
            })
        );
    }

    #[test]
    fn opens_nothing_that_cannot_pay_the_fee() {
        assert_eq!(ids(&[], Direction::ToLtc), None);
        assert_eq!(ids(&[25_149], Direction::ToLtc), None);
        assert_eq!(ids(&[25_150], Direction::ToLtc), Some(vec![0]));
    }

    #[test]
    fn small_deposits_cannot_raise_the_fee_past_the_gross() {
        let mut amounts = vec![25_150];
        amounts.extend([1; 31]);
        assert_eq!(ids(&amounts, Direction::ToLtc), Some(vec![0]));
        let mut amounts = vec![26_300];
        amounts.extend([681; 31]);
        assert_eq!(ids(&amounts, Direction::ToEth), Some(vec![0]));
    }

    #[test]
    fn spends_the_largest_first() {
        assert_eq!(ids(&[1, 25_150], Direction::ToLtc), Some(vec![1]));
    }

    #[test]
    fn skips_a_prefix_whose_net_falls_below_dust() {
        let held = held(&[30_000, 100]);
        let both = select(&held, Direction::ToLtc, &INPUTS, &GAS, 0).unwrap();
        assert_eq!(both.ids, vec![0, 1]);
        let shorter = select(&held, Direction::ToLtc, &INPUTS, &GAS, both.net + 1).unwrap();
        assert_eq!(shorter.ids, vec![0]);
        assert!(shorter.net > both.net);
    }

    #[test]
    fn never_spends_more_than_32_deposits() {
        for direction in [Direction::ToEth, Direction::ToLtc] {
            let held: Vec<_> = (0..40)
                .rev()
                .map(|id| Candidate {
                    id,
                    amount: 1_000_000,
                })
                .collect();
            let selection = select(&held, direction, &INPUTS, &GAS, 0).unwrap();
            assert_eq!(
                selection.ids,
                (0..32).collect::<Vec<u32>>(),
                "{direction:?}"
            );
        }
    }

    #[test]
    fn skips_litecoin_outputs_not_worth_spending() {
        assert_eq!(
            ids(&[10_000_000, 681, 680], Direction::ToEth),
            Some(vec![0, 1])
        );
    }

    #[test]
    fn spends_small_ethereum_deposits() {
        assert_eq!(ids(&[10_000_000, 680], Direction::ToLtc), Some(vec![0, 1]));
    }

    fn direction() -> impl Strategy<Value = Direction> {
        prop_oneof![Just(Direction::ToEth), Just(Direction::ToLtc)]
    }

    fn held_and_shuffled() -> impl Strategy<Value = (Vec<Candidate<u32>>, Vec<Candidate<u32>>)> {
        vec(0..=3_000_000u64, 0..60).prop_flat_map(|amounts| {
            let held = held(&amounts);
            (Just(held.clone()), Just(held).prop_shuffle())
        })
    }

    proptest! {
        #[test]
        fn selection_is_deterministic_and_bounded(
            (held, shuffled) in held_and_shuffled(),
            direction in direction(),
        ) {
            let selection = select(&held, direction, &INPUTS, &GAS, 0);
            prop_assert_eq!(&selection, &select(&shuffled, direction, &INPUTS, &GAS, 0));
            let Some(s) = selection else { return Ok(()) };
            prop_assert!(s.ids.len() <= MAX_ORDER_DEPOSITS);
            let amount = |id: &u32| held[*id as usize].amount;
            prop_assert_eq!(s.gross, s.ids.iter().map(amount).sum::<u64>());
            prop_assert_eq!(s.net, s.gross - s.fee);
            prop_assert!(s.fee >= s.pricing.fee_floor);
            prop_assert!(s.fee <= s.gross);
            prop_assert_eq!(
                s.pricing,
                fees::pricing(fees::total_cost(direction, s.ids.len(), &INPUTS, &GAS))
            );
            let smallest = s.ids.iter().map(amount).min().unwrap();
            let spend_fee = fees::ltc_fee(fees::P2WPKH_INPUT_VSIZE, INPUTS.ltc_feerate_kvb);
            for c in held.iter().filter(|c| !s.ids.contains(&c.id)) {
                prop_assert!(c.amount <= smallest);
            }
            if direction == Direction::ToEth {
                prop_assert!(s.ids.iter().all(|id| amount(id) > spend_fee));
            }
        }
    }
}
