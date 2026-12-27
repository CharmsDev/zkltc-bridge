//! The scrolls an unlock spends: P2TR outputs of earlier locks and unlocks that hold LTC behind
//! a scroll charm.

use std::collections::BTreeSet;

use crate::{
    bridge::types::{LtcOutPoint, OrderId, OrderView, Step, ToEthStep, ToLtcStep, TreasuryEntry},
    prover::build::{LOCK_SCROLL, UNLOCK_REST},
};

use super::rules::{MAX_SCROLL_INPUTS, SCROLL_DUST};

/// The lock's treasury rest, after its `net` scroll.
const LOCK_TREASURY_VOUT: u32 = 2;

/// Outpoints that may hold a scroll, newest order first, without `excluded`. A final lock's
/// scroll comes from its `Claim` step, or from its treasury output once the step forgets the lock;
/// a delivered unlock may leave a rest scroll. Each still needs a check that it is unspent and
/// pays P2TR.
pub fn candidates(
    orders: &[(OrderId, &OrderView)],
    treasury: &[TreasuryEntry],
    excluded: &BTreeSet<LtcOutPoint>,
) -> Vec<LtcOutPoint> {
    let mut by_order: Vec<(OrderId, LtcOutPoint)> = orders
        .iter()
        .filter_map(|(id, view)| {
            let outpoint = match &view.order.step {
                Step::ToEth(ToEthStep::Claim { lock, .. }) => LtcOutPoint {
                    txid: lock.txid,
                    vout: LOCK_SCROLL,
                },
                Step::ToLtc(ToLtcStep::Delivered { unlock }) => LtcOutPoint {
                    txid: unlock.txid,
                    vout: UNLOCK_REST,
                },
                Step::ToEth(
                    ToEthStep::Placeholder { .. }
                    | ToEthStep::Lock { .. }
                    | ToEthStep::Delivered { .. },
                )
                | Step::ToLtc(ToLtcStep::BeamOut { .. } | ToLtcStep::Unlock { .. }) => {
                    return None;
                }
            };
            Some((*id, outpoint))
        })
        .collect();
    by_order.sort_by_key(|(id, _)| std::cmp::Reverse(*id));
    let from_treasury = treasury
        .iter()
        .rev()
        .filter(|entry| entry.outpoint.vout == LOCK_TREASURY_VOUT)
        .map(|entry| LtcOutPoint {
            txid: entry.outpoint.txid,
            vout: LOCK_SCROLL,
        });
    let mut seen = excluded.clone();
    by_order
        .into_iter()
        .map(|(_, outpoint)| outpoint)
        .chain(from_treasury)
        .filter(|outpoint| seen.insert(*outpoint))
        .collect()
}

/// The `turn`th window of `size` items, wrapping around, so `ceil(len / size)` turns visit
/// every item.
pub fn window<T>(items: &[T], size: usize, turn: u64) -> impl Iterator<Item = &T> {
    let size = size.min(items.len());
    let start = match items.len() {
        0 => 0,
        len => (turn % len as u64) as usize * size % len,
    };
    items.iter().cycle().skip(start).take(size)
}

/// The scrolls an unlock spends to release `gross`, by index into `available`, in input order.
///
/// The smallest single scroll that holds exactly `gross` or leaves a rest of at least scroll dust
/// wins, which keeps larger scrolls whole. Otherwise scrolls join largest first until they cover
/// `gross` with a rest of zero or at least scroll dust. `None` when no such set of at most
/// `MAX_SCROLL_INPUTS` exists.
pub fn select(available: &[u64], gross: u64) -> Option<Vec<usize>> {
    let fits = |total: u64| {
        total
            .checked_sub(gross)
            .is_some_and(|rest| rest == 0 || rest >= SCROLL_DUST)
    };
    let single = (0..available.len())
        .filter(|&i| fits(available[i]))
        .min_by_key(|&i| (available[i], i));
    if let Some(i) = single {
        return Some(vec![i]);
    }
    let mut by_value: Vec<usize> = (0..available.len()).collect();
    by_value.sort_by_key(|&i| (std::cmp::Reverse(available[i]), i));
    let mut picked = Vec::new();
    let mut total = 0u64;
    for i in by_value {
        if fits(total) {
            break;
        }
        if picked.len() == MAX_SCROLL_INPUTS {
            return None;
        }
        picked.push(i);
        total = total.saturating_add(available[i]);
    }
    fits(total).then_some(picked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::types::{
        Authorized, EthFinal, EthUtxoRef, FeeInputs, LtcFinal, LtcUtxo, Order, RouteId, SignBudget,
        UtxoState,
    };

    fn view(step: Step) -> OrderView {
        OrderView {
            id: 0,
            order: Order {
                route: RouteId([1; 32]),
                deposits: vec![],
                gross: 0,
                fee: 0,
                net: 0,
                step,
                signs: SignBudget::default(),
                authorized: Authorized::default(),
                inputs: FeeInputs {
                    ltc_feerate_kvb: 1,
                    eth_max_fee_per_gas: 1,
                    eth_priority_fee_per_gas: 1,
                    litoshis_per_eth: 1,
                    proving: 0,
                },
                opened_at: 0,
            },
            deposits: vec![],
        }
    }

    fn done(n: u8) -> LtcFinal {
        LtcFinal {
            txid: [n; 32],
            block_height: 1,
            signature: vec![],
        }
    }

    fn outpoint(n: u8, vout: u32) -> LtcOutPoint {
        LtcOutPoint {
            txid: [n; 32],
            vout,
        }
    }

    #[test]
    fn gathers_lock_and_rest_scrolls_newest_first() {
        let placeholder = EthUtxoRef {
            tx_id: [0; 32],
            index: 0,
        };
        let claim = view(Step::ToEth(ToEthStep::Claim {
            placeholder,
            proven_at: 0,
            lock: done(1),
            proof: None,
            nonce: None,
        }));
        let unlocked = view(Step::ToLtc(ToLtcStep::Delivered { unlock: done(2) }));
        let delivered = view(Step::ToEth(ToEthStep::Delivered {
            claim: placeholder,
            spent_at: 0,
        }));
        let unlocking = view(Step::ToLtc(ToLtcStep::Unlock {
            anchor: outpoint(9, 2),
            beam: EthFinal { signature: vec![] },
            variants: vec![],
        }));
        let orders = [
            (1, &claim),
            (2, &unlocked),
            (3, &delivered),
            (4, &unlocking),
        ];
        let entry = |n: u8, vout| TreasuryEntry {
            outpoint: outpoint(n, vout),
            utxo: LtcUtxo {
                value: 1,
                state: UtxoState::Available,
            },
        };
        // Lock 1 is in Claim and in the treasury; lock 3's order forgot it; unlock 2's treasury
        // output is vout 1.
        let treasury = [entry(1, 2), entry(2, 1), entry(3, 2), entry(5, 2)];
        assert_eq!(
            candidates(&orders, &treasury, &BTreeSet::new()),
            vec![
                outpoint(2, 2),
                outpoint(1, 1),
                outpoint(5, 1),
                outpoint(3, 1)
            ]
        );
        assert_eq!(
            candidates(
                &orders,
                &treasury,
                &BTreeSet::from([outpoint(1, 1), outpoint(5, 1)])
            ),
            vec![outpoint(2, 2), outpoint(3, 1)]
        );
    }

    #[test]
    fn windows_visit_every_item_within_len_over_size_turns() {
        let items: Vec<u32> = (0..10).collect();
        for size in 1..=12 {
            let turns = items.len().div_ceil(size) as u64;
            for first in [0, 7, u64::MAX - 20] {
                let seen: BTreeSet<u32> = (first..first + turns)
                    .flat_map(|turn| window(&items, size, turn).copied())
                    .collect();
                assert_eq!(seen.len(), items.len(), "size {size} from turn {first}");
            }
            assert_eq!(window(&items, size, 3).count(), size.min(items.len()));
        }
        assert_eq!(window(&[] as &[u32], 5, 9).count(), 0);
    }

    #[test]
    fn selects_by_best_single_fit_then_largest_first() {
        type Case = (&'static str, Vec<u64>, Option<Vec<usize>>);
        let gross = 100_000;
        let cases: [Case; 9] = [
            ("nothing available", vec![], None),
            ("exact single", vec![200_000, 100_000], Some(vec![1])),
            (
                "smallest single with a rest of scroll dust",
                vec![500_000, 103_300, 200_000],
                Some(vec![1]),
            ),
            (
                "a single with a dust rest does not fit alone",
                vec![103_299, 50_000],
                Some(vec![0, 1]),
            ),
            (
                "largest first",
                vec![30_000, 60_000, 50_000],
                Some(vec![1, 2]),
            ),
            (
                "one more scroll lifts a dust rest",
                vec![60_000, 41_000, 3_300],
                Some(vec![0, 1, 2]),
            ),
            ("not enough", vec![60_000, 39_999], None),
            (
                "sixteen scrolls at most",
                vec![6_250; 16],
                Some((0..16).collect()),
            ),
            ("seventeen would be needed", vec![6_000; 17], None),
        ];
        for (name, available, picked) in cases {
            assert_eq!(select(&available, gross), picked, "{name}");
        }
    }
}
