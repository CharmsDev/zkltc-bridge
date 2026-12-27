//! How work that cannot all fit in one tick moves on from tick to tick. A tick's turn is its
//! minute, `now / 60`.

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

/// Every item once, from a start that `turn` picks through a mixing hash. A pass that stops early
/// leaves out a different part of the items from turn to turn, however many turns lie between
/// two passes over the same items.
pub fn rotated<T>(items: &[T], turn: u64) -> impl Iterator<Item = &T> {
    let start = match items.len() {
        0 => 0,
        len => (mix(turn) % len as u64) as usize,
    };
    items.iter().cycle().skip(start).take(items.len())
}

/// SplitMix64's output function.
fn mix(turn: u64) -> u64 {
    let mut z = turn.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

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
    fn rotations_visit_each_item_once() {
        let items: Vec<u32> = (0..10).collect();
        for turn in [0, 1, 7, u64::MAX] {
            let mut seen: Vec<u32> = rotated(&items, turn).copied().collect();
            seen.sort();
            assert_eq!(seen, items, "turn {turn}");
        }
        assert_eq!(rotated(&[] as &[u32], 9).count(), 0);
    }

    /// A batch of 1,000 that each pass gets only 600 of the way through, coming round every
    /// `period` turns: within 20 passes every item is reached, even for periods that are
    /// multiples of the batch, and for Fibonacci periods, which a golden-ratio stride would
    /// barely move.
    #[test]
    fn early_stops_reach_every_item_whatever_the_period() {
        let items: Vec<u32> = (0..1_000).collect();
        for period in [1, 2, 3, 89, 144, 500, 1_000, 2_000, 4_181] {
            let seen: BTreeSet<u32> = (0..20)
                .flat_map(|pass| rotated(&items, 1_234 + pass * period).take(600).copied())
                .collect();
            assert_eq!(seen.len(), items.len(), "period {period}");
        }
    }
}
