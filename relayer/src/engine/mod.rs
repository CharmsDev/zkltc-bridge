//! One relayer tick. Every tick rebuilds its view of each order from the canister and the chains,
//! so only destination hints and unsigned variants outlive a tick, and every canister method it
//! calls is idempotent, so two relayers can run at once.

mod beam;
mod credits;
mod decide;
mod report;
mod rules;
mod run;
mod scrolls;

#[cfg(test)]
pub(crate) mod fakes;
#[cfg(test)]
mod tests;

use crate::{
    beacon::Beacon,
    blobs::SpellStore,
    bridge::BridgeClient,
    ethereum::{Ethereum, slots},
    fees::Prices,
    hints::Hints,
    ic::Canister,
    litecoin::Litecoin,
    prover::Prover,
    unsigned::Unsigned,
};

pub use decide::{GasPlan, Plan, Wait};
pub use report::{Action, Entry, Outcome, Report};
pub use rules::BudgetWait;

/// Everything a tick talks to.
pub trait Ports {
    type Ic: Canister;
    type Litecoin: Litecoin;
    type Ethereum: Ethereum;
    type Beacon: Beacon;
    type Prices: Prices;
    type Prover: Prover;
    type Spells: SpellStore;
    type Hints: Hints;
    type Unsigned: Unsigned;

    fn bridge(&self) -> &BridgeClient<Self::Ic>;
    fn litecoin(&self) -> &Self::Litecoin;
    fn ethereum(&self) -> &Self::Ethereum;
    fn beacon(&self) -> &Self::Beacon;
    fn prices(&self) -> &Self::Prices;
    fn prover(&self) -> &Self::Prover;
    fn spells(&self) -> &Self::Spells;
    fn hints(&self) -> &Self::Hints;
    fn unsigned(&self) -> &Self::Unsigned;
}

/// The relayer's own settings for a tick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TickConfig {
    /// The confirmation target, in blocks, of the Litecoin fee rate the relayer posts.
    pub ltc_confirm_blocks: u32,
    /// The `proving` fee input, in litoshis per order.
    pub proving: u64,
    /// Calls of `sign_lock` or `sign_unlock` per variant while it fails with `Busy`, a failed
    /// signer call, or a timeout.
    pub sign_attempts: u32,
    /// Scroll candidates one unlock looks up on Litecoin at most. Each minute takes the next
    /// window of the candidates, so every candidate is looked up within
    /// `ceil(candidates / scroll_lookups)` minutes.
    pub scroll_lookups: usize,
    /// Confirmed gas wallet nonces, below the confirmed nonce, searched for a mined claim that
    /// failed.
    pub claim_history: u64,
    /// Destination hints one tick lists at most, 1,000 per Workers KV list call. Workers KV
    /// allows 1,000 operations per invocation.
    pub hints_listed: usize,
    /// Pending hints one tick watches at most. Each tick takes the next window of the listed
    /// hints, so every hint is watched within `ceil(pending / hints_watched)` ticks.
    pub hints_watched: usize,
    /// Hints of stored routes one tick removes at most.
    pub hint_removals: usize,
}

impl Default for TickConfig {
    fn default() -> Self {
        Self {
            ltc_confirm_blocks: 3,
            proving: 0,
            sign_attempts: 3,
            scroll_lookups: 32,
            claim_history: 32,
            hints_listed: 100_000,
            hints_watched: 1_000,
            hint_removals: 100,
        }
    }
}

/// Runs one tick at `now_ns`, Unix nanoseconds. A failed action is recorded and the tick goes
/// on; a spent subrequest budget ends it.
pub async fn tick<P: Ports>(ports: &P, config: &TickConfig, now_ns: u64) -> Report {
    let mut run = run::Run::new(ports, config, now_ns / 1_000_000_000);
    let _ = run.all().await;
    run.report
}
