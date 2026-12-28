//! What one tick did, as entries the Worker logs.

use std::fmt;

use crate::{
    bridge::{
        CallError,
        types::{BridgeError, EthAddress, EthUtxoRef, OrderId, RouteId},
    },
    ic::IcError,
    litecoin::display_hex,
};

use super::decide::{GasPlan, Plan};

/// The text of the Workers runtime's error once an invocation has used its subrequests, which
/// [`crate::http::Budget`]'s refusal repeats.
const BUDGET_EXHAUSTED: &str = "too many subrequests";

/// Every action one tick attempted, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub entries: Vec<Entry>,
    /// The Worker ran out of subrequests, so the tick stopped after the last entry.
    pub ended_early: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub action: Action,
    pub outcome: Outcome,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Reading the bridge's and `finality_litecoin`'s state.
    Read,
    /// Submitting light client updates.
    LightClient,
    ProveImplementation,
    PostFeeInputs,
    /// Listing the unspent outputs that pay a watched Litecoin script.
    WatchLitecoin {
        script: Vec<u8>,
    },
    /// Listing the zkLTC UTXOs a route's Ethereum deposit address holds.
    WatchEthereum {
        owner: EthAddress,
    },
    /// Reading a route's held deposits.
    Held {
        route: RouteId,
    },
    /// Listing or removing destination hints.
    Hints,
    CreditLtc {
        txid: [u8; 32],
    },
    DropLtc {
        txid: [u8; 32],
    },
    RecoverLock {
        id: OrderId,
    },
    CreditEth {
        utxo: EthUtxoRef,
    },
    OpenOrder {
        route: RouteId,
    },
    /// Reading what the chain shows for an order's Litecoin variants.
    Variants {
        id: OrderId,
    },
    Order {
        id: OrderId,
        plan: Plan,
    },
    Gas {
        nonce: u64,
        plan: GasPlan,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The action took effect.
    Done(String),
    /// The canister answered `Busy`, `Waiting`, or `WrongStep`: time, another relayer, or a
    /// later tick settles it.
    Expected(String),
    /// Nothing to do until the chains or time move.
    Idle(String),
    Failed(String),
}

impl Report {
    pub fn failed(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| matches!(entry.outcome, Outcome::Failed(_)))
    }
}

/// Why an action stopped short of its effect.
#[derive(Debug)]
pub(super) enum Stop {
    Call(CallError),
    Chain(anyhow::Error),
    /// Nothing to do yet, for the stated reason.
    Idle(String),
    /// The relayer refused to go on, for the stated reason.
    Refused(String),
}

impl Stop {
    pub(super) fn outcome(&self) -> Outcome {
        match self {
            Self::Call(CallError::Bridge(err)) => match err {
                BridgeError::Busy => {
                    Outcome::Expected("busy: another call for the order is in flight".to_string())
                }
                BridgeError::Waiting(reason) => Outcome::Expected(format!("waiting: {reason}")),
                BridgeError::WrongStep(reason) => {
                    Outcome::Expected(format!("wrong step: {reason}"))
                }
                BridgeError::Paused(reason) => Outcome::Failed(format!("paused: {reason}")),
                BridgeError::Rejected(reason) => Outcome::Failed(format!("rejected: {reason}")),
                BridgeError::NotFound(what) => Outcome::Failed(format!("not found: {what}")),
                BridgeError::Unauthorized => {
                    Outcome::Failed("unauthorized: the caller is not a relayer".to_string())
                }
                BridgeError::Call(reason) => Outcome::Failed(format!("call failed: {reason}")),
            },
            Self::Call(CallError::Ic(err)) => Outcome::Failed(err.to_string()),
            Self::Chain(err) => Outcome::Failed(format!("{err:#}")),
            Self::Idle(reason) => Outcome::Idle(reason.clone()),
            Self::Refused(reason) => Outcome::Failed(reason.clone()),
        }
    }

    /// Whether the Worker ran out of subrequests, after which every further call fails.
    pub(super) fn exhausts_budget(&self) -> bool {
        let message = match self {
            Self::Call(CallError::Ic(IcError::Transport(message))) => message.clone(),
            Self::Chain(err) => format!("{err:#}"),
            Self::Call(_) | Self::Idle(_) | Self::Refused(_) => return false,
        };
        message.to_ascii_lowercase().contains(BUDGET_EXHAUSTED)
    }
}

impl From<CallError> for Stop {
    fn from(err: CallError) -> Self {
        Self::Call(err)
    }
}

impl From<IcError> for Stop {
    fn from(err: IcError) -> Self {
        Self::Call(CallError::Ic(err))
    }
}

impl From<anyhow::Error> for Stop {
    fn from(err: anyhow::Error) -> Self {
        Self::Chain(err)
    }
}

impl From<bitcoin::consensus::encode::Error> for Stop {
    fn from(err: bitcoin::consensus::encode::Error) -> Self {
        Self::Chain(anyhow::Error::new(err).context("decoding a Litecoin transaction"))
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.action, self.outcome)
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read => f.write_str("read"),
            Self::LightClient => f.write_str("light client"),
            Self::ProveImplementation => f.write_str("prove_implementation"),
            Self::PostFeeInputs => f.write_str("post_fee_inputs"),
            Self::WatchLitecoin { script } => write!(f, "watch script {}", hex::encode(script)),
            Self::WatchEthereum { owner } => write!(f, "watch 0x{}", hex::encode(owner.0)),
            Self::Held { route } => write!(f, "held {}", hex::encode(route.0)),
            Self::Hints => f.write_str("hints"),
            Self::CreditLtc { txid } => write!(f, "credit_ltc {}", display_hex(txid)),
            Self::DropLtc { txid } => write!(f, "drop_ltc_credit {}", display_hex(txid)),
            Self::RecoverLock { id } => write!(f, "recover lock {id}"),
            Self::CreditEth { utxo } => {
                write!(f, "credit_eth 0x{}:{}", hex::encode(utxo.tx_id), utxo.index)
            }
            Self::OpenOrder { route } => write!(f, "open_order {}", hex::encode(route.0)),
            Self::Variants { id } => write!(f, "order {id} variants"),
            Self::Order { id, plan } => write!(f, "order {id}: {plan}"),
            Self::Gas { nonce, plan } => write!(f, "nonce {nonce}: {plan}"),
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Done(detail) => write!(f, "done: {detail}"),
            Self::Expected(detail) => write!(f, "expected: {detail}"),
            Self::Idle(detail) => write!(f, "idle: {detail}"),
            Self::Failed(detail) => write!(f, "failed: {detail}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Budget;

    #[test]
    fn classifies_bridge_errors() {
        let cases = [
            (BridgeError::Busy, false),
            (BridgeError::Waiting("fees".into()), false),
            (BridgeError::WrongStep("Lock".into()), false),
            (BridgeError::Paused("pin".into()), true),
            (BridgeError::Rejected("rule".into()), true),
            (BridgeError::NotFound("order".into()), true),
            (BridgeError::Unauthorized, true),
            (BridgeError::Call("signer".into()), true),
        ];
        for (err, failed) in cases {
            let outcome = Stop::Call(CallError::Bridge(err.clone())).outcome();
            assert_eq!(matches!(outcome, Outcome::Failed(_)), failed, "{err:?}");
            assert_eq!(!failed, matches!(outcome, Outcome::Expected(_)), "{err:?}");
        }
    }

    #[test]
    fn detects_an_exhausted_subrequest_budget() {
        let budget = "Too many subrequests.";
        assert!(Stop::from(IcError::Transport(budget.into())).exhausts_budget());
        assert!(Stop::from(anyhow::anyhow!(budget).context("esplora")).exhausts_budget());
        assert!(!Stop::from(IcError::Transport("502".into())).exhausts_budget());
        assert!(!Stop::from(IcError::Candid(budget.into())).exhausts_budget());
        assert!(!Stop::Idle(budget.into()).exhausts_budget());
    }

    #[test]
    fn the_relayers_own_budget_halts_a_tick() {
        let refused = Budget::new((), 0).charge().unwrap_err().to_string();
        assert!(Stop::from(anyhow::anyhow!(refused.clone()).context("kv")).exhausts_budget());
        assert!(Stop::from(IcError::Transport(refused)).exhausts_budget());
    }
}
