//! The relayer's one seam to the Internet Computer: a canister method call with a Candid argument
//! and a certified Candid reply.

pub mod agent;

use std::{fmt, future::Future};

use candid::Principal;

/// One IC canister method call. Queries take the same replicated path as updates, so every reply
/// the relayer acts on carries a certificate it verified.
pub trait Canister {
    /// The principal that signs each call.
    fn caller(&self) -> Principal;

    /// Calls `method` on `canister` with the Candid-encoded `arg` and returns the Candid-encoded
    /// reply.
    fn call(
        &self,
        canister: Principal,
        method: &str,
        arg: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, IcError>>;
}

impl<C: Canister> Canister for &C {
    fn caller(&self) -> Principal {
        (**self).caller()
    }

    fn call(
        &self,
        canister: Principal,
        method: &str,
        arg: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, IcError>> {
        (**self).call(canister, method, arg)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IcError {
    /// No certified reply: the boundary node was unreachable or answered with an HTTP error, the
    /// reply did not decode, or the relayer's subrequest budget refused the call.
    Transport(String),
    /// The canister or the replica rejected the call.
    Reject { code: u64, message: String },
    /// The reply's certificate failed verification.
    Certificate(String),
    /// The call did not complete before the relayer gave up polling. It may still execute.
    Timeout,
    /// The argument or reply did not encode as the expected Candid type.
    Candid(String),
}

impl fmt::Display for IcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(message) => write!(f, "transport: {message}"),
            Self::Reject { code, message } => write!(f, "reject {code}: {message}"),
            Self::Certificate(message) => write!(f, "certificate: {message}"),
            Self::Timeout => write!(f, "the call did not complete in time"),
            Self::Candid(message) => write!(f, "candid: {message}"),
        }
    }
}

impl std::error::Error for IcError {}
