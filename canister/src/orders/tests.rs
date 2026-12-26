//! The state machine driven through its endpoints with a fake host: deterministic keys per
//! derivation path, a signer that can pause mid-call, and certify answers a test switches.

mod admin;
mod harness;
mod to_eth;
mod to_ltc;
