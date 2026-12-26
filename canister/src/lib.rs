//! zkLTC bridge canister: custody of LTC and zkLTC between Litecoin and Ethereum.

pub mod api;
pub mod audit;
pub mod budget;
pub mod calls;
pub mod config;
pub mod ecdsa;
pub mod eth;
pub mod fees;
pub mod gas;
pub mod light;
pub mod ltc;
pub mod memory;
pub mod model;
pub mod orders;
pub mod selection;
pub mod state;

// A canister has no entropy source. A dependency that asks for randomness gets an error instead
// of a JS import that would stop the module from installing.
getrandom::register_custom_getrandom!(no_entropy);

fn no_entropy(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
