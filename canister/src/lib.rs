//! zkLTC bridge canister: holds the bridge configuration in stable memory and serves it.

pub mod budget;
pub mod config;
pub mod eth;
pub mod fees;
pub mod gas;
pub mod light;
pub mod ltc;
pub mod memory;
pub mod selection;

use ic_cdk::{init, post_upgrade, query};

use crate::config::{Config, InitArgs};

#[init]
fn init(args: InitArgs) {
    let config = Config::try_from(args)
        .unwrap_or_else(|err| ic_cdk::trap(format!("invalid init args: {err}")));
    config::set(config);
}

#[post_upgrade]
fn post_upgrade() {
    // Decode the stored config now so an unreadable one rolls the upgrade back.
    config();
}

#[query]
fn config() -> InitArgs {
    config::read(|config| InitArgs::from(config))
}

// A canister has no entropy source. A dependency that asks for randomness gets an error instead
// of a JS import that would stop the module from installing.
getrandom::register_custom_getrandom!(no_entropy);

fn no_entropy(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use std::path::Path;

    use candid_parser::utils::{CandidSource, service_equal};

    use super::*;

    #[test]
    fn committed_candid_matches_interface() {
        let committed = Path::new(env!("CARGO_MANIFEST_DIR")).join("zkltc_bridge.did");
        service_equal(
            CandidSource::Text(&__export_service()),
            CandidSource::File(&committed),
        )
        .unwrap_or_else(|err| {
            panic!(
                "{} differs from the generated interface: {err}\n{}",
                committed.display(),
                __export_service()
            )
        });
    }
}
