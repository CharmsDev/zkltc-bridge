//! zkLTC bridge canister: holds the bridge configuration in stable memory and serves it.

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

use ic_cdk::{api::msg_caller, init, post_upgrade, query};

use crate::{
    audit::{AuditEntry, AuditEvent},
    config::{Config, InitArgs, Pin, UpgradeArgs},
};

#[init]
fn init(args: InitArgs) {
    let config = Config::try_from(args)
        .unwrap_or_else(|err| ic_cdk::trap(format!("invalid init args: {err}")));
    config::install(config);
}

#[post_upgrade]
fn post_upgrade(args: Option<UpgradeArgs>) {
    // Runs even without args: it decodes the stored config, so an unreadable one rolls the
    // upgrade back.
    let set = config::upgrade(args.unwrap_or_default())
        .unwrap_or_else(|err| ic_cdk::trap(format!("invalid upgrade args: {err}")));
    if !set.is_empty() {
        let pins: Vec<String> = set.iter().map(Pin::to_string).collect();
        audit::append(
            msg_caller(),
            AuditEvent::ControllerAction {
                detail: format!("upgrade set {}", pins.join(", ")),
            },
        );
    }
}

#[query]
fn config() -> InitArgs {
    config::read(|config| InitArgs::from(config))
}

/// Up to 100 audit entries from `seq == start` on, oldest first.
#[query]
fn audit_log(start: u64, limit: u64) -> Vec<AuditEntry> {
    audit::page(start, limit)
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

    use candid::Decode;
    use candid_parser::{
        parse_idl_args,
        utils::{CandidSource, instantiate_candid, service_equal},
    };

    use super::*;

    #[test]
    fn icp_yaml_init_args_install() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let (init_types, (env, _)) =
            instantiate_candid(CandidSource::File(&manifest_dir.join("zkltc_bridge.did"))).unwrap();
        let icp_yaml = std::fs::read_to_string(manifest_dir.join("../icp.yaml")).unwrap();
        let blocks: Vec<&str> = icp_yaml
            .match_indices("(record {")
            .map(|(start, _)| &icp_yaml[start..start + icp_yaml[start..].find("})").unwrap() + 2])
            .collect();
        assert_eq!(
            blocks.len(),
            2,
            "init args for the local and ic environments"
        );
        for text in blocks {
            let bytes = parse_idl_args(text)
                .unwrap()
                .annotate_types(true, &env, &init_types)
                .unwrap()
                .to_bytes_with_types(&env, &init_types)
                .unwrap();
            let args = Decode!(&bytes, InitArgs).unwrap();
            Config::try_from(args).unwrap_or_else(|err| panic!("{err}:\n{text}"));
        }
    }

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
