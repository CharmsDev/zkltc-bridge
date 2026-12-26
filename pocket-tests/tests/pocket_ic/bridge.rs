use candid::Principal;
use harness::{DFX_TEST_KEY, Env};
use zkltc_bridge::config::{InitArgs, LitecoinNetwork};

fn config(env: &Env) -> InitArgs {
    env.query(env.bridge, Principal::anonymous(), "config", ())
        .expect("config answers")
}

#[test]
fn installs_with_init_args_that_name_the_mocks() {
    let env = Env::start_with(|args| InitArgs {
        zkltc_identity: Some(vec![7; 32]),
        ..args
    });

    let config = config(&env);
    assert_eq!(config.finality_litecoin, env.finality_litecoin);
    assert_eq!(config.scrolls_ethereum, env.scrolls_ethereum);
    assert_eq!(config.ecdsa_key_name, DFX_TEST_KEY);
    assert_eq!(config.litecoin_network, LitecoinNetwork::Regtest);
    assert_eq!(config.zkltc_identity, Some(vec![7; 32]));
}

#[test]
fn upgrade_with_the_same_wasm_keeps_config() {
    let env = Env::start();
    let before = config(&env);

    env.upgrade_bridge(()).expect("the upgrade succeeds");

    assert_eq!(config(&env), before);
}
