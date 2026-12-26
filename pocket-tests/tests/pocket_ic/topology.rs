use candid::Principal;
use harness::{DFX_TEST_KEY, Env};
use ic_management_canister_types::{
    EcdsaCurve, EcdsaKeyId, EcdsaPublicKeyArgs, EcdsaPublicKeyResult,
};

#[test]
fn dfx_test_key_answers_on_the_application_subnet() {
    let env = Env::start();
    let args = EcdsaPublicKeyArgs {
        canister_id: None,
        derivation_path: Vec::new(),
        key_id: EcdsaKeyId {
            curve: EcdsaCurve::Secp256k1,
            name: DFX_TEST_KEY.to_string(),
        },
    };

    let (key, _): (EcdsaPublicKeyResult, _) = env
        .update_with_cycles(
            Principal::management_canister(),
            "ecdsa_public_key",
            (args,),
            0,
        )
        .expect("dfx_test_key answers");

    assert_eq!(key.public_key.len(), 33);
    assert!(matches!(key.public_key[0], 2 | 3), "{:?}", key.public_key);
}
