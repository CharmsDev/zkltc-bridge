use candid::{decode_one, encode_args};
use harness::BRIDGE_FIXTURES_WASM;
use zkltc_bridge::{
    api::GasEntry,
    orders::{Error, SignedEth},
};

use crate::{
    relay::{Bridge, relayer},
    steps::{ToEth, sign_eth},
};

/// A second call for an order whose signature is in flight is `Busy`, and a call that traps
/// after an await while it holds the order releases it.
#[test]
fn an_order_is_busy_mid_signature_and_free_after_a_trap() {
    let b = Bridge::start_with_wasm(&BRIDGE_FIXTURES_WASM);
    let flow = ToEth::open(&b, 0xd1, &[45_000_000, 60_000_000]);
    let pic = &b.env.pic;
    let in_flight = pic
        .submit_call(
            b.env.bridge,
            relayer(),
            "sign_eth",
            encode_args((flow.id, None::<Vec<u8>>)).expect("arguments encode"),
        )
        .expect("the call is submitted");
    pic.tick();
    let ledger: Vec<GasEntry> = b.query("gas_ledger", (0u64, 1u64));
    assert_eq!(
        ledger[0].tx.variants[0].raw, None,
        "the signature is outstanding"
    );
    assert_eq!(sign_eth(&b, flow.id, None), Err(Error::Busy));
    let reply = pic.await_call(in_flight).expect("sign_eth replies");
    let signed: Result<SignedEth, Error> = decode_one(&reply).expect("the reply decodes");
    let signed = signed.expect("the first call signs");
    assert_eq!(flow.sign_placeholder(&b), signed);

    let reject = b
        .env
        .update::<()>(
            b.env.bridge,
            relayer(),
            "fixture_trap_holding_order",
            (flow.id,),
        )
        .expect_err("the hook traps");
    assert!(
        reject
            .reject_message
            .contains("fixture trap after an await"),
        "{reject}"
    );
    assert_eq!(sign_eth(&b, flow.id, None), Ok(signed));
}
