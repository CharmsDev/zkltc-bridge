use zkltc_bridge::{
    api::GasEntry,
    fees::{self, FeeInputs},
    gas,
    orders::{Error, SignedEth},
};

use crate::{
    relay::{self, Bridge, raised},
    steps::{CHAIN_ID, ToEth, sign_eth},
    verify::{self, GasTx, alloy_address},
};

fn post_after(b: &Bridge, secs: u64, inputs: FeeInputs) {
    b.env.advance_secs(secs);
    b.post_fee_inputs(inputs);
}

fn placeholder_tx(b: &Bridge, flow: &ToEth, inputs: &FeeInputs) -> GasTx {
    GasTx {
        nonce: 0,
        max_fee_per_gas: inputs.eth_max_fee_per_gas,
        max_priority_fee_per_gas: inputs.eth_priority_fee_per_gas,
        gas_limit: relay::bounds().gas.placeholder,
        to: alloy_address(b.proxy),
        input: flow.placeholder_call(b),
    }
}

fn variants(b: &Bridge) -> usize {
    let ledger: Vec<GasEntry> = b.query("gas_ledger", (0u64, 1u64));
    ledger[0].tx.variants.len()
}

fn cancel(b: &Bridge, nonce: u64) -> Result<SignedEth, Error> {
    b.call("cancel_eth", (nonce,))
}

/// A replacement needs both fees 10% higher and the sign interval since the last variant. A
/// cancel waits for its timeout, outbids every variant, and sends nothing to the gas wallet
/// itself with the base gas.
#[test]
fn a_stuck_nonce_is_replaced_then_cancelled() {
    let b = Bridge::start();
    let flow = ToEth::open(&b, 0xd1, &[45_000_000, 60_000_000]);
    let first = flow.sign_placeholder(&b);
    assert_eq!(first.nonce, 0);
    assert_eq!(sign_eth(&b, flow.id, None), Ok(first.clone()));

    let replaced = raised(relay::fee_inputs(), 10);
    post_after(&b, 599, replaced);
    assert_eq!(sign_eth(&b, flow.id, None), Ok(first.clone()));
    post_after(&b, 1, raised(relay::fee_inputs(), 9));
    assert_eq!(sign_eth(&b, flow.id, None), Ok(first.clone()));
    assert_eq!(variants(&b), 1);

    b.post_fee_inputs(replaced);
    let second = sign_eth(&b, flow.id, None).expect("the replacement signs");
    assert_eq!(second.nonce, 0);
    assert_ne!(second.raw, first.raw);
    verify::gas_tx(
        &second.raw,
        CHAIN_ID,
        alloy_address(b.gas_wallet),
        &placeholder_tx(&b, &flow, &replaced),
    );
    assert_eq!(variants(&b), 2);
    let authorized = flow.order(&b).authorized;
    assert_eq!(
        authorized.eth_litoshis,
        fees::eth_cost_litoshis(
            relay::bounds().gas.placeholder,
            replaced.eth_max_fee_per_gas,
            replaced.litoshis_per_eth
        ),
        "only the highest variant at a nonce counts"
    );

    let outbid = raised(replaced, 10);
    post_after(&b, gas::CANCEL_AFTER_SECS - 600 - 1, outbid);
    assert!(matches!(cancel(&b, 0), Err(Error::Waiting(_))));
    post_after(&b, 1, replaced);
    assert!(matches!(cancel(&b, 0), Err(Error::Waiting(_))));
    b.post_fee_inputs(outbid);
    let cancelled = cancel(&b, 0).expect("the cancel signs");
    assert_eq!(cancelled.nonce, 0);
    verify::gas_tx(
        &cancelled.raw,
        CHAIN_ID,
        alloy_address(b.gas_wallet),
        &GasTx {
            nonce: 0,
            max_fee_per_gas: outbid.eth_max_fee_per_gas,
            max_priority_fee_per_gas: outbid.eth_priority_fee_per_gas,
            gas_limit: gas::CANCEL_GAS,
            to: alloy_address(b.gas_wallet),
            input: vec![],
        },
    );
    assert_eq!(flow.order(&b).authorized, authorized);
    let totals = b.fee_state().totals;
    assert_eq!(
        totals.cancel_gas,
        (21_000u128 * outbid.eth_max_fee_per_gas * u128::from(outbid.litoshis_per_eth))
            .div_ceil(1_000_000_000_000_000_000) as u64
    );
}

/// A step signs at most eight variants until a controller resets its budget.
#[test]
fn replacements_stop_at_the_sign_budget_until_a_reset() {
    let b = Bridge::start();
    let flow = ToEth::open(&b, 0xd1, &[45_000_000, 60_000_000]);
    let mut inputs = relay::fee_inputs();
    let mut latest = flow.sign_placeholder(&b);
    for _ in 1..8 {
        inputs = raised(inputs, 10);
        post_after(&b, 600, inputs);
        latest = sign_eth(&b, flow.id, None).expect("a replacement signs");
        verify::gas_tx(
            &latest.raw,
            CHAIN_ID,
            alloy_address(b.gas_wallet),
            &placeholder_tx(&b, &flow, &inputs),
        );
    }
    assert_eq!(variants(&b), 8);
    inputs = raised(inputs, 10);
    post_after(&b, 600, inputs);
    assert_eq!(sign_eth(&b, flow.id, None), Ok(latest.clone()));
    assert_eq!(variants(&b), 8);

    b.call_as::<Result<(), Error>>(b.env.controller, "reset_sign_budget", (flow.id,))
        .expect("the controller resets the budget");
    let ninth = sign_eth(&b, flow.id, None).expect("the reset admits a replacement");
    verify::gas_tx(
        &ninth.raw,
        CHAIN_ID,
        alloy_address(b.gas_wallet),
        &placeholder_tx(&b, &flow, &inputs),
    );
    assert_eq!(variants(&b), 9);
}
