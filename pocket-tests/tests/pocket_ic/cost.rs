//! Instructions the heaviest calls spend, against the limits: 40B per update message and 5B per
//! query. Each must stay under half its limit. Run with `--nocapture` to see the numbers.

use harness::BRIDGE_FIXTURES_WASM;
use zkltc_bridge::{
    api::{DestinationArg, OrderView, TreasuryView},
    light::{
        FinalizedExec,
        fixtures::{self as light_fx, Attestation, FULU_START_SLOT, SLOTS_PER_PERIOD},
    },
    ltc,
    model::LtcOutPoint,
    orders::{Error, SIGN_BATCH},
};

use crate::{
    relay::{self, Bridge, payment},
    steps::{ToEth, ToLtc},
    verify,
};

const UPDATE_LIMIT: u64 = 40_000_000_000;
const QUERY_LIMIT: u64 = 5_000_000_000;
const ORDER_DEPOSITS: usize = 32;
const ORDERS: usize = 100;
const TREASURY_OUTPUTS_PER_TX: usize = 1_000;
const DUST_OUTPUTS: usize = 1_000;
const LOCK_MINER_FEE: u64 = 2_500;

fn report(what: &str, instructions: u64, limit: u64) {
    eprintln!(
        "{what}: {instructions} instructions, {:.2}% of {limit}",
        instructions as f64 * 100.0 / limit as f64
    );
    assert!(
        instructions < limit / 2,
        "{what} spends {instructions} instructions, within 2x of the {limit} limit"
    );
}

/// Reports the instructions of the last update call, summed over its messages.
fn report_update(b: &Bridge, what: &str) {
    report(
        what,
        b.query("fixture_update_instructions", ()),
        UPDATE_LIMIT,
    );
}

/// Submits `updates` and a finality update for `finalized`, signed in the slot after it, and
/// reports the call.
fn submit(b: &mut Bridge, updates: Vec<Vec<u8>>, finalized: FinalizedExec, what: &str) {
    let attestation = Attestation::after(&finalized);
    b.env
        .set_time_secs(light_fx::time_of(attestation.signature_slot));
    let finality = light_fx::finality_update(&finalized, attestation);
    let latest: Result<u64, Error> = b.call("submit_eth_updates", (updates, finality));
    report_update(b, what);
    assert_eq!(latest, Ok(finalized.block_number));
    b.chain.latest = finalized;
}

#[test]
fn heavy_calls_stay_under_half_their_instruction_limits() {
    let mut b = Bridge::start_with_wasm(&BRIDGE_FIXTURES_WASM);

    let first = light_fx::block(b.chain.latest.slot + 32, 1_032, [1; 32]);
    let second = light_fx::block(b.chain.latest.slot + 64, 1_064, b.chain.state.root());
    submit(
        &mut b,
        vec![light_fx::update(&first, Attestation::after(&first))],
        second,
        "submit_eth_updates learning the next sync committee",
    );
    let rotated = light_fx::block(FULU_START_SLOT + SLOTS_PER_PERIOD + 32, 9_000, [4; 32]);
    let rotate = Attestation {
        participants: 342,
        ..Attestation::after(&rotated)
    };
    let fourth = light_fx::block(
        FULU_START_SLOT + SLOTS_PER_PERIOD + 64,
        9_032,
        b.chain.state.root(),
    );
    submit(
        &mut b,
        vec![light_fx::update(&rotated, rotate)],
        fourth,
        "submit_eth_updates across a sync committee period",
    );
    b.post_fee_inputs(relay::fee_inputs());
    b.finalize();
    report_update(&b, "submit_eth_updates with only a finality update");

    for dest in [
        DestinationArg::Ethereum(relay::user().to_string()),
        DestinationArg::Litecoin(
            ltc::address_of(&relay::payout_script(), ltc::Network::Regtest)
                .expect("the payout script has an address"),
        ),
    ] {
        let what = format!("open_route({dest:?})");
        let instructions: u64 = b.query("fixture_open_route_instructions", (dest,));
        report(&what, instructions, UPDATE_LIMIT);
    }

    ToLtc::open(&mut b, 0xe1, 100_000_000, 10_000_000);
    report_update(&b, "credit_eth");

    let route = b.open_route(DestinationArg::Ethereum(relay::user().to_string()));
    let script = verify::p2wpkh(&route.route.deposit_key);
    let mut orders = Vec::new();
    for seed in 0..(ORDERS / 4) as u8 {
        let tx = payment(0x10 + seed, &script, &[2_000_000; 4 * ORDER_DEPOSITS]);
        orders.extend(b.credit_final_ltc(&tx).orders);
        if seed == 0 {
            report_update(&b, "credit_ltc opening 4 orders of 32 deposits");
        }
    }
    assert_eq!(orders.len(), ORDERS);
    let instructions: u64 = b.query("fixture_orders_instructions", (orders[0], ORDERS as u64));
    report(
        &format!("orders(start, {ORDERS}) with {ORDER_DEPOSITS} deposits each"),
        instructions,
        QUERY_LIMIT,
    );
    let page: Vec<OrderView> = b.query("orders", (orders[0], ORDERS as u64));
    assert_eq!(page.len(), ORDERS);
    assert!(
        page.iter()
            .all(|view| view.deposits.len() == ORDER_DEPOSITS)
    );

    for (seed, inputs) in [(0x40, SIGN_BATCH), (0x41, ORDER_DEPOSITS)] {
        let flow = ToEth::open(&b, seed, &vec![30_000_000; inputs]);
        flow.sign_placeholder(&b);
        report_update(&b, "sign_eth for the placeholder");
        flow.land_placeholder(&mut b);
        let lock = flow.lock(&mut b, LOCK_MINER_FEE);
        report_update(&b, &format!("sign_lock with {inputs} deposit inputs"));
        assert_eq!(lock.input.len(), inputs);
        flow.finalize_lock(&b, &lock).expect("the lock is final");
        flow.sign_claim(&b);
        report_update(&b, "sign_eth for the claim, its proof checked");
    }

    let treasury = b.treasury_script();
    for n in 1..=4u8 {
        let tx = payment(0x80 + n, &treasury, &[10_000; TREASURY_OUTPUTS_PER_TX]);
        b.credit_final_ltc(&tx);
        report_update(
            &b,
            &format!("credit_ltc of {TREASURY_OUTPUTS_PER_TX} treasury outputs"),
        );
        let instructions: u64 = b.query(
            "fixture_treasury_instructions",
            (None::<LtcOutPoint>, 100u64),
        );
        report(
            &format!(
                "treasury(None, 100) over more than {} UTXOs",
                usize::from(n) * TREASURY_OUTPUTS_PER_TX
            ),
            instructions,
            QUERY_LIMIT,
        );
    }
    let view: TreasuryView = b.query("treasury", (None::<LtcOutPoint>, 100u64));
    assert_eq!(view.utxos.len(), 100);
}

/// Order selection reads only a route's 32 largest held deposits, so dust held on the route
/// leaves the cost of crediting to it flat.
#[test]
fn held_dust_leaves_the_cost_of_crediting_flat() {
    let b = Bridge::start_with_wasm(&BRIDGE_FIXTURES_WASM);
    let route = b.open_route(DestinationArg::Ethereum(relay::user().to_string()));
    let script = verify::p2wpkh(&route.route.deposit_key);
    let credit_below_the_minimum = |seed| {
        let credited = b.credit_final_ltc(&payment(seed, &script, &[1_000_000]));
        assert!(credited.orders.is_empty());
        b.query::<u64>("fixture_update_instructions", ())
    };
    let before = credit_below_the_minimum(0x01);
    b.credit_final_ltc(&payment(0x02, &script, &[100; DUST_OUTPUTS]));
    let after = credit_below_the_minimum(0x03);
    eprintln!("credit_ltc: {before} instructions, {after} with {DUST_OUTPUTS} dust deposits held");
    assert!(
        after < before + before / 4,
        "{DUST_OUTPUTS} held dust deposits raise a credit from {before} to {after} instructions"
    );
}
