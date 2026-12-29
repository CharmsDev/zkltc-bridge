//! Whole ticks against the fakes. Every test also checks that the fake canister refused nothing,
//! which includes any `credit_ltc` before one confirmation or `prove_ltc_final` before finality.

use alloy_primitives::keccak256;

use crate::{
    beacon::FinalityUpdate,
    bridge::types::{
        BridgeError, DepositAddress, DepositId, EthAddress, EthFees, EthFinal, EthUtxoRef,
        EthVariant, HeldDeposit, LtcFinal, LtcOutPoint, LtcSigned, OrderId, RouteId, SignBudget,
        Step, ToEthStep, ToLtcStep, UtxoState,
    },
    finality::FINAL_DEPTH,
    litecoin::display_hex,
};

use super::{Action, Outcome, Plan, Report, TickConfig, Wait, fakes::*};

const PLACEHOLDER: [u8; 32] = [0xb0; 32];
const DEPOSIT: u64 = 5_000_000;

fn placeholder_step(nonce: Option<u64>) -> Step {
    Step::ToEth(ToEthStep::Lock {
        placeholder: EthUtxoRef {
            tx_id: PLACEHOLDER,
            index: 0,
        },
        salt: [0; 32],
        nonce,
        proven_at: None,
        variants: Vec::new(),
        lock: None,
        placeholder_signs: SignBudget::default(),
    })
}

fn beam_out_step(anchor: LtcOutPoint, tx_id: [u8; 32]) -> Step {
    Step::ToLtc(ToLtcStep::BeamOut {
        anchor,
        tx_id,
        spend_sig: None,
        nonce: None,
    })
}

/// A tick that the fake canister accepted in full.
fn run(fakes: &Fakes) -> Report {
    let report = fakes.tick();
    let lines: Vec<String> = report.entries.iter().map(ToString::to_string).collect();
    assert!(!report.failed(), "{lines:#?}");
    assert!(!report.ended_early, "{lines:#?}");
    let violations = fakes.world.borrow().violations.clone();
    assert!(violations.is_empty(), "{violations:#?}");
    report
}

fn calls(fakes: &Fakes, prefix: &str) -> Vec<String> {
    fakes
        .world
        .borrow()
        .calls_to(prefix)
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn step(fakes: &Fakes, id: OrderId) -> Step {
    fakes.world.borrow().step(id).clone()
}

fn variants(fakes: &Fakes, id: OrderId) -> Vec<LtcSigned> {
    match step(fakes, id) {
        Step::ToEth(ToEthStep::Lock { variants, .. } | ToEthStep::Recover { variants, .. })
        | Step::ToLtc(ToLtcStep::Unlock { variants, .. } | ToLtcStep::Delivered { variants, .. }) => {
            variants
        }
        other => panic!("no variants at {other:?}"),
    }
}

fn plan_of(report: &Report, id: OrderId) -> Option<Plan> {
    report.entries.iter().find_map(|entry| match &entry.action {
        Action::Order { id: order, plan } if *order == id => Some(plan.clone()),
        _ => None,
    })
}

fn outcome_of(report: &Report, id: OrderId) -> Option<Outcome> {
    report.entries.iter().find_map(|entry| match &entry.action {
        Action::Order { id: order, .. } if *order == id => Some(entry.outcome.clone()),
        _ => None,
    })
}

/// A world with a final Litecoin deposit and an order spending it at `step`.
fn to_eth_order(step: Step) -> (World, OrderId) {
    let mut world = World::new();
    let txid = world.pay(
        1,
        &[(deposit_script(), DEPOSIT)],
        Seen::Confirmed(LTC_TIP - 30),
    );
    let deposit = DepositId::Ltc(LtcOutPoint { txid, vout: 0 });
    let id = world.add_order(TO_ETH, &[(deposit, DEPOSIT)], step);
    (world, id)
}

/// An order at the lock step, after the placeholder landed.
fn lock_order() -> (World, OrderId) {
    to_eth_order(Step::ToEth(ToEthStep::Lock {
        placeholder: EthUtxoRef {
            tx_id: PLACEHOLDER,
            index: 0,
        },
        salt: [0; 32],
        nonce: None,
        proven_at: Some(ETH_BLOCK),
        variants: Vec::new(),
        lock: None,
        placeholder_signs: SignBudget::default(),
    }))
}

/// An order at the unlock step, after its beam-out was certified, with an earlier lock's scroll
/// to release it from.
fn unlock_order() -> (World, OrderId) {
    let mut world = World::new();
    let earlier_lock = world.pay(
        3,
        &[
            (treasury_script(), 2_940),
            (scroll_script(), 6_000_000),
            (treasury_script(), 100_000),
        ],
        Seen::Confirmed(LTC_TIP - 100),
    );
    world.add_treasury(
        LtcOutPoint {
            txid: earlier_lock,
            vout: 2,
        },
        100_000,
        UtxoState::Available,
    );
    let anchor = LtcOutPoint {
        txid: world.pay(
            4,
            &[(treasury_script(), 50_000)],
            Seen::Confirmed(LTC_TIP - 90),
        ),
        vout: 0,
    };
    let utxo = EthUtxoRef {
        tx_id: [0xd1; 32],
        index: 0,
    };
    let id = world.add_order(
        TO_LTC,
        &[(DepositId::Eth(utxo), DEPOSIT)],
        Step::ToLtc(ToLtcStep::Unlock {
            anchor,
            beam: EthFinal {
                signature: b"beam".to_vec(),
            },
            variants: Vec::new(),
        }),
    );
    world.add_treasury(anchor, 50_000, UtxoState::Reserved(id));
    world
        .beam_outs
        .insert(id, beam_out_tx_id(&[(utxo, DEPOSIT)], &anchor));
    (world, id)
}

/// An order whose placeholder holds nonce 0, signed `age` seconds ago at `fees`.
fn held_nonce(fees: EthFees, age: u64, signs: SignBudget) -> (Fakes, OrderId) {
    let (mut world, id) = to_eth_order(placeholder_step(Some(0)));
    world.add_gas(0, id, fees, NOW - age);
    if let Step::ToEth(ToEthStep::Lock {
        placeholder_signs, ..
    }) = &mut world.orders.get_mut(&id).unwrap().order.step
    {
        *placeholder_signs = signs;
    }
    (Fakes::new(world), id)
}

fn below(fees: EthFees) -> EthFees {
    EthFees {
        max_fee_per_gas: fees.max_fee_per_gas / 2,
        max_priority_fee_per_gas: fees.max_priority_fee_per_gas / 2,
    }
}

#[test]
fn submits_missing_period_updates_then_proves_the_implementation() {
    let mut world = World::new();
    world.finality = FinalityUpdate {
        ssz: b"newer".to_vec(),
        period: 12,
        execution_block: 200,
    };
    let fakes = Fakes::new(world);
    run(&fakes);
    assert_eq!(calls(&fakes, "beacon.updates"), ["beacon.updates 10 2"]);
    assert_eq!(
        calls(&fakes, "submit_eth_updates"),
        ["submit_eth_updates 2"]
    );
    assert_eq!(
        calls(&fakes, "prove_implementation"),
        ["prove_implementation 200"]
    );
    run(&fakes);
    assert_eq!(calls(&fakes, "submit_eth_updates").len(), 1);
    assert_eq!(calls(&fakes, "prove_implementation").len(), 1);
}

#[test]
fn submits_the_finality_update_alone_within_a_period() {
    let mut world = World::new();
    world.finalize_eth(150);
    let fakes = Fakes::new(world);
    run(&fakes);
    assert!(calls(&fakes, "beacon.updates").is_empty());
    assert_eq!(
        calls(&fakes, "submit_eth_updates"),
        ["submit_eth_updates 0"]
    );
    assert_eq!(
        calls(&fakes, "prove_implementation"),
        ["prove_implementation 150"]
    );
}

#[test]
fn posts_fee_inputs_when_half_stale_or_moved() {
    let mut world = World::new();
    world.fees.posted.as_mut().unwrap().at = NOW - 1_800;
    let fakes = Fakes::new(world);
    run(&fakes);
    assert_eq!(calls(&fakes, "post_fee_inputs").len(), 1);
    run(&fakes);
    assert_eq!(calls(&fakes, "post_fee_inputs").len(), 1);
    fakes.world.borrow_mut().ltc_feerate = 50_000_000;
    run(&fakes);
    assert_eq!(calls(&fakes, "post_fee_inputs").len(), 2);
    let posted = fakes.world.borrow().fees.posted.unwrap();
    assert_eq!(
        posted.inputs.ltc_feerate_kvb, 1_000_000,
        "clamped to the bound"
    );
}

#[test]
fn credits_a_litecoin_deposit_once_it_has_one_confirmation_and_opens_its_order() {
    let mut world = World::new();
    let txid = world.pay(1, &[(deposit_script(), DEPOSIT)], Seen::Mempool);
    world.open_steps.push_back(placeholder_step(None));
    let fakes = Fakes::new(world);
    run(&fakes);
    assert!(calls(&fakes, "credit_ltc").is_empty());
    fakes
        .world
        .borrow_mut()
        .set_seen(&txid, Seen::Confirmed(LTC_TIP));
    run(&fakes);
    assert_eq!(calls(&fakes, "credit_ltc").len(), 1);
    assert_eq!(calls(&fakes, "sign_eth"), ["sign_eth 1"]);
    assert_eq!(calls(&fakes, "sign_lock"), ["sign_lock 1"]);
    assert!(matches!(
        step(&fakes, 1),
        Step::ToEth(ToEthStep::Lock {
            nonce: Some(0),
            proven_at: None,
            ..
        })
    ));
    run(&fakes);
    assert_eq!(calls(&fakes, "credit_ltc").len(), 1);
    assert!(calls(&fakes, "open_order").is_empty());
}

#[test]
fn opens_orders_for_deposits_held_from_earlier_ticks() {
    let mut world = World::new();
    let txid = world.pay(
        1,
        &[(deposit_script(), DEPOSIT)],
        Seen::Confirmed(LTC_TIP - 30),
    );
    world.held.insert(
        TO_ETH,
        vec![HeldDeposit {
            id: DepositId::Ltc(LtcOutPoint { txid, vout: 0 }),
            amount: DEPOSIT,
        }],
    );
    let fakes = Fakes::new(world);
    run(&fakes);
    assert_eq!(calls(&fakes, "open_order").len(), 1);
    assert!(calls(&fakes, "credit_ltc").is_empty());
    fakes
        .world
        .borrow_mut()
        .open_steps
        .push_back(placeholder_step(None));
    run(&fakes);
    assert_eq!(calls(&fakes, "open_order").len(), 2);
    assert_eq!(calls(&fakes, "sign_eth"), ["sign_eth 1"]);
    assert!(calls(&fakes, "credit_ltc").is_empty());
}

#[test]
fn credits_a_plain_payment_to_the_treasury_once() {
    let mut world = World::new();
    let txid = world.pay(
        2,
        &[(treasury_script(), 50_000)],
        Seen::Confirmed(LTC_TIP - 30),
    );
    let fakes = Fakes::new(world);
    run(&fakes);
    run(&fakes);
    assert_eq!(calls(&fakes, "credit_ltc").len(), 1);
    let world = fakes.world.borrow();
    assert!(
        world
            .treasury
            .iter()
            .any(|entry| entry.outpoint == LtcOutPoint { txid, vout: 0 })
    );
}

#[test]
fn credits_an_ethereum_deposit_once_and_opens_its_order() {
    let mut world = World::new();
    let utxo = EthUtxoRef {
        tx_id: [0xd1; 32],
        index: 0,
    };
    let anchor = LtcOutPoint {
        txid: [0xa0; 32],
        vout: 0,
    };
    world.eth_utxos.insert(ETH_DEPOSIT, vec![(utxo, DEPOSIT)]);
    world.open_steps.push_back(beam_out_step(
        anchor,
        beam_out_tx_id(&[(utxo, DEPOSIT)], &anchor),
    ));
    let fakes = Fakes::new(world);
    run(&fakes);
    assert_eq!(calls(&fakes, "credit_eth").len(), 1);
    assert_eq!(calls(&fakes, "sign_eth"), ["sign_eth 1"]);
    run(&fakes);
    assert_eq!(calls(&fakes, "credit_eth").len(), 1);
    assert!(calls(&fakes, "open_order").is_empty());
}

#[test]
fn an_unfunded_placeholder_does_not_lock() {
    let (world, id) = to_eth_order(placeholder_step(None));
    let fakes = Fakes::new(world);
    fakes
        .world
        .borrow_mut()
        .eth_refused
        .insert(b"tx 0.0".to_vec());
    let report = fakes.tick();
    assert!(
        calls(&fakes, "sign_lock").is_empty(),
        "{:?}",
        report.entries
    );
    assert_eq!(calls(&fakes, "sign_eth"), [format!("sign_eth {id}")]);

    fakes.world.borrow_mut().eth_refused.clear();
    run(&fakes);
    assert_eq!(calls(&fakes, "sign_lock"), [format!("sign_lock {id}")]);
}

#[test]
fn a_failed_order_reread_does_not_price_the_lock() {
    let (world, id) = to_eth_order(placeholder_step(None));
    let fakes = Fakes::new(world);
    // The tick's first order listing succeeds. The re-read after `sign_eth` fails.
    fakes.world.borrow_mut().order_reads_left = Some(0);
    let report = fakes.tick();
    assert_eq!(calls(&fakes, "sign_eth"), [format!("sign_eth {id}")]);
    assert!(
        calls(&fakes, "sign_lock").is_empty(),
        "{:?}",
        report.entries
    );
}

#[test]
fn lock_fee_uses_the_placeholder_charge_from_the_same_tick() {
    let (mut world, id) = to_eth_order(placeholder_step(None));
    {
        let order = &mut world.orders.get_mut(&id).unwrap().order;
        order.authorized.eth_litoshis = 0;
        order.fee = 1_950_000;
        order.net = order.gross - order.fee;
    }
    world.eth_fees.max_fee_per_gas *= 2;
    world.eth_fees.max_priority_fee_per_gas *= 2;
    world.ltc_feerate = 1_000_000;
    let fakes = Fakes::new(world);

    run(&fakes);
    assert_eq!(calls(&fakes, "sign_eth"), [format!("sign_eth {id}")]);
    assert_eq!(calls(&fakes, "sign_lock"), [format!("sign_lock {id}")]);

    let order = fakes.world.borrow().orders[&id].order.clone();
    let bounds = fakes.world.borrow().fees.bounds.unwrap();
    let expected = super::rules::lock_miner_fee(
        &order,
        &[],
        &treasury_script(),
        1_000_000,
        bounds.gas.claim,
        bounds.gas.placeholder,
    )
    .expect("the lock still fits");
    assert_eq!(variants(&fakes, id)[0].miner_fee, expected);
    assert!(
        expected < 200_000,
        "the charged placeholder must bind the miner fee, got {expected}"
    );
}

#[test]
fn drives_an_order_to_ethereum_from_placeholder_to_delivered() {
    let (world, id) = to_eth_order(placeholder_step(None));
    let fakes = Fakes::new(world);

    run(&fakes);
    assert_eq!(calls(&fakes, "eth.broadcast"), ["eth.broadcast tx 0.0"]);
    assert_eq!(calls(&fakes, "sign_lock"), [format!("sign_lock {id}")]);
    assert_eq!(calls(&fakes, "spells.publish").len(), 1);
    let lock = variants(&fakes, id)[0].txid;
    assert_eq!(calls(&fakes, "ltc.broadcast").len(), 1);

    {
        let mut world = fakes.world.borrow_mut();
        world.eth_landed.insert(PLACEHOLDER);
        world.eth_nonce = 1;
        world.finalize_eth(ETH_BLOCK + 1);
    }
    run(&fakes);
    assert!(matches!(
        step(&fakes, id),
        Step::ToEth(ToEthStep::Lock {
            proven_at: Some(_),
            ..
        })
    ));

    let report = run(&fakes);
    assert_eq!(
        plan_of(&report, id),
        Some(Plan::Rebroadcast {
            txid: lock,
            replace: false
        })
    );
    assert_eq!(calls(&fakes, "sign_lock").len(), 1);

    fakes
        .world
        .borrow_mut()
        .set_seen(&lock, Seen::Confirmed(LTC_TIP));
    let report = run(&fakes);
    assert_eq!(
        plan_of(&report, id),
        Some(Plan::Wait(Wait::Final {
            txid: lock,
            height: LTC_TIP
        }))
    );
    assert!(calls(&fakes, "prove_ltc_final").is_empty());

    fakes.world.borrow_mut().ltc_tip = LTC_TIP + FINAL_DEPTH;
    run(&fakes);
    assert!(matches!(
        step(&fakes, id),
        Step::ToEth(ToEthStep::Claim { proof: None, .. })
    ));

    run(&fakes);
    assert_eq!(
        calls(&fakes, "prover.claim"),
        [format!("prover.claim {id}")]
    );
    assert_eq!(
        calls(&fakes, "eth.broadcast"),
        ["eth.broadcast tx 0.0", "eth.broadcast tx 1.0"]
    );
    run(&fakes);
    assert!(matches!(
        step(&fakes, id),
        Step::ToEth(ToEthStep::Claim { .. })
    ));

    {
        let mut world = fakes.world.borrow_mut();
        world.claimed.insert(id);
        world.eth_nonce = 2;
        world.finalize_eth(ETH_BLOCK + 2);
    }
    run(&fakes);
    assert!(matches!(
        step(&fakes, id),
        Step::ToEth(ToEthStep::Delivered {
            settled_at: None,
            ..
        })
    ));
    run(&fakes);
    assert!(matches!(
        step(&fakes, id),
        Step::ToEth(ToEthStep::Delivered {
            settled_at: Some(_),
            ..
        })
    ));

    let report = run(&fakes);
    assert_eq!(plan_of(&report, id), None);
    assert!(calls(&fakes, "credit_ltc").is_empty());
}

#[test]
fn drives_an_order_to_litecoin_from_beam_out_to_delivered() {
    let mut world = World::new();
    let earlier_lock = world.pay(
        3,
        &[
            (treasury_script(), 2_940),
            (scroll_script(), 6_000_000),
            (treasury_script(), 100_000),
        ],
        Seen::Confirmed(LTC_TIP - 100),
    );
    world.add_treasury(
        LtcOutPoint {
            txid: earlier_lock,
            vout: 2,
        },
        100_000,
        UtxoState::Available,
    );
    let anchor = LtcOutPoint {
        txid: world.pay(
            4,
            &[(treasury_script(), 50_000)],
            Seen::Confirmed(LTC_TIP - 90),
        ),
        vout: 0,
    };
    world.add_treasury(anchor, 50_000, UtxoState::Reserved(1));
    let utxo = EthUtxoRef {
        tx_id: [0xd1; 32],
        index: 0,
    };
    let beam_out = beam_out_tx_id(&[(utxo, DEPOSIT)], &anchor);
    world.eth_utxos.insert(ETH_DEPOSIT, vec![(utxo, DEPOSIT)]);
    let id = world.add_order(
        TO_LTC,
        &[(DepositId::Eth(utxo), DEPOSIT)],
        beam_out_step(anchor, beam_out),
    );
    let fakes = Fakes::new(world);

    run(&fakes);
    assert_eq!(calls(&fakes, "eth.broadcast"), ["eth.broadcast tx 0.0"]);

    {
        let mut world = fakes.world.borrow_mut();
        world.eth_landed.insert(beam_out);
        world.eth_utxos.clear();
        world.eth_nonce = 1;
        world.finalize_eth(ETH_BLOCK + 1);
    }
    run(&fakes);
    assert_eq!(
        calls(&fakes, "certify_beam_out"),
        [format!("certify_beam_out {id}")]
    );
    assert!(matches!(
        step(&fakes, id),
        Step::ToLtc(ToLtcStep::Unlock { .. })
    ));

    run(&fakes);
    assert_eq!(calls(&fakes, "sign_unlock"), [format!("sign_unlock {id}")]);
    let unlock = &variants(&fakes, id)[0];
    assert_eq!(
        unlock.scroll_inputs,
        [LtcOutPoint {
            txid: earlier_lock,
            vout: 1
        }]
    );
    let unlock = unlock.txid;

    {
        let mut world = fakes.world.borrow_mut();
        world.set_seen(&unlock, Seen::Confirmed(LTC_TIP));
        world.ltc_tip = LTC_TIP + FINAL_DEPTH;
    }
    run(&fakes);
    assert!(matches!(
        step(&fakes, id),
        Step::ToLtc(ToLtcStep::Delivered { settled: None, .. })
    ));
    run(&fakes);
    assert!(matches!(
        step(&fakes, id),
        Step::ToLtc(ToLtcStep::Delivered {
            settled: Some(_),
            ..
        })
    ));
    let report = run(&fakes);
    assert_eq!(plan_of(&report, id), None);
    assert!(calls(&fakes, "credit_ltc").is_empty());
}

#[test]
fn a_delivered_unlock_rebroadcasts_after_a_reorg_and_signs_no_replacement() {
    let (world, id) = unlock_order();
    let fakes = Fakes::new(world);
    run(&fakes);
    let unlock = variants(&fakes, id)[0].txid;
    fakes
        .world
        .borrow_mut()
        .set_seen(&unlock, Seen::Confirmed(LTC_TIP));
    run(&fakes);
    assert!(matches!(
        step(&fakes, id),
        Step::ToLtc(ToLtcStep::Delivered { settled: None, .. })
    ));
    {
        let mut world = fakes.world.borrow_mut();
        world.set_seen(&unlock, Seen::Dropped);
        world.ltc_feerate *= 2;
        world.now += 600;
    }
    let report = run(&fakes);
    assert_eq!(
        plan_of(&report, id),
        Some(Plan::Rebroadcast {
            txid: unlock,
            replace: false,
        })
    );
    assert_eq!(calls(&fakes, "sign_unlock").len(), 1);
}

#[test]
fn rebroadcasts_a_dropped_lock_variant_while_the_budget_waits() {
    let (world, id) = lock_order();
    let fakes = Fakes::new(world);
    run(&fakes);
    let lock = variants(&fakes, id)[0].txid;
    {
        let mut world = fakes.world.borrow_mut();
        world.set_seen(&lock, Seen::Dropped);
        world.now += 60;
    }
    let report = run(&fakes);
    assert_eq!(
        plan_of(&report, id),
        Some(Plan::Rebroadcast {
            txid: lock,
            replace: false
        })
    );
    assert_eq!(calls(&fakes, "sign_lock").len(), 1);
    assert_eq!(fakes.world.borrow().ltc[&lock].seen, Seen::Mempool);
}

#[test]
fn replaces_a_refused_lock_variant_at_a_higher_rate() {
    let (world, id) = lock_order();
    let fakes = Fakes::new(world);
    run(&fakes);
    let first = variants(&fakes, id)[0].clone();
    {
        let mut world = fakes.world.borrow_mut();
        world.set_seen(&first.txid, Seen::Dropped);
        world.ltc_refused.insert(first.txid);
        world.ltc_feerate *= 2;
        world.now += 700;
    }
    let report = run(&fakes);
    assert_eq!(
        plan_of(&report, id),
        Some(Plan::Rebroadcast {
            txid: first.txid,
            replace: true
        })
    );
    let signed = variants(&fakes, id);
    assert_eq!(signed.len(), 2);
    let second = &signed[1];
    assert!(
        u128::from(second.miner_fee) * u128::from(first.vsize_bound)
            > u128::from(first.miner_fee) * u128::from(second.vsize_bound)
    );
    assert_eq!(fakes.world.borrow().ltc[&second.txid].seen, Seen::Mempool);
}

#[test]
fn a_new_lock_variant_waits_for_a_higher_fee_rate() {
    let (world, id) = lock_order();
    let fakes = Fakes::new(world);
    run(&fakes);
    let first = variants(&fakes, id)[0].txid;
    {
        let mut world = fakes.world.borrow_mut();
        world.set_seen(&first, Seen::Dropped);
        world.ltc_refused.insert(first);
        world.now += 700;
    }
    let report = fakes.tick();
    let outcome = report
        .entries
        .iter()
        .find(|entry| matches!(entry.action, Action::Order { .. }))
        .map(|entry| entry.outcome.clone());
    assert!(matches!(outcome, Some(Outcome::Idle(_))), "{outcome:?}");
    assert_eq!(variants(&fakes, id).len(), 1);
}

#[test]
fn retries_a_busy_sign_lock_with_the_same_transaction() {
    let (mut world, id) = lock_order();
    world.sign_errors.push_back(BridgeError::Busy);
    let fakes = Fakes::new(world);
    run(&fakes);
    assert_eq!(calls(&fakes, "sign_lock").len(), 2);
    assert_eq!(calls(&fakes, "prover.lock").len(), 1);
    assert_eq!(variants(&fakes, id).len(), 1);
}

/// A tick whose every `sign_lock` or `sign_unlock` call left the new variant partly signed.
fn tick_leaving_a_partial_variant(fakes: &Fakes, id: OrderId) -> [u8; 32] {
    fakes.world.borrow_mut().partial_signs = TickConfig::default().sign_attempts;
    let report = fakes.tick();
    assert!(
        matches!(outcome_of(&report, id), Some(Outcome::Failed(_))),
        "{report:#?}"
    );
    let partial = variants(fakes, id);
    assert_eq!(partial.len(), 1);
    assert_eq!(partial[0].raw, None);
    assert!(calls(fakes, "ltc.broadcast").is_empty());
    partial[0].txid
}

#[test]
fn finishes_a_partly_signed_lock_at_unchanged_fees() {
    let (world, id) = lock_order();
    let fakes = Fakes::new(world);
    let txid = tick_leaving_a_partial_variant(&fakes, id);
    assert_eq!(calls(&fakes, "sign_lock").len(), 3);

    let report = run(&fakes);
    assert_eq!(plan_of(&report, id), Some(Plan::FinishVariant { txid }));
    assert_eq!(calls(&fakes, "sign_lock").len(), 4);
    assert_eq!(calls(&fakes, "prover.lock").len(), 1);
    assert_eq!(
        calls(&fakes, "ltc.broadcast"),
        [format!("ltc.broadcast {}", display_hex(&txid))]
    );
    assert!(variants(&fakes, id)[0].raw.is_some());
    assert_eq!(fakes.world.borrow().ltc[&txid].seen, Seen::Mempool);
}

#[test]
fn finishes_a_partly_signed_unlock_at_unchanged_fees() {
    let (world, id) = unlock_order();
    let fakes = Fakes::new(world);
    let txid = tick_leaving_a_partial_variant(&fakes, id);
    assert_eq!(calls(&fakes, "sign_unlock").len(), 3);

    let report = run(&fakes);
    assert_eq!(plan_of(&report, id), Some(Plan::FinishVariant { txid }));
    assert_eq!(calls(&fakes, "sign_unlock").len(), 4);
    assert_eq!(calls(&fakes, "prover.unlock").len(), 1);
    assert_eq!(fakes.world.borrow().ltc[&txid].seen, Seen::Mempool);
}

#[test]
fn a_partly_signed_variant_whose_bytes_were_lost_waits_for_the_budget() {
    let (world, id) = lock_order();
    let fakes = Fakes::new(world);
    let txid = tick_leaving_a_partial_variant(&fakes, id);
    fakes.world.borrow_mut().unsigned.clear();

    let report = run(&fakes);
    assert_eq!(plan_of(&report, id), Some(Plan::FinishVariant { txid }));
    let outcome = outcome_of(&report, id);
    assert!(
        matches!(&outcome, Some(Outcome::Idle(text)) if text.contains("not kept")),
        "{outcome:?}"
    );
    assert_eq!(calls(&fakes, "sign_lock").len(), 3);
    assert_eq!(calls(&fakes, "prover.lock").len(), 1);

    {
        let mut world = fakes.world.borrow_mut();
        world.ltc_feerate *= 2;
        world.now += 700;
    }
    run(&fakes);
    let signed = variants(&fakes, id);
    assert_eq!(signed.len(), 2);
    assert_eq!(
        fakes.world.borrow().ltc[&signed[1].txid].seen,
        Seen::Mempool
    );
}

#[test]
fn reaches_a_scroll_behind_more_spent_candidates_than_one_tick_looks_up() {
    let (mut world, id) = unlock_order();
    let spent = TickConfig::default().scroll_lookups + 8;
    let rests: Vec<LtcOutPoint> = (0..spent as u8)
        .map(|n| {
            let txid = [0x80 + n; 32];
            let unlock = LtcFinal {
                txid,
                block_height: LTC_TIP - 80,
                signature: b"final".to_vec(),
            };
            let deposit = DepositId::Eth(EthUtxoRef {
                tx_id: [0xe0; 32],
                index: n.into(),
            });
            world.add_order(
                TO_LTC,
                &[(deposit, DEPOSIT)],
                Step::ToLtc(ToLtcStep::Delivered {
                    unlock: txid,
                    anchor: LtcOutPoint {
                        txid: [0; 32],
                        vout: 0,
                    },
                    variants: vec![],
                    beam: crate::bridge::types::EthFinal { signature: vec![] },
                    settled: Some(unlock),
                }),
            );
            LtcOutPoint { txid, vout: 2 }
        })
        .collect();
    world.spend(&rests, Seen::Confirmed(LTC_TIP - 50));
    let fakes = Fakes::new(world);

    // The newer delivered unlocks come first, and this minute's window ends before the scroll.
    let report = run(&fakes);
    assert!(
        matches!(outcome_of(&report, id), Some(Outcome::Idle(_))),
        "{report:#?}"
    );
    assert!(calls(&fakes, "sign_unlock").is_empty());

    fakes.world.borrow_mut().now += 60;
    run(&fakes);
    assert_eq!(calls(&fakes, "sign_unlock").len(), 1);
    let signed = variants(&fakes, id);
    assert_eq!(signed.len(), 1);
    assert_eq!(
        fakes.world.borrow().ltc[&signed[0].txid].seen,
        Seen::Mempool
    );
}

#[test]
fn signs_a_replacement_when_fees_rise() {
    let current = World::new().current_eth_fees();
    let signs = SignBudget {
        variants: 1,
        last_signed_at: NOW - 700,
    };
    let (fakes, id) = held_nonce(below(current), 100, signs);
    let report = run(&fakes);
    assert_eq!(
        plan_of(&report, id),
        Some(Plan::Wait(Wait::Mined { nonce: 0 }))
    );
    assert_eq!(calls(&fakes, "sign_eth"), [format!("sign_eth {id}")]);
    assert_eq!(
        calls(&fakes, "eth.broadcast"),
        ["eth.broadcast tx 0.0", "eth.broadcast tx 0.1"]
    );
    assert!(calls(&fakes, "cancel_eth").is_empty());
}

#[test]
fn rebroadcasts_when_fees_hold() {
    let current = World::new().current_eth_fees();
    let signs = SignBudget {
        variants: 1,
        last_signed_at: NOW - 700,
    };
    let (fakes, _) = held_nonce(current, 100, signs);
    run(&fakes);
    assert!(calls(&fakes, "sign_eth").is_empty());
    assert_eq!(
        calls(&fakes, "eth.broadcast"),
        ["eth.broadcast tx 0.0", "eth.broadcast tx 0.0"]
    );
}

fn gas_outcome(report: &Report, nonce: u64) -> Option<Outcome> {
    report.entries.iter().find_map(|entry| match &entry.action {
        Action::Gas { nonce: at, .. } if *at == nonce => Some(entry.outcome.clone()),
        _ => None,
    })
}

#[test]
fn rebroadcasts_the_cancel_when_the_node_refuses_the_variant() {
    let current = World::new().current_eth_fees();
    let signs = SignBudget {
        variants: 1,
        last_signed_at: NOW - 700,
    };
    let (fakes, _) = held_nonce(current, 100, signs);
    {
        let mut world = fakes.world.borrow_mut();
        world.gas.get_mut(&0).unwrap().cancels.push(EthVariant {
            fees: current,
            digest: [0; 32],
            raw: Some(b"cancel 0.0".to_vec()),
            signed_at: NOW - 50,
        });
        world.eth_refused.insert(b"tx 0.0".to_vec());
    }
    let report = run(&fakes);
    assert_eq!(
        calls(&fakes, "eth.broadcast"),
        [
            "eth.broadcast tx 0.0",
            "eth.broadcast cancel 0.0",
            "eth.broadcast tx 0.0"
        ]
    );
    let outcome = gas_outcome(&report, 0);
    assert!(
        matches!(&outcome, Some(Outcome::Done(text)) if text.contains("insufficient funds")),
        "{outcome:?}"
    );

    fakes
        .world
        .borrow_mut()
        .eth_refused
        .insert(b"cancel 0.0".to_vec());
    let report = fakes.tick();
    let outcome = gas_outcome(&report, 0);
    assert!(
        matches!(
            &outcome,
            Some(Outcome::Failed(text)) if text.contains("cancel: ") && text.contains("variant: ")
        ),
        "{outcome:?}"
    );
}

#[test]
fn cancels_a_stuck_nonce_once_the_holder_cannot_sign() {
    let current = World::new().current_eth_fees();
    let spent = SignBudget {
        variants: 8,
        last_signed_at: NOW - 2_000,
    };
    let (fakes, _) = held_nonce(below(current), 2_000, spent);
    run(&fakes);
    assert!(calls(&fakes, "sign_eth").is_empty());
    assert_eq!(calls(&fakes, "cancel_eth"), ["cancel_eth 0"]);
    assert_eq!(
        calls(&fakes, "eth.broadcast"),
        ["eth.broadcast tx 0.0", "eth.broadcast cancel 0.0"]
    );
}

#[test]
fn signs_again_after_the_nonce_clears() {
    let current = World::new().current_eth_fees();
    let signs = SignBudget {
        variants: 1,
        last_signed_at: NOW - 100,
    };
    let (fakes, id) = held_nonce(current, 100, signs);
    {
        let mut world = fakes.world.borrow_mut();
        world.eth_nonce = 1;
        world.finalize_eth(ETH_BLOCK + 1);
    }
    run(&fakes);
    assert_eq!(calls(&fakes, "prove_eth"), [format!("prove_eth {id}")]);
    assert!(matches!(
        step(&fakes, id),
        Step::ToEth(ToEthStep::Lock {
            nonce: None,
            proven_at: None,
            ..
        })
    ));
    assert!(calls(&fakes, "sign_eth").is_empty());

    fakes.world.borrow_mut().now += 600;
    run(&fakes);
    assert_eq!(calls(&fakes, "sign_eth"), [format!("sign_eth {id}")]);
    assert!(matches!(
        step(&fakes, id),
        Step::ToEth(ToEthStep::Lock {
            nonce: Some(1),
            proven_at: None,
            ..
        })
    ));
    assert_eq!(calls(&fakes, "eth.broadcast"), ["eth.broadcast tx 1.0"]);
}

#[test]
fn stops_once_the_subrequest_budget_is_spent() {
    let (mut world, _) = to_eth_order(placeholder_step(None));
    world.ltc_down = Some("Too many subrequests.".to_string());
    let fakes = Fakes::new(world);
    let report = fakes.tick();
    assert!(report.ended_early);
    let last = report.entries.last().expect("an entry");
    assert!(matches!(last.action, Action::WatchLitecoin { .. }));
    assert!(matches!(last.outcome, Outcome::Failed(_)));
    assert!(calls(&fakes, "sign_eth").is_empty());
}

const HINTED_DEST: &str = "0xd0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0";
const HINTED_LTC_DEST: &str = "ltc1qhinted";

/// A world where `TO_ETH` is unstored and the relayer holds the hint for its deposit address.
fn hinted_to_eth() -> World {
    let mut world = World::new();
    let route = world.unstore(TO_ETH, HINTED_DEST);
    world
        .hints
        .insert(route.route.deposit, HINTED_DEST.to_string());
    world
}

#[test]
fn credits_a_first_litecoin_deposit_through_its_hint_then_drops_the_hint() {
    let mut world = hinted_to_eth();
    let txid = world.pay(1, &[(deposit_script(), DEPOSIT)], Seen::Mempool);
    world.open_steps.push_back(placeholder_step(None));
    let fakes = Fakes::new(world);
    run(&fakes);
    assert!(calls(&fakes, "credit_ltc").is_empty(), "not confirmed yet");
    fakes
        .world
        .borrow_mut()
        .set_seen(&txid, Seen::Confirmed(LTC_TIP));
    run(&fakes);
    assert_eq!(
        calls(&fakes, "credit_ltc"),
        [format!(
            "credit_ltc {} naming {HINTED_DEST}",
            crate::litecoin::display_hex(&txid)
        )]
    );
    assert!(fakes.world.borrow().stores(TO_ETH));
    assert!(calls(&fakes, "sign_eth").is_empty(), "driven next tick");
    run(&fakes);
    assert_eq!(calls(&fakes, "sign_eth"), ["sign_eth 1"]);
    assert_eq!(calls(&fakes, "hints.remove").len(), 1);
    assert!(fakes.world.borrow().hints.is_empty());
    assert_eq!(calls(&fakes, "credit_ltc").len(), 1);
}

#[test]
fn credits_a_first_ethereum_deposit_through_its_hint() {
    let mut world = World::new();
    let route = world.unstore(TO_LTC, HINTED_LTC_DEST);
    world
        .hints
        .insert(route.route.deposit, HINTED_LTC_DEST.to_string());
    let utxo = EthUtxoRef {
        tx_id: [0xd1; 32],
        index: 0,
    };
    world.eth_utxos.insert(ETH_DEPOSIT, vec![(utxo, DEPOSIT)]);
    let fakes = Fakes::new(world);
    run(&fakes);
    assert_eq!(
        calls(&fakes, "credit_eth"),
        [format!(
            "credit_eth {} naming {HINTED_LTC_DEST}",
            hex::encode(utxo.tx_id)
        )]
    );
    assert!(fakes.world.borrow().stores(TO_LTC));
    run(&fakes);
    assert_eq!(calls(&fakes, "credit_eth").len(), 1);
    assert!(fakes.world.borrow().hints.is_empty());
}

#[test]
fn credits_a_hinted_output_of_a_transaction_whose_other_output_is_credited() {
    let mut world = World::new();
    let other = vec![0x00, 0x14, 0x77, 0x77];
    let mut unstored = world.unstore(TO_ETH, HINTED_DEST);
    unstored.route.deposit = DepositAddress::Litecoin(other.clone());
    world.unstored = vec![unstored.clone()];
    let mut stored = unstored;
    stored.id = RouteId([7; 32]);
    stored.destination = String::new();
    stored.route.deposit = DepositAddress::Litecoin(deposit_script());
    world.routes.push(stored);
    let txid = world.pay(
        1,
        &[(deposit_script(), DEPOSIT), (other.clone(), DEPOSIT)],
        Seen::Confirmed(LTC_TIP - 30),
    );
    world.open_steps.push_back(placeholder_step(None));
    let fakes = Fakes::new(world);
    run(&fakes);
    assert_eq!(
        calls(&fakes, "credit_ltc").len(),
        1,
        "the stored route's output"
    );
    assert!(
        fakes.world.borrow().orders.contains_key(&1),
        "the credit opened its order"
    );
    fakes
        .world
        .borrow_mut()
        .hints
        .insert(DepositAddress::Litecoin(other), HINTED_DEST.to_string());
    run(&fakes);
    assert_eq!(
        calls(&fakes, "credit_ltc")[1],
        format!(
            "credit_ltc {} naming {HINTED_DEST}",
            crate::litecoin::display_hex(&txid)
        )
    );
    let world = fakes.world.borrow();
    assert!(world.stores(TO_ETH));
    assert!(
        world.held[&TO_ETH]
            .iter()
            .any(|deposit| { deposit.id == DepositId::Ltc(LtcOutPoint { txid, vout: 1 }) })
    );
}

#[test]
fn credits_a_batch_output_to_a_route_stored_after_the_batch_was_credited() {
    let mut world = World::new();
    let other = vec![0x00, 0x14, 0x77, 0x77];
    let mut unstored = world.unstore(TO_ETH, HINTED_DEST);
    unstored.route.deposit = DepositAddress::Litecoin(other.clone());
    world.unstored = vec![unstored.clone()];
    let mut stored = unstored;
    stored.id = RouteId([7; 32]);
    stored.destination = String::new();
    stored.route.deposit = DepositAddress::Litecoin(deposit_script());
    world.routes.push(stored);
    let txid = world.pay(
        1,
        &[(deposit_script(), DEPOSIT), (other, DEPOSIT)],
        Seen::Confirmed(LTC_TIP - 30),
    );
    world.open_steps.push_back(placeholder_step(None));
    let fakes = Fakes::new(world);
    run(&fakes);
    assert_eq!(calls(&fakes, "credit_ltc").len(), 1);

    {
        let mut world = fakes.world.borrow_mut();
        let route = world.unstored.remove(0);
        world.routes.push(route);
    }
    run(&fakes);
    assert_eq!(
        calls(&fakes, "credit_ltc")[1..],
        [format!("credit_ltc {}", display_hex(&txid))]
    );
    let world = fakes.world.borrow();
    assert!(
        world.held[&TO_ETH]
            .iter()
            .any(|deposit| { deposit.id == DepositId::Ltc(LtcOutPoint { txid, vout: 1 }) })
    );
}

#[test]
fn a_failing_hint_store_leaves_the_rest_of_the_tick() {
    let (mut world, _) = to_eth_order(placeholder_step(None));
    world.hints_down = Some("KV is down".to_string());
    let fakes = Fakes::new(world);
    let report = fakes.tick();
    assert!(!report.ended_early);
    assert!(report.entries.iter().any(|entry| {
        matches!(entry.action, Action::Hints) && matches!(entry.outcome, Outcome::Failed(_))
    }));
    assert_eq!(calls(&fakes, "sign_eth"), ["sign_eth 1"]);
    assert!(fakes.world.borrow().violations.is_empty());
}

#[test]
fn reads_hints_after_driving_the_orders() {
    let (mut world, _) = to_eth_order(placeholder_step(None));
    world.hints.insert(
        DepositAddress::Litecoin(vec![0x00, 0x14, 0x55]),
        HINTED_DEST.to_string(),
    );
    let fakes = Fakes::new(world);
    run(&fakes);
    let world = fakes.world.borrow();
    let at = |call: &str| {
        world
            .calls
            .iter()
            .position(|logged| logged.starts_with(call))
    };
    assert!(at("sign_eth").unwrap() < at("hints.next").unwrap());
}

#[test]
fn reaches_a_hint_behind_a_full_batch_on_the_next_tick() {
    let mut world = hinted_to_eth();
    // Ethereum hint keys sort before Litecoin ones, so these fill the first batch.
    for n in 0..TickConfig::default().hints_watched as u16 {
        let mut owner = [0xee; 20];
        owner[..2].copy_from_slice(&n.to_be_bytes());
        world.hints.insert(
            DepositAddress::Ethereum(EthAddress(owner)),
            HINTED_LTC_DEST.to_string(),
        );
    }
    let txid = world.pay(
        1,
        &[(deposit_script(), DEPOSIT)],
        Seen::Confirmed(LTC_TIP - 30),
    );
    world.open_steps.push_back(placeholder_step(None));
    let fakes = Fakes::new(world);
    run(&fakes);
    assert!(calls(&fakes, "credit_ltc").is_empty());

    run(&fakes);
    assert_eq!(
        calls(&fakes, "credit_ltc"),
        [format!(
            "credit_ltc {} naming {HINTED_DEST}",
            display_hex(&txid)
        )]
    );
    assert!(fakes.world.borrow().stores(TO_ETH));
}

/// Hints that were never paid lead the batch and use up every tick's subrequests, as a flood of
/// unpaid registrations would. Each tick starts the batch somewhere else, so the paid hint
/// behind them is still credited.
#[test]
fn reaches_a_paid_hint_behind_unpaid_ones_that_use_up_each_tick() {
    let world = |unpaid: u8| {
        let mut world = hinted_to_eth();
        // These scripts sort before the paid deposit's `0014…` one.
        for n in 0..unpaid {
            world.hints.insert(
                DepositAddress::Litecoin(vec![0x00, 0x13, n]),
                HINTED_DEST.to_string(),
            );
        }
        let txid = world.pay(
            1,
            &[(deposit_script(), DEPOSIT)],
            Seen::Confirmed(LTC_TIP - 30),
        );
        world.open_steps.push_back(placeholder_step(None));
        world.script_reads_left = Some(u32::MAX);
        (world, txid)
    };
    let (mut unhinted, _) = world(0);
    unhinted.hints.clear();
    let unhinted = Fakes::new(unhinted);
    run(&unhinted);
    let before_hints = u32::MAX - unhinted.world.borrow().script_reads_left.unwrap();

    let (world, txid) = world(20);
    let fakes = Fakes::new(world);
    for _ in 0..20 {
        fakes.world.borrow_mut().script_reads_left = Some(before_hints + 5);
        let report = fakes.tick();
        if !calls(&fakes, "credit_ltc").is_empty() {
            break;
        }
        assert!(report.ended_early);
        fakes.world.borrow_mut().now += 60;
    }
    assert_eq!(
        calls(&fakes, "credit_ltc"),
        [format!(
            "credit_ltc {} naming {HINTED_DEST}",
            display_hex(&txid)
        )]
    );
}

#[test]
fn unlock_skips_a_beam_out_hash_with_no_receipt() {
    let (mut world, id) = unlock_order();
    let fees = world.current_eth_fees();
    world.add_gas(0, id, fees, NOW);
    world.missing_receipts.insert(keccak256(b"tx 0.0").0);
    world
        .gas
        .get_mut(&0)
        .expect("the beam-out nonce")
        .variants
        .push(EthVariant {
            fees,
            digest: [0; 32],
            raw: Some(b"tx 0.1".to_vec()),
            signed_at: NOW,
        });
    let fakes = Fakes::new(world);
    run(&fakes);
    assert_eq!(calls(&fakes, "sign_unlock"), [format!("sign_unlock {id}")]);
}

#[test]
fn a_missing_record_scan_resumes_from_the_saved_cursor() {
    let (mut world, id) = unlock_order();
    let beam = *world.beam_outs.get(&id).expect("the certified beam-out");
    world.hidden_records.insert(beam);
    world.hidden_records.insert([0xd1; 32]);
    world.eth.latest_block = Some(2_500);
    let fakes = Fakes::new(world);

    let report = fakes.tick();
    assert!(!report.failed(), "{:?}", report.entries);
    assert!(calls(&fakes, "sign_unlock").is_empty());
    let cursor = fakes
        .world
        .borrow()
        .scan_cursors
        .get(&beam)
        .copied()
        .expect("a saved scan cursor");
    assert!(cursor < 2_500, "{cursor}");
    assert_eq!(fakes.world.borrow().cursor_writes, 1);

    let before = calls(&fakes, "eth.record").len();
    fakes.world.borrow_mut().hidden_records.clear();
    run(&fakes);
    assert_eq!(calls(&fakes, "sign_unlock"), [format!("sign_unlock {id}")]);
    let resumed = &calls(&fakes, "eth.record")[before];
    assert!(
        resumed.contains(&format!(" {cursor}")),
        "resumed at {resumed}, cursor {cursor}"
    );
}

#[test]
fn drops_a_reorged_litecoin_deposit_and_abandons_its_order() {
    let mut world = World::new();
    let txid = world.pay(1, &[(deposit_script(), DEPOSIT)], Seen::Confirmed(LTC_TIP));
    world.open_steps.push_back(placeholder_step(None));
    world
        .sign_errors
        .extend(std::iter::repeat_n(BridgeError::Busy, 8));
    let fakes = Fakes::new(world);
    let opened = fakes.tick();
    assert!(!opened.ended_early, "{opened:?}");
    assert_eq!(calls(&fakes, "credit_ltc").len(), 1);
    assert_eq!(calls(&fakes, "sign_eth"), ["sign_eth 1"]);
    assert!(
        variants(&fakes, 1)
            .iter()
            .all(|variant| variant.raw.is_none())
    );
    fakes.world.borrow_mut().set_seen(&txid, Seen::Dropped);
    run(&fakes);
    assert_eq!(
        calls(&fakes, "drop_ltc_credit"),
        [format!("drop_ltc_credit {}", display_hex(&txid))]
    );
    assert!(matches!(
        step(&fakes, 1),
        Step::ToEth(ToEthStep::Abandoned { nonce: Some(0) })
    ));
    assert!(
        fakes
            .world
            .borrow()
            .held
            .values()
            .flatten()
            .next()
            .is_none()
    );
}

#[test]
fn recovers_surviving_deposits_of_a_signed_lock_after_a_reorg() {
    let mut world = World::new();
    let missing = world.pay(1, &[(deposit_script(), DEPOSIT)], Seen::Confirmed(LTC_TIP));
    let survivor = world.pay(2, &[(deposit_script(), DEPOSIT)], Seen::Confirmed(LTC_TIP));
    let missing_out = LtcOutPoint {
        txid: missing,
        vout: 0,
    };
    let survivor_out = LtcOutPoint {
        txid: survivor,
        vout: 0,
    };
    let lock = world.spend(&[missing_out, survivor_out], Seen::Mempool);
    let lock_raw = world.ltc[&lock].raw.clone();
    let id = world.add_order(
        TO_ETH,
        &[
            (DepositId::Ltc(missing_out), DEPOSIT),
            (DepositId::Ltc(survivor_out), DEPOSIT),
        ],
        Step::ToEth(ToEthStep::Lock {
            placeholder: EthUtxoRef {
                tx_id: PLACEHOLDER,
                index: 0,
            },
            salt: [0; 32],
            nonce: None,
            proven_at: Some(ETH_BLOCK),
            variants: vec![LtcSigned {
                txid: lock,
                raw: Some(lock_raw),
                inputs: vec![],
                miner_fee: 1_000,
                vsize_bound: 200,
                scroll_inputs: vec![],
                signed_at: NOW,
            }],
            lock: None,
            placeholder_signs: SignBudget::default(),
        }),
    );
    world.set_seen(&missing, Seen::Dropped);
    world.set_seen(&lock, Seen::Dropped);
    let fakes = Fakes::new(world);
    run(&fakes);
    assert_eq!(
        calls(&fakes, "sign_lock_recovery"),
        [format!("sign_lock_recovery {id}")]
    );
    assert!(matches!(
        step(&fakes, id),
        Step::ToEth(ToEthStep::Recover { .. })
    ));
    let sweep = match step(&fakes, id) {
        Step::ToEth(ToEthStep::Recover { sweeps, .. }) => sweeps[0].txid,
        other => panic!("{other:?}"),
    };
    {
        let mut world = fakes.world.borrow_mut();
        world.set_seen(&sweep, Seen::Confirmed(LTC_TIP));
        world.ltc_tip = LTC_TIP + FINAL_DEPTH;
    }
    let report = run(&fakes);
    assert!(
        matches!(
            step(&fakes, id),
            Step::ToEth(ToEthStep::Abandoned { nonce: None })
        ),
        "{:?} {:?}",
        step(&fakes, id),
        report.entries
    );
    assert_eq!(
        calls(&fakes, "prove_lock_recovery"),
        [format!("prove_lock_recovery {id}")]
    );
}

#[test]
fn a_confirmed_recovery_sweep_is_not_replaced() {
    let mut world = World::new();
    let missing = world.pay(1, &[(deposit_script(), DEPOSIT)], Seen::Confirmed(LTC_TIP));
    let survivor = world.pay(2, &[(deposit_script(), DEPOSIT)], Seen::Confirmed(LTC_TIP));
    let missing_out = LtcOutPoint {
        txid: missing,
        vout: 0,
    };
    let survivor_out = LtcOutPoint {
        txid: survivor,
        vout: 0,
    };
    let lock = world.spend(&[missing_out, survivor_out], Seen::Mempool);
    let lock_raw = world.ltc[&lock].raw.clone();
    let id = world.add_order(
        TO_ETH,
        &[
            (DepositId::Ltc(missing_out), DEPOSIT),
            (DepositId::Ltc(survivor_out), DEPOSIT),
        ],
        Step::ToEth(ToEthStep::Lock {
            placeholder: EthUtxoRef {
                tx_id: PLACEHOLDER,
                index: 0,
            },
            salt: [0; 32],
            nonce: None,
            proven_at: Some(ETH_BLOCK),
            variants: vec![LtcSigned {
                txid: lock,
                raw: Some(lock_raw),
                inputs: vec![],
                miner_fee: 1_000,
                vsize_bound: 200,
                scroll_inputs: vec![],
                signed_at: NOW,
            }],
            lock: None,
            placeholder_signs: SignBudget::default(),
        }),
    );
    world.set_seen(&missing, Seen::Dropped);
    world.set_seen(&lock, Seen::Dropped);
    let fakes = Fakes::new(world);
    run(&fakes);
    let sweep = match step(&fakes, id) {
        Step::ToEth(ToEthStep::Recover { sweeps, .. }) => sweeps[0].txid,
        other => panic!("{other:?}"),
    };
    fakes
        .world
        .borrow_mut()
        .set_seen(&sweep, Seen::Confirmed(LTC_TIP));
    let before = calls(&fakes, "sign_lock_recovery").len();
    run(&fakes);
    assert_eq!(calls(&fakes, "sign_lock_recovery").len(), before);
    assert!(matches!(
        step(&fakes, id),
        Step::ToEth(ToEthStep::Recover { .. })
    ));
}
