use bitcoin::{Transaction, consensus::deserialize, hashes::Hash};

use super::harness::*;
use crate::{
    audit::AuditEvent,
    ecdsa::DerivationPath,
    eth::{self, EthAddress, EthUtxoRef},
    fees::{FeeBounds, FeeInputs, GasLimits, Posted},
    light::fixtures::{self as light_fx, Attestation, FULU_START_SLOT},
    ltc::{self, fixtures as ltc_fx},
    model::{
        Controls, DepositId, Destination, LtcOutPoint, LtcUtxo, RouteId, UtxoState, Withdrawal,
    },
    orders::{self as engine, Credited, Error},
    state,
};

fn controller_actions() -> Vec<String> {
    audit_log()
        .into_iter()
        .filter_map(|entry| match entry.event {
            AuditEvent::ControllerAction { detail } => Some(detail),
            _ => None,
        })
        .collect()
}

fn cold_address() -> (bitcoin::ScriptBuf, String) {
    cold_address_of(0x77)
}

fn cold_address_of(secret: u8) -> (bitcoin::ScriptBuf, String) {
    let script = ltc::p2wpkh_script(&ltc_fx::public_key(&[secret; 32]));
    let text = ltc::address_of(&script, ltc::Network::Mainnet).expect("P2WPKH has an address");
    (script, text)
}

fn redirects() -> Vec<AuditEvent> {
    audit_log()
        .into_iter()
        .map(|entry| entry.event)
        .filter(|event| matches!(event, AuditEvent::WithdrawalRedirected { .. }))
        .collect()
}

fn withdraw(b: &Bridge, outpoints: &[LtcOutPoint]) -> Result<Vec<u8>, Error> {
    b.as_controller(|host| block_on(engine::withdraw_treasury(host, outpoints.to_vec())))
}

fn unauthorized<T: std::fmt::Debug>(result: Result<T, Error>) -> bool {
    matches!(result, Err(Error::Unauthorized))
}

#[test]
fn relayer_methods_refuse_other_callers() {
    let b = Bridge::new();
    let host = &b.host;
    host.caller.set(stranger());
    let proof = finality_proof(&payment(0xd1, &treasury_script(), &[10_000]));
    let utxo = EthUtxoRef {
        tx_id: [0xe1; 32],
        index: 0,
    };
    let proofs = || b.chain.proofs(&[]);
    assert!(unauthorized(block_on(engine::credit_ltc(
        host,
        proof.clone(),
        None,
        vec![]
    ))));
    assert!(unauthorized(engine::drop_ltc_credit(host, [0xd1; 32])));
    assert!(unauthorized(block_on(engine::credit_eth(
        host,
        utxo,
        proofs(),
        None
    ))));
    assert!(unauthorized(block_on(engine::open_order(
        host,
        RouteId([0; 32])
    ))));
    assert!(unauthorized(block_on(engine::sign_eth(host, 0, None))));
    assert!(unauthorized(block_on(engine::cancel_eth(host, 0))));
    assert!(unauthorized(block_on(engine::prove_eth(host, 0, proofs()))));
    assert!(unauthorized(engine::report_delivered(host, 0, [0; 32])));
    assert!(unauthorized(block_on(engine::prove_implementation(
        host,
        proofs()
    ))));
    assert!(unauthorized(block_on(engine::sign_lock(
        host,
        0,
        vec![],
        vec![]
    ))));
    assert!(unauthorized(block_on(engine::prove_ltc_final(
        host,
        0,
        proof.clone()
    ))));
    assert!(unauthorized(block_on(engine::sign_lock_recovery(
        host,
        0,
        vec![]
    ))));
    assert!(unauthorized(block_on(engine::prove_lock_recovery(
        host, 0, proof
    ))));
    assert!(unauthorized(block_on(engine::certify_beam_out(
        host, 0, None
    ))));
    assert!(unauthorized(block_on(engine::sign_unlock(
        host,
        0,
        vec![],
        vec![],
        vec![]
    ))));
    assert!(unauthorized(engine::post_fee_inputs(host, fee_inputs())));
    assert!(unauthorized(engine::submit_eth_updates(
        host,
        vec![],
        vec![]
    )));
    assert_eq!(host.certified.borrow().len(), 0);
    assert_eq!(b.signed_digests().len(), 0);
}

#[test]
fn controller_methods_refuse_relayers() {
    let b = Bridge::new();
    let host = &b.host;
    for caller in [relayer(), stranger()] {
        host.caller.set(caller);
        assert!(unauthorized(engine::set_relayers(host, vec![caller])));
        assert!(unauthorized(engine::set_fee_bounds(host, bounds())));
        assert!(unauthorized(engine::set_eth_checkpoint(
            host,
            vec![],
            vec![0; 32]
        )));
        assert!(unauthorized(engine::set_implementation(
            host,
            implementation().to_string(),
            verifier_pubkey()
        )));
        assert!(unauthorized(engine::set_cold_address(
            host,
            cold_address().1
        )));
        assert!(unauthorized(engine::reset_sign_budget(host, 0)));
        assert!(unauthorized(engine::reset_delivery(host, 0)));
        assert!(unauthorized(engine::reset_recovery_sweeps(host, 0)));
        assert!(unauthorized(block_on(engine::withdraw_treasury(
            host,
            vec![]
        ))));
    }
    assert_eq!(state::controls().relayers, [relayer()]);
    assert_eq!(state::controls().cold, None);
}

#[test]
fn every_controller_change_is_audited() {
    let b = Bridge::new();
    let route = b.route_to(Destination::Ethereum(user())).1;
    let tx = payment(0xd1, &deposit_script(&route), &[60_000_000]);
    let id = b.credit_ltc(&tx).unwrap().orders[0];
    let before = controller_actions().len();
    let exec = light_fx::block(FULU_START_SLOT + 64, 5_000, [0; 32]);
    let (bootstrap, root) = light_fx::bootstrap(&exec);
    let funding = payment(0xa0, &treasury_script(), &[300_000]);
    b.credit_ltc(&funding).unwrap();
    b.as_controller(|host| {
        engine::set_relayers(host, vec![relayer(), stranger()]).unwrap();
        engine::set_fee_bounds(host, bounds()).unwrap();
        assert_eq!(
            engine::set_eth_checkpoint(host, bootstrap, root.to_vec()),
            Ok(5_000)
        );
        engine::set_implementation(host, implementation().to_string(), verifier_pubkey()).unwrap();
        engine::set_cold_address(host, cold_address().1).unwrap();
        engine::reset_sign_budget(host, id).unwrap();
    });
    withdraw(&b, &[outpoint(&funding, 0)]).unwrap();
    let actions = controller_actions();
    let names: Vec<&str> = actions[before..]
        .iter()
        .map(|detail| detail.split(' ').next().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "set_relayers",
            "set_fee_bounds",
            "set_eth_checkpoint",
            "set_implementation",
            "set_cold_address",
            "reset_sign_budget",
            "withdraw_treasury",
        ]
    );
}

#[test]
fn controller_methods_leave_destinations_and_amounts_alone() {
    let b = Bridge::new();
    let (to_eth, route) = b.route_to(Destination::Ethereum(user()));
    let (to_ltc, _) = b.route_to(Destination::Litecoin(payout_script().to_bytes()));
    let tx = payment(0xd1, &deposit_script(&route), &[60_000_000]);
    let id = b.credit_ltc(&tx).unwrap().orders[0];
    let routes = [to_eth, to_ltc].map(|id| state::route(&id));
    let order = b.order(id);
    b.as_controller(|host| {
        engine::set_relayers(host, vec![]).unwrap();
        engine::set_fee_bounds(host, bounds()).unwrap();
        engine::set_implementation(host, user().to_string(), verifier_pubkey()).unwrap();
        engine::set_cold_address(host, cold_address().1).unwrap();
        engine::reset_sign_budget(host, id).unwrap();
    });
    assert_eq!([to_eth, to_ltc].map(|id| state::route(&id)), routes);
    assert_eq!(b.order(id), order);
}

#[test]
fn fee_inputs_carry_the_canister_time() {
    let b = Bridge::new();
    let inputs = FeeInputs {
        proving: 7_000,
        ..fee_inputs()
    };
    b.post(30, inputs);
    assert_eq!(
        state::fee_state().posted,
        Some(Posted {
            inputs,
            at: b.host.now.get(),
        })
    );
    assert!(matches!(
        audit_log().last().unwrap().event,
        AuditEvent::FeeInputsAccepted { .. }
    ));
}

#[test]
fn inverted_fee_bounds_are_refused() {
    let b = Bridge::new();
    let inverted = FeeBounds {
        min: bounds().max,
        max: bounds().min,
        ..bounds()
    };
    assert!(matches!(
        b.as_controller(|host| engine::set_fee_bounds(host, inverted)),
        Err(Error::Rejected(_))
    ));
    assert_eq!(state::fee_state().bounds, Some(bounds()));
}

#[test]
fn fee_bounds_that_price_a_network_fee_at_zero_are_refused() {
    let b = Bridge::new();
    let free_gas = FeeBounds {
        min: FeeInputs {
            eth_max_fee_per_gas: 0,
            ..bounds().min
        },
        ..bounds()
    };
    let no_claim_gas = FeeBounds {
        gas: GasLimits {
            claim: 0,
            ..bounds().gas
        },
        ..bounds()
    };
    for zero in [free_gas, no_claim_gas] {
        assert!(matches!(
            b.as_controller(|host| engine::set_fee_bounds(host, zero)),
            Err(Error::Rejected(_))
        ));
        assert_eq!(state::fee_state().bounds, Some(bounds()));
    }
    let cheaper = FeeBounds {
        min: FeeInputs {
            eth_max_fee_per_gas: 2,
            ..bounds().min
        },
        ..bounds()
    };
    b.as_controller(|host| engine::set_fee_bounds(host, cheaper))
        .unwrap();
    assert_eq!(state::fee_state().bounds, Some(cheaper));
}

#[test]
fn the_light_client_takes_checkpoints_and_updates() {
    let b = Bridge::new();
    let checkpoint = light_fx::block(FULU_START_SLOT + 64, 5_000, [0; 32]);
    let (bootstrap, root) = light_fx::bootstrap(&checkpoint);
    assert!(matches!(
        b.as_controller(|host| engine::set_eth_checkpoint(
            host,
            bootstrap.clone(),
            root[1..].to_vec()
        )),
        Err(Error::Rejected(_))
    ));
    assert!(matches!(
        b.as_controller(|host| engine::set_eth_checkpoint(host, bootstrap.clone(), vec![0xaa; 32])),
        Err(Error::Rejected(_))
    ));
    assert_eq!(
        b.as_controller(|host| engine::set_eth_checkpoint(host, bootstrap, root.to_vec())),
        Ok(5_000)
    );

    let next = light_fx::block(checkpoint.slot + 32, 5_032, [0; 32]);
    let finality = light_fx::finality_update(&next, Attestation::after(&next));
    b.host.now.set(light_fx::time_of(next.slot + 2));
    assert_eq!(
        engine::submit_eth_updates(&b.host, vec![], finality.clone()),
        Ok(5_032)
    );
    assert_eq!(
        engine::submit_eth_updates(&b.host, vec![], finality),
        Ok(5_032)
    );
    assert!(matches!(
        engine::submit_eth_updates(&b.host, vec![], vec![1, 2, 3]),
        Err(Error::Rejected(_))
    ));
}

#[test]
fn implementation_proofs_only_move_forward() {
    let mut b = Bridge::new();
    b.prove_implementation();
    let proved = state::eth_state().implementation;
    let count = |log: &[crate::audit::AuditEntry]| {
        log.iter()
            .filter(|entry| matches!(entry.event, AuditEvent::ImplementationProved { .. }))
            .count()
    };
    let before = count(&audit_log());
    block_on(engine::prove_implementation(
        &b.host,
        b.chain.proofs(&[IMPLEMENTATION_SLOT]),
    ))
    .unwrap();
    assert_eq!(state::eth_state().implementation, proved);
    assert_eq!(count(&audit_log()), before);
    assert_eq!(
        proved.map(|proof| proof.address()),
        Some(Some(implementation()))
    );
}

#[test]
fn the_confirmed_nonce_comes_from_the_newest_proven_block() {
    let mut b = Bridge::new();
    b.chain.set_gas_nonce(3);
    b.prove_implementation();
    let newest = b.chain.block;
    b.chain.set_gas_nonce(1);
    b.chain.block -= 2;
    b.chain.finalize();
    block_on(engine::prove_implementation(
        &b.host,
        b.chain.proofs(&[IMPLEMENTATION_SLOT]),
    ))
    .unwrap();
    let eth_state = state::eth_state();
    assert_eq!(
        (eth_state.confirmed_nonce, eth_state.confirmed_block),
        (3, newest)
    );
}

fn routes_opened() -> usize {
    audit_log()
        .iter()
        .filter(|entry| matches!(entry.event, AuditEvent::RouteOpened { .. }))
        .count()
}

#[test]
fn open_route_derives_the_deposit_address_and_writes_nothing() {
    let b = Bridge::new();
    let logged = audit_log().len();
    for _ in 0..3 {
        let (id, to_eth) = b.route_to(Destination::Ethereum(user()));
        let path = DerivationPath::ltc_deposit(&user());
        assert_eq!(to_eth.deposit_key.0, public_key(&path));
        assert_eq!(
            deposit_script(&to_eth),
            ltc::p2wpkh_script(&public_key(&path))
        );
        assert_eq!(state::route(&id), None);
        assert_eq!(state::route_paid_by(&to_eth.deposit), None);

        let (id, to_ltc) = b.route_to(Destination::Litecoin(payout_script().to_bytes()));
        let path = DerivationPath::eth_deposit(&payout_script());
        assert_eq!(
            deposit_owner(&to_ltc),
            eth::address_of(&public_key(&path)).unwrap()
        );
        assert_eq!(state::route(&id), None);
        assert_eq!(state::route_paid_by(&to_ltc.deposit), None);
    }
    assert_eq!(state::routes(None, u64::MAX), vec![]);
    assert_eq!(audit_log().len(), logged);
}

#[test]
fn a_route_is_stored_at_its_first_credit() {
    let b = Bridge::new();
    let (id, route) = b.route_to(Destination::Ethereum(user()));
    b.credit_ltc(&payment(0xd1, &deposit_script(&route), &[60_000_000]))
        .unwrap();
    assert_eq!(state::route(&id), Some(route.clone()));
    assert_eq!(state::route_paid_by(&route.deposit), Some(id));
    assert_eq!(routes_opened(), 1);

    let unnamed = payment(0xd2, &deposit_script(&route), &[60_000_000]);
    block_on(engine::credit_ltc(
        &b.host,
        finality_proof(&unnamed),
        None,
        vec![],
    ))
    .unwrap();
    assert_eq!(
        state::deposit(&DepositId::Ltc(outpoint(&unnamed, 0))).map(|deposit| deposit.route),
        Some(id)
    );
    b.credit_ltc(&payment(0xd3, &deposit_script(&route), &[60_000_000]))
        .unwrap();
    assert_eq!(routes_opened(), 1);
}

#[test]
fn outputs_that_repeat_a_destination_store_its_route_once() {
    let b = Bridge::new();
    let (id, route) = b.route_to(Destination::Ethereum(user()));
    let tx = payment(0xd1, &deposit_script(&route), &[60_000_000; 3]);
    assert_eq!(b.destinations(&tx), vec![user(); 3]);
    b.credit_ltc(&tx).unwrap();
    assert_eq!(routes_opened(), 1);
    for vout in 0..3 {
        assert_eq!(
            state::deposit(&DepositId::Ltc(outpoint(&tx, vout))).map(|deposit| deposit.route),
            Some(id)
        );
    }
}

#[test]
fn a_deposit_to_an_unnamed_unknown_address_is_not_credited() {
    let b = Bridge::new();
    let (id, route) = b.route_to(Destination::Ethereum(user()));
    let tx = payment(0xd1, &deposit_script(&route), &[60_000_000]);
    let credit = |destinations: Vec<EthAddress>| {
        block_on(engine::credit_ltc(
            &b.host,
            finality_proof(&tx),
            None,
            destinations,
        ))
    };
    assert_eq!(credit(vec![]), Ok(Credited::default()));
    assert_eq!(credit(vec![implementation()]), Ok(Credited::default()));
    assert!(matches!(
        credit(vec![implementation(), user()]),
        Err(Error::Rejected(_))
    ));
    assert_eq!(state::route(&id), None);
    assert_eq!(b.host.certified.borrow().len(), 0);

    assert_eq!(
        credit(vec![user()]).unwrap().deposits,
        [DepositId::Ltc(outpoint(&tx, 0))]
    );
}

#[test]
fn routes_wait_for_a_root_key_the_gas_wallet_key_confirms() {
    let b = Bridge::new();
    state::set_controls(Controls {
        root_key: None,
        ..state::controls()
    });
    let dest = Destination::Ethereum(user());
    assert!(matches!(
        engine::open_route(dest.clone()),
        Err(Error::Waiting(_))
    ));
    let funding = payment(0xa0, &treasury_script(), &[300_000]);
    b.host.wrong_gas_wallet_key.set(true);
    assert!(matches!(b.credit_ltc(&funding), Err(Error::Call(_))));
    assert_eq!(state::controls().root_key, None);
    assert!(matches!(
        engine::open_route(dest.clone()),
        Err(Error::Waiting(_))
    ));

    b.host.wrong_gas_wallet_key.set(false);
    b.credit_ltc(&funding).unwrap();
    let requests = b.host.key_requests.borrow().len();
    let (_, route) = b.route_to(dest);
    b.credit_ltc(&payment(0xd1, &deposit_script(&route), &[60_000_000]))
        .unwrap();
    assert_eq!(b.host.key_requests.borrow().len(), requests);
}

#[test]
fn a_quote_prices_at_the_current_fee_inputs() {
    let b = Bridge::new();
    let dest = Destination::Ethereum(user());
    let quoted = |now| engine::quote(&dest, now).map(|quote| quote.inputs);
    assert_eq!(quoted(b.host.now.get()), Some(fee_inputs()));
    let inputs = FeeInputs {
        proving: 9_000,
        ..fee_inputs()
    };
    b.post(1, inputs);
    assert_eq!(quoted(b.host.now.get()), Some(inputs));
    assert_eq!(quoted(b.host.now.get() + bounds().max_age_secs + 1), None);
}

#[test]
fn withdrawal_sweeps_available_treasury_utxos_to_the_cold_address() {
    let b = Bridge::new();
    let funding = payment(0xa0, &treasury_script(), &[300_000, 200_000]);
    b.credit_ltc(&funding).unwrap();
    let (cold, text) = cold_address();
    b.as_controller(|host| engine::set_cold_address(host, text))
        .unwrap();
    assert_eq!(state::controls().cold, Some(cold.to_bytes()));

    let outpoints = [outpoint(&funding, 0), outpoint(&funding, 1)];
    let raw = withdraw(&b, &outpoints).unwrap();
    let tx: Transaction = deserialize(&raw).unwrap();
    assert_eq!(tx.output.len(), 1);
    assert_eq!(tx.output[0].script_pubkey, cold);
    let spent: Vec<LtcOutPoint> = tx
        .input
        .iter()
        .map(|input| LtcOutPoint::from(input.previous_output))
        .collect();
    assert_eq!(spent, outpoints);
    for (index, value) in [300_000, 200_000].into_iter().enumerate() {
        ltc_fx::verify_p2wpkh_input(&tx, index, &pay(value, &treasury_script())).unwrap();
    }
    assert_withdrawn(&outpoints, &tx);
    assert_eq!(
        state::withdrawal(&tx.compute_txid().to_byte_array()),
        Some(Withdrawal {
            to: cold.to_bytes()
        })
    );
    assert_eq!(redirects(), []);
}

fn assert_withdrawn(outpoints: &[LtcOutPoint], tx: &Transaction) {
    let txid = tx.compute_txid().to_byte_array();
    for outpoint in outpoints {
        assert_eq!(
            state::treasury_utxo(outpoint).unwrap().state,
            UtxoState::Withdrawn(txid)
        );
    }
    let detail = controller_actions().pop().unwrap();
    let recorded = hex::decode(detail.rsplit(' ').next().unwrap()).unwrap();
    assert_eq!(&deserialize::<Transaction>(&recorded).unwrap(), tx);
}

fn miner_fee(tx: &Transaction, input_values: u64) -> u64 {
    input_values - tx.output[0].value.to_sat()
}

#[test]
fn a_stuck_withdrawal_is_replaced_at_a_higher_fee_rate() {
    let b = Bridge::new();
    let funding = payment(0xa0, &treasury_script(), &[300_000, 200_000]);
    b.credit_ltc(&funding).unwrap();
    let (cold, text) = cold_address();
    b.as_controller(|host| engine::set_cold_address(host, text))
        .unwrap();
    let outpoints = [outpoint(&funding, 0), outpoint(&funding, 1)];
    let stuck: Transaction = deserialize(&withdraw(&b, &outpoints).unwrap()).unwrap();

    b.post(
        1,
        FeeInputs {
            ltc_feerate_kvb: fee_inputs().ltc_feerate_kvb * 3,
            ..fee_inputs()
        },
    );
    let replacement: Transaction = deserialize(&withdraw(&b, &outpoints).unwrap()).unwrap();
    assert_ne!(replacement.compute_txid(), stuck.compute_txid());
    assert_eq!(replacement.input.len(), 2);
    assert_eq!(replacement.output.len(), 1);
    assert_eq!(replacement.output[0].script_pubkey, cold);
    assert_eq!(
        miner_fee(&replacement, 500_000),
        3 * miner_fee(&stuck, 500_000)
    );
    for (index, value) in [300_000, 200_000].into_iter().enumerate() {
        ltc_fx::verify_p2wpkh_input(&replacement, index, &pay(value, &treasury_script())).unwrap();
    }
    assert_withdrawn(&outpoints, &replacement);

    let more = payment(0xa1, &treasury_script(), &[100_000]);
    b.credit_ltc(&more).unwrap();
    assert_eq!(state::treasury_balance(), 100_000);
    let mixed = [outpoints[0], outpoint(&more, 0), outpoints[1]];
    let sweep: Transaction = deserialize(&withdraw(&b, &mixed).unwrap()).unwrap();
    for (index, value) in [300_000, 100_000, 200_000].into_iter().enumerate() {
        ltc_fx::verify_p2wpkh_input(&sweep, index, &pay(value, &treasury_script())).unwrap();
    }
    assert_withdrawn(&mixed, &sweep);
    assert_eq!(state::treasury_balance(), 0);
    assert_eq!(redirects(), []);
}

#[test]
fn a_replacement_to_another_cold_address_is_audited_once_per_replaced_withdrawal() {
    let b = Bridge::new();
    let funding = payment(0xa0, &treasury_script(), &[300_000, 200_000, 100_000]);
    b.credit_ltc(&funding).unwrap();
    let (old_cold, old_text) = cold_address();
    b.as_controller(|host| engine::set_cold_address(host, old_text))
        .unwrap();
    let txid = |raw: Vec<u8>| deserialize::<Transaction>(&raw).unwrap().compute_txid();
    let first = txid(withdraw(&b, &[outpoint(&funding, 0)]).unwrap());
    let second = txid(withdraw(&b, &[outpoint(&funding, 1)]).unwrap());
    let unrecorded = outpoint(&payment(0xa1, &treasury_script(), &[10_000]), 0);
    state::put_treasury_utxo(
        unrecorded,
        LtcUtxo {
            value: 10_000,
            state: UtxoState::Withdrawn([0xab; 32]),
        },
    );
    assert_eq!(redirects(), []);

    let (new_cold, new_text) = cold_address_of(0x78);
    b.as_controller(|host| engine::set_cold_address(host, new_text))
        .unwrap();
    let outpoints = [
        outpoint(&funding, 0),
        outpoint(&funding, 1),
        outpoint(&funding, 2),
        unrecorded,
    ];
    let replacement = txid(withdraw(&b, &outpoints).unwrap()).to_byte_array();
    let mut replaced = vec![
        (first.to_byte_array(), Some(old_cold.to_bytes())),
        (second.to_byte_array(), Some(old_cold.to_bytes())),
        ([0xab; 32], None),
    ];
    replaced.sort();
    let expected: Vec<AuditEvent> = replaced
        .into_iter()
        .map(|(replaces, from)| AuditEvent::WithdrawalRedirected {
            withdrawal: replacement,
            replaces,
            from,
            to: new_cold.to_bytes(),
        })
        .collect();
    assert_eq!(redirects(), expected);
    assert_eq!(
        state::withdrawal(&replacement),
        Some(Withdrawal {
            to: new_cold.to_bytes()
        })
    );
}

#[test]
fn a_withdrawal_signs_in_batches_and_spends_nothing_until_every_input_signs() {
    let b = Bridge::new();
    let funding = payment(0xa0, &treasury_script(), &[100_000; 12]);
    b.credit_ltc(&funding).unwrap();
    b.as_controller(|host| engine::set_cold_address(host, cold_address().1))
        .unwrap();
    let outpoints: Vec<LtcOutPoint> = (0..12).map(|vout| outpoint(&funding, vout)).collect();

    b.host.pause_signer.set(true);
    b.host.caller.set(controller());
    let mut paused = Box::pin(engine::withdraw_treasury(&b.host, outpoints.clone()));
    assert!(poll_once(paused.as_mut()).is_pending());
    drop(paused);
    b.host.caller.set(relayer());
    b.host.pause_signer.set(false);
    assert_eq!(b.signed_digests().len(), engine::SIGN_BATCH);

    b.host.signatures_left.set(Some(10));
    assert!(matches!(withdraw(&b, &outpoints), Err(Error::Call(_))));
    for outpoint in &outpoints {
        assert_eq!(
            state::treasury_utxo(outpoint).unwrap().state,
            UtxoState::Available
        );
    }

    b.host.signatures_left.set(None);
    let tx: Transaction = deserialize(&withdraw(&b, &outpoints).unwrap()).unwrap();
    assert_eq!(b.signed_digests().len(), engine::SIGN_BATCH + 12 + 12);
    for index in 0..12 {
        ltc_fx::verify_p2wpkh_input(&tx, index, &pay(100_000, &treasury_script())).unwrap();
    }
    assert_eq!(b.host.unannounced.borrow().len(), 0);
}

#[test]
fn withdrawal_spends_only_distinct_available_or_withdrawn_utxos_to_a_set_cold_address() {
    let b = Bridge::new();
    let funding = payment(0xa0, &treasury_script(), &[300_000]);
    b.credit_ltc(&funding).unwrap();
    let available = outpoint(&funding, 0);
    assert!(matches!(withdraw(&b, &[available]), Err(Error::Waiting(_))));
    b.as_controller(|host| engine::set_cold_address(host, cold_address().1))
        .unwrap();

    let put = |seed, state| {
        let outpoint = outpoint(&payment(seed, &treasury_script(), &[10_000]), 0);
        state::put_treasury_utxo(
            outpoint,
            LtcUtxo {
                value: 10_000,
                state,
            },
        );
        outpoint
    };
    let reserved = put(0xa1, UtxoState::Reserved(0));
    let spent = put(0xa3, UtxoState::Spent([0xa3; 32]));
    let unknown = outpoint(&payment(0xa2, &treasury_script(), &[10_000]), 0);
    let refused: [&[LtcOutPoint]; 5] = [
        &[available, reserved],
        &[available, spent],
        &[available, unknown],
        &[available, available],
        &[],
    ];
    for outpoints in refused {
        assert!(matches!(withdraw(&b, outpoints), Err(Error::Rejected(_))));
    }
    assert_eq!(b.signed_digests().len(), 0);
    assert_eq!(
        state::treasury_utxo(&available).unwrap().state,
        UtxoState::Available
    );
}

#[test]
fn cold_addresses_must_be_on_the_configured_network() {
    let b = Bridge::new();
    let script = ltc::p2wpkh_script(&ltc_fx::public_key(&[0x77; 32]));
    let testnet = ltc::address_of(&script, ltc::Network::Testnet).unwrap();
    assert!(matches!(
        b.as_controller(|host| engine::set_cold_address(host, testnet)),
        Err(Error::Rejected(_))
    ));
}

#[test]
fn orders_take_no_anchor_while_a_withdrawal_signs_nor_one_it_withdrew() {
    let mut b = Bridge::new();
    let route = b
        .route_to(Destination::Litecoin(payout_script().to_bytes()))
        .1;
    let funding = payment(0xa0, &treasury_script(), &[10_000, 300_000]);
    b.credit_ltc(&funding).unwrap();
    b.as_controller(|host| engine::set_cold_address(host, cold_address().1))
        .unwrap();

    b.host.caller.set(controller());
    b.host.pause_signer.set(true);
    let mut withdrawal = Box::pin(engine::withdraw_treasury(
        &b.host,
        vec![outpoint(&funding, 0)],
    ));
    assert!(poll_once(withdrawal.as_mut()).is_pending());
    b.host.pause_signer.set(false);
    b.host.caller.set(relayer());

    let utxo = EthUtxoRef {
        tx_id: [0xe1; 32],
        index: 0,
    };
    b.chain.set_head(
        &utxo,
        Some(crate::eth::Head {
            owner: deposit_owner(&route),
            kind: crate::eth::Kind::Plain,
            index: 0,
            amount: 100_000_000,
            tx_id: utxo.tx_id,
            link: token().app_key(),
        }),
    );
    b.chain.finalize();
    let credited = b
        .credit_eth(&utxo, b.chain.proofs(&head_slots(&utxo)))
        .unwrap();
    assert_eq!(credited.orders, Vec::<u64>::new());
    assert_eq!(
        block_on(engine::withdraw_treasury(&b.host, vec![])),
        Err(Error::Unauthorized)
    );
    b.host.caller.set(controller());
    assert_eq!(
        block_on(engine::withdraw_treasury(&b.host, vec![])),
        Err(Error::Busy)
    );
    block_on(withdrawal).unwrap();
    assert_eq!(state::treasury_balance(), 300_000);
    b.host.caller.set(relayer());

    let opened = block_on(engine::open_order(&b.host, route.dest.route_id())).unwrap();
    assert_eq!(opened.len(), 1);
    assert_eq!(
        state::treasury_utxo(&outpoint(&funding, 1)).unwrap().state,
        UtxoState::Reserved(opened[0])
    );
    assert!(matches!(
        state::treasury_utxo(&outpoint(&funding, 0)).unwrap().state,
        UtxoState::Withdrawn(_)
    ));
}
