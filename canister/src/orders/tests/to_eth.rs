use std::pin::pin;

use bitcoin::{
    Amount, OutPoint, Sequence, Transaction, Txid,
    consensus::{deserialize, serialize},
    hashes::Hash,
};
use charms_data::{TxId, UtxoId};

use super::harness::*;
use crate::budget::SignBudget;
use crate::{
    audit::AuditEvent,
    config::{self, InitArgs, UpgradeArgs},
    eth::{self, EthAddress, EthUtxoRef, Head, Kind},
    fees::{self, BEAM_DUST, FeeInputs},
    gas,
    ltc::{LockRules, fixtures as ltc_fx},
    model::{
        DepositId, DepositState, Destination, LtcFinal, LtcOutPoint, LtcUtxo, Order, OrderId,
        Route, Step, ToEthStep, UtxoState,
    },
    orders::{self as engine, Error, SignedEth},
    selection::{self, Candidate, MAX_ORDER_DEPOSITS},
    state,
};

const LOCK_FEERATE: u64 = 10_000;

fn route_to_user(b: &Bridge) -> Route {
    b.route_to(Destination::Ethereum(user())).1
}

/// A route to the user and the order that deposits of `amounts`, all in one transaction, open.
fn order_to_eth(b: &Bridge, seed: u8, amounts: &[u64]) -> (Route, Transaction, OrderId) {
    let route = route_to_user(b);
    let tx = payment(seed, &deposit_script(&route), amounts);
    let credited = b.credit_ltc(&tx).expect("deposits credit");
    (route, tx, credited.orders[0])
}

fn sign(b: &Bridge, id: OrderId) -> Result<SignedEth, Error> {
    block_on(engine::sign_eth(&b.host, id, None))
}

fn placeholder_tx(order: &Order) -> ([u8; 32], Option<u64>) {
    match order.step {
        Step::ToEth(ToEthStep::Lock {
            placeholder,
            nonce,
            proven_at: None,
            ..
        }) => (placeholder.tx_id, nonce),
        _ => panic!("the order is at {}", order.step.name()),
    }
}

fn placeholder_call(id: OrderId) -> Vec<u8> {
    eth::transact_calldata(
        &eth::placeholder_spell(gas_wallet()),
        engine::salt(id),
        &[],
        &[],
    )
}

fn placeholder_head(tx_id: [u8; 32]) -> Head {
    Head {
        owner: gas_wallet(),
        kind: Kind::Empty,
        index: 0,
        amount: 0,
        tx_id,
        link: [0; 32],
    }
}

fn prove(b: &Bridge, id: OrderId, utxo: &EthUtxoRef) -> Result<Order, Error> {
    block_on(engine::prove_eth(
        &b.host,
        id,
        b.chain.proofs(&head_slots(utxo)),
    ))
}

/// Lands the signed placeholder in the next block and proves it.
fn land_placeholder(b: &mut Bridge, id: OrderId) -> Order {
    let (tx_id, nonce) = placeholder_tx(&b.order(id));
    let utxo = EthUtxoRef { tx_id, index: 0 };
    b.chain.set_head(&utxo, Some(placeholder_head(tx_id)));
    b.chain
        .set_gas_nonce(nonce.expect("the placeholder is signed") + 1);
    b.chain.finalize();
    prove(b, id, &utxo).expect("the placeholder proves")
}

/// An order at Lock with a fresh implementation proof.
fn order_at_lock(b: &mut Bridge, amounts: &[u64]) -> (Route, OrderId) {
    let (route, _, id) = order_to_eth(b, 0xd1, amounts);
    sign(b, id).expect("the placeholder signs");
    land_placeholder(b, id);
    b.prove_implementation();
    (route, id)
}

fn lock_rules(b: &Bridge, id: OrderId, feerate: u64) -> LockRules {
    let order = b.order(id);
    let route = state::route(&order.route).expect("route exists");
    let deposits: Vec<(LtcOutPoint, u64)> = order
        .deposits
        .iter()
        .map(|deposit| match deposit {
            DepositId::Ltc(outpoint) => (*outpoint, state::deposit(deposit).unwrap().amount),
            DepositId::Eth(_) => panic!("an Ethereum deposit in a lock"),
        })
        .collect();
    engine::lock_rules(
        &order,
        &route,
        &deposits,
        &treasury_key(),
        feerate,
        engine::lock_eth_reserve(&order, bounds().gas.placeholder, bounds().gas.claim),
        ltc_fx::apps(),
    )
    .expect("the order is at Lock")
}

fn sign_lock(
    b: &Bridge,
    id: OrderId,
    tx: &Transaction,
    spell: &[u8],
) -> Result<Transaction, Error> {
    block_on(engine::sign_lock(
        &b.host,
        id,
        serialize(tx),
        spell.to_vec(),
    ))
    .map(|raw| deserialize(&raw).expect("a signed transaction decodes"))
}

fn finalize_lock(b: &Bridge, id: OrderId, lock: &Transaction) -> Result<Order, Error> {
    block_on(engine::prove_ltc_final(&b.host, id, finality_proof(lock)))
}

/// An order at Claim and its lock.
fn order_at_claim(b: &mut Bridge) -> (OrderId, Transaction) {
    let (_, id) = order_at_lock(b, &[60_000_000, 45_000_000]);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(b, id, LOCK_FEERATE), 2_500);
    let lock = sign_lock(b, id, &tx, &spell).expect("the lock signs");
    finalize_lock(b, id, &lock).expect("the lock is final");
    (id, lock)
}

fn claim_parts(order: &Order) -> (EthUtxoRef, eth::EthSpell) {
    match order.step {
        Step::ToEth(ToEthStep::Claim { placeholder, .. }) => (
            placeholder,
            eth::claim_spell(&token(), placeholder, user(), order.net),
        ),
        _ => panic!("the order is at {}", order.step.name()),
    }
}

fn claim_proof(spell: &eth::EthSpell) -> Vec<u8> {
    eth::fixtures::claim_proof(
        spell,
        &ltc_fx::SPELL_VK,
        &ltc_fx::falcon_keypair().0,
        config::read(|config| config.ethereum_chain_id),
        proxy(),
    )
}

/// `proof` with its BIP-340 part signed again by `secret`.
fn signed_by(spell: &eth::EthSpell, proof: &[u8], secret: &[u8; 32], aux_rand: u8) -> Vec<u8> {
    eth::fixtures::sign_claim_proof(
        proof,
        spell,
        secret,
        &[aux_rand; 32],
        config::read(|config| config.ethereum_chain_id),
        proxy(),
    )
}

fn raised(inputs: FeeInputs, percent: u128) -> FeeInputs {
    FeeInputs {
        eth_max_fee_per_gas: inputs.eth_max_fee_per_gas * (100 + percent) / 100,
        eth_priority_fee_per_gas: inputs.eth_priority_fee_per_gas * (100 + percent) / 100,
        ..inputs
    }
}

fn with_eth_fee(max_fee_per_gas: u128) -> FeeInputs {
    FeeInputs {
        eth_max_fee_per_gas: max_fee_per_gas,
        ..fee_inputs()
    }
}

fn placeholder_cost(max_fee_per_gas: u128) -> u64 {
    fees::eth_cost_litoshis(
        bounds().gas.placeholder,
        max_fee_per_gas,
        fee_inputs().litoshis_per_eth,
    )
}

#[test]
fn ltc_to_zkltc_order_runs_to_delivery() {
    let mut b = Bridge::new();
    let (route, deposit_tx, id) = order_to_eth(&b, 0xd1, &[45_000_000, 60_000_000]);
    let order = b.order(id);
    assert_eq!(
        (order.gross, order.fee, order.net),
        (105_000_000, 384_700, 104_615_300)
    );
    assert_eq!(
        order.deposits,
        [
            DepositId::Ltc(outpoint(&deposit_tx, 1)),
            DepositId::Ltc(outpoint(&deposit_tx, 0)),
        ]
    );

    let placeholder = sign(&b, id).unwrap();
    assert_eq!(
        placeholder,
        SignedEth {
            nonce: 0,
            raw: gas_tx(0, &fee_inputs(), 150_000, proxy(), placeholder_call(id)),
        }
    );
    let (tx_id, _) = placeholder_tx(&b.order(id));
    let anchor = eth::placeholder_anchor(gas_wallet(), &engine::salt(id));
    assert_eq!(
        tx_id,
        eth::placeholder_spell(gas_wallet()).tx_id(1, proxy(), Some(anchor))
    );

    let order = land_placeholder(&mut b, id);
    assert!(matches!(
        order.step,
        Step::ToEth(ToEthStep::Lock {
            placeholder: EthUtxoRef { tx_id: id_bytes, index: 0 },
            proven_at: Some(block),
            nonce: None,
            lock: None,
            ..
        }) if id_bytes == tx_id && block == b.chain.block
    ));
    b.prove_implementation();
    let rules = lock_rules(&b, id, LOCK_FEERATE);
    assert!(
        rules
            .deposits
            .iter()
            .all(|(_, _, script)| *script == deposit_script(&route))
    );
    let (tx, spell) = ltc_fx::lock_tx(&rules, 2_500);
    let lock = sign_lock(&b, id, &tx, &spell).unwrap();
    assert_eq!(lock.compute_txid(), tx.compute_txid());
    for (index, (_, value, script)) in rules.deposits.iter().enumerate() {
        ltc_fx::verify_p2wpkh_input(&lock, index, &pay(*value, script)).unwrap();
    }

    let order = finalize_lock(&b, id, &lock).unwrap();
    let (placeholder, claim_spell) = claim_parts(&order);
    assert_eq!(placeholder, EthUtxoRef { tx_id, index: 0 });
    for deposit in &order.deposits {
        assert_eq!(
            state::deposit(deposit).unwrap().state,
            DepositState::Settled(id)
        );
    }
    assert_eq!(
        state::treasury_utxo(&outpoint(&lock, 2)),
        Some(LtcUtxo {
            value: 384_700 - BEAM_DUST - 2_500,
            state: UtxoState::Available,
        })
    );

    let proof = claim_proof(&claim_spell);
    let claim = block_on(engine::sign_eth(&b.host, id, Some(proof.clone()))).unwrap();
    assert_eq!(
        claim,
        SignedEth {
            nonce: 1,
            raw: gas_tx(
                1,
                &fee_inputs(),
                300_000,
                proxy(),
                eth::transact_calldata(&claim_spell, [0; 32], &proof, &[]),
            ),
        }
    );

    let hash = eth::tx_hash(&claim.raw);
    let (proven_at, lock, nonce, proof) = match b.order(id).step {
        Step::ToEth(ToEthStep::Claim {
            proven_at,
            lock,
            nonce,
            proof,
            ..
        }) => (proven_at, lock, nonce, proof),
        _ => panic!("the order is at claim"),
    };
    let order = engine::report_delivered(&b.host, id, hash).unwrap();
    assert_eq!(
        order.step,
        Step::ToEth(ToEthStep::Delivered {
            placeholder,
            claim: EthUtxoRef {
                tx_id: claim_spell.tx_id(1, proxy(), None),
                index: 0,
            },
            lock,
            nonce,
            proof,
            proven_at,
            tx_hash: hash,
            settled_at: None,
        })
    );
    assert!(matches!(
        block_on(engine::sign_eth(&b.host, id, None)),
        Err(Error::WrongStep(_))
    ));

    b.chain.set_head(&placeholder, None);
    b.chain.set_gas_nonce(2);
    b.chain.finalize();
    let order = prove(&b, id, &placeholder).unwrap();
    assert!(matches!(
        order.step,
        Step::ToEth(ToEthStep::Delivered {
            settled_at: Some(block),
            tx_hash,
            ..
        }) if block == b.chain.block && tx_hash == hash
    ));

    let totals = state::fee_state().totals;
    assert_eq!(totals.fees, 384_700);
    assert_eq!(totals.ltc_miner, 2_500);
    assert_eq!(totals.dust, BEAM_DUST);
    assert_eq!(totals.eth_gas, placeholder_cost(10_000_000) + 9_000);
    assert_eq!(b.host.unannounced.borrow().len(), 0);
}

#[test]
fn ltc_deposits_credit_without_certify_final() {
    let b = Bridge::new();
    let route = route_to_user(&b);
    let tx = payment(0xd1, &deposit_script(&route), &[60_000_000]);
    b.host.ltc_final.set(false);
    let credited = b.credit_ltc(&tx).unwrap();
    assert_eq!(credited.deposits, [DepositId::Ltc(outpoint(&tx, 0))]);
    assert_eq!(credited.orders, [0]);
    assert_eq!(b.host.certified.borrow().len(), 0);
    assert_eq!(
        state::deposit(&DepositId::Ltc(outpoint(&tx, 0)))
            .unwrap()
            .state,
        DepositState::Committed(0)
    );
}

#[test]
fn crediting_a_transaction_again_changes_nothing() {
    let b = Bridge::new();
    let (route, tx, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    assert_eq!(b.credit_ltc(&tx).unwrap(), Default::default());
    assert_eq!(b.host.certified.borrow().len(), 0);
    assert_eq!(
        state::deposit(&DepositId::Ltc(outpoint(&tx, 0)))
            .unwrap()
            .state,
        DepositState::Committed(id)
    );
    assert_eq!(held(&route.dest.route_id()), vec![]);
    assert_eq!(state::next_order_id(), id + 1);
}

#[test]
fn only_charmless_outputs_to_a_deposit_address_credit() {
    let b = Bridge::new();
    let (route_id, route) = b.route_to(Destination::Ethereum(user()));
    let deposit = deposit_script(&route);
    let rules = LockRules {
        deposits: vec![(
            OutPoint::new(Txid::from_byte_array([0xd9; 32]), 0),
            5_000_000,
            deposit.clone(),
        )],
        treasury: deposit.clone(),
        net: 4_984_060,
        fee: 15_940,
        dust: BEAM_DUST,
        fee_remaining: 15_940,
        feerate_kvb: LOCK_FEERATE,
        placeholder: UtxoId(TxId([0x77; 32]), 0),
        apps: ltc_fx::apps(),
    };
    let (tx, spell) = ltc_fx::lock_tx(&rules, 3_000);
    assert_eq!(tx.output[0].script_pubkey, deposit);
    assert_eq!(tx.output[2].script_pubkey, deposit);

    assert!(matches!(b.credit_ltc(&tx), Err(Error::Rejected(_))));
    let credited = block_on(engine::credit_ltc(
        &b.host,
        finality_proof(&tx),
        Some(spell),
        b.destinations(&tx),
    ))
    .unwrap();
    assert_eq!(credited.deposits, [DepositId::Ltc(outpoint(&tx, 2))]);
    assert_eq!(
        held(&route_id),
        [(DepositId::Ltc(outpoint(&tx, 2)), 10_000)]
    );

    let foreign = payment(0xd2, &payout_script(), &[60_000_000]);
    assert_eq!(b.credit_ltc(&foreign).unwrap(), Default::default());
    assert_eq!(b.host.certified.borrow().len(), 0);
}

#[test]
fn placeholder_salts_come_from_the_order_id() {
    let b = Bridge::new();
    let route = route_to_user(&b);
    let first = payment(0xd1, &deposit_script(&route), &[60_000_000]);
    let second = payment(0xd2, &deposit_script(&route), &[60_000_000]);
    let ids = [first, second].map(|tx| b.credit_ltc(&tx).unwrap().orders[0]);
    let salts = ids.map(|id| match b.order(id).step {
        Step::ToEth(ToEthStep::Lock {
            salt, placeholder, ..
        }) => (salt, placeholder.tx_id),
        _ => panic!("a new order is at Lock"),
    });
    assert_eq!(ids, [0, 1]);
    assert_eq!(
        salts.map(|(salt, _)| hex::encode(salt)),
        [
            "e9f2432c021ce05997d76ff8ddc23d3098b443de5de0b99444e9506e603a7f89",
            "3691328018dba81749b9ae1483245e66fb2da00539de7b3c30e416b2009ded28",
        ]
    );
    assert_ne!(salts[0].1, salts[1].1);
}

#[test]
fn lock_starts_before_placeholder_proof_and_claim_waits_for_it() {
    let mut b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    b.prove_implementation();
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_000);
    sign_lock(&b, id, &tx, &spell).expect("the lock signs before the placeholder lands");
    sign(&b, id).unwrap();
    let (tx_id, _) = placeholder_tx(&b.order(id));
    let utxo = EthUtxoRef { tx_id, index: 0 };

    b.chain.finalize();
    assert!(matches!(
        prove(&b, id, &utxo).unwrap().step,
        Step::ToEth(ToEthStep::Lock {
            proven_at: None,
            ..
        })
    ));

    let foreign = Head {
        owner: user(),
        ..placeholder_head(tx_id)
    };
    let plain = Head {
        kind: Kind::Plain,
        amount: 1,
        ..placeholder_head(tx_id)
    };
    for head in [foreign, plain] {
        b.chain.set_head(&utxo, Some(head));
        b.chain.finalize();
        assert!(matches!(
            prove(&b, id, &utxo).unwrap().step,
            Step::ToEth(ToEthStep::Lock {
                nonce: Some(0),
                proven_at: None,
                ..
            })
        ));
    }

    b.chain.set_head(&utxo, Some(placeholder_head(tx_id)));
    b.chain.finalize();
    assert!(matches!(
        prove(&b, id, &utxo).unwrap().step,
        Step::ToEth(ToEthStep::Lock {
            proven_at: Some(_),
            ..
        })
    ));
    assert!(matches!(sign(&b, id), Err(Error::WrongStep(_))));
}

#[test]
fn placeholder_nonce_clears_only_once_another_transaction_took_it() {
    let mut b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    sign(&b, id).unwrap();
    let (tx_id, _) = placeholder_tx(&b.order(id));
    let utxo = EthUtxoRef { tx_id, index: 0 };
    b.chain.finalize();
    assert_eq!(placeholder_tx(&prove(&b, id, &utxo).unwrap()).1, Some(0));

    b.chain.set_gas_nonce(1);
    b.chain.finalize();
    assert_eq!(placeholder_tx(&prove(&b, id, &utxo).unwrap()).1, None);
    assert!(matches!(sign(&b, id), Err(Error::Waiting(_))));
    b.advance(600);
    assert_eq!(
        sign(&b, id).unwrap(),
        SignedEth {
            nonce: 1,
            raw: gas_tx(1, &fee_inputs(), 150_000, proxy(), placeholder_call(id)),
        }
    );
}

#[test]
fn steps_advance_only_on_proofs_of_the_pinned_implementation() {
    let mut b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    sign(&b, id).unwrap();
    let (tx_id, _) = placeholder_tx(&b.order(id));
    let utxo = EthUtxoRef { tx_id, index: 0 };
    b.chain.set_head(&utxo, Some(placeholder_head(tx_id)));
    b.chain.set_gas_nonce(1);
    b.chain.finalize();
    assert!(matches!(
        block_on(engine::prove_eth(
            &b.host,
            id,
            b.chain.bare_proofs(&head_slots(&utxo))
        )),
        Err(Error::Paused(_))
    ));
    b.chain.set_implementation([0xc2; 20]);
    b.chain.finalize();
    assert!(matches!(prove(&b, id, &utxo), Err(Error::Paused(_))));
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Lock {
            proven_at: None,
            ..
        })
    ));
    assert_eq!(state::eth_state().confirmed_nonce, 0);

    b.chain.set_implementation(implementation().bytes());
    b.chain.finalize();
    assert!(matches!(
        prove(&b, id, &utxo).unwrap().step,
        Step::ToEth(ToEthStep::Lock { .. })
    ));
}

/// Signs the placeholder, runs `cancel`, and lets its nonce pass without the placeholder. Returns
/// the order's authorized gas and the gas total before and after the nonce clears.
fn clear_placeholder_nonce(cancel: impl FnOnce(&Bridge)) -> [(u64, u64); 2] {
    let mut b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    sign(&b, id).unwrap();
    b.post(gas::CANCEL_AFTER_SECS, raised(fee_inputs(), 20));
    cancel(&b);
    let gas = |b: &Bridge| {
        (
            b.order(id).authorized.eth_litoshis,
            state::fee_state().totals.eth_gas,
        )
    };
    let before = gas(&b);
    let (tx_id, _) = placeholder_tx(&b.order(id));
    let utxo = EthUtxoRef { tx_id, index: 0 };
    b.chain.set_gas_nonce(1);
    b.chain.finalize();
    assert_eq!(placeholder_tx(&prove(&b, id, &utxo).unwrap()).1, None);
    let after = gas(&b);
    b.chain.finalize();
    prove(&b, id, &utxo).unwrap();
    assert_eq!(gas(&b), after);
    [before, after]
}

fn placeholder_gas() -> u64 {
    fees::eth_cost_litoshis(
        bounds().gas.placeholder,
        fee_inputs().eth_max_fee_per_gas,
        fee_inputs().litoshis_per_eth,
    )
}

#[test]
fn a_cleared_nonce_with_a_signed_cancel_keeps_its_gas() {
    let [before, after] = clear_placeholder_nonce(|b| {
        block_on(engine::cancel_eth(&b.host, 0)).unwrap();
        assert!(state::gas_entry(0).unwrap().cancels[0].raw.is_some());
    });
    assert_eq!(before, (placeholder_gas(), placeholder_gas()));
    assert_eq!(after, before);
}

/// Each cycle signs the placeholder at a new nonce, cancels it, and clears it. The gas the cycles
/// authorize adds up within the fee, and the sign that would pass the fee waits.
#[test]
fn repeated_cancels_spend_the_fee_and_never_past_it() {
    let mut b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    let fee = b.order(id).fee;
    let mut inputs = with_eth_fee(200_000_000);
    b.post(1, inputs);
    let mut spent = 0;
    for nonce in 0..2 {
        assert_eq!(sign(&b, id).unwrap().nonce, nonce);
        spent += placeholder_cost(inputs.eth_max_fee_per_gas);
        inputs = raised(inputs, 20);
        b.post(gas::CANCEL_AFTER_SECS, inputs);
        block_on(engine::cancel_eth(&b.host, nonce)).unwrap();
        let (tx_id, _) = placeholder_tx(&b.order(id));
        b.chain.set_gas_nonce(nonce + 1);
        b.chain.finalize();
        let order = prove(&b, id, &EthUtxoRef { tx_id, index: 0 }).unwrap();
        assert_eq!(placeholder_tx(&order).1, None);
        assert_eq!(order.authorized.eth_litoshis, spent);
        assert_eq!(state::fee_state().totals.eth_gas, spent);
        assert!(spent <= fee);
    }
    assert_eq!(
        sign(&b, id),
        Err(Error::Waiting(
            "the order's fee does not cover the gas at the current fee inputs".to_string()
        ))
    );
    assert_eq!(b.order(id).authorized.eth_litoshis, spent);
    assert_eq!(state::highest_nonce(), Some(1));
}

#[test]
fn a_cleared_nonce_without_a_cancel_keeps_its_gas() {
    let [before, after] = clear_placeholder_nonce(|_| {});
    assert_eq!(before, (placeholder_gas(), placeholder_gas()));
    assert_eq!(after, before);
}

#[test]
fn a_cleared_nonce_whose_cancel_never_signed_keeps_its_gas() {
    let [before, after] = clear_placeholder_nonce(|b| {
        b.host.signatures_left.set(Some(0));
        assert!(matches!(
            block_on(engine::cancel_eth(&b.host, 0)),
            Err(Error::Call(_))
        ));
        b.host.signatures_left.set(None);
        assert_eq!(state::gas_entry(0).unwrap().cancels[0].raw, None);
    });
    assert_eq!(before, (placeholder_gas(), placeholder_gas()));
    assert_eq!(after, before);
}

#[test]
fn claim_waits_for_the_certified_lock() {
    let mut b = Bridge::new();
    let (_, id) = order_at_lock(&mut b, &[60_000_000, 45_000_000]);
    assert!(matches!(sign(&b, id), Err(Error::WrongStep(_))));

    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    assert!(matches!(
        finalize_lock(&b, id, &tx),
        Err(Error::Rejected(_))
    ));
    assert_eq!(b.host.certified.borrow().len(), 0);

    let lock = sign_lock(&b, id, &tx, &spell).unwrap();
    b.host.ltc_final.set(false);
    assert!(matches!(finalize_lock(&b, id, &lock), Err(Error::Call(_))));
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Lock { .. })
    ));

    b.host.ltc_final.set(true);
    assert!(matches!(
        finalize_lock(&b, id, &lock).unwrap().step,
        Step::ToEth(ToEthStep::Claim { .. })
    ));
}

#[test]
fn lock_miner_fee_leaves_the_claim_its_gas() {
    let mut b = Bridge::new();
    let (_, id) = order_at_lock(&mut b, &[60_000_000, 45_000_000]);
    let high = FeeInputs {
        ltc_feerate_kvb: 2_000_000,
        ..fee_inputs()
    };
    b.post(0, high);
    let order = b.order(id);
    let claim_cost = fees::eth_cost_litoshis(
        bounds().gas.claim,
        order.inputs.eth_max_fee_per_gas,
        order.inputs.litoshis_per_eth,
    );
    let most = order.fee - order.authorized.eth_litoshis - claim_cost - BEAM_DUST;
    let rules = lock_rules(&b, id, high.ltc_feerate_kvb);

    let (over, spell) = ltc_fx::lock_tx(&rules, most + 1);
    assert!(matches!(
        sign_lock(&b, id, &over, &spell),
        Err(Error::Rejected(_))
    ));
    let (exact, spell) = ltc_fx::lock_tx(&rules, most);
    sign_lock(&b, id, &exact, &spell).unwrap();
    assert_eq!(b.order(id).authorized.ltc_miner, most);
}

#[test]
fn lock_leaves_gas_for_a_placeholder_retry() {
    let mut b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000, 45_000_000]);
    sign(&b, id).unwrap();
    b.post(gas::CANCEL_AFTER_SECS, raised(fee_inputs(), 20));
    block_on(engine::cancel_eth(&b.host, 0)).unwrap();
    let (tx_id, _) = placeholder_tx(&b.order(id));
    b.chain.set_gas_nonce(1);
    b.chain.finalize();
    prove(&b, id, &EthUtxoRef { tx_id, index: 0 }).unwrap();
    assert_eq!(placeholder_tx(&b.order(id)).1, None);
    assert!(b.order(id).authorized.eth_litoshis > 0);

    b.prove_implementation();
    let high = FeeInputs {
        ltc_feerate_kvb: 2_000_000,
        ..fee_inputs()
    };
    b.post(0, high);
    let order = b.order(id);
    let claim_cost = fees::eth_cost_litoshis(
        bounds().gas.claim,
        order.inputs.eth_max_fee_per_gas,
        order.inputs.litoshis_per_eth,
    );
    let retry = fees::eth_cost_litoshis(
        bounds().gas.placeholder,
        order.inputs.eth_max_fee_per_gas,
        order.inputs.litoshis_per_eth,
    );
    let most = order.fee - order.authorized.eth_litoshis - claim_cost - retry - BEAM_DUST;
    let rules = lock_rules(&b, id, high.ltc_feerate_kvb);

    let (over, spell) = ltc_fx::lock_tx(&rules, most + retry);
    assert!(matches!(
        sign_lock(&b, id, &over, &spell),
        Err(Error::Rejected(_))
    ));
    let (exact, spell) = ltc_fx::lock_tx(&rules, most);
    sign_lock(&b, id, &exact, &spell).unwrap();
    assert_eq!(b.order(id).authorized.ltc_miner, most);

    b.post(600, fee_inputs());
    sign(&b, id).expect("the placeholder retry still fits");
}

#[test]
fn lock_leaves_retry_gas_while_the_placeholder_nonce_is_live() {
    let mut b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000, 45_000_000]);
    sign(&b, id).unwrap();
    b.prove_implementation();
    let high = FeeInputs {
        ltc_feerate_kvb: 2_000_000,
        ..fee_inputs()
    };
    b.post(0, high);
    let order = b.order(id);
    let claim_cost = fees::eth_cost_litoshis(
        bounds().gas.claim,
        order.inputs.eth_max_fee_per_gas,
        order.inputs.litoshis_per_eth,
    );
    let retry = fees::eth_cost_litoshis(
        bounds().gas.placeholder,
        order.inputs.eth_max_fee_per_gas,
        order.inputs.litoshis_per_eth,
    );
    let most = order.fee - order.authorized.eth_litoshis - claim_cost - retry - BEAM_DUST;
    let rules = lock_rules(&b, id, high.ltc_feerate_kvb);

    let (over, spell) = ltc_fx::lock_tx(&rules, most + retry);
    assert!(matches!(
        sign_lock(&b, id, &over, &spell),
        Err(Error::Rejected(_))
    ));
    let (exact, spell) = ltc_fx::lock_tx(&rules, most);
    sign_lock(&b, id, &exact, &spell).unwrap();
    assert_eq!(b.order(id).authorized.ltc_miner, most);
}

#[test]
fn lock_pays_the_treasury_all_but_a_capped_miner_fee() {
    let mut b = Bridge::new();
    let (_, id) = order_at_lock(&mut b, &[60_000_000, 45_000_000]);
    let rules = lock_rules(&b, id, LOCK_FEERATE);
    let signed = b.signed_digests().len();
    let (mut over, spell) = ltc_fx::lock_tx(&rules, 2_500);
    over.output[2].value -= Amount::from_sat(ltc_fx::LOCK_MINER_FEE + 1 - 2_500);
    assert!(matches!(
        sign_lock(&b, id, &over, &spell),
        Err(Error::Rejected(_))
    ));

    let (mut diverted, spell) = ltc_fx::lock_tx(&rules, 2_500);
    diverted.output[2].value -= Amount::from_sat(1_000);
    diverted.output.insert(3, pay(1_000, &payout_script()));
    assert!(matches!(
        sign_lock(&b, id, &diverted, &spell),
        Err(Error::Rejected(_))
    ));
    assert_eq!(b.signed_digests().len(), signed);

    let (at_cap, spell) = ltc_fx::lock_tx(&rules, ltc_fx::LOCK_MINER_FEE);
    sign_lock(&b, id, &at_cap, &spell).unwrap();
    assert_eq!(state::fee_state().totals.ltc_miner, ltc_fx::LOCK_MINER_FEE);
}

#[test]
fn lock_variants_spend_the_order_deposits() {
    let mut b = Bridge::new();
    let (route, id) = order_at_lock(&mut b, &[60_000_000, 45_000_000]);
    let mut rules = lock_rules(&b, id, LOCK_FEERATE);
    rules.deposits.push((
        OutPoint::new(Txid::from_byte_array([0xee; 32]), 0),
        1_000_000,
        deposit_script(&route),
    ));
    let (tx, spell) = ltc_fx::lock_tx(&rules, 2_500);
    assert!(matches!(
        sign_lock(&b, id, &tx, &spell),
        Err(Error::Rejected(_))
    ));

    let mut rules = lock_rules(&b, id, LOCK_FEERATE);
    rules.deposits.pop();
    let (tx, spell) = ltc_fx::lock_tx(&rules, 2_500);
    assert!(matches!(
        sign_lock(&b, id, &tx, &spell),
        Err(Error::Rejected(_))
    ));
}

#[test]
fn lock_spell_must_verify_and_beam_to_the_placeholder() {
    let mut b = Bridge::new();
    let (_, id) = order_at_lock(&mut b, &[60_000_000, 45_000_000]);
    let rules = lock_rules(&b, id, LOCK_FEERATE);
    let (tx, mut spell) = ltc_fx::lock_tx(&rules, 2_500);
    let last = spell.len() - 1;
    spell[last] ^= 1;
    assert!(matches!(
        sign_lock(&b, id, &tx, &spell),
        Err(Error::Rejected(_))
    ));

    let elsewhere = LockRules {
        placeholder: UtxoId(TxId([0x78; 32]), 0),
        ..rules
    };
    let (tx, spell) = ltc_fx::lock_tx(&elsewhere, 2_500);
    assert!(matches!(
        sign_lock(&b, id, &tx, &spell),
        Err(Error::Rejected(_))
    ));
    assert_eq!(b.signed_digests().len(), 1);
}

#[test]
fn lock_inputs_must_signal_replacement() {
    let mut b = Bridge::new();
    let (_, id) = order_at_lock(&mut b, &[60_000_000, 45_000_000]);
    let (mut tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    tx.input[1].sequence = Sequence::MAX;
    assert!(matches!(
        sign_lock(&b, id, &tx, &spell),
        Err(Error::Rejected(_))
    ));
    assert_eq!(b.signed_digests().len(), 1);
    tx.input[1].sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;
    sign_lock(&b, id, &tx, &spell).unwrap();
}

#[test]
fn locks_pause_without_a_fresh_proof_of_the_pinned_implementation() {
    let mut b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000, 45_000_000]);
    sign(&b, id).unwrap();
    land_placeholder(&mut b, id);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    assert!(matches!(
        sign_lock(&b, id, &tx, &spell),
        Err(Error::Paused(_))
    ));

    b.prove_implementation();
    b.chain.block += engine::IMPLEMENTATION_MAX_AGE_BLOCKS;
    b.chain.extend();
    assert!(matches!(
        sign_lock(&b, id, &tx, &spell),
        Err(Error::Paused(why)) if why.contains("stale")
    ));
    b.prove_implementation();
    b.chain.finalize();
    assert!(matches!(
        sign_lock(&b, id, &tx, &spell),
        Err(Error::Paused(why)) if why.contains("retained")
    ));

    let mut other = [0; 32];
    other[12..].copy_from_slice(&[0xc2; 20]);
    b.chain.set_word(IMPLEMENTATION_SLOT, other);
    b.prove_implementation();
    assert!(matches!(
        sign_lock(&b, id, &tx, &spell),
        Err(Error::Paused(_))
    ));
    assert_eq!(b.signed_digests().len(), 1);

    let mut pinned = [0; 32];
    pinned[12..].copy_from_slice(&implementation().bytes());
    b.chain.set_word(IMPLEMENTATION_SLOT, pinned);
    b.prove_implementation();
    b.chain.block += engine::IMPLEMENTATION_MAX_AGE_BLOCKS - 1;
    b.chain.extend();
    let signed = sign_lock(&b, id, &tx, &spell).unwrap();

    let proof = state::eth_state().implementation.unwrap();
    let proven_at = state::light(|client| client.finalized(proof.block).unwrap().timestamp);
    b.host
        .now
        .set(proven_at + engine::IMPLEMENTATION_MAX_AGE_SECS);
    assert_eq!(sign_lock(&b, id, &tx, &spell).unwrap(), signed);
    b.advance(1);
    assert!(matches!(
        sign_lock(&b, id, &tx, &spell),
        Err(Error::Paused(why)) if why.contains("stale")
    ));
}

#[test]
fn claim_proof_must_verify_and_stays_once_stored() {
    let mut b = Bridge::new();
    let (id, _) = order_at_claim(&mut b);
    let (_, spell) = claim_parts(&b.order(id));
    assert!(matches!(sign(&b, id), Err(Error::Waiting(_))));

    let mut bad = claim_proof(&spell);
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(matches!(
        block_on(engine::sign_eth(&b.host, id, Some(bad.clone()))),
        Err(Error::Rejected(_))
    ));
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Claim { proof: None, .. })
    ));

    let proof = claim_proof(&spell);
    let claim = block_on(engine::sign_eth(&b.host, id, Some(proof.clone()))).unwrap();
    assert_eq!(
        block_on(engine::sign_eth(&b.host, id, Some(bad))).unwrap(),
        claim
    );
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Claim { proof: Some(stored), .. }) if stored == proof
    ));
}

#[test]
fn a_claim_that_reverted_signs_again_with_a_new_proof() {
    let mut b = Bridge::new();
    let (id, _) = order_at_claim(&mut b);
    let (placeholder, spell) = claim_parts(&b.order(id));
    let proof = claim_proof(&spell);
    let reverting = signed_by(&spell, &proof, &eth::fixtures::VERIFIER_SECRET, 1);
    assert_ne!(reverting, proof);
    block_on(engine::sign_eth(&b.host, id, Some(reverting.clone()))).unwrap();

    b.chain.set_gas_nonce(2);
    b.chain.finalize();
    assert!(matches!(
        prove(&b, id, &placeholder).unwrap().step,
        Step::ToEth(ToEthStep::Claim { nonce: None, proof: Some(stored), .. }) if stored == reverting
    ));
    b.advance(600);
    let claim = SignedEth {
        nonce: 2,
        raw: gas_tx(
            2,
            &fee_inputs(),
            300_000,
            proxy(),
            eth::transact_calldata(&spell, [0; 32], &proof, &[]),
        ),
    };
    assert_eq!(
        block_on(engine::sign_eth(&b.host, id, Some(proof.clone()))).unwrap(),
        claim
    );
    assert_eq!(
        block_on(engine::sign_eth(&b.host, id, Some(reverting))).unwrap(),
        claim
    );
}

#[test]
fn a_claim_proof_the_proxy_would_reject_takes_no_nonce() {
    let mut b = Bridge::new();
    let (id, _) = order_at_claim(&mut b);
    let (_, spell) = claim_parts(&b.order(id));
    let proof = claim_proof(&spell);
    let mut refused: Vec<Vec<u8>> = [32, 63, 64, 95]
        .map(|byte| {
            let mut flipped = proof.clone();
            flipped[byte] ^= 1;
            flipped
        })
        .into();
    refused.push(signed_by(&spell, &proof, &[0x4f; 32], 0));
    let highest = state::highest_nonce();
    let gas = state::fee_state().totals.eth_gas;
    for bad in refused {
        assert!(matches!(
            block_on(engine::sign_eth(&b.host, id, Some(bad))),
            Err(Error::Rejected(why)) if why.contains("BIP-340")
        ));
        assert!(matches!(
            b.order(id).step,
            Step::ToEth(ToEthStep::Claim {
                proof: None,
                nonce: None,
                ..
            })
        ));
        assert_eq!(state::highest_nonce(), highest);
        assert_eq!(state::fee_state().totals.eth_gas, gas);
    }
}

#[test]
fn a_new_implementation_needs_a_claim_proof_under_its_key() {
    let mut b = Bridge::new();
    let (id, _) = order_at_claim(&mut b);
    let (placeholder, spell) = claim_parts(&b.order(id));
    let proof = claim_proof(&spell);
    block_on(engine::sign_eth(&b.host, id, Some(proof.clone()))).unwrap();

    let next_secret = [0x4f; 32];
    let next = EthAddress::new([0xc2; 20]).unwrap();
    b.as_controller(|host| {
        engine::set_implementation(
            host,
            next.to_string(),
            eth::fixtures::verifier_pubkey(&next_secret).to_vec(),
        )
        .unwrap();
    });
    b.chain.set_implementation(next.bytes());
    b.chain.set_gas_nonce(2);
    b.chain.finalize();
    assert!(matches!(
        prove(&b, id, &placeholder).unwrap().step,
        Step::ToEth(ToEthStep::Claim { nonce: None, proof: Some(stored), .. }) if stored == proof
    ));
    b.advance(600);
    let highest = state::highest_nonce();
    assert!(matches!(
        block_on(engine::sign_eth(&b.host, id, None)),
        Err(Error::Waiting(why)) if why.contains("new spell proof")
    ));
    assert!(matches!(
        block_on(engine::sign_eth(&b.host, id, Some(proof.clone()))),
        Err(Error::Rejected(_))
    ));
    assert_eq!(state::highest_nonce(), highest);

    let renewed = signed_by(&spell, &proof, &next_secret, 0);
    let claim = block_on(engine::sign_eth(&b.host, id, Some(renewed.clone()))).unwrap();
    assert_eq!(claim.nonce, 2);
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Claim { nonce: Some(2), proof: Some(stored), .. }) if stored == renewed
    ));
}

#[test]
fn delivery_needs_the_placeholder_spent_after_the_lock_proof() {
    let mut b = Bridge::new();
    let (id, _) = order_at_claim(&mut b);
    let (placeholder, spell) = claim_parts(&b.order(id));
    let claim = block_on(engine::sign_eth(&b.host, id, Some(claim_proof(&spell)))).unwrap();
    b.chain.finalize();
    assert!(matches!(
        prove(&b, id, &placeholder).unwrap().step,
        Step::ToEth(ToEthStep::Claim { nonce: Some(1), .. })
    ));
    engine::report_delivered(&b.host, id, eth::tx_hash(&claim.raw)).unwrap();
    b.chain.set_head(&placeholder, None);
    b.chain.finalize();
    assert!(matches!(
        prove(&b, id, &placeholder).unwrap().step,
        Step::ToEth(ToEthStep::Delivered {
            settled_at: Some(_),
            ..
        })
    ));
}

#[test]
fn a_checkpoint_at_the_lock_proof_neither_delivers_nor_clears_the_claim() {
    let mut b = Bridge::new();
    let (id, _) = order_at_claim(&mut b);
    let (placeholder, spell) = claim_parts(&b.order(id));
    let claim = block_on(engine::sign_eth(&b.host, id, Some(claim_proof(&spell)))).unwrap();
    let Step::ToEth(ToEthStep::Claim { proven_at, .. }) = b.order(id).step else {
        panic!("the order is at {}", b.order(id).step.name());
    };
    engine::report_delivered(&b.host, id, eth::tx_hash(&claim.raw)).unwrap();
    let newest = b.chain.block;
    b.chain.set_head(&placeholder, None);
    b.chain.set_gas_nonce(2);
    b.chain.block = proven_at - 1;
    b.chain.finalize();
    assert!(matches!(
        prove(&b, id, &placeholder).unwrap().step,
        Step::ToEth(ToEthStep::Delivered {
            settled_at: None,
            ..
        })
    ));

    b.chain.block = newest;
    b.chain.finalize();
    assert!(matches!(
        prove(&b, id, &placeholder).unwrap().step,
        Step::ToEth(ToEthStep::Delivered {
            settled_at: Some(_),
            ..
        })
    ));
}

#[test]
fn gas_waits_without_a_nonce_while_the_fee_cannot_cover_it() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000, 45_000_000]);
    b.post(1, with_eth_fee(2_000_000_000_000));
    assert!(matches!(sign(&b, id), Err(Error::Waiting(_))));
    assert_eq!(state::highest_nonce(), None);
    assert_eq!(b.signed_digests().len(), 0);

    b.post(1, fee_inputs());
    assert_eq!(sign(&b, id).unwrap().nonce, 0);
}

#[test]
fn placeholder_gas_leaves_the_lock_and_claim_their_share() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000, 45_000_000]);
    let order = b.order(id);
    let reserve = fees::ltc_fee(fees::lock_vsize(2), order.inputs.ltc_feerate_kvb)
        + BEAM_DUST
        + fees::eth_cost_litoshis(
            bounds().gas.claim,
            order.inputs.eth_max_fee_per_gas,
            order.inputs.litoshis_per_eth,
        );
    let per_wei = placeholder_cost(1_000_000_000_000) as u128;
    let fee = u128::from(order.fee - reserve / 2) * 1_000_000_000_000 / per_wei;
    assert!(placeholder_cost(fee) <= order.fee);
    assert!(placeholder_cost(fee) + reserve > order.fee);
    b.post(1, with_eth_fee(fee));
    assert!(matches!(sign(&b, id), Err(Error::Waiting(_))));
    assert_eq!(state::highest_nonce(), None);

    b.post(1, fee_inputs());
    let first = sign(&b, id).unwrap();
    b.post(
        600,
        FeeInputs {
            eth_max_fee_per_gas: fee,
            eth_priority_fee_per_gas: 2_000_000,
            ..fee_inputs()
        },
    );
    assert_eq!(sign(&b, id).unwrap(), first);
    assert_eq!(b.signed_digests().len(), 1);
}

#[test]
fn gas_fees_are_clamped_to_the_bounds() {
    let b = Bridge::new();
    let low = fees::FeeBounds {
        max: FeeInputs {
            eth_max_fee_per_gas: 20_000_000,
            eth_priority_fee_per_gas: 2_000_000,
            ..bounds().max
        },
        ..bounds()
    };
    b.as_controller(|host| engine::set_fee_bounds(host, low))
        .unwrap();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    b.post(1, raised(fee_inputs(), 400));
    let clamped = FeeInputs {
        eth_max_fee_per_gas: 20_000_000,
        eth_priority_fee_per_gas: 2_000_000,
        ..fee_inputs()
    };
    assert_eq!(
        sign(&b, id).unwrap().raw,
        gas_tx(0, &clamped, 150_000, proxy(), placeholder_call(id))
    );
}

#[test]
fn replacements_raise_fees_ten_percent_and_count_once() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    let first = sign(&b, id).unwrap();

    let higher = raised(fee_inputs(), 20);
    b.post(600, higher);
    let second = sign(&b, id).unwrap();
    assert_eq!(
        second,
        SignedEth {
            nonce: 0,
            raw: gas_tx(0, &higher, 150_000, proxy(), placeholder_call(id)),
        }
    );
    assert_ne!(second, first);
    let cost = placeholder_cost(higher.eth_max_fee_per_gas);
    assert_eq!(b.order(id).authorized.eth_litoshis, cost);
    assert_eq!(state::fee_state().totals.eth_gas, cost);
    assert_eq!(state::gas_entry(0).unwrap().variants.len(), 2);

    b.post(600, raised(higher, 5));
    assert_eq!(sign(&b, id).unwrap(), second);
    assert_eq!(state::gas_entry(0).unwrap().variants.len(), 2);
}

#[test]
fn replacements_wait_for_the_sign_interval() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    let first = sign(&b, id).unwrap();
    b.post(599, raised(fee_inputs(), 20));
    assert_eq!(sign(&b, id).unwrap(), first);
    assert_eq!(state::gas_entry(0).unwrap().variants.len(), 1);
}

#[test]
fn a_step_signs_at_most_eight_variants_until_a_reset() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    let mut inputs = fee_inputs();
    sign(&b, id).unwrap();
    for _ in 1..8 {
        inputs = raised(inputs, 20);
        b.post(600, inputs);
        sign(&b, id).unwrap();
    }
    assert_eq!(state::gas_entry(0).unwrap().variants.len(), 8);
    inputs = raised(inputs, 20);
    b.post(600, inputs);
    let latest = sign(&b, id).unwrap();
    assert_eq!(state::gas_entry(0).unwrap().variants.len(), 8);

    b.as_controller(|host| engine::reset_sign_budget(host, id))
        .unwrap();
    assert_ne!(sign(&b, id).unwrap(), latest);
    assert_eq!(state::gas_entry(0).unwrap().variants.len(), 9);
}

#[test]
fn lock_variants_raise_the_rate_within_the_budget() {
    let mut b = Bridge::new();
    let (_, id) = order_at_lock(&mut b, &[60_000_000, 45_000_000]);
    let rules = lock_rules(&b, id, LOCK_FEERATE);
    let lock = |fee: u64| ltc_fx::lock_tx(&rules, fee);
    let (first, spell) = lock(2_000);
    let signed = sign_lock(&b, id, &first, &spell).unwrap();
    assert_eq!(sign_lock(&b, id, &first, &spell).unwrap(), signed);

    b.advance(600);
    let (lower, spell) = lock(1_900);
    assert!(matches!(
        sign_lock(&b, id, &lower, &spell),
        Err(Error::Rejected(_))
    ));
    let (mut same, _) = lock(2_000);
    same.output[1].script_pubkey = ltc_fx::scroll_script(0x5d);
    let spell = ltc_fx::seal(&mut same, &ltc_fx::lock_spell(&rules));
    assert!(matches!(
        sign_lock(&b, id, &same, &spell),
        Err(Error::Rejected(why)) if why.contains("raise the fee rate")
    ));
    for fee in (2_100..=2_700).step_by(100) {
        let (tx, spell) = lock(fee);
        sign_lock(&b, id, &tx, &spell).unwrap();
        b.post(600, fee_inputs());
        b.prove_implementation();
    }
    assert_eq!(b.order(id).signs.variants, 8);
    let (ninth, spell) = lock(2_800);
    assert!(matches!(
        sign_lock(&b, id, &ninth, &spell),
        Err(Error::Waiting(_))
    ));
    let (recorded, recorded_spell) = lock(2_100);
    sign_lock(&b, id, &recorded, &recorded_spell).unwrap();

    b.as_controller(|host| engine::reset_sign_budget(host, id))
        .unwrap();
    sign_lock(&b, id, &ninth, &spell).unwrap();
    assert_eq!(b.order(id).authorized.ltc_miner, 2_800);
}

#[test]
fn lock_variants_wait_for_the_sign_interval() {
    let mut b = Bridge::new();
    let (_, id) = order_at_lock(&mut b, &[60_000_000, 45_000_000]);
    let rules = lock_rules(&b, id, LOCK_FEERATE);
    let (first, spell) = ltc_fx::lock_tx(&rules, 2_000);
    sign_lock(&b, id, &first, &spell).unwrap();
    b.advance(599);
    let (second, spell) = ltc_fx::lock_tx(&rules, 2_500);
    assert!(matches!(
        sign_lock(&b, id, &second, &spell),
        Err(Error::Waiting(_))
    ));
    b.advance(1);
    sign_lock(&b, id, &second, &spell).unwrap();
}

#[test]
fn at_most_four_nonces_are_in_flight() {
    let b = Bridge::new();
    let route = route_to_user(&b);
    let ids: Vec<OrderId> = (0..5)
        .map(|seed| {
            let tx = payment(0xd0 + seed, &deposit_script(&route), &[60_000_000]);
            b.credit_ltc(&tx).unwrap().orders[0]
        })
        .collect();
    let nonces: Vec<u64> = ids[..4]
        .iter()
        .map(|id| sign(&b, *id).unwrap().nonce)
        .collect();
    assert_eq!(nonces, [0, 1, 2, 3]);
    assert!(matches!(sign(&b, ids[4]), Err(Error::Waiting(_))));
    assert_eq!(state::highest_nonce(), Some(3));
    assert_eq!(placeholder_tx(&b.order(ids[4])).1, None);
}

#[test]
fn cancel_is_a_zero_value_transfer_to_the_gas_wallet() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    sign(&b, id).unwrap();
    let authorized = b.order(id).authorized;
    let higher = raised(fee_inputs(), 20);
    b.post(gas::CANCEL_AFTER_SECS, higher);
    let cancel = block_on(engine::cancel_eth(&b.host, 0)).unwrap();
    assert_eq!(
        cancel,
        SignedEth {
            nonce: 0,
            raw: gas_tx(0, &higher, gas::CANCEL_GAS, gas_wallet(), vec![]),
        }
    );
    assert_eq!(b.order(id).authorized, authorized);
    assert_eq!(
        state::fee_state().totals.cancel_gas,
        fees::eth_cost_litoshis(
            gas::CANCEL_GAS,
            higher.eth_max_fee_per_gas,
            higher.litoshis_per_eth
        )
    );
    assert!(audit_log().iter().any(|entry| entry.event
        == AuditEvent::SignRequested {
            order: None,
            digest: state::gas_entry(0).unwrap().cancels[0].digest,
        }));
}

#[test]
fn cancels_wait_for_the_timeout_outbid_the_stuck_fees_and_stop_at_three() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    sign(&b, id).unwrap();
    let mut inputs = raised(fee_inputs(), 20);
    b.post(gas::CANCEL_AFTER_SECS - 1, inputs);
    assert!(matches!(
        block_on(engine::cancel_eth(&b.host, 0)),
        Err(Error::Waiting(_))
    ));
    b.post(1, fee_inputs());
    assert!(matches!(
        block_on(engine::cancel_eth(&b.host, 0)),
        Err(Error::Waiting(_))
    ));
    for _ in 0..3 {
        b.post(gas::CANCEL_AFTER_SECS, inputs);
        block_on(engine::cancel_eth(&b.host, 0)).unwrap();
        inputs = raised(inputs, 20);
    }
    b.post(gas::CANCEL_AFTER_SECS, inputs);
    assert!(matches!(
        block_on(engine::cancel_eth(&b.host, 0)),
        Err(Error::Waiting(_))
    ));
    assert_eq!(state::gas_entry(0).unwrap().cancels.len(), 3);
}

#[test]
fn a_controller_cancels_past_three_with_the_same_spacing_and_fees() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    sign(&b, id).unwrap();
    let mut last = fee_inputs();
    for _ in 0..3 {
        last = raised(last, 20);
        b.post(gas::CANCEL_AFTER_SECS, last);
        block_on(engine::cancel_eth(&b.host, 0)).unwrap();
    }
    let controller_cancel = || b.as_controller(|host| block_on(engine::cancel_eth(host, 0)));
    let next = raised(last, 20);
    b.post(gas::CANCEL_AFTER_SECS - 1, next);
    assert!(matches!(controller_cancel(), Err(Error::Waiting(_))));
    b.post(1, last);
    assert!(matches!(controller_cancel(), Err(Error::Waiting(_))));
    b.post(1, next);
    assert!(matches!(
        block_on(engine::cancel_eth(&b.host, 0)),
        Err(Error::Waiting(_))
    ));
    assert_eq!(
        controller_cancel().unwrap().raw,
        gas_tx(0, &next, gas::CANCEL_GAS, gas_wallet(), vec![])
    );
    assert_eq!(state::gas_entry(0).unwrap().cancels.len(), 4);
    let audited: Vec<AuditEvent> = audit_log()
        .into_iter()
        .map(|entry| entry.event)
        .filter(|event| matches!(event, AuditEvent::ControllerAction { .. }))
        .collect();
    assert_eq!(
        audited.last(),
        Some(&AuditEvent::ControllerAction {
            detail: "cancel_eth 0".to_string()
        })
    );
}

#[test]
fn a_replacement_outbids_the_cancels_at_its_nonce() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    let first = sign(&b, id).unwrap();
    let cancel = raised(fee_inputs(), 30);
    b.post(gas::CANCEL_AFTER_SECS, cancel);
    block_on(engine::cancel_eth(&b.host, 0)).unwrap();
    b.post(600, raised(fee_inputs(), 20));
    assert_eq!(sign(&b, id).unwrap(), first);
    assert_eq!(state::gas_entry(0).unwrap().variants.len(), 1);
    let over = raised(cancel, 10);
    b.post(600, over);
    assert_eq!(
        sign(&b, id).unwrap().raw,
        gas_tx(0, &over, 150_000, proxy(), placeholder_call(id))
    );
}

#[test]
fn a_cancel_outbids_every_variant_at_its_nonce() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    sign(&b, id).unwrap();
    b.post(gas::CANCEL_AFTER_SECS, raised(fee_inputs(), 30));
    block_on(engine::cancel_eth(&b.host, 0)).unwrap();
    b.post(600, raised(fee_inputs(), 50));
    sign(&b, id).unwrap();
    assert_eq!(state::gas_entry(0).unwrap().variants.len(), 2);
    b.post(gas::CANCEL_AFTER_SECS, raised(fee_inputs(), 45));
    assert!(matches!(
        block_on(engine::cancel_eth(&b.host, 0)),
        Err(Error::Waiting(_))
    ));
    let over = raised(raised(fee_inputs(), 50), 10);
    b.post(1, over);
    assert_eq!(
        block_on(engine::cancel_eth(&b.host, 0)).unwrap().raw,
        gas_tx(0, &over, gas::CANCEL_GAS, gas_wallet(), vec![])
    );
}

#[test]
fn a_cancel_outbids_the_cancels_before_it() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    sign(&b, id).unwrap();
    let first = raised(fee_inputs(), 30);
    b.post(gas::CANCEL_AFTER_SECS, first);
    block_on(engine::cancel_eth(&b.host, 0)).unwrap();
    b.post(gas::CANCEL_AFTER_SECS, raised(fee_inputs(), 20));
    assert!(matches!(
        block_on(engine::cancel_eth(&b.host, 0)),
        Err(Error::Waiting(_))
    ));
    let over = raised(first, 10);
    b.post(1, over);
    assert_eq!(
        block_on(engine::cancel_eth(&b.host, 0)).unwrap().raw,
        gas_tx(0, &over, gas::CANCEL_GAS, gas_wallet(), vec![])
    );
    assert_eq!(state::gas_entry(0).unwrap().cancels.len(), 2);
}

#[test]
fn cancels_at_a_nonce_convert_at_the_orders_rate() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    sign(&b, id).unwrap();
    let first = raised(fee_inputs(), 30);
    b.post(gas::CANCEL_AFTER_SECS, first);
    block_on(engine::cancel_eth(&b.host, 0)).unwrap();
    let second = FeeInputs {
        litoshis_per_eth: fee_inputs().litoshis_per_eth * 2,
        ..raised(first, 10)
    };
    b.post(gas::CANCEL_AFTER_SECS, second);
    block_on(engine::cancel_eth(&b.host, 0)).unwrap();
    assert_eq!(state::gas_entry(0).unwrap().cancels.len(), 2);
    assert_eq!(
        state::fee_state().totals.cancel_gas,
        fees::eth_cost_litoshis(
            gas::CANCEL_GAS,
            second.eth_max_fee_per_gas,
            fee_inputs().litoshis_per_eth
        )
    );
}

#[test]
fn a_nonce_its_step_no_longer_holds_takes_no_cancel() {
    let mut b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    sign(&b, id).unwrap();
    let (tx_id, _) = placeholder_tx(&b.order(id));
    let utxo = EthUtxoRef { tx_id, index: 0 };
    b.chain.set_head(&utxo, Some(placeholder_head(tx_id)));
    b.chain.set_gas_nonce(1);
    b.chain.finalize();
    let storage: Vec<([u8; 20], [u8; 32])> = head_slots(&utxo)
        .into_iter()
        .chain([IMPLEMENTATION_SLOT])
        .map(|slot| (proxy().bytes(), slot))
        .collect();
    let without_the_gas_wallet = b
        .chain
        .state
        .proofs(b.chain.block, &[proxy().bytes()], &storage);
    let order = block_on(engine::prove_eth(&b.host, id, without_the_gas_wallet)).unwrap();
    assert!(matches!(order.step, Step::ToEth(ToEthStep::Lock { .. })));
    assert_eq!(state::eth_state().confirmed_nonce, 0);
    b.post(gas::CANCEL_AFTER_SECS, raised(fee_inputs(), 20));
    assert!(matches!(
        block_on(engine::cancel_eth(&b.host, 0)),
        Err(Error::Rejected(_))
    ));
    assert_eq!(state::gas_entry(0).unwrap().cancels, vec![]);
}

#[test]
fn a_confirmed_nonce_takes_no_cancel_or_replacement() {
    let mut b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    sign(&b, id).unwrap();
    let (tx_id, _) = placeholder_tx(&b.order(id));
    b.chain.set_gas_nonce(1);
    b.chain.set_head(
        &EthUtxoRef { tx_id, index: 0 },
        Some(placeholder_head(tx_id)),
    );
    b.chain.finalize();
    block_on(engine::prove_implementation(
        &b.host,
        b.chain.proofs(&[IMPLEMENTATION_SLOT]),
    ))
    .unwrap();
    assert_eq!(state::eth_state().confirmed_nonce, 1);
    b.post(gas::CANCEL_AFTER_SECS, raised(fee_inputs(), 20));
    assert!(matches!(
        block_on(engine::cancel_eth(&b.host, 0)),
        Err(Error::Rejected(_))
    ));
    assert!(matches!(sign(&b, id), Err(Error::Waiting(_))));
}

#[test]
fn an_interrupted_signature_signs_the_recorded_digest_again() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    b.host.pause_signer.set(true);
    let mut first = Box::pin(engine::sign_eth(&b.host, id, None));
    assert!(poll_once(first.as_mut()).is_pending());
    let entry = state::gas_entry(0).unwrap();
    let digest = entry.variants[0].digest;
    assert_eq!(entry.variants[0].raw, None);
    let log = audit_log();
    assert_eq!(
        log.last().unwrap().event,
        AuditEvent::SignRequested {
            order: Some(id),
            digest,
        }
    );
    drop(first);

    b.host.pause_signer.set(false);
    b.post(600, raised(fee_inputs(), 50));
    let signed = sign(&b, id).unwrap();
    assert_eq!(b.signed_digests(), [digest, digest]);
    assert_eq!(
        signed.raw,
        gas_tx(0, &fee_inputs(), 150_000, proxy(), placeholder_call(id))
    );
    assert_eq!(state::gas_entry(0).unwrap().variants.len(), 1);
    assert_eq!(
        state::gas_entry(0).unwrap().variants[0].raw,
        Some(signed.raw)
    );
}

#[test]
fn a_call_for_an_order_mid_signature_is_busy() {
    let b = Bridge::new();
    let route = route_to_user(&b);
    let ids: Vec<OrderId> = [0xd1, 0xd2]
        .iter()
        .map(|seed| {
            let tx = payment(*seed, &deposit_script(&route), &[60_000_000]);
            b.credit_ltc(&tx).unwrap().orders[0]
        })
        .collect();
    b.host.pause_signer.set(true);
    let mut first = Box::pin(engine::sign_eth(&b.host, ids[0], None));
    assert!(poll_once(first.as_mut()).is_pending());
    b.host.pause_signer.set(false);

    assert_eq!(sign(&b, ids[0]), Err(Error::Busy));
    assert_eq!(block_on(engine::cancel_eth(&b.host, 0)), Err(Error::Busy));
    assert_eq!(
        block_on(engine::prove_eth(&b.host, ids[0], b.chain.proofs(&[]))),
        Err(Error::Busy)
    );
    assert_eq!(
        b.as_controller(|host| engine::reset_sign_budget(host, ids[0])),
        Err(Error::Busy)
    );
    assert_eq!(sign(&b, ids[1]).unwrap().nonce, 1);

    let signed = block_on(first).unwrap();
    assert_eq!(sign(&b, ids[0]).unwrap(), signed);
}

#[test]
fn a_dropped_call_releases_its_order() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    b.host.pause_signer.set(true);
    let mut first = Box::pin(engine::sign_eth(&b.host, id, None));
    assert!(poll_once(first.as_mut()).is_pending());
    drop(first);
    b.host.pause_signer.set(false);
    assert_eq!(sign(&b, id).unwrap().nonce, 0);
}

#[test]
fn a_failed_signature_leaves_the_digest_to_retry() {
    let b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    b.host.signer_up.set(false);
    assert!(matches!(sign(&b, id), Err(Error::Call(_))));
    b.host.signer_up.set(true);
    sign(&b, id).unwrap();
    let digests = b.signed_digests();
    assert_eq!(digests.len(), 2);
    assert_eq!(digests[0], digests[1]);
}

#[test]
fn an_interrupted_lock_signs_its_recorded_digests_again() {
    let mut b = Bridge::new();
    let (_, id) = order_at_lock(&mut b, &[60_000_000, 45_000_000]);
    let rules = lock_rules(&b, id, LOCK_FEERATE);
    let (tx, spell) = ltc_fx::lock_tx(&rules, 2_500);
    b.host.pause_signer.set(true);
    let mut first = Box::pin(engine::sign_lock(
        &b.host,
        id,
        serialize(&tx),
        spell.clone(),
    ));
    assert!(poll_once(first.as_mut()).is_pending());
    drop(first);
    b.host.pause_signer.set(false);
    let requested = b.signed_digests()[1..].to_vec();
    assert_eq!(requested.len(), 2);

    b.post(
        600,
        FeeInputs {
            ltc_feerate_kvb: 20_000,
            ..fee_inputs()
        },
    );
    let lock = sign_lock(&b, id, &tx, &spell).unwrap();
    assert_eq!(b.signed_digests()[3..], requested);
    for (index, (_, value, script)) in rules.deposits.iter().enumerate() {
        ltc_fx::verify_p2wpkh_input(&lock, index, &pay(*value, script)).unwrap();
    }
    assert_eq!(b.order(id).signs.variants, 1);
}

#[test]
fn a_lock_requests_at_most_one_batch_of_signatures_at_once() {
    let mut b = Bridge::new();
    let (_, id) = order_at_lock(&mut b, &[10_000_000; 12]);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 9_800);
    let before = b.signed_digests().len();
    b.host.pause_signer.set(true);
    let mut first = pin!(engine::sign_lock(&b.host, id, serialize(&tx), spell));
    assert!(poll_once(first.as_mut()).is_pending());
    assert_eq!(b.signed_digests().len() - before, engine::SIGN_BATCH);
}

#[test]
fn a_lock_keeps_each_batch_of_signatures_and_a_retry_signs_only_the_rest() {
    let mut b = Bridge::new();
    let (_, id) = order_at_lock(&mut b, &[10_000_000; 12]);
    let rules = lock_rules(&b, id, LOCK_FEERATE);
    let (tx, spell) = ltc_fx::lock_tx(&rules, 9_800);
    let before = b.signed_digests().len();
    b.host.signatures_left.set(Some(10));
    assert!(matches!(
        sign_lock(&b, id, &tx, &spell),
        Err(Error::Call(_))
    ));
    assert_eq!(b.signed_digests().len(), before + 12);
    let Step::ToEth(ToEthStep::Lock { variants, .. }) = b.order(id).step else {
        panic!("the order is at {}", b.order(id).step.name());
    };
    let [variant] = &variants[..] else {
        panic!("one lock variant: {variants:?}");
    };
    let kept: Vec<bool> = variant
        .inputs
        .iter()
        .map(|input| input.signature.is_some())
        .collect();
    assert_eq!(kept, [[true; 10].as_slice(), &[false; 2]].concat());
    assert_eq!(variant.raw, None);

    b.host.signatures_left.set(None);
    let lock = sign_lock(&b, id, &tx, &spell).unwrap();
    assert_eq!(
        b.signed_digests()[before + 12..],
        [variant.inputs[10].digest, variant.inputs[11].digest]
    );
    for (index, (_, value, script)) in rules.deposits.iter().enumerate() {
        ltc_fx::verify_p2wpkh_input(&lock, index, &pay(*value, script)).unwrap();
    }
    assert_eq!(sign_lock(&b, id, &tx, &spell).unwrap(), lock);
    assert_eq!(b.signed_digests().len(), before + 14);
    assert_eq!(b.order(id).signs.variants, 1);
    assert_eq!(b.host.unannounced.borrow().len(), 0);
}

#[test]
fn an_order_takes_at_most_32_deposits() {
    let b = Bridge::new();
    let route = route_to_user(&b);
    let tx = payment(0xd1, &deposit_script(&route), &[30_000_000; 40]);
    let credited = b.credit_ltc(&tx).unwrap();
    assert_eq!(credited.deposits.len(), 40);
    let sizes: Vec<usize> = credited
        .orders
        .iter()
        .map(|id| b.order(*id).deposits.len())
        .collect();
    assert_eq!(sizes, [MAX_ORDER_DEPOSITS, 8]);
    assert_eq!(held(&route.dest.route_id()), vec![]);
}

#[test]
fn one_credit_opens_at_most_four_orders_per_route() {
    let b = Bridge::new();
    let route = route_to_user(&b);
    let tx = payment(
        0xd1,
        &deposit_script(&route),
        &[30_000_000; 5 * MAX_ORDER_DEPOSITS],
    );
    assert_eq!(b.credit_ltc(&tx).unwrap().orders.len(), 4);
    assert_eq!(held(&route.dest.route_id()).len(), MAX_ORDER_DEPOSITS);
    let opened = block_on(engine::open_order(&b.host, route.dest.route_id())).unwrap();
    assert_eq!(opened.len(), 1);
    assert_eq!(held(&route.dest.route_id()), vec![]);
}

#[test]
fn an_order_selects_from_its_largest_held_deposits_what_a_full_read_would() {
    let b = Bridge::new();
    let route = route_to_user(&b);
    let route_id = route.dest.route_id();
    let script = deposit_script(&route);
    let amounts: Vec<u64> = (0..40).map(|i| 3_000 + i).collect();
    for tx in [
        payment(0xd1, &script, &[50; 150]),
        payment(0xd2, &script, &amounts),
    ] {
        assert_eq!(b.credit_ltc(&tx).unwrap().orders, Vec::<OrderId>::new());
    }
    let mut full: Vec<(DepositId, u64)> = Vec::new();
    loop {
        let start = full.last().copied();
        let page = state::held(&route_id, start, state::PAGE_LIMIT);
        let new = &page[usize::from(start.is_some())..];
        if new.is_empty() {
            break;
        }
        full.extend_from_slice(new);
    }
    assert_eq!(full.len(), 190);

    b.post(
        600,
        FeeInputs {
            ltc_feerate_kvb: 1_000,
            eth_max_fee_per_gas: 1_000_000,
            eth_priority_fee_per_gas: 100_000,
            proving: 0,
            ..fee_inputs()
        },
    );
    let opened = block_on(engine::open_order(&b.host, route_id)).unwrap();
    let order = b.order(opened[0]);
    let candidates: Vec<Candidate<DepositId>> = full
        .iter()
        .map(|&(id, amount)| Candidate { id, amount })
        .collect();
    let expected = selection::select(
        &candidates,
        fees::Direction::ToEth,
        &order.inputs,
        &bounds().gas,
        fees::SCROLL_DUST,
    )
    .expect("the full read selects an order");
    assert_eq!(order.deposits.len(), MAX_ORDER_DEPOSITS);
    assert_eq!(order.deposits, expected.ids);
}

#[test]
fn deposits_that_cannot_pay_the_fee_stay_held_until_fees_fall() {
    let b = Bridge::new();
    let route = route_to_user(&b);
    let tx = payment(0xd1, &deposit_script(&route), &[50_000]);
    assert_eq!(b.credit_ltc(&tx).unwrap().orders, Vec::<OrderId>::new());
    assert_eq!(
        held(&route.dest.route_id()),
        [(DepositId::Ltc(outpoint(&tx, 0)), 50_000)]
    );
    b.post(
        600,
        FeeInputs {
            ltc_feerate_kvb: 1_000,
            eth_max_fee_per_gas: 1_000_000,
            eth_priority_fee_per_gas: 100_000,
            proving: 0,
            ..fee_inputs()
        },
    );
    let opened = block_on(engine::open_order(&b.host, route.dest.route_id())).unwrap();
    assert_eq!(opened.len(), 1);
}

/// Installs with `args`, credits a deposit to the user, then sets `pin`.
fn placeholder_waits_for(args: InitArgs, pin: UpgradeArgs) {
    let b = Bridge::with_args(args);
    let route = route_to_user(&b);
    let tx = payment(0xd1, &deposit_script(&route), &[60_000_000]);
    assert_eq!(b.credit_ltc(&tx).unwrap().orders, Vec::<OrderId>::new());
    assert_eq!(held(&route.dest.route_id()).len(), 1);
    config::upgrade(pin).unwrap();
    let opened = block_on(engine::open_order(&b.host, route.dest.route_id())).unwrap();
    assert!(matches!(
        b.order(opened[0]).step,
        Step::ToEth(ToEthStep::Lock { .. })
    ));
}

#[test]
fn no_placeholder_opens_before_the_spell_pins() {
    placeholder_waits_for(
        InitArgs {
            spell_vk: None,
            ..init_args()
        },
        UpgradeArgs {
            spell_vk: Some(ltc_fx::SPELL_VK.to_vec()),
            ..UpgradeArgs::default()
        },
    );
}

#[test]
fn a_reorged_held_deposit_drops_and_can_credit_again() {
    let b = Bridge::new();
    let route = route_to_user(&b);
    let tx = payment(0xd1, &deposit_script(&route), &[1_000]);
    let credited = b.credit_ltc(&tx).unwrap();
    assert_eq!(credited.deposits, [DepositId::Ltc(outpoint(&tx, 0))]);
    assert!(credited.orders.is_empty());
    let dropped = engine::drop_ltc_credit(&b.host, tx.compute_txid().to_byte_array()).unwrap();
    assert_eq!(dropped.deposits, credited.deposits);
    assert_eq!(state::deposit(&DepositId::Ltc(outpoint(&tx, 0))), None);
    assert_eq!(
        engine::drop_ltc_credit(&b.host, tx.compute_txid().to_byte_array()).unwrap(),
        Default::default()
    );
    let again = b.credit_ltc(&tx).unwrap();
    assert_eq!(again.deposits, credited.deposits);
}

#[test]
fn a_reorged_committed_deposit_abandons_the_order_and_releases_the_rest() {
    let b = Bridge::new();
    let route = route_to_user(&b);
    let first = payment(0xd1, &deposit_script(&route), &[1_000]);
    let second = payment(0xd2, &deposit_script(&route), &[60_000_000]);
    b.credit_ltc(&first).unwrap();
    let credited = b.credit_ltc(&second).unwrap();
    let id = credited.orders[0];
    sign(&b, id).expect("the placeholder signs");
    let nonce = match b.order(id).step {
        Step::ToEth(ToEthStep::Lock { nonce, .. }) => nonce,
        other => panic!("the order is at {}", other.name()),
    };
    let dropped = engine::drop_ltc_credit(&b.host, second.compute_txid().to_byte_array()).unwrap();
    assert_eq!(dropped.orders, [id]);
    assert_eq!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Abandoned { nonce })
    );
    assert_eq!(state::deposit(&DepositId::Ltc(outpoint(&second, 0))), None);
    assert_eq!(
        state::deposit(&DepositId::Ltc(outpoint(&first, 0)))
            .unwrap()
            .state,
        DepositState::Held
    );
    assert_eq!(
        held(&route.dest.route_id()),
        [(DepositId::Ltc(outpoint(&first, 0)), 1_000)]
    );
}

#[test]
fn treasury_outputs_credit_only_after_certify_final() {
    let b = Bridge::new();
    let funding = payment(0xa0, &treasury_script(), &[300_000]);
    b.host.ltc_final.set(false);
    assert!(matches!(b.credit_ltc(&funding), Err(Error::Call(_))));
    assert!(state::treasury_utxo(&outpoint(&funding, 0)).is_none());
    b.host.ltc_final.set(true);
    let credited = b.credit_ltc(&funding).unwrap();
    assert_eq!(credited.treasury, [outpoint(&funding, 0)]);
}

#[test]
fn a_signed_lock_keeps_its_order_after_drop_ltc_credit() {
    let mut b = Bridge::new();
    let (_, id) = order_at_lock(&mut b, &[60_000_000, 45_000_000]);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    sign_lock(&b, id, &tx, &spell).unwrap();
    let DepositId::Ltc(outpoint) = b.order(id).deposits[0] else {
        panic!("an LTC deposit");
    };
    assert!(matches!(
        engine::drop_ltc_credit(&b.host, outpoint.txid),
        Err(Error::Waiting(_))
    ));
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Lock { .. })
    ));
}

#[test]
fn a_lock_with_stored_signatures_and_no_raw_is_not_abandoned() {
    let mut b = Bridge::new();
    let (_, id) = order_at_lock(&mut b, &[10_000_000; 12]);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 9_800);
    sign_lock(&b, id, &tx, &spell).unwrap();
    let mut order = b.order(id);
    let Step::ToEth(ToEthStep::Lock { variants, .. }) = &mut order.step else {
        panic!("the order is at {}", order.step.name());
    };
    assert!(
        variants[0]
            .inputs
            .iter()
            .all(|input| input.signature.is_some())
    );
    variants[0].raw = None;
    state::put_order(id, order);
    let DepositId::Ltc(outpoint) = b.order(id).deposits[0] else {
        panic!("an LTC deposit");
    };
    assert!(matches!(
        engine::drop_ltc_credit(&b.host, outpoint.txid),
        Err(Error::Waiting(_))
    ));
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Lock { .. })
    ));
    assert_eq!(
        state::deposit(&DepositId::Ltc(outpoint)).unwrap().state,
        DepositState::Committed(id)
    );
}

#[test]
fn a_certified_lock_keeps_its_deposit_after_drop_ltc_credit() {
    let mut b = Bridge::new();
    let (id, _) = order_at_claim(&mut b);
    let DepositId::Ltc(outpoint) = b.order(id).deposits[0] else {
        panic!("an LTC deposit");
    };
    assert!(matches!(
        engine::drop_ltc_credit(&b.host, outpoint.txid),
        Err(Error::Rejected(_))
    ));
    assert_eq!(
        state::deposit(&DepositId::Ltc(outpoint)).unwrap().state,
        DepositState::Settled(id)
    );
}

#[test]
fn lock_finality_before_placeholder_proof_waits_in_lock_then_claims() {
    let mut b = Bridge::new();
    let (_, _, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    b.prove_implementation();
    sign(&b, id).unwrap();
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_000);
    let lock = sign_lock(&b, id, &tx, &spell).unwrap();
    let order = finalize_lock(&b, id, &lock).unwrap();
    assert!(matches!(
        order.step,
        Step::ToEth(ToEthStep::Lock {
            proven_at: None,
            lock: Some(_),
            ..
        })
    ));
    sign(&b, id).expect("the placeholder can still sign after the lock is final");
    let (tx_id, nonce) = placeholder_tx(&b.order(id));
    let utxo = EthUtxoRef { tx_id, index: 0 };
    b.chain.set_head(&utxo, Some(placeholder_head(tx_id)));
    b.chain
        .set_gas_nonce(nonce.expect("the placeholder is signed") + 1);
    b.chain.finalize();
    let order = prove(&b, id, &utxo).unwrap();
    assert!(matches!(
        order.step,
        Step::ToEth(ToEthStep::Claim {
            proven_at,
            lock: LtcFinal { txid, .. },
            ..
        }) if proven_at == b.chain.block && txid == lock.compute_txid().to_byte_array()
    ));
}

#[test]
fn drop_ltc_credit_abandons_an_unsigned_lock_and_keeps_the_placeholder_nonce() {
    let b = Bridge::new();
    let (_, tx, id) = order_to_eth(&b, 0xd1, &[60_000_000]);
    sign(&b, id).unwrap();
    let nonce = match b.order(id).step {
        Step::ToEth(ToEthStep::Lock { nonce, .. }) => nonce,
        other => panic!("the order is at {}", other.name()),
    };
    let dropped = engine::drop_ltc_credit(&b.host, tx.compute_txid().to_byte_array()).unwrap();
    assert_eq!(dropped.orders, [id]);
    assert_eq!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Abandoned { nonce })
    );
}

#[test]
fn no_placeholder_opens_before_the_zkltc_identity() {
    placeholder_waits_for(
        InitArgs {
            zkltc_identity: None,
            ..init_args()
        },
        UpgradeArgs {
            zkltc_identity: Some(ltc_fx::ZKLTC_IDENTITY.to_vec()),
            ..UpgradeArgs::default()
        },
    );
}

/// Two credited Litecoin deposits in one Lock order, from two transactions.
fn order_at_lock_from_two_deposits(b: &mut Bridge) -> (Route, OrderId, Transaction, Transaction) {
    let route = route_to_user(b);
    let first = payment(0xd1, &deposit_script(&route), &[80_000]);
    let second = payment(0xd2, &deposit_script(&route), &[80_000]);
    b.credit_ltc(&first).unwrap();
    b.credit_ltc(&second).unwrap();
    let opened = block_on(engine::open_order(&b.host, route.dest.route_id())).unwrap();
    let id = state::orders(0, 10)
        .into_iter()
        .find(|(_, order)| order.route == route.dest.route_id())
        .map(|(id, _)| id)
        .or_else(|| opened.first().copied())
        .expect("the deposits open an order");
    sign(b, id).expect("the placeholder signs");
    land_placeholder(b, id);
    b.prove_implementation();
    assert_eq!(b.order(id).deposits.len(), 2, "{:?}", b.order(id).deposits);
    (route, id, first, second)
}

fn survivors_without(order: &Order, missing: &Transaction) -> Vec<LtcOutPoint> {
    order
        .deposits
        .iter()
        .filter_map(|deposit| match deposit {
            DepositId::Ltc(outpoint) if outpoint.txid != missing.compute_txid().to_byte_array() => {
                Some(*outpoint)
            }
            _ => None,
        })
        .collect()
}

fn sign_recovery(b: &Bridge, id: OrderId, survivors: Vec<LtcOutPoint>) -> Transaction {
    let raw = block_on(engine::sign_lock_recovery(&b.host, id, survivors)).unwrap();
    deserialize(&raw).expect("a signed recovery sweep")
}

fn prove_recovery(b: &Bridge, id: OrderId, sweep: &Transaction) -> Result<Order, Error> {
    block_on(engine::prove_lock_recovery(
        &b.host,
        id,
        finality_proof(sweep),
    ))
}

#[test]
fn a_signed_lock_recovers_before_the_placeholder_is_proved() {
    let mut b = Bridge::new();
    let route = route_to_user(&b);
    let first = payment(0xd1, &deposit_script(&route), &[80_000]);
    let second = payment(0xd2, &deposit_script(&route), &[80_000]);
    b.credit_ltc(&first).unwrap();
    b.credit_ltc(&second).unwrap();
    let opened = block_on(engine::open_order(&b.host, route.dest.route_id())).unwrap();
    let id = state::orders(0, 10)
        .into_iter()
        .find(|(_, order)| order.route == route.dest.route_id())
        .map(|(id, _)| id)
        .or_else(|| opened.first().copied())
        .expect("the deposits open an order");
    sign(&b, id).unwrap();
    b.prove_implementation();
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    let lock = sign_lock(&b, id, &tx, &spell).unwrap();
    let survivors = survivors_without(&b.order(id), &first);
    sign_recovery(&b, id, survivors);
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Recover {
            proven_at: None,
            nonce: Some(0),
            ..
        })
    ));
    let mut order = state::order(id).unwrap();
    if let Step::ToEth(ToEthStep::Recover {
        placeholder_signs, ..
    }) = &mut order.step
    {
        placeholder_signs.variants = 8;
    }
    state::put_order(id, order);
    b.as_controller(|host| engine::reset_sign_budget(host, id))
        .unwrap();
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Recover {
            placeholder_signs: SignBudget { variants: 0, .. },
            ..
        })
    ));
    finalize_lock(&b, id, &lock).unwrap();
    assert_eq!(b.order(id).authorized.ltc_miner, 2_500);
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Lock {
            lock: Some(_),
            proven_at: None,
            ..
        })
    ));
    let survivors = survivors_without(&b.order(id), &first);
    assert!(matches!(
        block_on(engine::sign_lock(
            &b.host,
            id,
            serialize(&lock),
            spell.clone()
        )),
        Err(Error::WrongStep(_))
    ));
    assert!(matches!(
        block_on(engine::sign_lock_recovery(&b.host, id, survivors)),
        Err(Error::WrongStep(_))
    ));
    assert!(matches!(
        b.as_controller(|host| engine::reset_recovery_sweeps(host, id)),
        Err(Error::WrongStep(_))
    ));
    assert!(matches!(
        prove_recovery(&b, id, &lock),
        Err(Error::WrongStep(_))
    ));
}

#[test]
fn a_signed_lock_recovers_surviving_deposits_after_one_deposit_leaves() {
    let mut b = Bridge::new();
    let (route, id, first, second) = order_at_lock_from_two_deposits(&mut b);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    let lock = sign_lock(&b, id, &tx, &spell).unwrap();
    let survivors = survivors_without(&b.order(id), &first);
    assert_eq!(survivors, [outpoint(&second, 0)]);
    let sweep = sign_recovery(&b, id, survivors.clone());
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Recover { .. })
    ));
    assert!(matches!(
        engine::drop_ltc_credit(&b.host, first.compute_txid().to_byte_array()),
        Err(Error::Waiting(_))
    ));
    assert_eq!(
        b.credit_ltc(&sweep).unwrap(),
        engine::Credited::default(),
        "the sweep stays uncredited until it is final"
    );
    let recovered = prove_recovery(&b, id, &sweep).unwrap();
    assert_eq!(
        recovered.step,
        Step::ToEth(ToEthStep::Abandoned { nonce: None })
    );
    assert_eq!(state::deposit(&DepositId::Ltc(outpoint(&first, 0))), None);
    assert_eq!(
        state::deposit(&DepositId::Ltc(outpoint(&second, 0)))
            .unwrap()
            .state,
        DepositState::Settled(id)
    );
    let held = held(&route.dest.route_id());
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].0, DepositId::Ltc(outpoint(&sweep, 0)));
    assert_eq!(held[0].1, sweep.output[0].value.to_sat());
    assert!(finalize_lock(&b, id, &lock).is_err());
    assert!(sweep.input.iter().any(|input| {
        lock.input
            .iter()
            .any(|lock_input| lock_input.previous_output == input.previous_output)
    }));
}

#[test]
fn a_partially_signed_lock_recovers_the_same_way() {
    let mut b = Bridge::new();
    let (route, id, first, second) = order_at_lock_from_two_deposits(&mut b);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    sign_lock(&b, id, &tx, &spell).unwrap();
    let mut order = b.order(id);
    let Step::ToEth(ToEthStep::Lock { variants, .. }) = &mut order.step else {
        panic!("the order is at {}", order.step.name());
    };
    variants[0].raw = None;
    assert!(
        variants[0]
            .inputs
            .iter()
            .any(|input| input.signature.is_some())
    );
    state::put_order(id, order);
    let survivors = survivors_without(&b.order(id), &first);
    assert_eq!(survivors, [outpoint(&second, 0)]);
    let sweep = sign_recovery(&b, id, survivors);
    let recovered = prove_recovery(&b, id, &sweep).unwrap();
    assert_eq!(
        recovered.step,
        Step::ToEth(ToEthStep::Abandoned { nonce: None })
    );
    assert_eq!(held(&route.dest.route_id()).len(), 1);
}

#[test]
fn recovery_refuses_a_full_survivor_set_and_an_unsigned_lock() {
    let mut b = Bridge::new();
    let (_, id, first, second) = order_at_lock_from_two_deposits(&mut b);
    let all = vec![outpoint(&first, 0), outpoint(&second, 0)];
    assert!(matches!(
        block_on(engine::sign_lock_recovery(&b.host, id, all.clone())),
        Err(Error::Rejected(_))
    ));
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    sign_lock(&b, id, &tx, &spell).unwrap();
    assert!(matches!(
        block_on(engine::sign_lock_recovery(&b.host, id, all)),
        Err(Error::Rejected(_))
    ));
}

#[test]
fn a_lock_that_finalizes_during_recovery_still_reaches_claim() {
    let mut b = Bridge::new();
    let (_, id, first, _) = order_at_lock_from_two_deposits(&mut b);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    let lock = sign_lock(&b, id, &tx, &spell).unwrap();
    let survivors = survivors_without(&b.order(id), &first);
    sign_recovery(&b, id, survivors);
    let order = finalize_lock(&b, id, &lock).unwrap();
    assert!(matches!(order.step, Step::ToEth(ToEthStep::Claim { .. })));
}

#[test]
fn a_lock_that_wins_recovery_keeps_enough_fee_to_sign_the_claim() {
    let mut b = Bridge::new();
    let (_, id) = order_at_lock(&mut b, &[60_000_000, 45_000_000]);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_000);
    let lock = sign_lock(&b, id, &tx, &spell).unwrap();
    let lock_miner = b.order(id).authorized.ltc_miner;
    b.post(
        crate::budget::MIN_INTERVAL_SECS,
        FeeInputs {
            ltc_feerate_kvb: 100_000,
            ..fee_inputs()
        },
    );
    let DepositId::Ltc(missing) = b.order(id).deposits[0] else {
        panic!("an LTC deposit");
    };
    let survivors: Vec<LtcOutPoint> = b
        .order(id)
        .deposits
        .iter()
        .filter_map(|deposit| match deposit {
            DepositId::Ltc(outpoint) if *outpoint != missing => Some(*outpoint),
            _ => None,
        })
        .collect();
    sign_recovery(&b, id, survivors);
    assert!(b.order(id).authorized.ltc_miner > lock_miner);
    let order = finalize_lock(&b, id, &lock).unwrap();
    assert!(matches!(order.step, Step::ToEth(ToEthStep::Claim { .. })));
    assert_eq!(order.authorized.ltc_miner, lock_miner);
    let (_, spell) = claim_parts(&order);
    block_on(engine::sign_eth(&b.host, id, Some(claim_proof(&spell))))
        .expect("the claim still signs");
}

/// Three credited Litecoin deposits in one Lock order, from one transaction.
fn order_at_lock_from_three_deposits(b: &mut Bridge) -> (Route, OrderId, Transaction) {
    let (route, tx, id) = order_to_eth(b, 0xd3, &[80_000, 80_000, 80_000]);
    sign(b, id).expect("the placeholder signs");
    land_placeholder(b, id);
    b.prove_implementation();
    assert_eq!(b.order(id).deposits.len(), 3, "{:?}", b.order(id).deposits);
    (route, id, tx)
}

#[test]
fn an_earlier_recovery_sweep_still_proves_after_the_survivor_set_grows() {
    let mut b = Bridge::new();
    let (route, id, deposit) = order_at_lock_from_three_deposits(&mut b);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    sign_lock(&b, id, &tx, &spell).unwrap();
    let first_survivors = vec![outpoint(&deposit, 1)];
    let first_sweep = sign_recovery(&b, id, first_survivors);
    b.advance(crate::budget::MIN_INTERVAL_SECS);
    let later_survivors = vec![outpoint(&deposit, 1), outpoint(&deposit, 2)];
    let later_sweep = sign_recovery(&b, id, later_survivors);
    assert_ne!(first_sweep.compute_txid(), later_sweep.compute_txid());
    let recovered = prove_recovery(&b, id, &first_sweep).unwrap();
    assert_eq!(
        recovered.step,
        Step::ToEth(ToEthStep::Abandoned { nonce: None })
    );
    assert_eq!(state::deposit(&DepositId::Ltc(outpoint(&deposit, 0))), None);
    let held = held(&route.dest.route_id());
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].0, DepositId::Ltc(outpoint(&first_sweep, 0)));
}

#[test]
fn a_recovery_sweep_raises_its_fee_when_the_rate_rises() {
    let mut b = Bridge::new();
    let (_, id, first, _) = order_at_lock_from_two_deposits(&mut b);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    sign_lock(&b, id, &tx, &spell).unwrap();
    let survivors = survivors_without(&b.order(id), &first);
    let first_sweep = sign_recovery(&b, id, survivors.clone());
    b.post(
        crate::budget::MIN_INTERVAL_SECS,
        FeeInputs {
            ltc_feerate_kvb: 20_000,
            ..fee_inputs()
        },
    );
    let bumped = sign_recovery(&b, id, survivors);
    assert_ne!(first_sweep.compute_txid(), bumped.compute_txid());
    assert!(bumped.output[0].value < first_sweep.output[0].value);
    let Step::ToEth(ToEthStep::Recover { sweeps, .. }) = b.order(id).step else {
        panic!("the order is recovering");
    };
    assert_eq!(sweeps.len(), 2);
    assert!(sweeps[1].miner_fee > sweeps[0].miner_fee);
}

#[test]
fn recovery_refuses_a_miner_fee_above_the_remaining_order_fee() {
    let mut b = Bridge::new();
    let (_, id) = order_at_lock(&mut b, &[60_000_000, 45_000_000]);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_000);
    sign_lock(&b, id, &tx, &spell).unwrap();
    b.post(
        0,
        FeeInputs {
            ltc_feerate_kvb: 5_000_000,
            ..fee_inputs()
        },
    );
    let DepositId::Ltc(missing) = b.order(id).deposits[0] else {
        panic!("an LTC deposit");
    };
    let survivors: Vec<LtcOutPoint> = b
        .order(id)
        .deposits
        .iter()
        .filter_map(|deposit| match deposit {
            DepositId::Ltc(outpoint) if *outpoint != missing => Some(*outpoint),
            _ => None,
        })
        .collect();
    let err = block_on(engine::sign_lock_recovery(&b.host, id, survivors)).unwrap_err();
    assert!(
        matches!(&err, Error::Rejected(message) if message.contains("remaining fee")),
        "{err:?}"
    );
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Lock { .. })
    ));
}

#[test]
fn recovery_refuses_a_sweep_that_shares_no_input_with_an_earlier_sweep() {
    let mut b = Bridge::new();
    let (_, id, deposit) = order_at_lock_from_three_deposits(&mut b);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    sign_lock(&b, id, &tx, &spell).unwrap();
    sign_recovery(&b, id, vec![outpoint(&deposit, 1)]);
    b.advance(crate::budget::MIN_INTERVAL_SECS);
    assert!(matches!(
        block_on(engine::sign_lock_recovery(
            &b.host,
            id,
            vec![outpoint(&deposit, 2)]
        )),
        Err(Error::Rejected(_))
    ));
}

#[test]
fn a_controller_reset_lets_recovery_sweep_a_disjoint_survivor() {
    let mut b = Bridge::new();
    let (route, id, deposit) = order_at_lock_from_three_deposits(&mut b);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    sign_lock(&b, id, &tx, &spell).unwrap();
    let lock_miner = b.order(id).authorized.ltc_miner;
    let first = sign_recovery(&b, id, vec![outpoint(&deposit, 1)]);
    let first_fee = 80_000 - first.output[0].value.to_sat();
    b.advance(crate::budget::MIN_INTERVAL_SECS);
    assert!(matches!(
        block_on(engine::sign_lock_recovery(
            &b.host,
            id,
            vec![outpoint(&deposit, 2)]
        )),
        Err(Error::Rejected(_))
    ));
    assert!(matches!(
        engine::drop_ltc_credit(&b.host, deposit.compute_txid().to_byte_array()),
        Err(Error::Waiting(_))
    ));
    b.as_controller(|host| engine::reset_recovery_sweeps(host, id))
        .unwrap();
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Recover { .. })
    ));
    assert_eq!(
        b.credit_ltc(&first).unwrap(),
        engine::Credited::default(),
        "the earlier sweep stays uncredited until it is final"
    );
    let later = sign_recovery(&b, id, vec![outpoint(&deposit, 2)]);
    let later_fee = 80_000 - later.output[0].value.to_sat();
    assert_ne!(first.compute_txid(), later.compute_txid());
    assert_eq!(later.output[0].script_pubkey, deposit_script(&route));
    assert_eq!(
        b.order(id).authorized.ltc_miner,
        lock_miner.max(first_fee + later_fee),
        "disjoint sweeps can both confirm, so both miner fees are authorized"
    );
    b.advance(crate::budget::MIN_INTERVAL_SECS);
    assert!(matches!(
        block_on(engine::sign_lock_recovery(
            &b.host,
            id,
            vec![outpoint(&deposit, 0)]
        )),
        Err(Error::Rejected(_))
    ));
    let recovered = prove_recovery(&b, id, &first).unwrap();
    assert_eq!(
        recovered.step,
        Step::ToEth(ToEthStep::Abandoned { nonce: None })
    );
    assert_eq!(
        state::deposit(&DepositId::Ltc(outpoint(&deposit, 1)))
            .unwrap()
            .state,
        DepositState::Settled(id)
    );
    assert!(state::deposit(&DepositId::Ltc(outpoint(&first, 0))).is_some());
    let credited = b.credit_ltc(&later).unwrap();
    assert_eq!(
        credited.deposits,
        [DepositId::Ltc(outpoint(&later, 0))],
        "the other confirmed sweep pays the deposit address and can be credited"
    );
    assert!(state::deposit(&DepositId::Ltc(outpoint(&later, 0))).is_some());
}

#[test]
fn reset_recovery_sweeps_refuses_an_order_that_is_not_recovering() {
    let mut b = Bridge::new();
    let (_, id, _) = order_at_lock_from_three_deposits(&mut b);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    sign_lock(&b, id, &tx, &spell).unwrap();
    assert!(matches!(
        b.as_controller(|host| engine::reset_recovery_sweeps(host, id)),
        Err(Error::WrongStep(_))
    ));
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Lock { .. })
    ));
}

#[test]
fn an_unsigned_recovery_sweep_does_not_block_a_later_survivor_set() {
    let mut b = Bridge::new();
    let (_, id, deposit) = order_at_lock_from_three_deposits(&mut b);
    let (tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    sign_lock(&b, id, &tx, &spell).unwrap();
    b.host.signatures_left.set(Some(0));
    assert!(
        block_on(engine::sign_lock_recovery(
            &b.host,
            id,
            vec![outpoint(&deposit, 1)]
        ))
        .is_err()
    );
    b.host.signatures_left.set(None);
    let Step::ToEth(ToEthStep::Recover { sweeps, .. }) = b.order(id).step else {
        panic!("the failed recovery still records the sweep");
    };
    assert!(sweeps.iter().all(|sweep| sweep.raw.is_none()));
    b.advance(crate::budget::MIN_INTERVAL_SECS);
    sign_recovery(&b, id, vec![outpoint(&deposit, 2)]);
}

#[test]
fn a_recovered_sweep_leaves_its_spent_deposit_settled() {
    let mut b = Bridge::new();
    let first = route_to_user(&b);
    let other = eth::EthAddress::new([0xc3; 20]).expect("nonzero");
    let second = b.route_to(Destination::Ethereum(other)).1;
    let tx = ltc_fx::payment(
        0xe1,
        vec![
            pay(80_000, &deposit_script(&first)),
            pay(80_000, &deposit_script(&first)),
            pay(80_000, &deposit_script(&second)),
        ],
    );
    let credited = block_on(engine::credit_ltc(
        &b.host,
        finality_proof(&tx),
        None,
        vec![user()],
    ))
    .unwrap();
    let id = credited.orders[0];
    sign(&b, id).expect("the placeholder signs");
    land_placeholder(&mut b, id);
    b.prove_implementation();
    let (lock_tx, spell) = ltc_fx::lock_tx(&lock_rules(&b, id, LOCK_FEERATE), 2_500);
    sign_lock(&b, id, &lock_tx, &spell).unwrap();
    let sweep = sign_recovery(&b, id, vec![outpoint(&tx, 1)]);
    prove_recovery(&b, id, &sweep).unwrap();
    let spent = DepositId::Ltc(outpoint(&tx, 1));
    assert_eq!(
        state::deposit(&spent).unwrap().state,
        DepositState::Settled(id)
    );
    let again = block_on(engine::credit_ltc(
        &b.host,
        finality_proof(&tx),
        None,
        vec![user(), other],
    ))
    .unwrap();
    assert!(!again.deposits.contains(&spent));
    assert_eq!(
        state::deposit(&spent).unwrap().state,
        DepositState::Settled(id)
    );
}

#[test]
fn a_claim_delivers_on_a_one_conf_report_and_refuses_another_hash() {
    let mut b = Bridge::new();
    let (id, _) = order_at_claim(&mut b);
    let (_, spell) = claim_parts(&b.order(id));
    let claim = block_on(engine::sign_eth(&b.host, id, Some(claim_proof(&spell)))).unwrap();
    assert!(matches!(
        engine::report_delivered(&b.host, id, [0x11; 32]),
        Err(Error::Rejected(_))
    ));
    let placeholder = state::gas_entry(0)
        .and_then(|entry| {
            entry
                .variants
                .last()
                .and_then(|variant| variant.raw.clone())
        })
        .expect("the placeholder is signed");
    assert!(matches!(
        engine::report_delivered(&b.host, id, eth::tx_hash(&placeholder)),
        Err(Error::Rejected(_))
    ));
    let hash = eth::tx_hash(&claim.raw);
    engine::report_delivered(&b.host, id, hash).unwrap();
    engine::report_delivered(&b.host, id, hash).unwrap();
    b.post(600, raised(fee_inputs(), 20));
    assert!(matches!(
        block_on(engine::sign_eth(&b.host, id, None)),
        Err(Error::WrongStep(_))
    ));
    assert_eq!(state::gas_entry(claim.nonce).unwrap().variants.len(), 1);
}

#[test]
fn a_claim_still_delivers_after_the_claim_gas_setting_changes() {
    let mut b = Bridge::new();
    let (id, _) = order_at_claim(&mut b);
    let (_, spell) = claim_parts(&b.order(id));
    let claim = block_on(engine::sign_eth(&b.host, id, Some(claim_proof(&spell)))).unwrap();
    let mut bounds = bounds();
    bounds.gas.claim += 1;
    b.as_controller(|host| engine::set_fee_bounds(host, bounds))
        .unwrap();
    engine::report_delivered(&b.host, id, eth::tx_hash(&claim.raw)).unwrap();
}

#[test]
fn a_claim_report_refuses_a_hash_from_a_cleared_nonce() {
    let mut b = Bridge::new();
    let (id, _) = order_at_claim(&mut b);
    let (placeholder, spell) = claim_parts(&b.order(id));
    let first = block_on(engine::sign_eth(&b.host, id, Some(claim_proof(&spell)))).unwrap();
    b.chain.set_gas_nonce(first.nonce + 1);
    b.chain.finalize();
    assert!(matches!(
        prove(&b, id, &placeholder).unwrap().step,
        Step::ToEth(ToEthStep::Claim { nonce: None, .. })
    ));
    b.advance(600);
    let second = block_on(engine::sign_eth(&b.host, id, Some(claim_proof(&spell)))).unwrap();
    assert_ne!(first.nonce, second.nonce);
    assert!(matches!(
        engine::report_delivered(&b.host, id, eth::tx_hash(&first.raw)),
        Err(Error::Rejected(_))
    ));
    engine::report_delivered(&b.host, id, eth::tx_hash(&second.raw)).unwrap();
}

#[test]
fn a_delivered_claim_returns_to_claim_when_a_cancel_takes_the_nonce() {
    let mut b = Bridge::new();
    let (id, _) = order_at_claim(&mut b);
    let (placeholder, spell) = claim_parts(&b.order(id));
    let claim = block_on(engine::sign_eth(&b.host, id, Some(claim_proof(&spell)))).unwrap();
    engine::report_delivered(&b.host, id, eth::tx_hash(&claim.raw)).unwrap();
    b.chain.set_gas_nonce(claim.nonce + 1);
    b.chain.finalize();
    let order = prove(&b, id, &placeholder).unwrap();
    assert!(matches!(
        order.step,
        Step::ToEth(ToEthStep::Claim {
            nonce: None,
            proof: None,
            ..
        })
    ));
    b.advance(600);
    let again = block_on(engine::sign_eth(&b.host, id, Some(claim_proof(&spell)))).unwrap();
    assert_eq!(again.nonce, claim.nonce + 1);
}

#[test]
fn a_finalized_claim_settles_without_a_delivery_report() {
    let mut b = Bridge::new();
    let (id, _) = order_at_claim(&mut b);
    let (placeholder, spell) = claim_parts(&b.order(id));
    block_on(engine::sign_eth(&b.host, id, Some(claim_proof(&spell)))).unwrap();
    b.chain.set_head(&placeholder, None);
    b.chain.finalize();
    assert!(matches!(
        prove(&b, id, &placeholder).unwrap().step,
        Step::ToEth(ToEthStep::Delivered {
            settled_at: Some(_),
            ..
        })
    ));
}

#[test]
fn reset_delivery_lets_a_claim_sign_again_at_the_same_nonce() {
    let mut b = Bridge::new();
    let (id, _) = order_at_claim(&mut b);
    let (placeholder, spell) = claim_parts(&b.order(id));
    let first = block_on(engine::sign_eth(&b.host, id, Some(claim_proof(&spell)))).unwrap();
    engine::report_delivered(&b.host, id, eth::tx_hash(&first.raw)).unwrap();
    assert!(matches!(
        engine::reset_delivery(&b.host, id),
        Err(Error::Unauthorized)
    ));
    b.as_controller(|host| engine::reset_delivery(host, id))
        .unwrap();
    assert!(matches!(
        b.order(id).step,
        Step::ToEth(ToEthStep::Claim {
            nonce: Some(nonce),
            proof: Some(_),
            ..
        }) if nonce == first.nonce
    ));
    b.post(600, raised(fee_inputs(), 20));
    let second = block_on(engine::sign_eth(&b.host, id, None)).unwrap();
    assert_eq!(second.nonce, first.nonce);
    assert_ne!(second.raw, first.raw);
    engine::report_delivered(&b.host, id, eth::tx_hash(&first.raw)).unwrap();
    b.chain.set_head(&placeholder, None);
    b.chain.set_gas_nonce(first.nonce + 1);
    b.chain.finalize();
    let settled = prove(&b, id, &placeholder).unwrap();
    assert!(matches!(
        settled.step,
        Step::ToEth(ToEthStep::Delivered {
            settled_at: Some(_),
            ..
        })
    ));
    assert!(matches!(
        b.as_controller(|host| engine::reset_delivery(host, id)),
        Err(Error::Rejected(_))
    ));
    assert!(matches!(
        prove(&b, id, &placeholder).unwrap().step,
        Step::ToEth(ToEthStep::Delivered {
            settled_at: Some(_),
            ..
        })
    ));
}

#[test]
fn a_claim_still_replaces_while_unconfirmed() {
    let mut b = Bridge::new();
    let (id, _) = order_at_claim(&mut b);
    let (_, spell) = claim_parts(&b.order(id));
    let first = block_on(engine::sign_eth(&b.host, id, Some(claim_proof(&spell)))).unwrap();
    b.post(600, raised(fee_inputs(), 20));
    let second = block_on(engine::sign_eth(&b.host, id, None)).unwrap();
    assert_ne!(first.raw, second.raw);
    assert_eq!(state::gas_entry(first.nonce).unwrap().variants.len(), 2);
    engine::report_delivered(&b.host, id, eth::tx_hash(&first.raw)).unwrap();
}
