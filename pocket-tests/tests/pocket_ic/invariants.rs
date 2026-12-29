//! The security invariants of DESIGN and the spec, each against the real canister.

use std::fmt::Debug;

use alloy_consensus::{SignableTransaction, Signed, TxEip1559};
use alloy_primitives::B256;
use bitcoin::{
    Amount, OutPoint, Transaction, TxOut,
    consensus::{deserialize, serialize},
    hashes::Hash,
};
use candid::{CandidType, Deserialize, Principal, utils::ArgumentEncoder};
use charms_data::{TxId, UtxoId};
use harness::{BRIDGE_FIXTURES_WASM, CERTIFY_CYCLES};
use zkltc_bridge::{
    api::{DestinationArg, GasEntry, HeldDeposit, RouteView, SignatureFault},
    calls::CertifyProofs,
    config::{InitArgs, UpgradeArgs},
    eth::{self, EthAddress, EthUtxoRef},
    fees::FeeInputs,
    light::EthProofs,
    ltc::{self, LockRules, UnlockRules, fixtures as ltc_fx},
    model::{
        DepositAddress, DepositId, EthState, LtcOutPoint, Order, OrderId, PublicKey, RouteId, Step,
        ToEthStep,
    },
    orders::{Credited, Error, SignedEth},
};

use crate::{
    relay::{self, Bridge, finality_proof, head_slots, payment, raised, relayer, stranger},
    steps::{CHAIN_ID, ToEth, ToLtc, scrolls, sign_eth},
    verify::{self, GasTx, alloy_address},
};

fn order_at_lock(b: &mut Bridge) -> ToEth {
    let flow = ToEth::open(b, 0xd1, &[45_000_000, 60_000_000]);
    flow.sign_placeholder(b);
    flow.land_placeholder(b);
    b.prove_implementation();
    flow
}

fn order_at_claim(b: &mut Bridge) -> ToEth {
    let flow = order_at_lock(b);
    let lock = flow.lock(b, 2_500);
    flow.finalize_lock(b, &lock).expect("the lock is final");
    flow
}

fn order_at_unlock(b: &mut Bridge) -> ToLtc {
    let flow = ToLtc::open(b, 0xe1, 100_000_000, 10_000);
    flow.sign_beam_out(b);
    flow.land_beam_out(b);
    flow.certify(b).expect("the beam-out is final");
    flow
}

fn gas_ledger(b: &Bridge) -> Vec<GasEntry> {
    b.query("gas_ledger", (0u64, 100u64))
}

/// Invariant 1: the destination comes from the route, never from the relayer.
#[test]
fn a_relayer_cannot_redirect_an_order() {
    let mut b = Bridge::start();
    let to_ltc = order_at_unlock(&mut b);
    let elsewhere = UnlockRules {
        dest: verify::p2wpkh(&PublicKey(ltc_fx::public_key(&[0x66; 32]))),
        ..to_ltc.unlock_rules(&b)
    };
    let (scroll_txs, scrolls) = scrolls(0xa1, &[60_000_000, 50_000_000]);
    let (tx, spell) = ltc_fx::unlock_tx(&elsewhere, &scrolls, ltc_fx::UNLOCK_MINER_FEE);
    let requests = b.sign_requests();
    assert!(matches!(
        to_ltc.sign_unlock(&b, &tx, &spell, &scroll_txs),
        Err(Error::Rejected(_))
    ));
    assert_eq!(b.sign_requests(), requests);

    let to_eth = order_at_lock(&mut b);
    let other_placeholder = LockRules {
        placeholder: UtxoId(TxId([0x77; 32]), 0),
        ..to_eth.lock_rules(&b)
    };
    let (tx, spell) = ltc_fx::lock_tx(&other_placeholder, 2_500);
    let requests = b.sign_requests();
    assert!(matches!(
        to_eth.sign_lock(&b, &tx, &spell),
        Err(Error::Rejected(_))
    ));
    assert_eq!(b.sign_requests(), requests);
}

/// Invariant 2: a Litecoin deposit credits from the allow-listed relayer's raw transaction.
/// Minting still waits for `finality_litecoin` to certify the lock.
#[test]
fn deposits_credit_without_certify_final() {
    let b = Bridge::start();
    let route = b.open_route(DestinationArg::Ethereum(relay::user().to_string()));
    let tx = payment(
        0xd1,
        &verify::p2wpkh(&route.route.deposit_key),
        &[60_000_000],
    );
    let credited = b.credit_ltc(&tx).expect("the confirmed deposit credits");
    assert_eq!(
        credited,
        Credited {
            deposits: vec![DepositId::Ltc(LtcOutPoint::from(OutPoint::new(
                tx.compute_txid(),
                0
            )))],
            orders: vec![0],
            ..Credited::default()
        }
    );
}

/// Proofs of heads and gas nonces count only when they also show the proxy running the pinned
/// implementation, whose storage layout the bridge decodes.
#[test]
fn ethereum_state_is_read_only_under_the_pinned_implementation() {
    let mut b = Bridge::start();
    let to_eth = ToEth::open(&b, 0xd1, &[60_000_000]);
    to_eth.sign_placeholder(&b);
    let (placeholder, _) = to_eth.placeholder(&b);
    let route = b.open_route(DestinationArg::Litecoin(
        ltc::address_of(&relay::payout_script(), ltc::Network::Regtest)
            .expect("the payout script has an address"),
    ));
    let DepositAddress::Ethereum(owner) = route.route.deposit else {
        panic!("a Litecoin route takes Ethereum deposits");
    };
    let deposit = EthUtxoRef {
        tx_id: [0xe1; 32],
        index: 0,
    };
    let word = |address: [u8; 20]| {
        let mut word = [0; 32];
        word[12..].copy_from_slice(&address);
        word
    };
    let prove = |b: &Bridge, proofs: EthProofs| -> Result<Order, Error> {
        b.call("prove_eth", (to_eth.id, proofs))
    };
    let credit = |b: &Bridge, proofs: EthProofs| -> Result<Credited, Error> {
        b.credit_eth(&deposit, owner, proofs)
    };

    b.chain.set_word(eth::IMPLEMENTATION_SLOT, word([0xc2; 20]));
    assert!(matches!(
        ToLtc::credit(&mut b, owner, &deposit, 100_000_000),
        Err(Error::Paused(_))
    ));
    assert!(matches!(
        prove(&b, b.chain.proofs(&head_slots(&placeholder))),
        Err(Error::Paused(_))
    ));

    b.chain.set_word(
        eth::IMPLEMENTATION_SLOT,
        word(relay::implementation().bytes()),
    );
    b.finalize();
    assert!(matches!(
        credit(&b, b.chain.bare_proofs(&head_slots(&deposit))),
        Err(Error::Paused(_))
    ));
    assert!(matches!(
        prove(&b, b.chain.bare_proofs(&head_slots(&placeholder))),
        Err(Error::Paused(_))
    ));
    assert_eq!(
        b.query::<Vec<HeldDeposit>>("held", (route.id, None::<HeldDeposit>, 100u64)),
        vec![]
    );
    assert!(matches!(
        to_eth.order(&b).step,
        Step::ToEth(ToEthStep::Lock {
            proven_at: None,
            ..
        })
    ));

    assert_eq!(
        credit(&b, b.chain.proofs(&head_slots(&deposit)))
            .expect("the deposit credits")
            .deposits,
        [DepositId::Eth(deposit)]
    );
    assert!(matches!(
        to_eth.land_placeholder(&mut b).step,
        Step::ToEth(ToEthStep::Lock { .. })
    ));
}

/// Invariant 3: scroll amounts come from the transactions that created the scrolls. A relayer
/// that understates a scroll would pass the difference to the miner, past the fee cap.
#[test]
fn unlock_scrolls_are_read_from_their_creating_transactions() {
    let mut b = Bridge::start();
    let flow = order_at_unlock(&mut b);
    let rules = flow.unlock_rules(&b);
    let (scroll_txs, scrolls) = scrolls(0xa1, &[60_000_000, 50_000_000]);
    let (tx, spell) = ltc_fx::unlock_tx(&rules, &scrolls, ltc_fx::UNLOCK_MINER_FEE);
    let created: Transaction = deserialize(&scroll_txs[0]).expect("a transaction");
    let mut understated = created.clone();
    understated.output[0].value = Amount::from_sat(50_000_000);
    let claimed = [(scrolls[0].0, 50_000_000), scrolls[1]];
    let (understated_tx, understated_spell) =
        ltc_fx::unlock_tx(&rules, &claimed, ltc_fx::UNLOCK_MINER_FEE);
    let other_creator = ltc_fx::payment(0x3c, created.output.clone());
    let requests = b.sign_requests();
    for (forged, tx, spell) in [
        (understated, &understated_tx, &understated_spell),
        (other_creator, &tx, &spell),
    ] {
        let mut forged_txs = scroll_txs.clone();
        forged_txs[0] = serialize(&forged);
        assert!(matches!(
            flow.sign_unlock(&b, tx, spell, &forged_txs),
            Err(Error::Rejected(_))
        ));
    }
    assert_eq!(b.sign_requests(), requests);
    flow.sign_unlock(&b, &tx, &spell, &scroll_txs)
        .expect("the real creating transactions sign");
}

/// Invariant 4: a lock's miner fee is at most what its fee rate allows for its size.
#[test]
fn a_lock_pays_at_most_its_capped_miner_fee() {
    let mut b = Bridge::start();
    let flow = order_at_lock(&mut b);
    let rules = flow.lock_rules(&b);
    let (over, spell) = ltc_fx::lock_tx(&rules, ltc_fx::LOCK_MINER_FEE + 1);
    let requests = b.sign_requests();
    assert!(matches!(
        flow.sign_lock(&b, &over, &spell),
        Err(Error::Rejected(_))
    ));
    assert_eq!(b.sign_requests(), requests);

    let (cap, spell) = ltc_fx::lock_tx(&rules, ltc_fx::LOCK_MINER_FEE);
    flow.sign_lock(&b, &cap, &spell)
        .expect("the capped lock signs");
    assert_eq!(flow.order(&b).authorized.ltc_miner, ltc_fx::LOCK_MINER_FEE);
}

/// Invariant 7: the claim signs only with a proof that verifies under the pinned keys.
#[test]
fn a_claim_signs_only_with_a_valid_proof() {
    let mut b = Bridge::start();
    let flow = order_at_claim(&mut b);
    let mut bad = flow.claim_proof(&b);
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let requests = b.sign_requests();
    assert!(matches!(
        sign_eth(&b, flow.id, Some(bad)),
        Err(Error::Rejected(_))
    ));
    assert!(matches!(
        flow.order(&b).step,
        Step::ToEth(ToEthStep::Claim {
            proof: None,
            nonce: None,
            ..
        })
    ));
    assert_eq!(b.sign_requests(), requests);
    flow.sign_claim(&b);
}

/// Invariant 7: a claim proof whose BIP-340 signature the proxy would reject takes no gas nonce.
#[test]
fn a_claim_with_a_bad_bip340_signature_takes_no_nonce() {
    let mut b = Bridge::start();
    let flow = order_at_claim(&mut b);
    let mut bad = flow.claim_proof(&b);
    bad[40] ^= 1;
    let requests = b.sign_requests();
    let ledger = gas_ledger(&b);
    let gas = b.fee_state().totals.eth_gas;
    assert!(matches!(
        sign_eth(&b, flow.id, Some(bad)),
        Err(Error::Rejected(why)) if why.contains("BIP-340")
    ));
    assert!(matches!(
        flow.order(&b).step,
        Step::ToEth(ToEthStep::Claim {
            proof: None,
            nonce: None,
            ..
        })
    ));
    assert_eq!(b.sign_requests(), requests);
    assert_eq!(gas_ledger(&b), ledger);
    assert_eq!(b.fee_state().totals.eth_gas, gas);
    flow.sign_claim(&b);
}

fn fault_signatures(b: &Bridge, fault: Option<SignatureFault>) {
    b.call_as::<()>(b.env.controller, "fixture_fault_signatures", (fault,));
}

/// Invariant 10: a signature that is lost or fails leaves its digest on record, and the retry
/// signs that digest even after fees rise.
#[test]
fn a_lost_or_failed_signature_retries_the_recorded_digest() {
    let mut b = Bridge::start_with_wasm(&BRIDGE_FIXTURES_WASM);
    let flow = ToEth::open(&b, 0xd1, &[45_000_000, 60_000_000]);
    let first_inputs = b.posted_inputs();
    fault_signatures(&b, Some(SignatureFault::Lost));
    let reject = b
        .env
        .update::<Result<SignedEth, Error>>(
            b.env.bridge,
            relayer(),
            "sign_eth",
            (flow.id, None::<Vec<u8>>),
        )
        .expect_err("the call traps once the signer replies");
    assert!(
        reject.reject_message.contains("the signature is lost"),
        "{reject}"
    );
    let ledger = gas_ledger(&b);
    let [entry] = &ledger[..] else {
        panic!("one nonce in flight: {ledger:?}");
    };
    let [variant] = &entry.tx.variants[..] else {
        panic!("one variant: {entry:?}");
    };
    assert_eq!(variant.raw, None);
    assert_eq!(b.sign_requests().last(), Some(&variant.digest));

    fault_signatures(&b, None);
    b.env.advance_secs(600);
    b.post_fee_inputs(raised(first_inputs, 50));
    let signed = sign_eth(&b, flow.id, None).expect("the retry signs");
    let decoded = Signed::<TxEip1559>::eip2718_decode(&mut &signed.raw[..]).expect("a tx");
    assert_eq!(decoded.tx().signature_hash(), B256::from(variant.digest));
    verify::gas_tx(
        &signed.raw,
        CHAIN_ID,
        alloy_address(b.gas_wallet),
        &GasTx {
            nonce: 0,
            max_fee_per_gas: first_inputs.eth_max_fee_per_gas,
            max_priority_fee_per_gas: first_inputs.eth_priority_fee_per_gas,
            gas_limit: relay::bounds().gas.placeholder,
            to: alloy_address(b.proxy),
            input: flow.placeholder_call(&b),
        },
    );
    let ledger = gas_ledger(&b);
    assert_eq!(ledger[0].tx.variants.len(), 1);
    assert_eq!(ledger[0].tx.variants[0].raw.as_ref(), Some(&signed.raw));

    flow.land_placeholder(&mut b);
    b.prove_implementation();
    let rules = flow.lock_rules(&b);
    let (tx, spell) = ltc_fx::lock_tx(&rules, 2_500);
    fault_signatures(&b, Some(SignatureFault::Failed));
    assert!(matches!(
        flow.sign_lock(&b, &tx, &spell),
        Err(Error::Call(_))
    ));
    let Step::ToEth(ToEthStep::Lock { variants, .. }) = flow.order(&b).step else {
        panic!("the order is at Lock");
    };
    let [variant] = &variants[..] else {
        panic!("one lock variant: {variants:?}");
    };
    assert_eq!(variant.raw, None);

    fault_signatures(&b, None);
    b.env.advance_secs(600);
    b.post_fee_inputs(FeeInputs {
        ltc_feerate_kvb: 20_000,
        ..b.posted_inputs()
    });
    let lock = flow.sign_lock(&b, &tx, &spell).expect("the retry signs");
    assert_eq!(verify::txid(&lock), variant.txid);
    for (index, (_, value, script)) in rules.deposits.iter().enumerate() {
        let prevout = TxOut {
            value: Amount::from_sat(*value),
            script_pubkey: script.clone(),
        };
        let input = variant.inputs[index];
        assert_eq!(
            (input.index, input.digest, input.signature),
            (
                index as u32,
                ltc_fx::bip143_sighash(&lock, index, &prevout),
                None
            )
        );
        verify::p2wpkh_input(&lock, index, *value, &flow.route.route.deposit_key);
    }
    assert_eq!(flow.order(&b).signs.variants, 1);
}

/// Invariant 11: a pin is write-once, and an upgrade that changes one rolls back.
#[test]
fn upgrade_args_cannot_change_a_pin() {
    let b = Bridge::start();
    let pinned: InitArgs = b.query("config", ());
    let mut falcon = pinned.v16_falcon_pubkey.clone().expect("pinned");
    let last = falcon.len() - 1;
    falcon[last] ^= 1;
    for change in [
        UpgradeArgs {
            zkltc_identity: Some(vec![0x2b; 32]),
            ..UpgradeArgs::default()
        },
        UpgradeArgs {
            spell_vk: Some(vec![0x17; 32]),
            ..UpgradeArgs::default()
        },
        UpgradeArgs {
            v16_falcon_pubkey: Some(falcon),
            ..UpgradeArgs::default()
        },
    ] {
        let reject = b
            .env
            .upgrade_bridge((Some(change),))
            .expect_err("changing a pin fails the upgrade");
        assert!(
            reject
                .reject_message
                .contains("is already set to a different value"),
            "{reject}"
        );
        assert_eq!(b.query::<InitArgs>("config", ()), pinned);
    }
    b.env
        .upgrade_bridge((Some(UpgradeArgs {
            zkltc_identity: pinned.zkltc_identity.clone(),
            spell_vk: pinned.spell_vk.clone(),
            v16_falcon_pubkey: pinned.v16_falcon_pubkey.clone(),
        }),))
        .expect("repeating the pins upgrades");
    assert_eq!(b.query::<InitArgs>("config", ()), pinned);
}

fn unauthorized<R>(b: &Bridge, sender: Principal, method: &str, args: impl ArgumentEncoder)
where
    R: CandidType + for<'de> Deserialize<'de> + Debug,
{
    let result: Result<R, Error> = b.call_as(sender, method, args);
    assert!(
        matches!(result, Err(Error::Unauthorized)),
        "{method} as {sender}: {result:?}"
    );
}

/// Only relayers reach the methods that can spend cycles, and only controllers the admin
/// methods. Anyone may open a route.
#[test]
fn only_relayers_and_controllers_reach_methods_that_spend_cycles() {
    let mut b = Bridge::start();
    let to_eth = ToEth::open(&b, 0xd1, &[45_000_000, 60_000_000]);
    let to_ltc = ToLtc::open(&mut b, 0xe1, 100_000_000, 10_000);
    b.prove_implementation();
    let unpaid = payment(
        0xd2,
        &verify::p2wpkh(&to_eth.route.route.deposit_key),
        &[60_000_000],
    );
    b.env
        .mark_ltc_final(unpaid.compute_txid(), relay::LTC_FINAL_HEIGHT);
    let (beam_out, _) = to_ltc.beam_out(&b);
    b.env.mark_eth_final(beam_out);
    let tx = serialize(&ltc_fx::payment(0xd3, vec![]));
    let balance = b.env.pic.cycle_balance(b.env.bridge);

    let s = stranger();
    unauthorized::<Credited>(
        &b,
        s,
        "credit_ltc",
        (
            finality_proof(&unpaid),
            None::<Vec<u8>>,
            vec![relay::user().to_string()],
        ),
    );
    unauthorized::<zkltc_bridge::orders::Dropped>(
        &b,
        s,
        "drop_ltc_credit",
        (unpaid.compute_txid().to_byte_array().to_vec(),),
    );
    unauthorized::<Credited>(
        &b,
        s,
        "credit_eth",
        (
            to_ltc.deposit,
            b.chain.proofs(&head_slots(&to_ltc.deposit)),
            b.hint(&to_ltc.route.route.deposit),
        ),
    );
    unauthorized::<Vec<OrderId>>(&b, s, "open_order", (to_eth.route.id,));
    for id in [to_eth.id, to_ltc.id] {
        unauthorized::<SignedEth>(&b, s, "sign_eth", (id, None::<Vec<u8>>));
    }
    unauthorized::<SignedEth>(&b, s, "cancel_eth", (0u64,));
    unauthorized::<Order>(&b, s, "prove_eth", (to_eth.id, b.chain.proofs(&[])));
    unauthorized::<EthState>(
        &b,
        s,
        "prove_implementation",
        (b.chain.proofs(&[eth::IMPLEMENTATION_SLOT]),),
    );
    unauthorized::<Vec<u8>>(
        &b,
        s,
        "sign_lock",
        (to_eth.id, tx.clone(), Vec::<u8>::new()),
    );
    unauthorized::<Vec<u8>>(
        &b,
        s,
        "sign_lock_recovery",
        (to_eth.id, Vec::<LtcOutPoint>::new()),
    );
    unauthorized::<Order>(
        &b,
        s,
        "prove_lock_recovery",
        (to_eth.id, finality_proof(&unpaid)),
    );
    unauthorized::<Order>(
        &b,
        s,
        "prove_ltc_final",
        (to_eth.id, finality_proof(&unpaid)),
    );
    unauthorized::<Order>(
        &b,
        s,
        "certify_beam_out",
        (to_ltc.id, None::<CertifyProofs>),
    );
    unauthorized::<Vec<u8>>(
        &b,
        s,
        "sign_unlock",
        (to_ltc.id, tx, Vec::<u8>::new(), Vec::<Vec<u8>>::new()),
    );
    unauthorized::<()>(&b, s, "post_fee_inputs", (relay::fee_inputs(),));
    unauthorized::<u64>(
        &b,
        s,
        "submit_eth_updates",
        (Vec::<Vec<u8>>::new(), Vec::<u8>::new()),
    );
    for sender in [stranger(), relayer()] {
        unauthorized::<()>(&b, sender, "set_relayers", (vec![sender],));
        unauthorized::<()>(&b, sender, "set_fee_bounds", (relay::bounds(),));
        unauthorized::<u64>(
            &b,
            sender,
            "set_eth_checkpoint",
            (Vec::<u8>::new(), Vec::<u8>::new()),
        );
        unauthorized::<()>(
            &b,
            sender,
            "set_implementation",
            (relay::user().to_string(), vec![0u8; 32]),
        );
        unauthorized::<()>(
            &b,
            sender,
            "set_cold_address",
            (String::from("rltc1qcold"),),
        );
        unauthorized::<Vec<u8>>(&b, sender, "withdraw_treasury", (vec![to_ltc.anchor],));
        unauthorized::<()>(&b, sender, "reset_sign_budget", (to_eth.id,));
        unauthorized::<()>(&b, sender, "reset_delivery", (to_eth.id,));
        unauthorized::<()>(&b, sender, "reset_recovery_sweeps", (to_eth.id,));
    }
    let spent = balance - b.env.pic.cycle_balance(b.env.bridge);
    assert!(
        spent < CERTIFY_CYCLES / 5,
        "rejected calls spent {spent} cycles"
    );

    let routes: Vec<RouteView> = b.query("routes", (None::<RouteId>, 100u64));
    let logged = b.audit_log();
    let dest = EthAddress::new([0x99; 20]).expect("nonzero").to_string();
    let route = b.open_route(DestinationArg::Ethereum(dest));
    assert_eq!(b.query::<Option<RouteView>>("route", (route.id,)), None);
    assert_eq!(
        b.query::<Vec<RouteView>>("routes", (None::<RouteId>, 100u64)),
        routes
    );
    assert_eq!(b.audit_log(), logged);
}

fn two_deposit_lock(b: &mut Bridge) -> (ToEth, Transaction, Transaction) {
    let route = b.open_route(DestinationArg::Ethereum(relay::user().to_string()));
    let script = verify::p2wpkh(&route.route.deposit_key);
    let first = payment(0xd1, &script, &[80_000]);
    let second = payment(0xd2, &script, &[80_000]);
    b.credit_final_ltc(&first);
    let credited = b.credit_final_ltc(&second);
    let id = credited.orders[0];
    let flow = ToEth {
        route,
        deposit: first.clone(),
        id,
    };
    flow.sign_placeholder(b);
    flow.land_placeholder(b);
    b.prove_implementation();
    (flow, first, second)
}

#[test]
fn a_signed_lock_recovery_invalidates_the_old_lock_and_returns_survivors() {
    let mut b = Bridge::start();
    let (flow, first, second) = two_deposit_lock(&mut b);
    let lock = flow.lock(&mut b, 2_500);
    let survivors = vec![LtcOutPoint::from(OutPoint::new(second.compute_txid(), 0))];
    let raw: Result<Vec<u8>, Error> = b.call("sign_lock_recovery", (flow.id, survivors));
    let sweep = deserialize::<Transaction>(&raw.expect("the recovery signs")).unwrap();
    assert!(matches!(
        flow.order(&b).step,
        Step::ToEth(ToEthStep::Recover { .. })
    ));
    b.env
        .mark_ltc_final(sweep.compute_txid(), relay::LTC_FINAL_HEIGHT);
    let recovered: Result<Order, Error> =
        b.call("prove_lock_recovery", (flow.id, finality_proof(&sweep)));
    let recovered = recovered.expect("the sweep is final");
    assert_eq!(
        recovered.step,
        Step::ToEth(ToEthStep::Abandoned { nonce: None })
    );
    let held: Vec<HeldDeposit> = b.query("held", (flow.route.id, None::<HeldDeposit>, 100u64));
    assert_eq!(held.len(), 1);
    assert!(sweep.input.iter().any(|input| {
        lock.input
            .iter()
            .any(|lock_input| lock_input.previous_output == input.previous_output)
    }));
    let claim: Result<Order, Error> = b.call("prove_ltc_final", (flow.id, finality_proof(&lock)));
    assert!(claim.is_err());
    assert_eq!(first.compute_txid(), flow.deposit.compute_txid());
}

#[test]
fn a_partially_signed_lock_recovers_on_pocket_ic() {
    let mut b = Bridge::start_with_wasm(&BRIDGE_FIXTURES_WASM);
    let (flow, first, second) = two_deposit_lock(&mut b);
    let rules = flow.lock_rules(&b);
    let (tx, spell) = ltc_fx::lock_tx(&rules, 2_500);
    flow.sign_lock(&b, &tx, &spell).expect("the lock signs");
    b.call_as::<()>(b.env.controller, "fixture_clear_lock_raw", (flow.id,));
    let Step::ToEth(ToEthStep::Lock { variants, .. }) = flow.order(&b).step else {
        panic!("the order is at Lock");
    };
    assert!(variants[0].raw.is_none());
    assert!(
        variants[0]
            .inputs
            .iter()
            .any(|input| input.signature.is_some())
    );
    let survivors = vec![LtcOutPoint::from(OutPoint::new(second.compute_txid(), 0))];
    let raw: Result<Vec<u8>, Error> = b.call("sign_lock_recovery", (flow.id, survivors));
    let sweep = deserialize::<Transaction>(&raw.expect("the partial lock recovers")).unwrap();
    b.env
        .mark_ltc_final(sweep.compute_txid(), relay::LTC_FINAL_HEIGHT);
    let recovered: Result<Order, Error> =
        b.call("prove_lock_recovery", (flow.id, finality_proof(&sweep)));
    assert_eq!(
        recovered.expect("the sweep is final").step,
        Step::ToEth(ToEthStep::Abandoned { nonce: None })
    );
    assert_eq!(first.compute_txid(), flow.deposit.compute_txid());
}

fn three_deposit_lock(b: &mut Bridge) -> (ToEth, Transaction) {
    let route = b.open_route(DestinationArg::Ethereum(relay::user().to_string()));
    let script = verify::p2wpkh(&route.route.deposit_key);
    let deposit = payment(0xd3, &script, &[80_000, 80_000, 80_000]);
    let credited = b.credit_final_ltc(&deposit);
    let id = credited.orders[0];
    let flow = ToEth {
        route,
        deposit: deposit.clone(),
        id,
    };
    flow.sign_placeholder(b);
    flow.land_placeholder(b);
    b.prove_implementation();
    (flow, deposit)
}

#[test]
fn a_controller_reset_lets_recovery_sweep_a_disjoint_survivor() {
    let mut b = Bridge::start();
    let (flow, deposit) = three_deposit_lock(&mut b);
    flow.lock(&mut b, 2_500);
    let first_survivors = vec![LtcOutPoint::from(OutPoint::new(deposit.compute_txid(), 1))];
    let first_raw: Result<Vec<u8>, Error> =
        b.call("sign_lock_recovery", (flow.id, first_survivors));
    let first = deserialize::<Transaction>(&first_raw.expect("the first sweep signs")).unwrap();
    b.env.advance_secs(600);
    let disjoint = vec![LtcOutPoint::from(OutPoint::new(deposit.compute_txid(), 2))];
    let refused: Result<Vec<u8>, Error> = b.call("sign_lock_recovery", (flow.id, disjoint.clone()));
    assert!(matches!(refused, Err(Error::Rejected(_))), "{refused:?}");
    let relayer_reset: Result<(), Error> = b.call("reset_recovery_sweeps", (flow.id,));
    assert_eq!(relayer_reset, Err(Error::Unauthorized));
    b.call_as::<Result<(), Error>>(b.env.controller, "reset_recovery_sweeps", (flow.id,))
        .expect("the controller resets recovery sweeps");
    let later_raw: Result<Vec<u8>, Error> = b.call("sign_lock_recovery", (flow.id, disjoint));
    let later = deserialize::<Transaction>(&later_raw.expect("the disjoint sweep signs")).unwrap();
    assert_ne!(first.compute_txid(), later.compute_txid());
    b.env
        .mark_ltc_final(first.compute_txid(), relay::LTC_FINAL_HEIGHT);
    let recovered: Result<Order, Error> =
        b.call("prove_lock_recovery", (flow.id, finality_proof(&first)));
    assert_eq!(
        recovered.expect("the earlier sweep still proves").step,
        Step::ToEth(ToEthStep::Abandoned { nonce: None })
    );
}

#[test]
fn reset_recovery_sweeps_refuses_an_order_that_is_not_recovering() {
    let mut b = Bridge::start();
    let (flow, _, _) = two_deposit_lock(&mut b);
    flow.lock(&mut b, 2_500);
    let refused: Result<(), Error> =
        b.call_as(b.env.controller, "reset_recovery_sweeps", (flow.id,));
    assert!(matches!(refused, Err(Error::WrongStep(_))), "{refused:?}");
}
