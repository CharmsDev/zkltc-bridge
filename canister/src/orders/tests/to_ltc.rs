use bitcoin::{
    Amount, OutPoint, Sequence, Transaction, Txid,
    consensus::{deserialize, serialize},
    hashes::Hash,
};
use charms_client::utxo_id_hash;
use charms_data::{TxId, UtxoId};

use super::harness::*;
use crate::{
    config::{self, InitArgs, UpgradeArgs},
    ecdsa::DerivationPath,
    eth::{self, EthAddress, EthUtxoRef, Head, Kind},
    fees::{self, Direction, FeeBounds, FeeInputs},
    ltc::{self, UnlockRules, fixtures as ltc_fx},
    model::{
        DepositId, DepositState, Destination, EthFinal, LtcFinal, LtcOutPoint, LtcUtxo, Order,
        OrderId, Route, SpendSignature, Step, ToLtcStep, UtxoState,
    },
    orders::{self as engine, Credited, Error, SignedEth},
    state,
};

const UNLOCK_FEERATE: u64 = 10_000;
const GROSS: u64 = 100_000_000;

fn route_to_payout(b: &Bridge) -> Route {
    b.route_to(Destination::Litecoin(payout_script().to_bytes()))
        .1
}

fn fund_treasury(b: &Bridge, seed: u8, values: &[u64]) -> Transaction {
    let tx = payment(seed, &treasury_script(), values);
    b.credit_ltc(&tx).expect("treasury outputs credit");
    tx
}

fn plain_head(owner: EthAddress, utxo: &EthUtxoRef, amount: u64) -> Head {
    Head {
        owner,
        kind: Kind::Plain,
        index: utxo.index as u8,
        amount,
        tx_id: utxo.tx_id,
        link: token().app_key(),
    }
}

fn credit(b: &Bridge, utxo: &EthUtxoRef) -> Result<Credited, Error> {
    b.credit_eth(utxo, b.chain.proofs(&head_slots(utxo)))
}

/// Finalizes `head` for `[seed; 32]:0` and credits it.
fn eth_deposit(
    b: &mut Bridge,
    seed: u8,
    head: impl FnOnce(&EthUtxoRef) -> Head,
) -> (EthUtxoRef, Result<Credited, Error>) {
    let utxo = EthUtxoRef {
        tx_id: [seed; 32],
        index: 0,
    };
    b.chain.set_head(&utxo, Some(head(&utxo)));
    b.chain.finalize();
    let credited = credit(b, &utxo);
    (utxo, credited)
}

fn deposit_to(b: &mut Bridge, route: &Route, seed: u8, amount: u64) -> (EthUtxoRef, Credited) {
    let owner = deposit_owner(route);
    let (utxo, credited) = eth_deposit(b, seed, |utxo| plain_head(owner, utxo, amount));
    (utxo, credited.expect("the deposit credits"))
}

fn beam_out(order: &Order) -> (LtcOutPoint, [u8; 32], Option<SpendSignature>, Option<u64>) {
    match order.step {
        Step::ToLtc(ToLtcStep::BeamOut {
            anchor,
            tx_id,
            spend_sig,
            nonce,
        }) => (anchor, tx_id, spend_sig, nonce),
        _ => panic!("the order is at {}", order.step.name()),
    }
}

fn sign(b: &Bridge, id: OrderId) -> Result<SignedEth, Error> {
    block_on(engine::sign_eth(&b.host, id, None))
}

fn certify(b: &Bridge, id: OrderId) -> Result<Order, Error> {
    block_on(engine::certify_beam_out(&b.host, id, None))
}

/// A route to the payout script and its order at BeamOut, backed by a 10,000 litoshi anchor.
fn order_at_beam_out(b: &mut Bridge) -> (Route, EthUtxoRef, LtcOutPoint, OrderId) {
    let route = route_to_payout(b);
    let anchor = outpoint(&fund_treasury(b, 0xa0, &[10_000]), 0);
    let (utxo, credited) = deposit_to(b, &route, 0xe1, GROSS);
    (route, utxo, anchor, credited.orders[0])
}

/// Lands the signed beam-out in the next block, which sets its source and passes its nonce, and
/// proves it.
fn land_beam_out(b: &mut Bridge, id: OrderId) -> Order {
    let (_, tx_id, _, nonce) = beam_out(&b.order(id));
    let source = eth::beam_source_slot(&tx_id);
    b.chain.set_word(source, [0x5c; 32]);
    b.chain
        .set_gas_nonce(nonce.expect("the beam-out is signed") + 1);
    b.chain.finalize();
    block_on(engine::prove_eth(&b.host, id, b.chain.proofs(&[source])))
        .expect("the beam-out proves")
}

fn order_at_unlock(b: &mut Bridge) -> (LtcOutPoint, OrderId) {
    let (_, _, anchor, id) = order_at_beam_out(b);
    b.prove_implementation();
    sign(b, id).expect("the beam-out signs");
    land_beam_out(b, id);
    certify(b, id).expect("the beam-out is final");
    (anchor, id)
}

fn unlock_rules(b: &Bridge, id: OrderId, feerate: u64) -> UnlockRules {
    let order = b.order(id);
    let route = state::route(&order.route).expect("route exists");
    let Step::ToLtc(ToLtcStep::Unlock { anchor, .. }) = order.step else {
        panic!("the order is at {}", order.step.name());
    };
    let value = state::treasury_utxo(&anchor)
        .expect("the anchor exists")
        .value;
    engine::unlock_rules(
        &order,
        &route,
        value,
        &treasury_key(),
        feerate,
        ltc_fx::apps(),
    )
    .expect("the order is at Unlock")
}

/// Scroll-creating transactions and the scroll outpoints they create, holding `values`.
fn scrolls(seed: u8, values: &[u64]) -> (Vec<Vec<u8>>, Vec<(OutPoint, u64)>) {
    values
        .iter()
        .enumerate()
        .map(|(i, value)| {
            let tx = ltc_fx::payment(
                seed + i as u8,
                vec![pay(*value, &ltc_fx::scroll_script(i as u8 + 1))],
            );
            (
                serialize(&tx),
                (OutPoint::new(tx.compute_txid(), 0), *value),
            )
        })
        .unzip()
}

fn sign_unlock(
    b: &Bridge,
    id: OrderId,
    tx: &Transaction,
    spell: &[u8],
    scroll_txs: &[Vec<u8>],
) -> Result<Transaction, Error> {
    block_on(engine::sign_unlock(
        &b.host,
        id,
        serialize(tx),
        spell.to_vec(),
        scroll_txs.to_vec(),
    ))
    .map(|raw| deserialize(&raw).expect("a signed transaction decodes"))
}

#[test]
fn zkltc_to_ltc_order_runs_to_delivery() {
    let mut b = Bridge::new();
    let (route, utxo, anchor, id) = order_at_beam_out(&mut b);
    let order = b.order(id);
    assert_eq!(
        (order.gross, order.fee, order.net),
        (GROSS, 332_150, 99_667_850)
    );
    assert_eq!(order.deposits, [DepositId::Eth(utxo)]);
    assert_eq!(
        state::treasury_utxo(&anchor).unwrap().state,
        UtxoState::Reserved(id)
    );
    let dest_hash = utxo_id_hash(&UtxoId(TxId(anchor.txid), anchor.vout)).0;
    let spell = eth::beam_out_spell(&token(), &[(utxo, GROSS)], dest_hash).unwrap();
    let (at, tx_id, spend_sig, nonce) = beam_out(&order);
    assert_eq!(
        (at, tx_id, spend_sig, nonce),
        (anchor, spell.tx_id(1, proxy(), None), None, None)
    );

    b.prove_implementation();
    let signed = sign(&b, id).unwrap();
    let path = DerivationPath::eth_deposit(&payout_script());
    let spend_digest = eth::spend_digest(1, proxy(), &tx_id);
    assert_eq!(b.host.signed.borrow()[0], (path.clone(), spend_digest));
    let spend = eth::spend_signature(
        &eth::recoverable(
            &spend_digest,
            &ltc_fx::sign(&secret(&path), &spend_digest),
            &route.deposit_key.0,
        )
        .unwrap(),
    );
    assert_eq!(beam_out(&b.order(id)).2, Some(SpendSignature(spend)));
    assert_eq!(
        signed,
        SignedEth {
            nonce: 0,
            raw: gas_tx(
                0,
                &fee_inputs(),
                250_000,
                proxy(),
                eth::transact_calldata(&spell, [0; 32], &[], &[spend]),
            ),
        }
    );

    land_beam_out(&mut b, id);
    let order = certify(&b, id).unwrap();
    assert_eq!(b.host.beam_certified.borrow()[..], [tx_id]);
    assert_eq!(
        order.step,
        Step::ToLtc(ToLtcStep::Unlock {
            anchor,
            beam: EthFinal {
                signature: vec![0xbe; 4],
            },
            variants: vec![],
        })
    );
    assert_eq!(
        state::deposit(&DepositId::Eth(utxo)).unwrap().state,
        DepositState::Settled(id)
    );

    let rules = unlock_rules(&b, id, UNLOCK_FEERATE);
    assert_eq!(rules.dest, payout_script());
    let (scroll_txs, scrolls) = scrolls(0xa1, &[60_000_000, 50_000_000]);
    let (tx, spell) = ltc_fx::unlock_tx(&rules, &scrolls, ltc_fx::UNLOCK_MINER_FEE);
    let unlock = sign_unlock(&b, id, &tx, &spell, &scroll_txs).unwrap();
    ltc_fx::verify_p2wpkh_input(&unlock, 0, &pay(10_000, &treasury_script())).unwrap();
    assert_eq!(b.signed_digests().len(), 3);

    let order = block_on(engine::prove_ltc_final(
        &b.host,
        id,
        finality_proof(&unlock),
    ))
    .unwrap();
    let txid = unlock.compute_txid().to_byte_array();
    assert!(matches!(
        order.step,
        Step::ToLtc(ToLtcStep::Delivered {
            unlock: delivered,
            settled: Some(LtcFinal {
                txid: final_txid,
                block_height: 2_000,
                ..
            }),
            ..
        }) if delivered == txid && final_txid == txid
    ));
    assert_eq!(
        state::treasury_utxo(&anchor).unwrap().state,
        UtxoState::Spent(txid)
    );
    assert_eq!(
        state::treasury_utxo(&outpoint(&unlock, 1)),
        Some(LtcUtxo {
            value: 10_000 + 332_150 - ltc_fx::UNLOCK_MINER_FEE,
            state: UtxoState::Available,
        })
    );

    let totals = state::fee_state().totals;
    assert_eq!(totals.fees, 332_150);
    assert_eq!(totals.ltc_miner, ltc_fx::UNLOCK_MINER_FEE);
    assert_eq!(totals.dust, 0);
    assert_eq!(totals.eth_gas, 7_500);
    assert_eq!(b.host.unannounced.borrow().len(), 0);
}

type HeadFor<'a> = Box<dyn FnOnce(&EthUtxoRef) -> Head + 'a>;

#[test]
fn eth_deposits_are_plain_zkltc_that_a_proof_shows_a_deposit_address_owns() {
    let mut b = Bridge::new();
    let route = route_to_payout(&b);
    let owner = deposit_owner(&route);
    let other_app = eth::app_key(eth::TAG_T, &[0x2b; 32], &ltc_fx::ZKLTC_VK);
    let cases: [(&str, HeadFor); 6] = [
        (
            "bundle",
            Box::new(|utxo| Head {
                kind: Kind::Bundle,
                ..plain_head(owner, utxo, GROSS)
            }),
        ),
        (
            "empty",
            Box::new(|utxo| Head {
                kind: Kind::Empty,
                amount: 0,
                ..plain_head(owner, utxo, GROSS)
            }),
        ),
        (
            "another app",
            Box::new(|utxo| Head {
                link: other_app,
                ..plain_head(owner, utxo, GROSS)
            }),
        ),
        (
            "another owner",
            Box::new(|utxo| plain_head(user(), utxo, GROSS)),
        ),
        (
            "another UTXO",
            Box::new(|utxo| Head {
                tx_id: [0x01; 32],
                ..plain_head(owner, utxo, GROSS)
            }),
        ),
        ("no zkLTC", Box::new(|utxo| plain_head(owner, utxo, 0))),
    ];
    for (seed, (case, head)) in (0xe1..).zip(cases) {
        let (utxo, credited) = eth_deposit(&mut b, seed, head);
        assert!(
            matches!(credited, Err(Error::Rejected(_))),
            "{case}: {credited:?}"
        );
        assert_eq!(state::deposit(&DepositId::Eth(utxo)), None, "{case}");
    }

    let spent = EthUtxoRef {
        tx_id: [0xf0; 32],
        index: 0,
    };
    assert!(matches!(credit(&b, &spent), Err(Error::Rejected(_))));
    let (utxo, _) = deposit_to(&mut b, &route, 0xf1, GROSS);
    let mut unfinalized = b.chain.proofs(&head_slots(&utxo));
    unfinalized.block_number += 1;
    let other = EthUtxoRef {
        tx_id: [0xf2; 32],
        index: 0,
    };
    b.chain
        .set_head(&other, Some(plain_head(owner, &other, GROSS)));
    assert!(matches!(
        b.credit_eth(&other, unfinalized),
        Err(Error::Rejected(_))
    ));
    assert!(matches!(
        b.credit_eth(&other, b.chain.proofs(&[])),
        Err(Error::Rejected(_))
    ));
    assert_eq!(state::deposit(&DepositId::Eth(other)), None);

    assert_eq!(state::deposit(&DepositId::Eth(utxo)).unwrap().amount, GROSS);
    assert_eq!(credit(&b, &utxo).unwrap(), Credited::default());
}

#[test]
fn an_eth_deposit_credits_only_with_its_owners_destination() {
    let mut b = Bridge::new();
    let route = route_to_payout(&b);
    let utxo = EthUtxoRef {
        tx_id: [0xe1; 32],
        index: 0,
    };
    b.chain
        .set_head(&utxo, Some(plain_head(deposit_owner(&route), &utxo, GROSS)));
    b.chain.finalize();
    let credit = |destination| {
        block_on(engine::credit_eth(
            &b.host,
            utxo,
            b.chain.proofs(&head_slots(&utxo)),
            destination,
        ))
    };
    assert!(matches!(credit(None), Err(Error::Rejected(_))));
    assert!(matches!(
        credit(Some(treasury_script())),
        Err(Error::Rejected(_))
    ));
    assert_eq!(state::route(&route.dest.route_id()), None);

    assert_eq!(
        credit(Some(payout_script())).unwrap().deposits,
        [DepositId::Eth(utxo)]
    );
    assert_eq!(state::route(&route.dest.route_id()), Some(route));
}

#[test]
fn eth_deposits_credit_only_from_proofs_of_the_pinned_implementation() {
    let mut b = Bridge::new();
    let route = route_to_payout(&b);
    let utxo = EthUtxoRef {
        tx_id: [0xe1; 32],
        index: 0,
    };
    b.chain
        .set_head(&utxo, Some(plain_head(deposit_owner(&route), &utxo, GROSS)));
    b.chain.finalize();
    assert!(matches!(
        b.credit_eth(&utxo, b.chain.bare_proofs(&head_slots(&utxo))),
        Err(Error::Paused(_))
    ));
    b.chain.set_implementation([0xc2; 20]);
    b.chain.finalize();
    assert!(matches!(credit(&b, &utxo), Err(Error::Paused(_))));
    assert_eq!(state::deposit(&DepositId::Eth(utxo)), None);

    b.chain.set_implementation(implementation().bytes());
    b.chain.finalize();
    assert_eq!(credit(&b, &utxo).unwrap().deposits, [DepositId::Eth(utxo)]);
}

#[test]
fn beam_outs_wait_for_an_anchor_that_can_carry_the_beam() {
    let mut b = Bridge::new();
    let route = route_to_payout(&b);
    fund_treasury(&b, 0xa0, &[2_000]);
    let (utxo, credited) = deposit_to(&mut b, &route, 0xe1, GROSS);
    assert_eq!(credited.orders, Vec::<OrderId>::new());
    assert_eq!(
        held(&route.dest.route_id()),
        [(DepositId::Eth(utxo), GROSS)]
    );
    let anchor = outpoint(&fund_treasury(&b, 0xa1, &[10_000]), 0);
    let opened = block_on(engine::open_order(&b.host, route.dest.route_id())).unwrap();
    assert_eq!(beam_out(&b.order(opened[0])).0, anchor);
}

#[test]
fn orders_open_only_once_the_payout_clears_the_dust_limit() {
    let mut b = Bridge::new();
    let cheap = FeeInputs {
        ltc_feerate_kvb: 1,
        eth_max_fee_per_gas: 1,
        eth_priority_fee_per_gas: 1,
        litoshis_per_eth: 1,
        proving: 0,
    };
    let bounds = FeeBounds {
        min: cheap,
        ..bounds()
    };
    b.as_controller(|host| engine::set_fee_bounds(host, bounds))
        .unwrap();
    b.post(1, cheap);
    let route = route_to_payout(&b);
    fund_treasury(&b, 0xa0, &[10_000]);
    let dust = ltc::dust_limit(&payout_script());
    let pricing = fees::pricing(fees::total_cost(Direction::ToLtc, 1, &cheap, &bounds.gas));
    let small = pricing.fee_floor + dust - 1;
    assert!(small - fees::fee(small, &pricing).unwrap() < dust);

    let (first, credited) = deposit_to(&mut b, &route, 0xe1, small);
    assert_eq!(credited.orders, Vec::<OrderId>::new());
    assert_eq!(
        held(&route.dest.route_id()),
        [(DepositId::Eth(first), small)]
    );
    let (_, credited) = deposit_to(&mut b, &route, 0xe2, dust);
    let order = b.order(credited.orders[0]);
    assert_eq!(order.deposits.len(), 2);
    assert!(order.net >= dust);
}

#[test]
fn no_beam_out_opens_before_the_spell_pins() {
    let mut b = Bridge::with_args(InitArgs {
        v16_falcon_pubkey: None,
        ..init_args()
    });
    let route = route_to_payout(&b);
    let anchor = outpoint(&fund_treasury(&b, 0xa0, &[10_000]), 0);
    let (_, credited) = deposit_to(&mut b, &route, 0xe1, GROSS);
    assert_eq!(credited.orders, Vec::<OrderId>::new());
    config::upgrade(UpgradeArgs {
        v16_falcon_pubkey: Some(ltc_fx::falcon_keypair().1.clone()),
        ..UpgradeArgs::default()
    })
    .unwrap();
    let opened = block_on(engine::open_order(&b.host, route.dest.route_id())).unwrap();
    assert_eq!(beam_out(&b.order(opened[0])).0, anchor);
}

#[test]
fn each_anchor_backs_one_order() {
    let mut b = Bridge::new();
    let route = route_to_payout(&b);
    let funding = fund_treasury(&b, 0xa0, &[20_000, 10_000]);
    let first = deposit_to(&mut b, &route, 0xe1, GROSS).1.orders[0];
    assert_eq!(beam_out(&b.order(first)).0, outpoint(&funding, 1));
    let second = deposit_to(&mut b, &route, 0xe2, GROSS).1.orders[0];
    assert_eq!(beam_out(&b.order(second)).0, outpoint(&funding, 0));
    let (third, credited) = deposit_to(&mut b, &route, 0xe3, GROSS);
    assert_eq!(credited.orders, Vec::<OrderId>::new());
    assert_eq!(
        held(&route.dest.route_id()),
        [(DepositId::Eth(third), GROSS)]
    );

    assert_eq!(b.credit_ltc(&funding).unwrap(), Credited::default());
    for (vout, order) in [(1, first), (0, second)] {
        assert_eq!(
            state::treasury_utxo(&outpoint(&funding, vout))
                .unwrap()
                .state,
            UtxoState::Reserved(order)
        );
    }
}

#[test]
fn the_spend_signature_binds_the_beam_out_once() {
    let mut b = Bridge::new();
    let (route, _, _, id) = order_at_beam_out(&mut b);
    b.prove_implementation();
    let first = sign(&b, id).unwrap();
    b.post(
        600,
        FeeInputs {
            eth_max_fee_per_gas: 20_000_000,
            eth_priority_fee_per_gas: 2_000_000,
            ..fee_inputs()
        },
    );
    assert_ne!(sign(&b, id).unwrap(), first);
    let path = DerivationPath::eth_deposit(&payout_script());
    let spends: Vec<[u8; 32]> = b
        .host
        .signed
        .borrow()
        .iter()
        .filter(|(signer, _)| *signer == path)
        .map(|(_, digest)| *digest)
        .collect();
    let (_, tx_id, _, _) = beam_out(&b.order(id));
    assert_eq!(spends, [eth::spend_digest(1, proxy(), &tx_id)]);
    assert_eq!(route.deposit_key.0, public_key(&path));
}

#[test]
fn beam_outs_pause_without_a_fresh_proof_of_the_pinned_implementation() {
    let mut b = Bridge::new();
    let (_, _, _, id) = order_at_beam_out(&mut b);
    assert!(matches!(sign(&b, id), Err(Error::Paused(_))));
    assert_eq!(b.signed_digests().len(), 0);
    b.prove_implementation();
    b.chain.block += engine::IMPLEMENTATION_MAX_AGE_BLOCKS;
    b.chain.finalize();
    assert!(matches!(sign(&b, id), Err(Error::Paused(_))));
    assert_eq!(b.signed_digests().len(), 0);

    b.prove_implementation();
    sign(&b, id).unwrap();
    b.chain.block += engine::IMPLEMENTATION_MAX_AGE_BLOCKS;
    b.chain.finalize();
    b.post(
        600,
        FeeInputs {
            eth_max_fee_per_gas: 20_000_000,
            eth_priority_fee_per_gas: 2_000_000,
            ..fee_inputs()
        },
    );
    assert!(matches!(sign(&b, id), Err(Error::Paused(_))));
    assert_eq!(b.signed_digests().len(), 2);
}

#[test]
fn beam_out_gas_leaves_the_unlock_its_miner_fee() {
    let mut b = Bridge::new();
    let (_, _, _, id) = order_at_beam_out(&mut b);
    b.prove_implementation();
    let order = b.order(id);
    let reserve = fees::ltc_fee(
        fees::unlock_vsize(fees::UNLOCK_FEE_SCROLLS),
        order.inputs.ltc_feerate_kvb,
    );
    let gas = bounds().gas;
    let cost = |max_fee_per_gas: u128| {
        fees::eth_cost_litoshis(
            gas.beam_out_base + gas.beam_out_per_input,
            max_fee_per_gas,
            order.inputs.litoshis_per_eth,
        )
    };
    let per_wei = cost(1_000_000_000_000) as u128;
    let fee = u128::from(order.fee - reserve / 2) * 1_000_000_000_000 / per_wei;
    assert!(cost(fee) <= order.fee);
    assert!(cost(fee) + reserve > order.fee);
    b.post(
        1,
        FeeInputs {
            eth_max_fee_per_gas: fee,
            ..fee_inputs()
        },
    );
    assert!(matches!(sign(&b, id), Err(Error::Waiting(_))));
    assert_eq!(state::highest_nonce(), None);
}

#[test]
fn unlock_waits_for_the_certified_beam_out() {
    let mut b = Bridge::new();
    let (_, _, _, id) = order_at_beam_out(&mut b);
    assert!(matches!(
        block_on(engine::sign_unlock(&b.host, id, vec![], vec![], vec![])),
        Err(Error::WrongStep(_))
    ));
    b.prove_implementation();
    sign(&b, id).unwrap();
    land_beam_out(&mut b, id);
    b.host.beam_final.set(false);
    assert!(matches!(certify(&b, id), Err(Error::Call(_))));
    assert!(matches!(
        b.order(id).step,
        Step::ToLtc(ToLtcStep::BeamOut { .. })
    ));
    b.host.beam_final.set(true);
    assert!(matches!(
        certify(&b, id).unwrap().step,
        Step::ToLtc(ToLtcStep::Unlock { .. })
    ));
}

#[test]
fn a_beam_out_keeps_its_nonce_until_the_nonce_confirms() {
    let mut b = Bridge::new();
    let (_, _, _, id) = order_at_beam_out(&mut b);
    b.prove_implementation();
    let first = sign(&b, id).unwrap();
    assert!(matches!(certify(&b, id), Err(Error::Waiting(_))));
    assert_eq!(b.host.beam_certified.borrow().len(), 0);
    assert_eq!(beam_out(&b.order(id)).3, Some(first.nonce));

    b.post(
        600,
        FeeInputs {
            eth_max_fee_per_gas: 2 * fee_inputs().eth_max_fee_per_gas,
            eth_priority_fee_per_gas: 2 * fee_inputs().eth_priority_fee_per_gas,
            ..fee_inputs()
        },
    );
    let replacement = sign(&b, id).unwrap();
    assert_eq!(replacement.nonce, first.nonce);
    assert_ne!(replacement.raw, first.raw);
    land_beam_out(&mut b, id);
    assert!(matches!(
        certify(&b, id).unwrap().step,
        Step::ToLtc(ToLtcStep::Unlock { .. })
    ));
}

#[test]
fn unlock_pays_only_the_route_destination() {
    let mut b = Bridge::new();
    let (_, id) = order_at_unlock(&mut b);
    let rules = UnlockRules {
        dest: ltc::p2wpkh_script(&ltc_fx::public_key(&[0x66; 32])),
        ..unlock_rules(&b, id, UNLOCK_FEERATE)
    };
    let (scroll_txs, scrolls) = scrolls(0xa1, &[60_000_000, 50_000_000]);
    let (tx, spell) = ltc_fx::unlock_tx(&rules, &scrolls, ltc_fx::UNLOCK_MINER_FEE);
    let signed = b.signed_digests().len();
    assert!(matches!(
        sign_unlock(&b, id, &tx, &spell, &scroll_txs),
        Err(Error::Rejected(_))
    ));
    assert_eq!(b.signed_digests().len(), signed);
}

#[test]
fn unlock_inputs_must_signal_replacement() {
    let mut b = Bridge::new();
    let (_, id) = order_at_unlock(&mut b);
    let rules = unlock_rules(&b, id, UNLOCK_FEERATE);
    let (scroll_txs, scrolls) = scrolls(0xa1, &[60_000_000, 50_000_000]);
    let (mut tx, spell) = ltc_fx::unlock_tx(&rules, &scrolls, ltc_fx::UNLOCK_MINER_FEE);
    tx.input[2].sequence = Sequence::MAX;
    let signed = b.signed_digests().len();
    assert!(matches!(
        sign_unlock(&b, id, &tx, &spell, &scroll_txs),
        Err(Error::Rejected(_))
    ));
    assert_eq!(b.signed_digests().len(), signed);
    tx.input[2].sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;
    sign_unlock(&b, id, &tx, &spell, &scroll_txs).unwrap();
}

#[test]
fn unlock_miner_fee_leaves_the_beam_out_its_gas() {
    let mut b = Bridge::new();
    let (_, id) = order_at_unlock(&mut b);
    let high = FeeInputs {
        ltc_feerate_kvb: 2_000_000,
        ..fee_inputs()
    };
    b.post(0, high);
    let order = b.order(id);
    let most = order.fee - order.authorized.eth_litoshis;
    let rules = unlock_rules(&b, id, high.ltc_feerate_kvb);
    let (scroll_txs, scrolls) = scrolls(0xa1, &[60_000_000, 50_000_000]);
    let (over, spell) = ltc_fx::unlock_tx(&rules, &scrolls, most + 1);
    assert!(matches!(
        sign_unlock(&b, id, &over, &spell, &scroll_txs),
        Err(Error::Rejected(_))
    ));
    let (exact, spell) = ltc_fx::unlock_tx(&rules, &scrolls, most);
    sign_unlock(&b, id, &exact, &spell, &scroll_txs).unwrap();
    assert_eq!(b.order(id).authorized.ltc_miner, most);
}

#[test]
fn unlock_needs_its_reserved_anchor() {
    let mut b = Bridge::new();
    let (anchor, id) = order_at_unlock(&mut b);
    let rules = unlock_rules(&b, id, UNLOCK_FEERATE);
    state::put_treasury_utxo(
        anchor,
        LtcUtxo {
            value: 10_000,
            state: UtxoState::Available,
        },
    );
    let (scroll_txs, scrolls) = scrolls(0xa1, &[60_000_000, 50_000_000]);
    let (tx, spell) = ltc_fx::unlock_tx(&rules, &scrolls, ltc_fx::UNLOCK_MINER_FEE);
    assert!(matches!(
        sign_unlock(&b, id, &tx, &spell, &scroll_txs),
        Err(Error::Rejected(_))
    ));
}

#[test]
fn unlock_variants_keep_the_anchor_and_change_scrolls_or_raise_the_rate() {
    let mut b = Bridge::new();
    let (_, id) = order_at_unlock(&mut b);
    let rules = unlock_rules(&b, id, UNLOCK_FEERATE);
    let (scroll_txs, two) = scrolls(0xa1, &[60_000_000, 50_000_000]);
    let (tx, spell) = ltc_fx::unlock_tx(&rules, &two, 3_000);
    sign_unlock(&b, id, &tx, &spell, &scroll_txs).unwrap();
    let (one_tx, one) = scrolls(0xb1, &[120_000_000]);
    let (rescrolled, rescrolled_spell) = ltc_fx::unlock_tx(&rules, &one, 2_000);
    assert!(matches!(
        sign_unlock(&b, id, &rescrolled, &rescrolled_spell, &one_tx),
        Err(Error::Waiting(_))
    ));

    b.advance(600);
    let (lower, spell) = ltc_fx::unlock_tx(&rules, &two, 2_900);
    assert!(matches!(
        sign_unlock(&b, id, &lower, &spell, &scroll_txs),
        Err(Error::Rejected(_))
    ));
    let moved = UnlockRules {
        anchor: (OutPoint::new(Txid::from_byte_array([0xa9; 32]), 0), 10_000),
        ..unlock_rules(&b, id, UNLOCK_FEERATE)
    };
    let (elsewhere, spell) = ltc_fx::unlock_tx(&moved, &two, 3_500);
    assert!(matches!(
        sign_unlock(&b, id, &elsewhere, &spell, &scroll_txs),
        Err(Error::Rejected(_))
    ));

    let signed = sign_unlock(&b, id, &rescrolled, &rescrolled_spell, &one_tx).unwrap();
    ltc_fx::verify_p2wpkh_input(&signed, 0, &pay(10_000, &treasury_script())).unwrap();
    assert_eq!(b.order(id).authorized.ltc_miner, 3_000);
}

#[test]
fn an_unlock_variant_outbids_every_earlier_variant_with_its_scroll_set() {
    let mut b = Bridge::new();
    let (_, id) = order_at_unlock(&mut b);
    let rules = unlock_rules(&b, id, UNLOCK_FEERATE);
    let (scroll_txs, two) = scrolls(0xa1, &[60_000_000, 50_000_000]);
    let (tx, spell) = ltc_fx::unlock_tx(&rules, &two, 3_000);
    sign_unlock(&b, id, &tx, &spell, &scroll_txs).unwrap();
    b.advance(600);
    let (one_tx, one) = scrolls(0xb1, &[120_000_000]);
    let (rescrolled, spell) = ltc_fx::unlock_tx(&rules, &one, 2_000);
    sign_unlock(&b, id, &rescrolled, &spell, &one_tx).unwrap();

    b.advance(600);
    let reordered: Vec<_> = two.iter().rev().copied().collect();
    let (lower, spell) = ltc_fx::unlock_tx(&rules, &reordered, 2_900);
    assert!(matches!(
        sign_unlock(&b, id, &lower, &spell, &scroll_txs),
        Err(Error::Rejected(_))
    ));
    let (higher, spell) = ltc_fx::unlock_tx(&rules, &reordered, 3_100);
    sign_unlock(&b, id, &higher, &spell, &scroll_txs).unwrap();
    assert_eq!(b.order(id).authorized.ltc_miner, 3_100);
}

#[test]
fn unlock_scroll_amounts_come_from_their_creating_transactions() {
    let mut b = Bridge::new();
    let (_, id) = order_at_unlock(&mut b);
    let rules = unlock_rules(&b, id, UNLOCK_FEERATE);
    let (mut scroll_txs, scrolls) = scrolls(0xa1, &[60_000_000, 50_000_000]);
    let (tx, spell) = ltc_fx::unlock_tx(&rules, &scrolls, ltc_fx::UNLOCK_MINER_FEE);
    let mut forged: Transaction = deserialize(&scroll_txs[0]).unwrap();
    forged.output[0].value = Amount::from_sat(70_000_000);
    scroll_txs[0] = serialize(&forged);
    assert!(matches!(
        sign_unlock(&b, id, &tx, &spell, &scroll_txs),
        Err(Error::Rejected(_))
    ));
}

#[test]
fn beam_out_nonce_clears_only_while_its_source_is_unset() {
    let mut b = Bridge::new();
    let (_, _, _, id) = order_at_beam_out(&mut b);
    b.prove_implementation();
    sign(&b, id).unwrap();
    let (_, tx_id, _, _) = beam_out(&b.order(id));
    let source = eth::beam_source_slot(&tx_id);
    let prove = |b: &Bridge| {
        block_on(engine::prove_eth(&b.host, id, b.chain.proofs(&[source])))
            .map(|order| beam_out(&order).3)
    };
    b.chain.finalize();
    assert_eq!(prove(&b), Ok(Some(0)));
    b.chain.set_gas_nonce(1);
    b.chain.set_word(source, [0x5c; 32]);
    b.chain.finalize();
    assert_eq!(prove(&b), Ok(Some(0)));
    b.chain.set_word(source, [0; 32]);
    b.chain.finalize();
    assert_eq!(prove(&b), Ok(None));
    assert!(matches!(
        block_on(engine::prove_eth(&b.host, id, b.chain.proofs(&[]))),
        Err(Error::Rejected(_))
    ));
}

#[test]
fn an_unlock_scroll_cap_bounds_the_inputs() {
    let mut b = Bridge::new();
    let (_, id) = order_at_unlock(&mut b);
    let rules = unlock_rules(&b, id, UNLOCK_FEERATE);
    assert_eq!(rules.max_scroll_inputs, engine::MAX_SCROLL_INPUTS);
    let many = vec![GROSS / 16 + 1; engine::MAX_SCROLL_INPUTS + 1];
    let (scroll_txs, scrolls) = scrolls(0x10, &many);
    let (tx, spell) = ltc_fx::unlock_tx(&rules, &scrolls, 3_000);
    assert!(matches!(
        sign_unlock(&b, id, &tx, &spell, &scroll_txs),
        Err(Error::Rejected(_))
    ));
}

#[test]
fn an_unlock_delivers_on_a_one_conf_report_then_settles_at_finality() {
    let mut b = Bridge::new();
    let (anchor, id) = order_at_unlock(&mut b);
    let rules = unlock_rules(&b, id, UNLOCK_FEERATE);
    let (scroll_txs, scrolls) = scrolls(0xa1, &[60_000_000, 50_000_000]);
    let (tx, spell) = ltc_fx::unlock_tx(&rules, &scrolls, ltc_fx::UNLOCK_MINER_FEE);
    let unlock = sign_unlock(&b, id, &tx, &spell, &scroll_txs).unwrap();
    let txid = unlock.compute_txid().to_byte_array();
    assert!(matches!(
        engine::report_delivered(&b.host, id, [0x22; 32]),
        Err(Error::Rejected(_))
    ));
    let order = engine::report_delivered(&b.host, id, txid).unwrap();
    assert!(matches!(
        order.step,
        Step::ToLtc(ToLtcStep::Delivered {
            unlock: reported,
            settled: None,
            ..
        }) if reported == txid
    ));
    assert_eq!(
        state::treasury_utxo(&anchor).unwrap().state,
        UtxoState::Reserved(id)
    );
    b.advance(600);
    let (higher, spell) = ltc_fx::unlock_tx(&rules, &scrolls, ltc_fx::UNLOCK_MINER_FEE + 500);
    assert!(matches!(
        sign_unlock(&b, id, &higher, &spell, &scroll_txs),
        Err(Error::WrongStep(_))
    ));
    let order = block_on(engine::prove_ltc_final(
        &b.host,
        id,
        finality_proof(&unlock),
    ))
    .unwrap();
    assert!(matches!(
        order.step,
        Step::ToLtc(ToLtcStep::Delivered {
            settled: Some(_),
            ..
        })
    ));
    assert_eq!(
        state::treasury_utxo(&anchor).unwrap().state,
        UtxoState::Spent(txid)
    );
}

#[test]
fn reset_delivery_lets_an_unlock_sign_another_variant_on_the_same_anchor() {
    let mut b = Bridge::new();
    let (anchor, id) = order_at_unlock(&mut b);
    let rules = unlock_rules(&b, id, UNLOCK_FEERATE);
    let (scroll_txs, pair) = scrolls(0xa1, &[60_000_000, 50_000_000]);
    let (tx, spell) = ltc_fx::unlock_tx(&rules, &pair, ltc_fx::UNLOCK_MINER_FEE);
    let first = sign_unlock(&b, id, &tx, &spell, &scroll_txs).unwrap();
    let first_id = first.compute_txid().to_byte_array();
    engine::report_delivered(&b.host, id, first_id).unwrap();
    assert!(matches!(
        engine::reset_delivery(&b.host, id),
        Err(Error::Unauthorized)
    ));
    b.as_controller(|host| engine::reset_delivery(host, id))
        .unwrap();
    assert!(matches!(
        b.order(id).step,
        Step::ToLtc(ToLtcStep::Unlock { variants, .. }) if variants.iter().any(|variant| variant.txid == first_id)
    ));
    b.advance(600);
    let (one_tx, one) = scrolls(0xb1, &[120_000_000]);
    let (rescrolled, rescrolled_spell) = ltc_fx::unlock_tx(&rules, &one, 2_000);
    let second = sign_unlock(&b, id, &rescrolled, &rescrolled_spell, &one_tx).unwrap();
    assert_eq!(
        second.input[0].previous_output,
        first.input[0].previous_output
    );
    let order = block_on(engine::prove_ltc_final(
        &b.host,
        id,
        finality_proof(&second),
    ))
    .unwrap();
    assert!(matches!(
        order.step,
        Step::ToLtc(ToLtcStep::Delivered {
            settled: Some(_),
            ..
        })
    ));
    assert_eq!(
        state::treasury_utxo(&anchor).unwrap().state,
        UtxoState::Spent(second.compute_txid().to_byte_array())
    );
    let again = block_on(engine::prove_ltc_final(&b.host, id, finality_proof(&first))).unwrap();
    assert_eq!(again.step, order.step);
    assert!(matches!(
        b.as_controller(|host| engine::reset_delivery(host, id)),
        Err(Error::Rejected(_))
    ));
}
