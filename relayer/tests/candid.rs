//! The relayer's Candid mirrors against the canister's own types and its committed interface.

use std::{
    any::type_name, cell::RefCell, collections::BTreeSet, fmt::Debug, future::Future, io::Cursor,
    path::Path, rc::Rc,
};

use binrw::BinRead;
use candid::{
    CandidType, IDLArgs, IDLValue, Principal,
    binary_parser::Header,
    types::{
        TypeEnv, TypeInner,
        subtype::{Gamma, equal},
    },
};
use candid_parser::utils::{CandidSource, instantiate_candid};
use futures::executor::block_on;
use serde::de::DeserializeOwned;
use zkltc_bridge::{
    api, budget, calls, config, eth, fees, gas, light, ltc,
    model::{self, DepositAddress, DepositState, Destination, Step, ToEthStep, ToLtcStep},
    orders,
};
use zkltc_bridge_relayer::{
    bridge::{BridgeClient, CallError, CallResult, types as mirror},
    ic::{Canister, IcError},
};

/// Every value of `T` decodes as the mirror `M` and re-encodes to the same value, and the two
/// Rust types are one Candid type.
fn mirrors<M, T>(values: &[T])
where
    M: CandidType + DeserializeOwned,
    T: CandidType + DeserializeOwned + PartialEq + Debug,
{
    equal(&mut Gamma::new(), &TypeEnv::new(), &M::ty(), &T::ty())
        .unwrap_or_else(|err| panic!("{}: {err:#}", type_name::<M>()));
    for value in values {
        let mirrored: M = convert(value);
        same(&mirrored, value);
    }
}

/// `values` take every variant of the enum `T`.
fn covers_variants<T: CandidType>(values: &[T]) {
    let ty = T::ty();
    let TypeInner::Variant(fields) = ty.as_ref() else {
        panic!("{} is not a variant", type_name::<T>())
    };
    let all: BTreeSet<u32> = fields.iter().map(|field| field.id.get_id()).collect();
    let taken: BTreeSet<u32> = values
        .iter()
        .map(|value| {
            let args = IDLArgs::from_bytes(&candid::encode_one(value).unwrap()).unwrap();
            let IDLValue::Variant(variant) = &args.args[0] else {
                panic!("{} encodes as a variant", type_name::<T>())
            };
            variant.0.id.get_id()
        })
        .collect();
    assert_eq!(taken, all, "{} samples miss a variant", type_name::<T>());
}

fn convert<M: CandidType + DeserializeOwned, T: CandidType>(value: &T) -> M {
    candid::decode_one(&candid::encode_one(value).unwrap())
        .unwrap_or_else(|err| panic!("{} as {}: {err}", type_name::<T>(), type_name::<M>()))
}

/// `mirrored` encodes to `value`.
fn same<M: CandidType, T: CandidType + DeserializeOwned + PartialEq + Debug>(
    mirrored: &M,
    value: &T,
) {
    assert_eq!(&convert::<T, M>(mirrored), value);
}

fn address(byte: u8) -> eth::EthAddress {
    eth::EthAddress::new([byte; 20]).unwrap()
}

fn outpoint(byte: u8) -> model::LtcOutPoint {
    model::LtcOutPoint {
        txid: [byte; 32],
        vout: u32::from(byte),
    }
}

fn utxo_ref(byte: u8) -> eth::EthUtxoRef {
    eth::EthUtxoRef {
        tx_id: [byte; 32],
        index: u32::from(byte),
    }
}

fn inputs() -> fees::FeeInputs {
    fees::FeeInputs {
        ltc_feerate_kvb: 10_000,
        eth_max_fee_per_gas: 30_000_000_000,
        eth_priority_fee_per_gas: 1_000_000_000,
        litoshis_per_eth: 4_000_000_000,
        proving: 50_000,
    }
}

fn quote() -> fees::Quote {
    fees::Quote {
        inputs: inputs(),
        pricing: fees::Pricing {
            total_cost: 600_000,
            fee_floor: 3_000_000,
            tier1_threshold: 600_000_000,
            tier2_threshold: 1_200_000_000,
        },
        expires_at: 1_800_000_600,
    }
}

fn destinations() -> Vec<Destination> {
    vec![
        Destination::Ethereum(address(0xd1)),
        Destination::Litecoin(vec![0x00, 0x14, 0xd2]),
    ]
}

fn deposit_addresses() -> Vec<DepositAddress> {
    vec![
        DepositAddress::Litecoin(vec![0x00, 0x14, 0xd3]),
        DepositAddress::Ethereum(address(0xd4)),
    ]
}

fn route() -> model::Route {
    model::Route {
        dest: destinations()[0].clone(),
        deposit: deposit_addresses()[0].clone(),
        deposit_key: model::PublicKey([0x02; 33]),
    }
}

fn route_view() -> api::RouteView {
    api::RouteView {
        id: model::RouteId([0x11; 32]),
        destination: "0xd1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1".to_string(),
        deposit_address: "ltc1q6tf".to_string(),
        route: route(),
        quote: Some(quote()),
    }
}

fn ltc_signed() -> model::LtcSigned {
    model::LtcSigned {
        txid: [0x21; 32],
        raw: Some(vec![0x02, 0x00]),
        inputs: vec![model::LtcInputSig {
            index: 1,
            digest: [0x22; 32],
            signature: Some(model::LtcSignature([0x23; 64])),
        }],
        miner_fee: 2_500,
        vsize_bound: 250,
        scroll_inputs: vec![outpoint(0x24)],
        signed_at: 1_800_000_100,
    }
}

fn ltc_final() -> model::LtcFinal {
    model::LtcFinal {
        txid: [0x31; 32],
        block_height: 2_800_000,
        signature: vec![0x32; 64],
    }
}

fn to_eth_steps() -> Vec<ToEthStep> {
    vec![
        ToEthStep::Lock {
            placeholder: utxo_ref(0x43),
            salt: [0x41; 32],
            nonce: Some(3),
            proven_at: None,
            variants: vec![],
            lock: None,
            placeholder_signs: budget::SignBudget {
                variants: 1,
                last_signed_at: 1,
            },
        },
        ToEthStep::Lock {
            placeholder: utxo_ref(0x43),
            salt: [0x41; 32],
            nonce: None,
            proven_at: Some(21_000_000),
            variants: vec![ltc_signed()],
            lock: None,
            placeholder_signs: budget::SignBudget::default(),
        },
        ToEthStep::Recover {
            placeholder: utxo_ref(0x43),
            salt: [0x41; 32],
            nonce: None,
            proven_at: Some(21_000_000),
            variants: vec![ltc_signed()],
            placeholder_signs: budget::SignBudget::default(),
            survivors: vec![outpoint(0xd1)],
            sweeps: vec![ltc_signed()],
            sweep_inputs: vec![vec![outpoint(0xd1)]],
        },
        ToEthStep::Claim {
            placeholder: utxo_ref(0x43),
            proven_at: 21_000_000,
            lock: ltc_final(),
            proof: Some(vec![0x44; 8]),
            nonce: Some(4),
        },
        ToEthStep::Delivered {
            claim: utxo_ref(0x45),
            placeholder: utxo_ref(0x45),
            lock: ltc_final(),
            nonce: Some(4),
            proof: Some(vec![0x44; 8]),
            proven_at: 21_000_000,
            tx_hash: [0x46; 32],
            settled_at: Some(21_000_100),
        },
        ToEthStep::Abandoned { nonce: Some(6) },
    ]
}

fn to_ltc_steps() -> Vec<ToLtcStep> {
    vec![
        ToLtcStep::BeamOut {
            anchor: outpoint(0x51),
            tx_id: [0x52; 32],
            spend_sig: Some(model::SpendSignature([0x53; 65])),
            nonce: Some(5),
        },
        ToLtcStep::Unlock {
            anchor: outpoint(0x51),
            beam: model::EthFinal {
                signature: vec![0x54; 64],
            },
            variants: vec![ltc_signed()],
        },
        ToLtcStep::Delivered {
            unlock: [0x55; 32],
            anchor: outpoint(0x51),
            variants: vec![ltc_signed()],
            beam: model::EthFinal {
                signature: vec![0x54; 64],
            },
            settled: Some(ltc_final()),
        },
    ]
}

fn steps() -> Vec<Step> {
    let to_eth = to_eth_steps().into_iter().map(Step::ToEth);
    to_eth
        .chain(to_ltc_steps().into_iter().map(Step::ToLtc))
        .collect()
}

fn deposit_ids() -> Vec<model::DepositId> {
    vec![
        model::DepositId::Ltc(outpoint(0x12)),
        model::DepositId::Eth(utxo_ref(0x13)),
    ]
}

fn deposit_states() -> Vec<DepositState> {
    vec![
        DepositState::Held,
        DepositState::Committed(7),
        DepositState::Settled(8),
    ]
}

fn order(step: Step) -> model::Order {
    model::Order {
        route: model::RouteId([0x11; 32]),
        deposits: deposit_ids(),
        gross: 100_000_000,
        fee: 3_000_000,
        net: 97_000_000,
        step,
        signs: budget::SignBudget {
            variants: 1,
            last_signed_at: 1_800_000_100,
        },
        authorized: model::Authorized {
            ltc_miner: 2_500,
            dust: 5_880,
            eth_litoshis: 400_000,
        },
        inputs: inputs(),
        opened_at: 1_800_000_000,
    }
}

fn orders() -> Vec<model::Order> {
    steps().into_iter().map(order).collect()
}

fn deposit_entry() -> api::DepositEntry {
    api::DepositEntry {
        id: deposit_ids()[0],
        deposit: model::Deposit {
            route: model::RouteId([0x11; 32]),
            amount: 100_000_000,
            state: DepositState::Committed(7),
        },
    }
}

fn held_deposit() -> api::HeldDeposit {
    api::HeldDeposit {
        id: deposit_ids()[1],
        amount: 60_000_000,
    }
}

fn order_view() -> api::OrderView {
    api::OrderView {
        id: 7,
        order: orders().remove(1),
        deposits: vec![deposit_entry()],
    }
}

fn eth_tx_ref() -> model::EthTxRef {
    let variant = |byte: u8, raw| model::EthVariant {
        fees: gas::EthFees {
            max_fee_per_gas: 30_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
        },
        digest: [byte; 32],
        raw,
        signed_at: 1_800_000_000,
    };
    model::EthTxRef {
        order: 7,
        call: vec![0x61; 36],
        gas_limit: 200_000,
        variants: vec![variant(0x62, Some(vec![0x02, 0xf8])), variant(0x63, None)],
        cancels: vec![variant(0x64, Some(vec![0x02, 0xf0]))],
    }
}

fn gas_entry() -> api::GasEntry {
    api::GasEntry {
        nonce: 3,
        tx: eth_tx_ref(),
    }
}

fn fee_state() -> model::FeeState {
    model::FeeState {
        bounds: Some(fees::FeeBounds {
            min: inputs(),
            max: inputs(),
            gas: fees::GasLimits {
                placeholder: 150_000,
                claim: 300_000,
                beam_out_base: 250_000,
                beam_out_per_input: 40_000,
            },
            max_age_secs: 600,
            quote_ttl_secs: 3_600,
        }),
        posted: Some(fees::Posted {
            inputs: inputs(),
            at: 1_800_000_000,
        }),
        totals: model::FeeTotals {
            fees: 3_000_000,
            ltc_miner: 2_500,
            dust: 5_880,
            eth_gas: 400_000,
            cancel_gas: 21_000,
        },
    }
}

fn utxo_states() -> Vec<model::UtxoState> {
    vec![
        model::UtxoState::Available,
        model::UtxoState::Reserved(9),
        model::UtxoState::Spent([0x71; 32]),
        model::UtxoState::Withdrawn([0x72; 32]),
    ]
}

fn treasury_view() -> api::TreasuryView {
    api::TreasuryView {
        balance: 2_940,
        utxos: utxo_states()
            .into_iter()
            .map(|state| api::TreasuryEntry {
                outpoint: outpoint(0x73),
                utxo: model::LtcUtxo {
                    value: 2_940,
                    state,
                },
            })
            .collect(),
    }
}

fn eth_state() -> model::EthState {
    model::EthState {
        confirmed_nonce: 12,
        confirmed_block: 21_000_050,
        implementation: Some(model::ImplementationProof {
            block: 21_000_040,
            slot: [0x81; 32],
        }),
    }
}

fn eth_state_view() -> api::EthStateView {
    api::EthStateView {
        state: eth_state(),
        latest_block: Some(21_000_060),
        update_period: Some(1_200),
    }
}

fn root_key() -> model::RootKey {
    model::RootKey {
        public_key: model::PublicKey([0x02; 33]),
        chain_code: [0x93; 32],
    }
}

fn controls() -> api::ControlsView {
    api::ControlsView {
        relayers: vec![Principal::from_slice(&[0x91; 29])],
        cold: Some(vec![0x00, 0x14, 0x92]),
        root_key: Some(root_key()),
        gas_wallet_key: Some(model::PublicKey([0x03; 33])),
        treasury_key: Some(model::PublicKey([0x02; 33])),
    }
}

fn destination_args() -> Vec<api::DestinationArg> {
    vec![
        api::DestinationArg::Ethereum("0xd1".to_string()),
        api::DestinationArg::Litecoin("ltc1q".to_string()),
    ]
}

fn networks() -> Vec<ltc::Network> {
    vec![
        ltc::Network::Mainnet,
        ltc::Network::Testnet,
        ltc::Network::Regtest,
    ]
}

fn init_args() -> config::InitArgs {
    config::InitArgs {
        ecdsa_key_name: "key_1".to_string(),
        litecoin_network: ltc::Network::Mainnet,
        ethereum_chain_id: 1,
        charms_proxy: "0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1".to_string(),
        finality_litecoin: Principal::from_slice(&[0xa2; 10]),
        scrolls_ethereum: Principal::from_slice(&[0xa3; 10]),
        zkltc_vk: vec![0xa4; 32],
        zkltc_identity: Some(vec![0xa5; 32]),
        spell_vk: Some(vec![0xa6; 32]),
        v16_falcon_pubkey: Some(vec![0xa7; 8]),
        implementation: Some("0xa8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8".to_string()),
        eth_verifier_pubkey: Some(vec![0xa9; 32]),
    }
}

fn finality_proof() -> calls::FinalityProof {
    calls::FinalityProof {
        tx: vec![0x02, 0x00, 0x00, 0x00],
        tx_index: 3,
        block_hash: [0xb1; 32],
        merkle_branch: vec![[0xb2; 32], [0xb3; 32]],
    }
}

fn eth_proofs() -> light::EthProofs {
    light::EthProofs {
        block_number: 21_000_000,
        accounts: vec![light::AccountProof {
            address: [0xc1; 20],
            proof: vec![vec![0xc2; 4]],
        }],
        storage: vec![light::StorageProof {
            address: [0xc1; 20],
            slot: [0xc3; 32],
            proof: vec![vec![0xc4; 4]],
        }],
    }
}

fn certify_proofs() -> calls::CertifyProofs {
    calls::CertifyProofs {
        updates: vec![vec![0xd1; 4]],
        finality: vec![0xd2; 4],
        account_proof: vec![vec![0xd3; 4]],
        storage_proofs: vec![calls::StorageProofArg {
            key: vec![0xd4; 32],
            proof: vec![vec![0xd5; 4]],
        }],
    }
}

fn credited() -> orders::Credited {
    orders::Credited {
        deposits: deposit_ids(),
        treasury: vec![outpoint(0xe1)],
        orders: vec![7, 8],
    }
}

fn dropped() -> orders::Dropped {
    orders::Dropped {
        deposits: deposit_ids(),
        treasury: vec![outpoint(0xe1)],
        orders: vec![7],
    }
}

fn signed_eth() -> orders::SignedEth {
    orders::SignedEth {
        nonce: 4,
        raw: vec![0x02, 0xf8, 0x6b],
    }
}

fn errors() -> Vec<orders::Error> {
    vec![
        orders::Error::Unauthorized,
        orders::Error::Busy,
        orders::Error::NotFound("order 9".to_string()),
        orders::Error::WrongStep("Lock".to_string()),
        orders::Error::Waiting("fee inputs".to_string()),
        orders::Error::Paused("implementation".to_string()),
        orders::Error::Rejected("spell".to_string()),
        orders::Error::Call("finality_litecoin".to_string()),
    ]
}

#[test]
fn samples_take_every_variant() {
    covers_variants(&steps());
    covers_variants(&to_eth_steps());
    covers_variants(&to_ltc_steps());
    covers_variants(&errors());
    covers_variants(&deposit_ids());
    covers_variants(&deposit_states());
    covers_variants(&utxo_states());
    covers_variants(&destinations());
    covers_variants(&deposit_addresses());
    covers_variants(&networks());
    covers_variants(&destination_args());
}

#[test]
fn mirrors_round_trip_the_canister_types() {
    mirrors::<mirror::RouteId, _>(&[model::RouteId([0x11; 32])]);
    mirrors::<mirror::PublicKey, _>(&[model::PublicKey([0x02; 33])]);
    mirrors::<mirror::SpendSignature, _>(&[model::SpendSignature([0x53; 65])]);
    mirrors::<mirror::LtcSignature, _>(&[model::LtcSignature([0x23; 64])]);
    mirrors::<mirror::EthAddress, _>(&[address(0xd1)]);
    mirrors::<mirror::Destination, _>(&destinations());
    mirrors::<mirror::DepositAddress, _>(&deposit_addresses());
    mirrors::<mirror::DestinationArg, _>(&destination_args());
    mirrors::<mirror::LtcOutPoint, _>(&[outpoint(0x12)]);
    mirrors::<mirror::EthUtxoRef, _>(&[utxo_ref(0x13)]);
    mirrors::<mirror::DepositId, _>(&deposit_ids());
    mirrors::<mirror::DepositState, _>(&deposit_states());
    mirrors::<mirror::Deposit, _>(&[deposit_entry().deposit]);
    mirrors::<mirror::Authorized, _>(&[order(steps().remove(0)).authorized]);
    mirrors::<mirror::SignBudget, _>(&[order(steps().remove(0)).signs]);
    mirrors::<mirror::FeeInputs, _>(&[inputs()]);
    mirrors::<mirror::GasLimits, _>(&[fee_state().bounds.unwrap().gas]);
    mirrors::<mirror::FeeBounds, _>(&[fee_state().bounds.unwrap()]);
    mirrors::<mirror::Posted, _>(&[fee_state().posted.unwrap()]);
    mirrors::<mirror::FeeTotals, _>(&[fee_state().totals]);
    mirrors::<mirror::FeeState, _>(&[fee_state(), model::FeeState::default()]);
    mirrors::<mirror::Pricing, _>(&[quote().pricing]);
    mirrors::<mirror::Quote, _>(&[quote()]);
    mirrors::<mirror::Route, _>(&[
        route(),
        model::Route {
            dest: destinations()[1].clone(),
            deposit: deposit_addresses()[1].clone(),
            ..route()
        },
    ]);
    mirrors::<mirror::RouteView, _>(&[
        route_view(),
        api::RouteView {
            quote: None,
            ..route_view()
        },
    ]);
    mirrors::<mirror::Order, _>(&orders());
    mirrors::<mirror::Step, _>(&steps());
    mirrors::<mirror::ToEthStep, _>(&to_eth_steps());
    mirrors::<mirror::ToLtcStep, _>(&to_ltc_steps());
    mirrors::<mirror::LtcSigned, _>(&[ltc_signed()]);
    mirrors::<mirror::LtcInputSig, _>(&ltc_signed().inputs);
    mirrors::<mirror::LtcFinal, _>(&[ltc_final()]);
    mirrors::<mirror::EthFinal, _>(&[model::EthFinal {
        signature: vec![0x54; 64],
    }]);
    mirrors::<mirror::DepositEntry, _>(&[deposit_entry()]);
    mirrors::<mirror::HeldDeposit, _>(&[held_deposit()]);
    mirrors::<mirror::OrderView, _>(&[order_view()]);
    mirrors::<mirror::EthFees, _>(&[eth_tx_ref().variants[0].fees]);
    mirrors::<mirror::EthVariant, _>(&eth_tx_ref().variants);
    mirrors::<mirror::EthTxRef, _>(&[eth_tx_ref()]);
    mirrors::<mirror::GasEntry, _>(&[gas_entry()]);
    mirrors::<mirror::UtxoState, _>(&utxo_states());
    mirrors::<mirror::LtcUtxo, _>(&[treasury_view().utxos[0].utxo.clone()]);
    mirrors::<mirror::TreasuryEntry, _>(&treasury_view().utxos);
    mirrors::<mirror::TreasuryView, _>(&[treasury_view()]);
    mirrors::<mirror::ImplementationProof, _>(&[eth_state().implementation.unwrap()]);
    mirrors::<mirror::EthState, _>(&[eth_state(), model::EthState::default()]);
    mirrors::<mirror::EthStateView, _>(&[eth_state_view()]);
    mirrors::<mirror::RootKey, _>(&[root_key()]);
    mirrors::<mirror::ControlsView, _>(&[
        controls(),
        api::ControlsView {
            relayers: Vec::new(),
            cold: None,
            root_key: None,
            gas_wallet_key: None,
            treasury_key: None,
        },
    ]);
    mirrors::<mirror::Network, _>(&networks());
    mirrors::<mirror::InitArgs, _>(&[init_args()]);
    mirrors::<mirror::FinalityProof, _>(&[finality_proof()]);
    mirrors::<mirror::AccountProof, _>(&eth_proofs().accounts);
    mirrors::<mirror::StorageProof, _>(&eth_proofs().storage);
    mirrors::<mirror::EthProofs, _>(&[eth_proofs()]);
    mirrors::<mirror::StorageProofArg, _>(&certify_proofs().storage_proofs);
    mirrors::<mirror::CertifyProofs, _>(&[certify_proofs()]);
    mirrors::<mirror::Credited, _>(&[credited()]);
    mirrors::<mirror::Dropped, _>(&[dropped()]);
    mirrors::<mirror::SignedEth, _>(&[signed_eth()]);
    mirrors::<mirror::BridgeError, _>(&errors());
}

/// Records the call and answers it with `reply`.
#[derive(Clone, Default)]
struct Fake(Rc<RefCell<Exchange>>);

#[derive(Default)]
struct Exchange {
    reply: Vec<u8>,
    method: String,
    arg: Vec<u8>,
}

impl Canister for Fake {
    fn caller(&self) -> Principal {
        Principal::anonymous()
    }

    async fn call(
        &self,
        _canister: Principal,
        method: &str,
        arg: Vec<u8>,
    ) -> Result<Vec<u8>, IcError> {
        let mut exchange = self.0.borrow_mut();
        exchange.method = method.to_string();
        exchange.arg = arg;
        Ok(exchange.reply.clone())
    }
}

/// How `BridgeClient` reads a reply: as is, or as `variant { Ok : R; Err : Error }`.
enum Shape {
    Plain,
    Result,
}

/// Runs `call` against a bridge that answers `method` with `reply`, re-encoded under the did's
/// return types. Checks that the arguments the client sent and the type it reads the reply as
/// equal the did's.
fn exchange<R, F>(
    method: &str,
    shape: Shape,
    reply: impl CandidType,
    call: impl FnOnce(BridgeClient<Fake>) -> F,
) -> CallResult<R>
where
    R: CandidType,
    F: Future<Output = CallResult<R>>,
{
    let did = Path::new(env!("CARGO_MANIFEST_DIR")).join("../canister/zkltc_bridge.did");
    let (_, (did_env, actor)) = instantiate_candid(CandidSource::File(&did)).unwrap();
    let func = did_env
        .get_method(&actor, method)
        .unwrap_or_else(|err| panic!("{method}: {err}"));
    let fake = Fake::default();
    fake.0.borrow_mut().reply = IDLArgs::from_bytes(&candid::encode_one(reply).unwrap())
        .unwrap()
        .to_bytes_with_types(&did_env, &func.rets)
        .unwrap_or_else(|err| panic!("{method} reply under the did: {err}"));

    let result = block_on(call(BridgeClient::new(
        fake.clone(),
        Principal::from_slice(&[0xf1; 10]),
    )));

    let exchange = fake.0.borrow();
    assert_eq!(exchange.method, method);
    let (sent_env, sent) = Header::read_le_args(&mut Cursor::new(&exchange.arg), (None,))
        .unwrap()
        .to_types()
        .unwrap();
    let mut env = did_env.clone();
    env.merge(&sent_env).unwrap();
    assert_eq!(sent.len(), func.args.len(), "{method} argument count");
    for (sent, expected) in sent.iter().zip(&func.args) {
        equal(&mut Gamma::new(), &env, sent, expected)
            .unwrap_or_else(|err| panic!("{method} argument: {err:#}"));
    }
    let read = match shape {
        Shape::Plain => R::ty(),
        Shape::Result => Result::<R, mirror::BridgeError>::ty(),
    };
    assert_eq!(func.rets.len(), 1, "{method} reply count");
    equal(&mut Gamma::new(), &env, &read, &func.rets[0])
        .unwrap_or_else(|err| panic!("{method} reply: {err:#}"));
    result
}

fn ok<T>(value: T) -> Result<T, orders::Error> {
    Ok(value)
}

#[test]
fn queries_match_the_did() {
    let got = exchange("config", Shape::Plain, init_args(), |bridge| async move {
        bridge.config().await
    });
    same(&got.unwrap(), &init_args());

    let got = exchange("controls", Shape::Plain, controls(), |bridge| async move {
        bridge.controls().await
    });
    same(&got.unwrap(), &controls());

    let got = exchange(
        "eth_state",
        Shape::Plain,
        eth_state_view(),
        |bridge| async move { bridge.eth_state().await },
    );
    same(&got.unwrap(), &eth_state_view());

    let got = exchange(
        "fee_state",
        Shape::Plain,
        fee_state(),
        |bridge| async move { bridge.fee_state().await },
    );
    same(&got.unwrap(), &fee_state());

    let got = exchange(
        "gas_ledger",
        Shape::Plain,
        vec![gas_entry()],
        |bridge| async move { bridge.gas_ledger(3, 10).await },
    );
    same(&got.unwrap(), &vec![gas_entry()]);

    let start: mirror::HeldDeposit = convert(&held_deposit());
    let got = exchange(
        "held",
        Shape::Plain,
        vec![held_deposit()],
        |bridge| async move {
            bridge
                .held(mirror::RouteId([0x11; 32]), Some(start), 5)
                .await
        },
    );
    same(&got.unwrap(), &vec![held_deposit()]);

    let got = exchange(
        "order",
        Shape::Plain,
        Some(order_view()),
        |bridge| async move { bridge.order(7).await },
    );
    same(&got.unwrap(), &Some(order_view()));

    let got = exchange(
        "orders",
        Shape::Plain,
        vec![order_view()],
        |bridge| async move { bridge.orders(7, 10).await },
    );
    same(&got.unwrap(), &vec![order_view()]);

    let got = exchange(
        "routes",
        Shape::Plain,
        vec![route_view()],
        |bridge| async move { bridge.routes(Some(mirror::RouteId([0x11; 32])), 10).await },
    );
    same(&got.unwrap(), &vec![route_view()]);

    let start: mirror::LtcOutPoint = convert(&outpoint(0x73));
    let got = exchange(
        "treasury",
        Shape::Plain,
        treasury_view(),
        |bridge| async move { bridge.treasury(Some(start), 10).await },
    );
    same(&got.unwrap(), &treasury_view());
}

#[test]
fn updates_match_the_did() {
    let proof: mirror::FinalityProof = convert(&finality_proof());
    let proofs: mirror::EthProofs = convert(&eth_proofs());

    let ltc_proof = proof.clone();
    let from_ltc = exchange(
        "credit_ltc",
        Shape::Result,
        ok(credited()),
        |bridge| async move {
            bridge
                .credit_ltc(ltc_proof, Some(vec![0xf2; 8]), vec!["0xd1".to_string()])
                .await
        },
    );
    same(&from_ltc.unwrap(), &credited());

    let from_drop = exchange(
        "drop_ltc_credit",
        Shape::Result,
        ok(dropped()),
        |bridge| async move { bridge.drop_ltc_credit([0xd1; 32]).await },
    );
    same(&from_drop.unwrap(), &dropped());

    let (utxo, eth_proofs) = (convert(&utxo_ref(0x13)), proofs.clone());
    let from_eth = exchange(
        "credit_eth",
        Shape::Result,
        ok(credited()),
        |bridge| async move {
            bridge
                .credit_eth(utxo, eth_proofs, Some("ltc1q".to_string()))
                .await
        },
    );
    same(&from_eth.unwrap(), &credited());

    let dest: mirror::DestinationArg = convert(&destination_args()[0]);
    let route = exchange(
        "open_route",
        Shape::Result,
        ok(route_view()),
        |bridge| async move { bridge.open_route(dest).await },
    );
    same(&route.unwrap(), &route_view());

    let opened = exchange(
        "open_order",
        Shape::Result,
        ok(vec![7_u64, 8]),
        |bridge| async move { bridge.open_order(mirror::RouteId([0x11; 32])).await },
    );
    assert_eq!(opened.unwrap(), [7, 8]);

    let signed = exchange(
        "sign_eth",
        Shape::Result,
        ok(signed_eth()),
        |bridge| async move { bridge.sign_eth(7, Some(vec![0xf3; 8])).await },
    );
    same(&signed.unwrap(), &signed_eth());

    let cancel = exchange(
        "cancel_eth",
        Shape::Result,
        ok(signed_eth()),
        |bridge| async move { bridge.cancel_eth(4).await },
    );
    same(&cancel.unwrap(), &signed_eth());

    let order = orders().remove(2);
    let eth_proofs = proofs.clone();
    let proved = exchange(
        "prove_eth",
        Shape::Result,
        ok(order.clone()),
        |bridge| async move { bridge.prove_eth(7, eth_proofs).await },
    );
    same(&proved.unwrap(), &order);

    let reported = exchange(
        "report_delivered",
        Shape::Result,
        ok(order.clone()),
        |bridge| async move { bridge.report_delivered(7, [0xab; 32]).await },
    );
    same(&reported.unwrap(), &order);

    let implementation = exchange(
        "prove_implementation",
        Shape::Result,
        ok(eth_state()),
        |bridge| async move { bridge.prove_implementation(proofs).await },
    );
    same(&implementation.unwrap(), &eth_state());

    let ltc_final_proof = proof.clone();
    let proved = exchange(
        "prove_ltc_final",
        Shape::Result,
        ok(order.clone()),
        |bridge| async move { bridge.prove_ltc_final(7, ltc_final_proof).await },
    );
    same(&proved.unwrap(), &order);

    let certify: mirror::CertifyProofs = convert(&certify_proofs());
    let certified = exchange(
        "certify_beam_out",
        Shape::Result,
        ok(order.clone()),
        |bridge| async move { bridge.certify_beam_out(7, Some(certify)).await },
    );
    same(&certified.unwrap(), &order);

    let lock = exchange(
        "sign_lock",
        Shape::Result,
        ok(vec![0xf4_u8; 4]),
        |bridge| async move { bridge.sign_lock(7, vec![0xf5; 4], vec![0xf6; 4]).await },
    );
    assert_eq!(lock.unwrap(), [0xf4; 4]);

    let recovery = exchange(
        "sign_lock_recovery",
        Shape::Result,
        ok(vec![0xf4_u8; 4]),
        |bridge| async move {
            bridge
                .sign_lock_recovery(7, vec![convert(&outpoint(0xd1))])
                .await
        },
    );
    assert_eq!(recovery.unwrap(), [0xf4; 4]);

    let recovered = exchange(
        "prove_lock_recovery",
        Shape::Result,
        ok(order.clone()),
        |bridge| async move { bridge.prove_lock_recovery(7, proof).await },
    );
    same(&recovered.unwrap(), &order);

    let unlock = exchange(
        "sign_unlock",
        Shape::Result,
        ok(vec![0xf7_u8; 4]),
        |bridge| async move {
            bridge
                .sign_unlock(7, vec![0xf5; 4], vec![0xf6; 4], vec![vec![0xf8; 4]])
                .await
        },
    );
    assert_eq!(unlock.unwrap(), [0xf7; 4]);

    let block = exchange(
        "submit_eth_updates",
        Shape::Result,
        ok(21_000_070_u64),
        |bridge| async move {
            bridge
                .submit_eth_updates(vec![vec![0xf9; 4]], vec![0xfa; 4])
                .await
        },
    );
    assert_eq!(block.unwrap(), 21_000_070);

    let posted: mirror::FeeInputs = convert(&inputs());
    let accepted = exchange(
        "post_fee_inputs",
        Shape::Result,
        ok(()),
        |bridge| async move { bridge.post_fee_inputs(posted).await },
    );
    accepted.unwrap();
}

#[test]
fn bridge_errors_arrive_as_bridge_errors() {
    for error in errors() {
        let refused = exchange(
            "cancel_eth",
            Shape::Result,
            Err::<orders::SignedEth, _>(error.clone()),
            |bridge| async move { bridge.cancel_eth(4).await },
        );
        match refused {
            Err(CallError::Bridge(mirrored)) => same(&mirrored, &error),
            Err(CallError::Ic(err)) => panic!("{error:?} arrived as {err}"),
            Ok(signed) => panic!("{error:?} arrived as {signed:?}"),
        }
    }
}
