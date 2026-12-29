//! The canister's Candid interface. Each update runs its `orders` endpoint with an `IcHost` that
//! holds the caller the call arrived with.

#[cfg(feature = "fixtures")]
use std::cell::Cell;

use candid::{CandidType, Deserialize, Principal};
use ic_cdk::{api::msg_caller, init, post_upgrade, query, update};

#[cfg(feature = "fixtures")]
use crate::model::{Step, ToEthStep};
use crate::{
    audit::{self, AuditEntry, AuditEvent},
    calls::{self, CallError, CertifyProofs, FinalityCert, FinalityProof},
    config::{self, Config, InitArgs, Pin, UpgradeArgs},
    ecdsa::{self, DerivationPath},
    eth::{self, EthAddress, EthUtxoRef},
    fees::{FeeBounds, FeeInputs, Quote},
    light::EthProofs,
    ltc,
    model::{
        Deposit, DepositAddress, DepositId, Destination, EthState, EthTxRef, FeeState, LtcOutPoint,
        LtcUtxo, Order, OrderId, PublicKey, RootKey, Route, RouteId,
    },
    orders::{self as engine, Credited, Dropped, Error, Host, SignedEth},
    state,
};

#[init]
fn init(args: InitArgs) {
    let config = Config::try_from(args)
        .unwrap_or_else(|err| ic_cdk::trap(format!("invalid init args: {err}")));
    config::install(config);
}

#[post_upgrade]
fn post_upgrade(args: Option<UpgradeArgs>) {
    // Runs even without args: it decodes the stored config and cells, so an unreadable one rolls
    // the upgrade back.
    state::read_cells();
    let set = config::upgrade(args.unwrap_or_default())
        .unwrap_or_else(|err| ic_cdk::trap(format!("invalid upgrade args: {err}")));
    if !set.is_empty() {
        let pins: Vec<String> = set.iter().map(Pin::to_string).collect();
        audit::append(
            msg_caller(),
            AuditEvent::ControllerAction {
                detail: format!("upgrade set {}", pins.join(", ")),
            },
        );
    }
}

#[query]
fn config() -> InitArgs {
    config::read(|config| InitArgs::from(config))
}

/// Up to 100 audit entries from `seq == start` on, oldest first.
#[query]
fn audit_log(start: u64, limit: u64) -> Vec<AuditEntry> {
    audit::page(start, limit)
}

pub struct IcHost {
    caller: Principal,
}

impl IcHost {
    fn new() -> Self {
        Self {
            caller: msg_caller(),
        }
    }
}

/// How every threshold signature ends while `fixture_fault_signatures` has set it.
#[cfg(feature = "fixtures")]
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureFault {
    /// The signer replies, and the message that would commit the signature traps.
    Lost,
    /// The signer rejects the call.
    Failed,
}

#[cfg(feature = "fixtures")]
thread_local! {
    static LAST_UPDATE_INSTRUCTIONS: Cell<u64> = const { Cell::new(0) };
    static SIGNATURE_FAULT: Cell<Option<SignatureFault>> = const { Cell::new(None) };
}

/// An endpoint drops its host in the message that replies, so this keeps the instructions of the
/// update's whole call context.
#[cfg(feature = "fixtures")]
impl Drop for IcHost {
    fn drop(&mut self) {
        LAST_UPDATE_INSTRUCTIONS.set(ic_cdk::api::call_context_instruction_counter());
    }
}

impl Host for IcHost {
    fn now(&self) -> u64 {
        ic_cdk::api::time() / 1_000_000_000
    }

    fn now_ns(&self) -> u64 {
        ic_cdk::api::time()
    }

    fn caller(&self) -> Principal {
        self.caller
    }

    fn is_controller(&self, principal: &Principal) -> bool {
        ic_cdk::api::is_controller(principal)
    }

    async fn public_key(&self, path: &DerivationPath) -> Result<RootKey, CallError> {
        ecdsa::public_key(path).await
    }

    async fn sign(&self, path: &DerivationPath, digest: &[u8; 32]) -> Result<[u8; 64], CallError> {
        #[cfg(feature = "fixtures")]
        if SIGNATURE_FAULT.get() == Some(SignatureFault::Failed) {
            return Err(CallError::Call(
                "fixture: the signer rejected the call".to_string(),
            ));
        }
        let signature = ecdsa::sign(path, digest).await;
        #[cfg(feature = "fixtures")]
        if SIGNATURE_FAULT.get() == Some(SignatureFault::Lost) {
            ic_cdk::trap("fixture: the signature is lost");
        }
        signature
    }

    async fn certify_litecoin(&self, proof: &FinalityProof) -> Result<FinalityCert, CallError> {
        calls::certify_litecoin(config::read(|config| config.finality_litecoin), proof).await
    }

    async fn certify_beam_out(
        &self,
        tx_id: &[u8; 32],
        proofs: Option<&CertifyProofs>,
    ) -> Result<Vec<u8>, CallError> {
        calls::certify_beam_out(
            config::read(|config| config.scrolls_ethereum),
            tx_id,
            proofs,
        )
        .await
    }
}

/// A destination as a user writes it: an EIP-55 address or a Litecoin address.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum DestinationArg {
    Ethereum(String),
    Litecoin(String),
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RouteView {
    pub id: RouteId,
    pub destination: String,
    pub deposit_address: String,
    pub route: Route,
    /// One deposit's fee at the current inputs, while they are fresh.
    pub quote: Option<Quote>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DepositEntry {
    pub id: DepositId,
    pub deposit: Deposit,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HeldDeposit {
    pub id: DepositId,
    pub amount: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OrderView {
    pub id: OrderId,
    pub order: Order,
    pub deposits: Vec<DepositEntry>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GasEntry {
    pub nonce: u64,
    pub tx: EthTxRef,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TreasuryEntry {
    pub outpoint: LtcOutPoint,
    pub utxo: LtcUtxo,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TreasuryView {
    /// The sum of every available treasury UTXO.
    pub balance: u64,
    pub utxos: Vec<TreasuryEntry>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ControlsView {
    pub relayers: Vec<Principal>,
    /// The treasury withdrawal `scriptPubKey`.
    pub cold: Option<Vec<u8>>,
    pub root_key: Option<RootKey>,
    /// Derived from `root_key`.
    pub gas_wallet_key: Option<PublicKey>,
    /// Derived from `root_key`.
    pub treasury_key: Option<PublicKey>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EthStateView {
    pub state: EthState,
    /// The light client's newest finalized execution block.
    pub latest_block: Option<u64>,
    /// The `start_period` of the next light client update request.
    pub update_period: Option<u64>,
}

fn network() -> ltc::Network {
    config::read(|config| config.litecoin_network)
}

fn parse_destination(dest: DestinationArg) -> Result<Destination, Error> {
    let rejected = |err: String| Error::Rejected(err);
    match dest {
        DestinationArg::Ethereum(text) => eth::parse_address(&text)
            .map(Destination::Ethereum)
            .map_err(|err| rejected(err.to_string())),
        DestinationArg::Litecoin(text) => ltc::parse_address(&text, network())
            .map(|script| Destination::Litecoin(script.to_bytes()))
            .map_err(|err| rejected(err.to_string())),
    }
}

fn litecoin_address(script: &[u8]) -> String {
    ltc::address_of(bitcoin::Script::from_bytes(script), network())
        .unwrap_or_else(|| hex::encode(script))
}

fn route_view(id: RouteId, route: Route) -> RouteView {
    let quote = engine::quote(&route.dest, ic_cdk::api::time() / 1_000_000_000);
    let destination = match &route.dest {
        Destination::Ethereum(address) => address.to_string(),
        Destination::Litecoin(script) => litecoin_address(script),
    };
    let deposit_address = match &route.deposit {
        DepositAddress::Litecoin(script) => litecoin_address(script),
        DepositAddress::Ethereum(address) => address.to_string(),
    };
    RouteView {
        id,
        destination,
        deposit_address,
        route,
        quote,
    }
}

fn order_view(id: OrderId, order: Order) -> OrderView {
    let deposits = order
        .deposits
        .iter()
        .filter_map(|id| state::deposit(id).map(|deposit| DepositEntry { id: *id, deposit }))
        .collect();
    OrderView {
        id,
        order,
        deposits,
    }
}

/// The route to `dest` and its deposit address, which its first credit stores. An update, so
/// the deposit address it returns is certified by consensus. It writes nothing.
#[update]
fn open_route(dest: DestinationArg) -> Result<RouteView, Error> {
    let (id, route) = engine::open_route(parse_destination(dest)?)?;
    Ok(route_view(id, route))
}

/// `destinations` are the Ethereum destinations whose deposit addresses the transaction may pay.
#[update]
async fn credit_ltc(
    proof: FinalityProof,
    spell: Option<Vec<u8>>,
    destinations: Vec<String>,
) -> Result<Credited, Error> {
    let destinations = destinations
        .iter()
        .map(|text| eth::parse_address(text).map_err(|err| Error::Rejected(err.to_string())))
        .collect::<Result<Vec<EthAddress>, Error>>()?;
    engine::credit_ltc(&IcHost::new(), proof, spell, destinations).await
}

/// Drops the credits of Litecoin transaction `txid` after a reorg. `txid` is 32 bytes in
/// internal byte order.
#[update]
fn drop_ltc_credit(txid: Vec<u8>) -> Result<Dropped, Error> {
    let txid: [u8; 32] = txid
        .try_into()
        .map_err(|_| Error::Rejected("txid must be 32 bytes".to_string()))?;
    engine::drop_ltc_credit(&IcHost::new(), txid)
}

/// `destination` is the Litecoin destination whose deposit address may own the UTXO.
#[update]
async fn credit_eth(
    utxo: EthUtxoRef,
    proofs: EthProofs,
    destination: Option<String>,
) -> Result<Credited, Error> {
    let destination = destination
        .map(|text| {
            ltc::parse_address(&text, network()).map_err(|err| Error::Rejected(err.to_string()))
        })
        .transpose()?;
    engine::credit_eth(&IcHost::new(), utxo, proofs, destination).await
}

#[update]
async fn open_order(route: RouteId) -> Result<Vec<OrderId>, Error> {
    engine::open_order(&IcHost::new(), route).await
}

#[update]
async fn sign_eth(order: OrderId, proof: Option<Vec<u8>>) -> Result<SignedEth, Error> {
    engine::sign_eth(&IcHost::new(), order, proof).await
}

#[update]
async fn cancel_eth(nonce: u64) -> Result<SignedEth, Error> {
    engine::cancel_eth(&IcHost::new(), nonce).await
}

#[update]
async fn prove_eth(order: OrderId, proofs: EthProofs) -> Result<Order, Error> {
    engine::prove_eth(&IcHost::new(), order, proofs).await
}

/// Marks a Claim or Unlock order Delivered once the relayer reports that `tx` has one
/// confirmation. `tx` is the Ethereum claim hash or the Litecoin unlock txid, 32 bytes.
#[update]
fn report_delivered(order: OrderId, tx: Vec<u8>) -> Result<Order, Error> {
    let tx: [u8; 32] = tx
        .try_into()
        .map_err(|_| Error::Rejected("tx must be 32 bytes".to_string()))?;
    engine::report_delivered(&IcHost::new(), order, tx)
}

#[update]
async fn prove_implementation(proofs: EthProofs) -> Result<EthState, Error> {
    engine::prove_implementation(&IcHost::new(), proofs).await
}

#[update]
async fn sign_lock(order: OrderId, tx: Vec<u8>, spell: Vec<u8>) -> Result<Vec<u8>, Error> {
    engine::sign_lock(&IcHost::new(), order, tx, spell).await
}

#[update]
async fn prove_ltc_final(order: OrderId, proof: FinalityProof) -> Result<Order, Error> {
    engine::prove_ltc_final(&IcHost::new(), order, proof).await
}

/// Builds and signs a recovery sweep of `survivors` back to the order's deposit address.
#[update]
async fn sign_lock_recovery(order: OrderId, survivors: Vec<LtcOutPoint>) -> Result<Vec<u8>, Error> {
    engine::sign_lock_recovery(&IcHost::new(), order, survivors).await
}

/// Abandons a Recover order once `finality_litecoin` certifies its sweep.
#[update]
async fn prove_lock_recovery(order: OrderId, proof: FinalityProof) -> Result<Order, Error> {
    engine::prove_lock_recovery(&IcHost::new(), order, proof).await
}

#[update]
async fn certify_beam_out(order: OrderId, proofs: Option<CertifyProofs>) -> Result<Order, Error> {
    engine::certify_beam_out(&IcHost::new(), order, proofs).await
}

#[update]
async fn sign_unlock(
    order: OrderId,
    tx: Vec<u8>,
    spell: Vec<u8>,
    scroll_txs: Vec<Vec<u8>>,
) -> Result<Vec<u8>, Error> {
    engine::sign_unlock(&IcHost::new(), order, tx, spell, scroll_txs).await
}

#[update]
fn post_fee_inputs(inputs: FeeInputs) -> Result<(), Error> {
    engine::post_fee_inputs(&IcHost::new(), inputs)
}

#[update]
fn submit_eth_updates(updates: Vec<Vec<u8>>, finality: Vec<u8>) -> Result<u64, Error> {
    engine::submit_eth_updates(&IcHost::new(), updates, finality)
}

#[update]
fn set_relayers(relayers: Vec<Principal>) -> Result<(), Error> {
    engine::set_relayers(&IcHost::new(), relayers)
}

#[update]
fn set_fee_bounds(bounds: FeeBounds) -> Result<(), Error> {
    engine::set_fee_bounds(&IcHost::new(), bounds)
}

#[update]
fn set_eth_checkpoint(bootstrap: Vec<u8>, root: Vec<u8>) -> Result<u64, Error> {
    engine::set_eth_checkpoint(&IcHost::new(), bootstrap, root)
}

#[update]
fn set_implementation(implementation: String, eth_verifier_pubkey: Vec<u8>) -> Result<(), Error> {
    engine::set_implementation(&IcHost::new(), implementation, eth_verifier_pubkey)
}

#[update]
fn set_cold_address(address: String) -> Result<(), Error> {
    engine::set_cold_address(&IcHost::new(), address)
}

#[update]
async fn withdraw_treasury(outpoints: Vec<LtcOutPoint>) -> Result<Vec<u8>, Error> {
    engine::withdraw_treasury(&IcHost::new(), outpoints).await
}

#[update]
fn reset_sign_budget(order: OrderId) -> Result<(), Error> {
    engine::reset_sign_budget(&IcHost::new(), order)
}

/// Moves an unsettled Delivered order back to Claim or Unlock so a replacement can be signed
/// after a reorg. Signed variants stay, so a later confirmation cannot deliver twice.
#[update]
fn reset_delivery(order: OrderId) -> Result<(), Error> {
    engine::reset_delivery(&IcHost::new(), order)
}

/// Lets a Recover order sign a sweep of the deposits that survive now, even when that sweep
/// shares no input with an earlier signed sweep.
#[update]
fn reset_recovery_sweeps(order: OrderId) -> Result<(), Error> {
    engine::reset_recovery_sweeps(&IcHost::new(), order)
}

#[query]
fn route(id: RouteId) -> Option<RouteView> {
    state::route(&id).map(|route| route_view(id, route))
}

#[query]
fn routes(start: Option<RouteId>, limit: u64) -> Vec<RouteView> {
    state::routes(start, limit)
        .into_iter()
        .map(|(id, route)| route_view(id, route))
        .collect()
}

/// The route's held deposits, largest first, from `start` on.
#[query]
fn held(route: RouteId, start: Option<HeldDeposit>, limit: u64) -> Vec<HeldDeposit> {
    state::held(&route, start.map(|start| (start.id, start.amount)), limit)
        .into_iter()
        .map(|(id, amount)| HeldDeposit { id, amount })
        .collect()
}

#[query]
fn order(id: OrderId) -> Option<OrderView> {
    state::order(id).map(|order| order_view(id, order))
}

#[query]
fn orders(start: OrderId, limit: u64) -> Vec<OrderView> {
    state::orders(start, limit)
        .into_iter()
        .map(|(id, order)| order_view(id, order))
        .collect()
}

#[query]
fn fee_state() -> FeeState {
    state::fee_state()
}

#[query]
fn eth_state() -> EthStateView {
    let (latest_block, update_period) = state::light(|client| {
        (
            client.latest().map(|exec| exec.block_number),
            client.update_period(),
        )
    });
    EthStateView {
        state: state::eth_state(),
        latest_block,
        update_period,
    }
}

#[query]
fn gas_ledger(start: u64, limit: u64) -> Vec<GasEntry> {
    state::gas_ledger(start, limit)
        .into_iter()
        .map(|(nonce, tx)| GasEntry { nonce, tx })
        .collect()
}

#[query]
fn treasury(start: Option<LtcOutPoint>, limit: u64) -> TreasuryView {
    TreasuryView {
        balance: state::treasury_balance(),
        utxos: state::treasury(start, limit)
            .into_iter()
            .map(|(outpoint, utxo)| TreasuryEntry { outpoint, utxo })
            .collect(),
    }
}

#[query]
fn controls() -> ControlsView {
    let controls = state::controls();
    let derived = |path: DerivationPath| controls.root_key.map(|root| ecdsa::derive(&root, &path));
    ControlsView {
        gas_wallet_key: derived(DerivationPath::gas_wallet()),
        treasury_key: derived(DerivationPath::treasury()),
        relayers: controls.relayers,
        cold: controls.cold,
        root_key: controls.root_key,
    }
}

/// Holds the order's guard across an await and then traps, so a PocketIC test can check that
/// the trap released the guard.
#[cfg(feature = "fixtures")]
#[update]
async fn fixture_trap_holding_order(order: OrderId) {
    let _guard = engine::Guard::acquire(engine::Lock::Order(order))
        .unwrap_or_else(|err| ic_cdk::trap(err.to_string()));
    let _ = ic_cdk::call::Call::bounded_wait(ic_cdk::api::canister_self(), "fee_state").await;
    ic_cdk::trap("fixture trap after an await");
}

#[cfg(feature = "fixtures")]
#[update]
fn fixture_fault_signatures(fault: Option<SignatureFault>) {
    SIGNATURE_FAULT.set(fault);
}

/// Clears a lock variant's assembled bytes and keeps its stored input signatures.
#[cfg(feature = "fixtures")]
#[update]
fn fixture_clear_lock_raw(order: OrderId) {
    let mut live = state::order(order).expect("the order exists");
    if let Step::ToEth(ToEthStep::Lock { variants, .. }) = &mut live.step {
        for variant in variants {
            variant.raw = None;
        }
        state::put_order(order, live);
    }
}

#[cfg(feature = "fixtures")]
#[update]
fn fixture_invert_cell(cell: state::RecordCell) {
    state::invert_cell(cell);
}

/// The instructions the last update that ran an endpoint spent, summed over its messages.
#[cfg(feature = "fixtures")]
#[query]
fn fixture_update_instructions() -> u64 {
    LAST_UPDATE_INSTRUCTIONS.get()
}

/// The instructions `treasury(start, limit)` spends, its reply encoded.
#[cfg(feature = "fixtures")]
#[query]
fn fixture_treasury_instructions(start: Option<LtcOutPoint>, limit: u64) -> u64 {
    std::hint::black_box(candid::encode_one(treasury(start, limit)).ok());
    ic_cdk::api::instruction_counter()
}

/// The instructions `orders(start, limit)` spends, its reply encoded.
#[cfg(feature = "fixtures")]
#[query]
fn fixture_orders_instructions(start: OrderId, limit: u64) -> u64 {
    std::hint::black_box(candid::encode_one(orders(start, limit)).ok());
    ic_cdk::api::instruction_counter()
}

/// The instructions `open_route(dest)` spends, its reply encoded.
#[cfg(feature = "fixtures")]
#[query]
fn fixture_open_route_instructions(dest: DestinationArg) -> u64 {
    std::hint::black_box(candid::encode_one(open_route(dest)).ok());
    ic_cdk::api::instruction_counter()
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use std::path::Path;

    use candid::{Decode, types::FuncMode};
    use candid_parser::{
        parse_idl_args,
        utils::{CandidSource, instantiate_candid},
    };

    use super::*;
    use crate::model::UtxoState;

    #[test]
    fn icp_yaml_init_args_install() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let (init_types, (env, _)) =
            instantiate_candid(CandidSource::File(&manifest_dir.join("zkltc_bridge.did"))).unwrap();
        let icp_yaml = std::fs::read_to_string(manifest_dir.join("../icp.yaml")).unwrap();
        let blocks: Vec<&str> = icp_yaml
            .match_indices("(record {")
            .map(|(start, _)| &icp_yaml[start..start + icp_yaml[start..].find("})").unwrap() + 2])
            .collect();
        assert_eq!(
            blocks.len(),
            2,
            "init args for the local and ic environments"
        );
        for text in blocks {
            let bytes = parse_idl_args(text)
                .unwrap()
                .annotate_types(true, &env, &init_types)
                .unwrap()
                .to_bytes_with_types(&env, &init_types)
                .unwrap();
            let args = Decode!(&bytes, InitArgs).unwrap();
            Config::try_from(args).unwrap_or_else(|err| panic!("{err}:\n{text}"));
        }
    }

    #[test]
    fn open_route_is_an_update() {
        let (_, (env, actor)) =
            instantiate_candid(CandidSource::Text(&__export_service())).unwrap();
        assert!(
            env.get_method(&actor, "open_route")
                .unwrap()
                .modes
                .is_empty()
        );
        assert_eq!(
            env.get_method(&actor, "route").unwrap().modes,
            [FuncMode::Query]
        );
    }

    #[test]
    fn treasury_pages_from_start_with_the_available_balance() {
        let outpoint = |byte| LtcOutPoint {
            txid: [byte; 32],
            vout: 0,
        };
        let utxos = [
            (1, 10_000, UtxoState::Available),
            (2, 20_000, UtxoState::Reserved(0)),
            (3, 30_000, UtxoState::Spent([7; 32])),
            (4, 40_000, UtxoState::Available),
            (5, 50_000, UtxoState::Withdrawn([8; 32])),
        ]
        .map(|(byte, value, state)| TreasuryEntry {
            outpoint: outpoint(byte),
            utxo: LtcUtxo { value, state },
        });
        for entry in &utxos {
            state::put_treasury_utxo(entry.outpoint, entry.utxo.clone());
        }
        assert_eq!(
            treasury(Some(outpoint(2)), 2),
            TreasuryView {
                balance: 50_000,
                utxos: utxos[1..3].to_vec(),
            }
        );
        assert_eq!(treasury(None, 100).utxos, utxos);
    }

    // A `fixtures` build also exports its test hooks, which the committed interface leaves out.
    #[cfg(not(feature = "fixtures"))]
    #[test]
    fn committed_candid_matches_interface() {
        let committed = Path::new(env!("CARGO_MANIFEST_DIR")).join("zkltc_bridge.did");
        candid_parser::utils::service_equal(
            CandidSource::Text(&__export_service()),
            CandidSource::File(&committed),
        )
        .unwrap_or_else(|err| {
            panic!(
                "{} differs from the generated interface: {err}\n{}",
                committed.display(),
                __export_service()
            )
        });
    }
}
