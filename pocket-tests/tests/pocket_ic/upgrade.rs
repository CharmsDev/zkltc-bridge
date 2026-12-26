use harness::BRIDGE_FIXTURES_WASM;
use zkltc_bridge::{
    api::{ControlsView, EthStateView, GasEntry, HeldDeposit, OrderView, RouteView, TreasuryView},
    audit::AuditEntry,
    config::InitArgs,
    model::{FeeState, LtcOutPoint, RouteId, Step, ToEthStep, ToLtcStep},
    state::RecordCell,
};

use crate::{
    relay::Bridge,
    steps::{ToEth, ToLtc},
};

const PAGE: u64 = 100;

/// Every query the bridge answers. Each list fits in one page.
#[derive(Debug, PartialEq)]
struct Snapshot {
    config: InitArgs,
    controls: ControlsView,
    routes: Vec<RouteView>,
    route: Vec<Option<RouteView>>,
    held: Vec<Vec<HeldDeposit>>,
    orders: Vec<OrderView>,
    order: Vec<Option<OrderView>>,
    treasury: TreasuryView,
    fee_state: FeeState,
    eth_state: EthStateView,
    gas_ledger: Vec<GasEntry>,
    audit_log: Vec<AuditEntry>,
}

impl Snapshot {
    fn take(b: &Bridge) -> Self {
        let routes: Vec<RouteView> = b.query("routes", (None::<RouteId>, PAGE));
        let orders: Vec<OrderView> = b.query("orders", (0u64, PAGE));
        let gas_ledger: Vec<GasEntry> = b.query("gas_ledger", (0u64, PAGE));
        let audit_log: Vec<AuditEntry> = b.query("audit_log", (0u64, PAGE));
        let treasury: TreasuryView = b.query("treasury", (None::<LtcOutPoint>, PAGE));
        for len in [
            routes.len(),
            orders.len(),
            gas_ledger.len(),
            audit_log.len(),
            treasury.utxos.len(),
        ] {
            assert!(len < PAGE as usize, "a list fills its page");
        }
        Self {
            config: b.query("config", ()),
            controls: b.query("controls", ()),
            route: routes
                .iter()
                .map(|route| b.query("route", (route.id,)))
                .collect(),
            held: routes
                .iter()
                .map(|route| b.query("held", (route.id, None::<HeldDeposit>, PAGE)))
                .collect(),
            order: orders
                .iter()
                .map(|order| b.query("order", (order.id,)))
                .collect(),
            fee_state: b.query("fee_state", ()),
            eth_state: b.query("eth_state", ()),
            routes,
            orders,
            treasury,
            gas_ledger,
            audit_log,
        }
    }
}

fn upgrade_keeps_every_query(b: &Bridge) {
    let before = Snapshot::take(b);
    b.env.upgrade_bridge(()).expect("the upgrade succeeds");
    assert_eq!(Snapshot::take(b), before);
}

fn invert_cell(b: &Bridge, cell: RecordCell) {
    b.call_as::<()>(b.env.controller, "fixture_invert_cell", (cell,));
}

#[test]
fn an_upgrade_that_cannot_read_a_cell_rolls_back() {
    let mut b = Bridge::start_with_wasm(&BRIDGE_FIXTURES_WASM);
    b.prove_implementation();
    let before = Snapshot::take(&b);
    for cell in [
        RecordCell::FeeState,
        RecordCell::Controls,
        RecordCell::EthState,
        RecordCell::LightClient,
    ] {
        invert_cell(&b, cell);
        let reject = b
            .env
            .upgrade_bridge(())
            .expect_err("the upgrade traps on the cell");
        assert!(
            reject.reject_message.contains("decodes"),
            "{cell:?}: {reject}"
        );
        assert_eq!(Snapshot::take(&b), before);
        invert_cell(&b, cell);
        upgrade_keeps_every_query(&b);
    }
}

#[test]
fn upgrades_mid_flow_keep_every_query_and_both_orders_still_deliver() {
    let mut b = Bridge::start();
    let to_eth = ToEth::open(&b, 0xd1, &[45_000_000, 60_000_000]);
    to_eth.sign_placeholder(&b);
    to_eth.land_placeholder(&mut b);
    let lock = to_eth.lock(&mut b, 2_500);
    let to_ltc = ToLtc::open(&mut b, 0xe1, 100_000_000, 10_000);
    to_ltc.sign_beam_out(&mut b);

    let before = Snapshot::take(&b);
    assert!(before.held.iter().all(Vec::is_empty));
    assert_eq!(before.orders.len(), 2);
    assert_eq!(before.gas_ledger.len(), 2);
    upgrade_keeps_every_query(&b);

    to_eth.finalize_lock(&b, &lock).expect("the lock is final");
    to_ltc.land_beam_out(&mut b);
    to_ltc.certify(&b).expect("the beam-out is final");
    upgrade_keeps_every_query(&b);

    let claim = to_eth.sign_claim(&b);
    assert!(matches!(
        to_eth.deliver(&mut b, claim.nonce).step,
        Step::ToEth(ToEthStep::Delivered { .. })
    ));
    let unlock = to_ltc.unlock(&b, &[60_000_000, 50_000_000]);
    assert!(matches!(
        to_ltc
            .finalize_unlock(&b, &unlock)
            .expect("the unlock is final")
            .step,
        Step::ToLtc(ToLtcStep::Delivered { .. })
    ));
    upgrade_keeps_every_query(&b);
}
