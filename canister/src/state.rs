//! The bridge's stable collections, one per `memory::Region`, and small accessors over them.

use std::{borrow::Cow, cell::RefCell};

#[cfg(feature = "fixtures")]
use ic_stable_structures::Memory as _;
use ic_stable_structures::{StableBTreeMap, StableCell, Storable, storable::Bound};
use serde::{Deserialize, Serialize};

use crate::{
    light::LightClient,
    memory::{self, Memory, Region},
    model::{
        Controls, Deposit, DepositAddress, DepositId, DepositState, EthState, EthTxRef, FeeState,
        LtcOutPoint, LtcUtxo, Order, OrderId, Route, RouteId, UtxoState, Withdrawal,
    },
};

/// The most entries one paginated query returns.
pub const PAGE_LIMIT: u64 = 100;

type Map<K, V> = RefCell<StableBTreeMap<K, V, Memory>>;
type Cell<T> = RefCell<StableCell<T, Memory>>;
/// A route, `u64::MAX` less the deposit's amount, and the deposit.
type HeldKey = (RouteId, u64, DepositId);

thread_local! {
    static ROUTES: Map<RouteId, Route> = map(Region::Routes);
    static DEPOSITS: Map<DepositId, Deposit> = map(Region::Deposits);
    static ORDERS: Map<OrderId, Order> = map(Region::Orders);
    static TREASURY: Map<LtcOutPoint, LtcUtxo> = map(Region::LtcUtxos);
    static GAS_LEDGER: Map<u64, EthTxRef> = map(Region::GasLedger);
    static FEE_STATE: Cell<FeeState> = cell(Region::FeeState, FeeState::default());
    static LIGHT: Cell<LightClient> = cell(Region::LightClient, LightClient::new());
    static CONTROLS: Cell<Controls> = cell(Region::Controls, Controls::default());
    static ETH_STATE: Cell<EthState> = cell(Region::EthState, EthState::default());
    static DEPOSIT_ROUTES: Map<DepositAddress, RouteId> = map(Region::DepositScripts);
    static HELD: Map<HeldKey, ()> = map(Region::HeldDeposits);
    static AVAILABLE: Map<(u64, LtcOutPoint), ()> = map(Region::AvailableUtxos);
    static BALANCE: Cell<u64> = cell(Region::TreasuryBalance, 0);
    static WITHDRAWALS: Map<[u8; 32], Withdrawal> = map(Region::Withdrawals);
    static RECOVERY_SWEEPS: Map<[u8; 32], ()> = map(Region::RecoverySweeps);
    static RECOVERY_CONFLICT_FROM: Map<OrderId, RecoveryReset> = map(Region::RecoveryConflictFrom);
}

const FIRST_OUTPOINT: LtcOutPoint = LtcOutPoint {
    txid: [0; 32],
    vout: 0,
};

fn map<K: Storable + Ord + Clone, V: Storable>(region: Region) -> Map<K, V> {
    RefCell::new(StableBTreeMap::init(memory::get(region)))
}

fn cell<T: Storable>(region: Region, default: T) -> Cell<T> {
    RefCell::new(StableCell::init(memory::get(region), default))
}

/// Up to `min(limit, PAGE_LIMIT)` entries from `start` on, in key order.
fn page<K: Storable + Ord + Clone, V: Storable>(
    map: &StableBTreeMap<K, V, Memory>,
    start: Option<K>,
    limit: u64,
) -> Vec<(K, V)> {
    let take = limit.min(PAGE_LIMIT) as usize;
    match start {
        Some(start) => map
            .range(start..)
            .take(take)
            .map(|e| e.into_pair())
            .collect(),
        None => map.iter().take(take).map(|e| e.into_pair()).collect(),
    }
}

pub fn route(id: &RouteId) -> Option<Route> {
    ROUTES.with_borrow(|routes| routes.get(id))
}

/// Stores `route` and maps its deposit address to it.
pub fn put_route(id: RouteId, route: Route) {
    DEPOSIT_ROUTES.with_borrow_mut(|index| index.insert(route.deposit.clone(), id));
    ROUTES.with_borrow_mut(|routes| routes.insert(id, route));
}

pub fn routes(start: Option<RouteId>, limit: u64) -> Vec<(RouteId, Route)> {
    ROUTES.with_borrow(|routes| page(routes, start, limit))
}

pub fn route_paid_by(deposit: &DepositAddress) -> Option<RouteId> {
    DEPOSIT_ROUTES.with_borrow(|index| index.get(deposit))
}

pub fn deposit(id: &DepositId) -> Option<Deposit> {
    DEPOSITS.with_borrow(|deposits| deposits.get(id))
}

/// Litecoin deposits created by `txid`, in vout order.
pub fn ltc_deposits(txid: [u8; 32]) -> Vec<(DepositId, Deposit)> {
    let start = DepositId::Ltc(LtcOutPoint { txid, vout: 0 });
    let end = DepositId::Ltc(LtcOutPoint {
        txid,
        vout: u32::MAX,
    });
    DEPOSITS.with_borrow(|deposits| {
        deposits
            .range(start..=end)
            .map(|entry| entry.into_pair())
            .collect()
    })
}

/// Removes `id` and its held-index entry. Returns the deposit that was stored.
pub fn remove_deposit(id: DepositId) -> Option<Deposit> {
    let deposit = DEPOSITS.with_borrow_mut(|deposits| deposits.remove(&id))?;
    if deposit.state == DepositState::Held {
        let key = held_key(deposit.route, deposit.amount, id);
        HELD.with_borrow_mut(|held| held.remove(&key));
    }
    Some(deposit)
}

/// Orders a route's held deposits largest first, then by id.
fn held_key(route: RouteId, amount: u64, id: DepositId) -> HeldKey {
    (route, u64::MAX - amount, id)
}

/// Stores `deposit` and keeps the held index in step with its state. A deposit's route and
/// amount never change, so its key does not either.
pub fn put_deposit(id: DepositId, deposit: Deposit) {
    let key = held_key(deposit.route, deposit.amount, id);
    HELD.with_borrow_mut(|held| match deposit.state {
        DepositState::Held => held.insert(key, ()),
        DepositState::Committed(_) | DepositState::Settled(_) => held.remove(&key),
    });
    DEPOSITS.with_borrow_mut(|deposits| deposits.insert(id, deposit));
}

/// Up to `min(limit, PAGE_LIMIT)` of the route's `Held` deposits and their amounts, largest
/// first and then in `DepositId` order, from `start` on.
pub fn held(route: &RouteId, start: Option<(DepositId, u64)>, limit: u64) -> Vec<(DepositId, u64)> {
    let start = match start {
        Some((id, amount)) => held_key(*route, amount, id),
        None => held_key(*route, u64::MAX, DepositId::Ltc(FIRST_OUTPOINT)),
    };
    HELD.with_borrow(|held| {
        held.keys_range(start..)
            .take_while(|(owner, ..)| owner == route)
            .take(limit.min(PAGE_LIMIT) as usize)
            .map(|(_, rank, id)| (id, u64::MAX - rank))
            .collect()
    })
}

pub fn order(id: OrderId) -> Option<Order> {
    ORDERS.with_borrow(|orders| orders.get(&id))
}

pub fn put_order(id: OrderId, order: Order) {
    ORDERS.with_borrow_mut(|orders| orders.insert(id, order));
}

/// The id the next order takes: one past the newest order's.
pub fn next_order_id() -> OrderId {
    ORDERS.with_borrow(|orders| orders.last_key_value().map_or(0, |(id, _)| id + 1))
}

pub fn orders(start: OrderId, limit: u64) -> Vec<(OrderId, Order)> {
    ORDERS.with_borrow(|orders| page(orders, Some(start), limit))
}

pub fn treasury_utxo(outpoint: &LtcOutPoint) -> Option<LtcUtxo> {
    TREASURY.with_borrow(|utxos| utxos.get(outpoint))
}

/// Treasury outputs created by `txid`, in vout order.
pub fn treasury_of_tx(txid: [u8; 32]) -> Vec<(LtcOutPoint, LtcUtxo)> {
    let start = LtcOutPoint { txid, vout: 0 };
    let end = LtcOutPoint {
        txid,
        vout: u32::MAX,
    };
    TREASURY.with_borrow(|utxos| {
        utxos
            .range(start..=end)
            .map(|entry| entry.into_pair())
            .collect()
    })
}

/// Removes an available treasury output and updates the available index and balance.
pub fn remove_treasury_utxo(outpoint: LtcOutPoint) -> Option<LtcUtxo> {
    let utxo = TREASURY.with_borrow_mut(|utxos| utxos.remove(&outpoint))?;
    if utxo.state == UtxoState::Available {
        AVAILABLE.with_borrow_mut(|index| index.remove(&(utxo.value, outpoint)));
        BALANCE.with_borrow_mut(|cell| {
            let balance = cell.get().saturating_sub(utxo.value);
            cell.set(balance);
        });
    }
    Some(utxo)
}

/// Stores `utxo` and keeps the available index and balance in step with its state.
pub fn put_treasury_utxo(outpoint: LtcOutPoint, utxo: LtcUtxo) {
    let available = |utxo: &LtcUtxo| utxo.state == UtxoState::Available;
    let old = TREASURY.with_borrow_mut(|utxos| utxos.insert(outpoint, utxo.clone()));
    let mut balance = treasury_balance();
    AVAILABLE.with_borrow_mut(|index| {
        if let Some(old) = old.filter(available) {
            index.remove(&(old.value, outpoint));
            balance -= old.value;
        }
        if available(&utxo) {
            index.insert((utxo.value, outpoint), ());
            balance += utxo.value;
        }
    });
    BALANCE.with_borrow_mut(|cell| cell.set(balance));
}

/// Treasury UTXOs from `start` on in outpoint order, spent ones included.
pub fn treasury(start: Option<LtcOutPoint>, limit: u64) -> Vec<(LtcOutPoint, LtcUtxo)> {
    TREASURY.with_borrow(|utxos| page(utxos, start, limit))
}

/// The sum of every available treasury UTXO.
pub fn treasury_balance() -> u64 {
    BALANCE.with_borrow(|cell| *cell.get())
}

/// The smallest available treasury UTXO worth at least `min`, the lower outpoint breaking ties.
pub fn smallest_available(min: u64) -> Option<(LtcOutPoint, LtcUtxo)> {
    let (value, outpoint) =
        AVAILABLE.with_borrow(|index| index.keys_range((min, FIRST_OUTPOINT)..).next())?;
    Some((
        outpoint,
        LtcUtxo {
            value,
            state: UtxoState::Available,
        },
    ))
}

pub fn withdrawal(txid: &[u8; 32]) -> Option<Withdrawal> {
    WITHDRAWALS.with_borrow(|withdrawals| withdrawals.get(txid))
}

pub fn put_withdrawal(txid: [u8; 32], withdrawal: Withdrawal) {
    WITHDRAWALS.with_borrow_mut(|withdrawals| withdrawals.insert(txid, withdrawal));
}

pub fn recovery_sweep_pending(txid: &[u8; 32]) -> bool {
    RECOVERY_SWEEPS.with_borrow(|sweeps| sweeps.contains_key(txid))
}

pub fn put_recovery_sweep(txid: [u8; 32]) {
    RECOVERY_SWEEPS.with_borrow_mut(|sweeps| sweeps.insert(txid, ()));
}

pub fn remove_recovery_sweep(txid: &[u8; 32]) {
    RECOVERY_SWEEPS.with_borrow_mut(|sweeps| sweeps.remove(txid));
}

/// Reset state for one Recover order. `conflict_from` is the first sweep whose inputs still
/// constrain a replacement. `prior_miner` is the sum of the highest miner fee in each earlier
/// generation, because one sweep from each generation can confirm.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryReset {
    pub conflict_from: u64,
    pub prior_miner: u64,
}

impl Storable for RecoveryReset {
    const BOUND: Bound = Bound::Bounded {
        max_size: 16,
        is_fixed_size: true,
    };

    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned((*self).into_bytes())
    }

    fn into_bytes(self) -> Vec<u8> {
        [
            self.conflict_from.to_be_bytes(),
            self.prior_miner.to_be_bytes(),
        ]
        .concat()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        Self {
            conflict_from: u64::from_be_bytes(bytes[..8].try_into().expect("conflict index")),
            prior_miner: u64::from_be_bytes(bytes[8..].try_into().expect("prior miner fee")),
        }
    }
}

pub fn recovery_reset(id: OrderId) -> RecoveryReset {
    RECOVERY_CONFLICT_FROM.with_borrow(|map| map.get(&id).unwrap_or_default())
}

pub fn set_recovery_reset(id: OrderId, reset: RecoveryReset) {
    RECOVERY_CONFLICT_FROM.with_borrow_mut(|map| map.insert(id, reset));
}

pub fn remove_recovery_conflict_from(id: OrderId) {
    RECOVERY_CONFLICT_FROM.with_borrow_mut(|map| map.remove(&id));
}

pub fn gas_entry(nonce: u64) -> Option<EthTxRef> {
    GAS_LEDGER.with_borrow(|ledger| ledger.get(&nonce))
}

pub fn put_gas_entry(nonce: u64, entry: EthTxRef) {
    GAS_LEDGER.with_borrow_mut(|ledger| ledger.insert(nonce, entry));
}

/// The highest nonce the canister has assigned.
pub fn highest_nonce() -> Option<u64> {
    GAS_LEDGER.with_borrow(|ledger| ledger.last_key_value().map(|(nonce, _)| nonce))
}

pub fn gas_ledger(start: u64, limit: u64) -> Vec<(u64, EthTxRef)> {
    GAS_LEDGER.with_borrow(|ledger| page(ledger, Some(start), limit))
}

pub fn fee_state() -> FeeState {
    FEE_STATE.with_borrow(|cell| cell.get().clone())
}

pub fn set_fee_state(state: FeeState) {
    FEE_STATE.with_borrow_mut(|cell| cell.set(state));
}

pub fn controls() -> Controls {
    CONTROLS.with_borrow(|cell| cell.get().clone())
}

pub fn set_controls(controls: Controls) {
    CONTROLS.with_borrow_mut(|cell| cell.set(controls));
}

pub fn eth_state() -> EthState {
    ETH_STATE.with_borrow(|cell| *cell.get())
}

pub fn set_eth_state(state: EthState) {
    ETH_STATE.with_borrow_mut(|cell| cell.set(state));
}

pub fn light<R>(f: impl FnOnce(&LightClient) -> R) -> R {
    LIGHT.with_borrow(|cell| f(cell.get()))
}

/// Runs `f` on a copy of the light client and stores the copy only when `f` succeeds.
pub fn update_light<R, E>(f: impl FnOnce(&mut LightClient) -> Result<R, E>) -> Result<R, E> {
    LIGHT.with_borrow_mut(|cell| {
        let mut client = cell.get().clone();
        let result = f(&mut client)?;
        cell.set(client);
        Ok(result)
    })
}

/// Decodes the fee, control, Ethereum, and light client cells, which otherwise decode on first
/// use, so an unreadable one traps here.
pub fn read_cells() {
    FEE_STATE.with(|_| ());
    CONTROLS.with(|_| ());
    ETH_STATE.with(|_| ());
    LIGHT.with(|_| ());
}

/// A cell `read_cells` decodes.
#[cfg(feature = "fixtures")]
#[derive(candid::CandidType, candid::Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordCell {
    FeeState,
    Controls,
    EthState,
    LightClient,
}

/// Inverts every byte of `cell`'s stored value. The decoded copy stays, so queries answer until
/// the cell decodes again on upgrade. A second call restores the value.
#[cfg(feature = "fixtures")]
pub fn invert_cell(cell: RecordCell) {
    let memory = memory::get(match cell {
        RecordCell::FeeState => Region::FeeState,
        RecordCell::Controls => Region::Controls,
        RecordCell::EthState => Region::EthState,
        RecordCell::LightClient => Region::LightClient,
    });
    // A `StableCell` stores a 4-byte magic and version, the value's length as a u32 LE, then
    // the value.
    let mut len = [0; 4];
    memory.read(4, &mut len);
    let mut value = vec![0; u32::from_le_bytes(len) as usize];
    memory.read(8, &mut value);
    value.iter_mut().for_each(|byte| *byte = !*byte);
    memory.write(8, &value);
}

/// Stable-memory encoding of the light client. Helios headers deserialize as untagged enums, so
/// the record is CBOR rather than Candid. A released variant never changes.
#[derive(Serialize)]
enum StoredLightRef<'a> {
    V1(&'a LightClient),
}

#[derive(Deserialize)]
enum StoredLight {
    V1(LightClient),
}

impl Storable for LightClient {
    const BOUND: Bound = Bound::Unbounded;

    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(
            charms_data::util::write(&StoredLightRef::V1(self)).expect("light client encodes"),
        )
    }

    fn into_bytes(self) -> Vec<u8> {
        self.to_bytes().into_owned()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let StoredLight::V1(client) =
            charms_data::util::read_exact(&bytes).expect("stored light client decodes");
        client
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        eth::EthUtxoRef,
        fees::BEAM_DUST,
        light::{
            LightError,
            fixtures::{FULU_START_SLOT, block, bootstrap, time_of},
        },
        model::samples,
    };

    fn ltc(byte: u8) -> DepositId {
        DepositId::Ltc(LtcOutPoint {
            txid: [byte; 32],
            vout: 0,
        })
    }

    fn checkpointed() -> LightClient {
        let checkpoint = block(FULU_START_SLOT + 64, 1_000, [0x5a; 32]);
        let (ssz, root) = bootstrap(&checkpoint);
        let mut client = LightClient::new();
        client
            .set_checkpoint(&ssz, root, time_of(checkpoint.slot))
            .unwrap();
        client
    }

    #[test]
    fn reads_v1_light_client_records() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/light_client_v1.hex");
        let sample = checkpointed();
        if !std::path::Path::new(path).exists()
            && std::env::var_os("ZKLTC_WRITE_FIXTURES").is_some()
        {
            std::fs::write(path, hex::encode(sample.to_bytes()) + "\n").unwrap();
        }
        let bytes = hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap();
        let client = LightClient::from_bytes(Cow::Owned(bytes.clone()));
        assert_eq!(client.latest(), sample.latest());
        assert_eq!(client.update_period(), sample.update_period());
        assert_eq!(client.to_bytes(), bytes);
    }

    #[test]
    fn light_client_survives_the_cell() {
        let client = checkpointed();
        update_light(|stored| {
            *stored = client.clone();
            Ok::<_, LightError>(())
        })
        .unwrap();
        assert_eq!(
            light(|stored| stored.latest().copied()),
            client.latest().copied()
        );
    }

    #[test]
    fn a_failed_light_update_stores_nothing() {
        let result = update_light(|client| {
            *client = checkpointed();
            Err::<(), _>(LightError::NoCheckpoint)
        });
        assert_eq!(result, Err(LightError::NoCheckpoint));
        assert_eq!(light(|client| client.latest().copied()), None);
    }

    #[test]
    fn held_index_follows_deposit_state() {
        let route = RouteId([1; 32]);
        let other = RouteId([2; 32]);
        let held = |amount| Deposit {
            route,
            amount,
            state: DepositState::Held,
        };
        let eth = DepositId::Eth(EthUtxoRef {
            tx_id: [0; 32],
            index: 0,
        });
        put_deposit(ltc(3), held(30));
        put_deposit(ltc(4), held(10));
        put_deposit(eth, held(5));
        put_deposit(ltc(1), held(10));
        put_deposit(
            ltc(2),
            Deposit {
                route: other,
                ..held(20)
            },
        );
        let all = [(ltc(3), 30), (ltc(1), 10), (ltc(4), 10), (eth, 5)];
        assert_eq!(super::held(&route, None, PAGE_LIMIT), all);
        assert_eq!(super::held(&route, None, 2), all[..2]);
        assert_eq!(super::held(&route, Some(all[2]), PAGE_LIMIT), all[2..]);
        put_deposit(
            ltc(3),
            Deposit {
                state: DepositState::Committed(0),
                ..held(30)
            },
        );
        assert_eq!(super::held(&route, None, PAGE_LIMIT), all[1..]);
        assert_eq!(super::held(&other, None, PAGE_LIMIT), [(ltc(2), 20)]);
        assert_eq!(
            deposit(&ltc(3)).map(|deposit| deposit.state),
            Some(DepositState::Committed(0))
        );
    }

    #[test]
    fn order_ids_follow_the_newest_order() {
        assert_eq!(next_order_id(), 0);
        let (_, order) = samples::orders().remove(0);
        put_order(0, order.clone());
        put_order(1, order.clone());
        assert_eq!(next_order_id(), 2);
        assert_eq!(
            orders(1, 10)
                .into_iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            [1]
        );
    }

    #[test]
    fn pages_hold_at_most_page_limit_entries() {
        let (_, order) = samples::orders().remove(0);
        for id in 0..=PAGE_LIMIT {
            put_order(id, order.clone());
        }
        assert_eq!(orders(0, u64::MAX).len() as u64, PAGE_LIMIT);
        assert_eq!(orders(PAGE_LIMIT, u64::MAX).len(), 1);
        assert_eq!(orders(0, 3).len(), 3);
    }

    fn treasury_outpoint(byte: u8, vout: u32) -> LtcOutPoint {
        LtcOutPoint {
            txid: [byte; 32],
            vout,
        }
    }

    #[test]
    fn available_index_and_balance_match_the_treasury() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..2_000 {
            let outpoint = treasury_outpoint((next() % 6) as u8, (next() % 4) as u32);
            let value = match next() % 3 {
                0 => BEAM_DUST - 2 + next() % 4,
                1 => 10_000,
                _ => next() % 1_000_000,
            };
            let state = match next() % 4 {
                0 | 1 => UtxoState::Available,
                2 => UtxoState::Reserved(next()),
                _ => UtxoState::Spent([next() as u8; 32]),
            };
            put_treasury_utxo(outpoint, LtcUtxo { value, state });

            let mut walk: Vec<(u64, LtcOutPoint)> = TREASURY.with_borrow(|utxos| {
                utxos
                    .iter()
                    .map(|e| e.into_pair())
                    .filter(|(_, utxo)| utxo.state == UtxoState::Available)
                    .map(|(outpoint, utxo)| (utxo.value, outpoint))
                    .collect()
            });
            walk.sort();
            let index: Vec<(u64, LtcOutPoint)> =
                AVAILABLE.with_borrow(|index| index.keys().collect());
            assert_eq!(index, walk);
            assert_eq!(
                treasury_balance(),
                walk.iter().map(|(value, _)| value).sum::<u64>()
            );
            let anchor =
                walk.iter()
                    .find(|(value, _)| *value >= BEAM_DUST)
                    .map(|&(value, outpoint)| {
                        (
                            outpoint,
                            LtcUtxo {
                                value,
                                state: UtxoState::Available,
                            },
                        )
                    });
            assert_eq!(smallest_available(BEAM_DUST), anchor);
        }
    }

    #[test]
    fn the_anchor_is_the_smallest_available_utxo_that_carries_a_beam() {
        let put = |byte, value, state| {
            put_treasury_utxo(treasury_outpoint(byte, 0), LtcUtxo { value, state });
        };
        put(1, 2_939, UtxoState::Available);
        put(2, 2_940, UtxoState::Reserved(0));
        put(4, 2_940, UtxoState::Available);
        put(3, 2_940, UtxoState::Available);
        put(5, 2_941, UtxoState::Available);
        let anchor = |byte| {
            Some((
                treasury_outpoint(byte, 0),
                LtcUtxo {
                    value: 2_940,
                    state: UtxoState::Available,
                },
            ))
        };
        assert_eq!(smallest_available(BEAM_DUST), anchor(3));
        put(3, 2_940, UtxoState::Spent([9; 32]));
        assert_eq!(smallest_available(BEAM_DUST), anchor(4));
    }

    #[test]
    fn routes_index_their_deposit_address() {
        let route = samples::route();
        let id = route.dest.route_id();
        put_route(id, route.clone());
        assert_eq!(super::route(&id), Some(route.clone()));
        assert_eq!(route_paid_by(&route.deposit), Some(id));
        assert_eq!(
            route_paid_by(&DepositAddress::Litecoin(vec![0x00, 0x14])),
            None
        );
        assert_eq!(routes(None, 10), [(id, route)]);
    }
}
