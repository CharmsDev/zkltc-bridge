//! The canister's one `MemoryManager` and the table of virtual memories it hands out.

use ic_stable_structures::{
    DefaultMemoryImpl,
    memory_manager::{MemoryId, MemoryManager, VirtualMemory},
};

pub type Memory = VirtualMemory<DefaultMemoryImpl>;

/// One virtual memory per stored structure. Each discriminant is a `MemoryId` that holds data
/// across upgrades, so it never changes and is never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Region {
    /// `StableCell<Option<Config>>`
    Config = 0,
    /// `StableBTreeMap<RouteId, Route>`
    Routes = 1,
    /// `StableBTreeMap<DepositId, Deposit>`
    Deposits = 2,
    /// `StableBTreeMap<OrderId, Order>`
    Orders = 3,
    /// `StableBTreeMap<LtcOutPoint, LtcUtxo>`, the treasury's UTXOs
    LtcUtxos = 4,
    /// `StableBTreeMap<u64, EthTxRef>`, the gas wallet nonce ledger
    GasLedger = 5,
    /// `StableCell<FeeState>`
    FeeState = 6,
    /// Index memory of the audit `StableLog`
    AuditIndex = 7,
    /// Data memory of the audit `StableLog`
    AuditData = 8,
    /// `StableCell<LightClient>`
    LightClient = 9,
    /// `StableCell<Controls>`: relayer allow-list, cold address, cached gas wallet and treasury keys
    Controls = 10,
    /// `StableCell<EthState>`: confirmed gas nonce and its block, the latest implementation proof
    EthState = 11,
    /// `StableBTreeMap<DepositAddress, RouteId>`: deposit script or address to route
    DepositScripts = 12,
    /// `StableBTreeMap<(RouteId, u64, DepositId), ()>`: held deposits per route, largest first
    HeldDeposits = 13,
    /// `StableBTreeMap<(u64, LtcOutPoint), ()>`: available treasury UTXOs by value
    AvailableUtxos = 14,
    /// `StableCell<u64>`: the sum of every available treasury UTXO
    TreasuryBalance = 15,
    /// `StableBTreeMap<[u8; 32], Withdrawal>`: each signed treasury withdrawal by txid
    Withdrawals = 16,
    /// `StableBTreeMap<[u8; 32], ()>`: recovery sweep txids that are not yet final
    RecoverySweeps = 17,
    /// `StableBTreeMap<OrderId, RecoveryReset>`: conflict index and miner fees of earlier generations
    RecoveryConflictFrom = 18,
}

thread_local! {
    static MANAGER: MemoryManager<DefaultMemoryImpl> =
        MemoryManager::init(DefaultMemoryImpl::default());
}

/// The memory of `region`. Only the module that owns the region's structure calls this.
pub fn get(region: Region) -> Memory {
    MANAGER.with(|manager| manager.get(MemoryId::new(region as u8)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_match_the_design_table() {
        let table = [
            (Region::Config, 0),
            (Region::Routes, 1),
            (Region::Deposits, 2),
            (Region::Orders, 3),
            (Region::LtcUtxos, 4),
            (Region::GasLedger, 5),
            (Region::FeeState, 6),
            (Region::AuditIndex, 7),
            (Region::AuditData, 8),
            (Region::LightClient, 9),
            (Region::Controls, 10),
            (Region::EthState, 11),
            (Region::DepositScripts, 12),
            (Region::HeldDeposits, 13),
            (Region::AvailableUtxos, 14),
            (Region::TreasuryBalance, 15),
            (Region::Withdrawals, 16),
            (Region::RecoverySweeps, 17),
            (Region::RecoveryConflictFrom, 18),
        ];
        for (region, id) in table {
            assert_eq!(region as u8, id, "{region:?}");
        }
    }
}
