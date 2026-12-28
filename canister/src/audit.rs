//! The append-only audit log: what the canister did, when, and at whose request.

use std::borrow::Cow;

use candid::{CandidType, Decode, Deserialize, Encode, Principal};
use ic_stable_structures::{StableLog, Storable, storable::Bound};

use crate::memory::{self, Memory, Region};

/// The most entries one `page` returns.
pub const PAGE_LIMIT: u64 = 100;

/// Stored entries decode through this type, so variants are only ever added and a released
/// variant's fields never change.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum AuditEvent {
    RouteOpened {
        route: [u8; 32],
    },
    /// `tx_id` is in the deposit chain's byte order: internal order for Litecoin, keccak order for
    /// Ethereum.
    DepositCredited {
        route: [u8; 32],
        tx_id: [u8; 32],
        index: u32,
        amount: u64,
    },
    TreasuryCredited {
        tx_id: [u8; 32],
        vout: u32,
        amount: u64,
    },
    OrderOpened {
        order: u64,
        route: [u8; 32],
        gross: u64,
        fee: u64,
        net: u64,
    },
    /// Appended before the threshold signer is called, so the digest is on record whatever the
    /// call returns.
    SignRequested {
        order: Option<u64>,
        digest: [u8; 32],
    },
    SignReturned {
        order: Option<u64>,
        digest: [u8; 32],
    },
    StepAdvanced {
        order: u64,
        step: String,
    },
    FeeInputsAccepted {
        detail: String,
    },
    ControllerAction {
        detail: String,
    },
    NonceConfirmed {
        nonce: u64,
        block: u64,
    },
    ImplementationProved {
        block: u64,
        implementation: [u8; 20],
    },
    /// The treasury withdrawal `withdrawal` spends inputs of `replaces` and pays `to`, not the
    /// `from` that `replaces` pays. `from` is `None` when `replaces` predates withdrawal records.
    /// Txids are in internal byte order.
    WithdrawalRedirected {
        withdrawal: [u8; 32],
        replaces: [u8; 32],
        from: Option<Vec<u8>>,
        to: Vec<u8>,
    },
    /// A 1-confirmation Litecoin credit of `tx_id` was dropped after the transaction left the
    /// canonical chain. `tx_id` is in internal byte order.
    LtcCreditDropped {
        tx_id: [u8; 32],
    },
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    /// Nanoseconds since the Unix epoch.
    pub time: u64,
    pub caller: Principal,
    pub event: AuditEvent,
}

/// Stable-memory encoding of one entry. A released variant never changes. An entry's `seq` is its
/// index in the log, so it is not stored.
#[derive(CandidType, Deserialize, Debug, PartialEq)]
enum StoredEntry {
    V1(EntryV1),
}

#[derive(CandidType, Deserialize, Debug, PartialEq)]
struct EntryV1 {
    time: u64,
    caller: Principal,
    event: AuditEvent,
}

impl StoredEntry {
    fn into_entry(self, seq: u64) -> AuditEntry {
        match self {
            Self::V1(v1) => AuditEntry {
                seq,
                time: v1.time,
                caller: v1.caller,
                event: v1.event,
            },
        }
    }
}

impl Storable for StoredEntry {
    const BOUND: Bound = Bound::Unbounded;

    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(Encode!(self).expect("audit entry encodes as Candid"))
    }

    fn into_bytes(self) -> Vec<u8> {
        self.to_bytes().into_owned()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        Decode!(&bytes, StoredEntry).expect("stored audit entry decodes")
    }
}

thread_local! {
    static LOG: StableLog<StoredEntry, Memory, Memory> =
        StableLog::init(memory::get(Region::AuditIndex), memory::get(Region::AuditData));
}

/// Appends `event` and returns its `seq`. Traps when stable memory cannot grow.
pub fn append(caller: Principal, event: AuditEvent) -> u64 {
    record(ic_cdk::api::time(), caller, event)
}

/// Appends `event` at `time`, nanoseconds since the Unix epoch, and returns its `seq`.
pub(crate) fn record(time: u64, caller: Principal, event: AuditEvent) -> u64 {
    LOG.with(|log| {
        log.append(&StoredEntry::V1(EntryV1 {
            time,
            caller,
            event,
        }))
    })
    .unwrap_or_else(|err| ic_cdk::trap(format!("cannot grow the audit log: {err:?}")))
}

/// Up to `min(limit, PAGE_LIMIT)` entries from `seq == start` on, oldest first.
pub fn page(start: u64, limit: u64) -> Vec<AuditEntry> {
    LOG.with(|log| {
        let end = start.saturating_add(limit.min(PAGE_LIMIT)).min(log.len());
        (start..end)
            .map(|seq| {
                log.get(seq)
                    .expect("seq is below the log length")
                    .into_entry(seq)
            })
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::samples::check_fixture;

    fn caller(byte: u8) -> Principal {
        Principal::from_slice(&[byte; 29])
    }

    fn every_event() -> Vec<AuditEvent> {
        vec![
            AuditEvent::RouteOpened { route: [1; 32] },
            AuditEvent::DepositCredited {
                route: [1; 32],
                tx_id: [2; 32],
                index: 3,
                amount: 100_000_000,
            },
            AuditEvent::TreasuryCredited {
                tx_id: [4; 32],
                vout: 2,
                amount: 2_940,
            },
            AuditEvent::OrderOpened {
                order: 0,
                route: [1; 32],
                gross: 100_000_000,
                fee: 500_000,
                net: 99_500_000,
            },
            AuditEvent::SignRequested {
                order: Some(0),
                digest: [5; 32],
            },
            AuditEvent::SignReturned {
                order: None,
                digest: [5; 32],
            },
            AuditEvent::StepAdvanced {
                order: 0,
                step: "Lock".to_string(),
            },
            AuditEvent::FeeInputsAccepted {
                detail: "ltc_feerate_kvb 10000".to_string(),
            },
            AuditEvent::ControllerAction {
                detail: "upgrade set spell_vk".to_string(),
            },
            AuditEvent::NonceConfirmed {
                nonce: 7,
                block: 21_000_000,
            },
            AuditEvent::ImplementationProved {
                block: 21_000_000,
                implementation: [6; 20],
            },
        ]
    }

    fn sample_entries() -> Vec<AuditEntry> {
        every_event()
            .into_iter()
            .enumerate()
            .map(|(i, event)| AuditEntry {
                seq: i as u64,
                time: 1_000 + i as u64,
                caller: caller(i as u8),
                event,
            })
            .collect()
    }

    #[test]
    fn appended_entries_read_back_in_order() {
        let entries = sample_entries();
        for entry in &entries {
            let seq = record(entry.time, entry.caller, entry.event.clone());
            assert_eq!(seq, entry.seq);
        }
        assert_eq!(page(0, 100), entries);
        assert_eq!(page(4, 2), entries[4..6]);
    }

    #[test]
    fn page_returns_at_most_page_limit_entries() {
        for i in 0..=PAGE_LIMIT {
            record(i, caller(0), AuditEvent::RouteOpened { route: [0; 32] });
        }
        let first = page(0, u64::MAX);
        assert_eq!(first.len() as u64, PAGE_LIMIT);
        assert_eq!(first.last().map(|entry| entry.seq), Some(PAGE_LIMIT - 1));
        let rest = page(PAGE_LIMIT, u64::MAX);
        assert_eq!(
            rest.iter().map(|entry| entry.seq).collect::<Vec<_>>(),
            [PAGE_LIMIT]
        );
    }

    #[test]
    fn page_past_the_end_is_empty() {
        record(0, caller(0), AuditEvent::RouteOpened { route: [0; 32] });
        assert_eq!(page(1, 10), []);
        assert_eq!(page(u64::MAX, u64::MAX), []);
        assert_eq!(page(0, 0), []);
    }

    #[test]
    fn reads_v1_entries() {
        let records = include_str!("../fixtures/audit_v1.hex").lines();
        let entries: Vec<AuditEntry> = records
            .enumerate()
            .map(|(seq, line)| {
                StoredEntry::from_bytes(Cow::Owned(hex::decode(line).unwrap()))
                    .into_entry(seq as u64)
            })
            .collect();
        assert_eq!(entries, sample_entries());
    }

    #[test]
    fn reads_entries_added_after_v1() {
        check_fixture(
            "audit_v1_withdrawal_redirected",
            StoredEntry::V1(EntryV1 {
                time: 2_000,
                caller: caller(0xc0),
                event: AuditEvent::WithdrawalRedirected {
                    withdrawal: [7; 32],
                    replaces: [8; 32],
                    from: Some([[0x00, 0x14].as_slice(), &[0x72; 20]].concat()),
                    to: [[0x00, 0x14].as_slice(), &[0x73; 20]].concat(),
                },
            }),
        );
    }
}
