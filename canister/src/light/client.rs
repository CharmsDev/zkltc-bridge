use std::collections::BTreeMap;

use alloy_primitives::{B256, b256, fixed_bytes};
use helios_consensus_core::{
    apply_bootstrap, apply_generic_update, calc_sync_period,
    consensus_spec::{ConsensusSpec, MainnetConsensusSpec},
    errors::ConsensusError,
    get_bits,
    types::{
        Bootstrap, BootstrapElectra, FinalityUpdate, FinalityUpdateElectra, Fork, Forks,
        GenericUpdate, LightClientHeader, LightClientStore, Update, UpdateElectra,
    },
    verify_bootstrap, verify_generic_update,
};
use serde::{Deserialize, Serialize};
use ssz::Decode;
use tree_hash::TreeHash;

use super::{LightError, Payload, Rejection};

/// Ethereum mainnet genesis time in Unix seconds.
pub const GENESIS_TIME: u64 = 1_606_824_023;
pub(super) const GENESIS_ROOT: B256 =
    b256!("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95");
/// The Electra weak-subjectivity period for mainnet stake: `compute_weak_subjectivity_period`
/// levels off at 3,532 epochs (15.7 days) once the churn limit scales with total stake.
pub const WS_PERIOD_EPOCHS: u64 = 3_532;
/// How many finalized execution headers the client keeps for proofs.
pub const RETAINED_HEADERS: usize = 256;

pub(super) type Spec = MainnetConsensusSpec;
type Store = LightClientStore<Spec>;

/// A finalized execution block header that proofs can be checked against.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizedExec {
    pub block_number: u64,
    #[serde(with = "serde_bytes")]
    pub block_hash: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub state_root: [u8; 32],
    pub timestamp: u64,
    pub slot: u64,
}

/// The bridge's Ethereum mainnet beacon light client.
///
/// Helios headers deserialize as untagged enums, so the stored form needs a self-describing
/// format such as CBOR.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LightClient {
    store: Option<Store>,
    finalized: BTreeMap<u64, FinalizedExec>,
}

impl LightClient {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the client with one that trusts the bootstrap header whose root is
    /// `checkpoint_root`. Earlier finalized headers are dropped with the old store.
    pub fn set_checkpoint(
        &mut self,
        bootstrap_ssz: &[u8],
        checkpoint_root: [u8; 32],
        now_secs: u64,
    ) -> Result<(), LightError> {
        let bootstrap = BootstrapElectra::<Spec>::from_ssz_bytes(bootstrap_ssz)
            .map(Bootstrap::Electra)
            .map_err(|_| LightError::Decode(Payload::Bootstrap))?;
        verify_bootstrap(&bootstrap, checkpoint_root.into(), &forks()).map_err(|err| {
            LightError::Rejected(Payload::Bootstrap, rejection(err.downcast_ref()))
        })?;
        if outside_weak_subjectivity(bootstrap.header().beacon().slot, now_secs) {
            return Err(LightError::OutsideWeakSubjectivity);
        }
        let mut store = Store::default();
        apply_bootstrap(&mut store, &bootstrap);
        let mut finalized = BTreeMap::new();
        retain(&mut finalized, execution_of(&store.finalized_header));
        *self = Self {
            store: Some(store),
            finalized,
        };
        Ok(())
    }

    /// Applies `updates_ssz` in order, then `finality_ssz`, and returns the finalized execution
    /// header. Each payload must verify and advance the client. A finality update that names the
    /// current finalized header, before or after the updates, needs no verification, so a
    /// repeated submission succeeds. On error the client is unchanged.
    pub fn submit(
        &mut self,
        updates_ssz: &[Vec<u8>],
        finality_ssz: &[u8],
        now_secs: u64,
    ) -> Result<FinalizedExec, LightError> {
        let mut next = self.clone();
        let latest = next.advance(updates_ssz, finality_ssz, now_secs)?;
        *self = next;
        Ok(latest)
    }

    /// The retained finalized execution header with `block_number`.
    pub fn finalized(&self, block_number: u64) -> Option<&FinalizedExec> {
        self.finalized.get(&block_number)
    }

    /// The newest finalized execution header.
    pub fn latest(&self) -> Option<&FinalizedExec> {
        self.finalized.values().next_back()
    }

    /// The sync committee period of the next light client update this client can apply, the
    /// `start_period` of the Beacon API `light_client/updates` request.
    pub fn update_period(&self) -> Option<u64> {
        let store = self.store.as_ref()?;
        let period = calc_sync_period::<Spec>(store.finalized_header.beacon().slot);
        Some(period + u64::from(store.next_sync_committee.is_some()))
    }

    fn advance(
        &mut self,
        updates_ssz: &[Vec<u8>],
        finality_ssz: &[u8],
        now_secs: u64,
    ) -> Result<FinalizedExec, LightError> {
        let Self { store, finalized } = self;
        let store = store.as_mut().ok_or(LightError::NoCheckpoint)?;
        if outside_weak_subjectivity(store.finalized_header.beacon().slot, now_secs) {
            return Err(LightError::OutsideWeakSubjectivity);
        }
        let finality = FinalityUpdateElectra::<Spec>::from_ssz_bytes(finality_ssz)
            .map(FinalityUpdate::Electra)
            .map_err(|_| LightError::Decode(Payload::Finality))?;
        let target = finality.finalized_header().beacon().tree_hash_root();
        if target != finalized_root(store) {
            for (index, bytes) in updates_ssz.iter().enumerate() {
                let payload = Payload::Update(index);
                let update = UpdateElectra::<Spec>::from_ssz_bytes(bytes)
                    .map(Update::Electra)
                    .map_err(|_| LightError::Decode(payload))?;
                apply(store, &GenericUpdate::from(&update), payload, now_secs)?;
                retain(finalized, execution_of(&store.finalized_header));
            }
        }
        if target != finalized_root(store) {
            apply(
                store,
                &GenericUpdate::from(&finality),
                Payload::Finality,
                now_secs,
            )?;
            retain(finalized, execution_of(&store.finalized_header));
        }
        Ok(execution_of(&store.finalized_header))
    }
}

/// Records `exec` and drops the oldest headers beyond [`RETAINED_HEADERS`].
fn retain(finalized: &mut BTreeMap<u64, FinalizedExec>, exec: FinalizedExec) {
    finalized.insert(exec.block_number, exec);
    while finalized.len() > RETAINED_HEADERS {
        finalized.pop_first();
    }
}

/// Verifies `update` against `store` and applies it. Fails unless the update moves the finalized
/// header forward or supplies the next sync committee.
fn apply(
    store: &mut Store,
    update: &GenericUpdate<Spec>,
    payload: Payload,
    now_secs: u64,
) -> Result<(), LightError> {
    let participants = get_bits::<Spec>(&update.sync_aggregate.sync_committee_bits);
    if participants * 3 < Spec::sync_committee_size() * 2 {
        return Err(LightError::Quorum(payload, participants));
    }
    verify_generic_update(
        update,
        current_slot(now_secs),
        store,
        GENESIS_ROOT,
        &forks(),
    )
    .map_err(|err| LightError::Rejected(payload, rejection(err.downcast_ref())))?;
    let progress = |store: &Store| {
        (
            store.finalized_header.beacon().slot,
            store.next_sync_committee.is_some(),
        )
    };
    let before = progress(store);
    apply_generic_update(store, update);
    if progress(store) == before {
        return Err(LightError::NotAdvancing(payload));
    }
    Ok(())
}

fn finalized_root(store: &Store) -> B256 {
    store.finalized_header.beacon().tree_hash_root()
}

fn execution_of(header: &LightClientHeader) -> FinalizedExec {
    // Electra branches verify only from the Electra fork on, and helios accepts a header from
    // Capella on only with a verified execution payload.
    let execution = header
        .execution()
        .expect("a verified Electra header carries an execution payload");
    FinalizedExec {
        block_number: *execution.block_number(),
        block_hash: execution.block_hash().0,
        state_root: execution.state_root().0,
        timestamp: *execution.timestamp(),
        slot: header.beacon().slot,
    }
}

/// Beacon slot at Unix time `now_secs`.
fn current_slot(now_secs: u64) -> u64 {
    now_secs.saturating_sub(GENESIS_TIME) / 12
}

fn outside_weak_subjectivity(finalized_slot: u64, now_secs: u64) -> bool {
    let finalized_epoch = finalized_slot / Spec::slots_per_epoch();
    let current_epoch = current_slot(now_secs) / Spec::slots_per_epoch();
    current_epoch > finalized_epoch.saturating_add(WS_PERIOD_EPOCHS)
}

fn rejection(err: Option<&ConsensusError>) -> Rejection {
    match err {
        Some(ConsensusError::InvalidHeaderHash(..)) => Rejection::CheckpointRoot,
        Some(ConsensusError::InvalidCurrentSyncCommitteeProof) => Rejection::CurrentCommitteeProof,
        Some(ConsensusError::InvalidNextSyncCommitteeProof) => Rejection::NextCommitteeProof,
        Some(ConsensusError::InvalidFinalityProof) => Rejection::FinalityProof,
        Some(ConsensusError::InvalidExecutionPayloadProof) => Rejection::ExecutionProof,
        Some(ConsensusError::InvalidTimestamp) => Rejection::Timestamp,
        Some(ConsensusError::InvalidPeriod) => Rejection::Period,
        Some(ConsensusError::NotRelevant) => Rejection::NotRelevant,
        Some(ConsensusError::InvalidSignature) => Rejection::Signature,
        _ => Rejection::Other,
    }
}

pub(super) fn forks() -> Forks {
    Forks {
        genesis: Fork {
            epoch: 0,
            fork_version: fixed_bytes!("00000000"),
        },
        altair: Fork {
            epoch: 74_240,
            fork_version: fixed_bytes!("01000000"),
        },
        bellatrix: Fork {
            epoch: 144_896,
            fork_version: fixed_bytes!("02000000"),
        },
        capella: Fork {
            epoch: 194_048,
            fork_version: fixed_bytes!("03000000"),
        },
        deneb: Fork {
            epoch: 269_568,
            fork_version: fixed_bytes!("04000000"),
        },
        electra: Fork {
            epoch: 364_032,
            fork_version: fixed_bytes!("05000000"),
        },
        fulu: Fork {
            epoch: 411_392,
            fork_version: fixed_bytes!("06000000"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_keeps_the_newest_headers() {
        let mut finalized = BTreeMap::new();
        for block_number in 0..RETAINED_HEADERS as u64 + 10 {
            let exec = FinalizedExec {
                block_number,
                block_hash: [0; 32],
                state_root: [0; 32],
                timestamp: 0,
                slot: block_number,
            };
            retain(&mut finalized, exec);
        }
        assert_eq!(finalized.len(), RETAINED_HEADERS);
        assert_eq!(finalized.keys().next(), Some(&10));
        assert_eq!(
            finalized.keys().next_back(),
            Some(&(RETAINED_HEADERS as u64 + 9))
        );
    }
}
