//! A synthetic Ethereum mainnet for tests. Each sync committee period has a deterministic
//! committee of 512 BLS keys, and execution headers commit to state tries built from the
//! accounts and storage a test chooses.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_trie::{HashBuilder, KECCAK_EMPTY, Nibbles, TrieAccount, proof::ProofRetainer};
use bls12_381::{
    G1Affine, G1Projective, G2Affine, G2Projective, Scalar,
    hash_to_curve::{ExpandMsgXmd, HashToCurve},
};
use helios_consensus_core::{
    consensus_spec::ConsensusSpec,
    types::{
        BeaconBlockHeader, ExecutionPayloadHeaderElectra, LogsBloom, SyncAggregate, SyncCommittee,
        bls::{PublicKey, Signature},
        bytes::ByteList,
    },
};
use rand_chacha::{
    ChaCha20Rng,
    rand_core::{RngCore, SeedableRng},
};
use sha2::{Digest, Sha256};
use sha2_v9::Sha256 as Sha256v9;
use ssz::{Decode, Encode};
use ssz_types::{BitVector, FixedVector, typenum, typenum::Unsigned};
use tree_hash::TreeHash;

use super::{
    AccountProof, EthProofs, FinalizedExec, GENESIS_TIME, StorageProof,
    client::{GENESIS_ROOT, Spec, forks},
};

/// First slot of the Fulu fork, which is also the first slot of a sync committee period.
pub const FULU_START_SLOT: u64 = 13_164_544;
pub const SLOTS_PER_PERIOD: u64 = 8_192;
const COMMITTEE_SIZE: u64 = 512;
const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// Unix time at the start of `slot`.
pub fn time_of(slot: u64) -> u64 {
    GENESIS_TIME + slot * 12
}

/// A finalized execution header at `slot` whose state root is `state_root`.
pub fn block(slot: u64, block_number: u64, state_root: [u8; 32]) -> FinalizedExec {
    FinalizedExec {
        block_number,
        block_hash: keccak256(block_number.to_be_bytes()).0,
        state_root,
        timestamp: time_of(slot),
        slot,
    }
}

/// The SSZ `LightClientBootstrap` for the beacon block of `checkpoint`, and its header root.
pub fn bootstrap(checkpoint: &FinalizedExec) -> (Vec<u8>, [u8; 32]) {
    let (beacon, header) = light_header(checkpoint, B256::ZERO);
    let state = BeaconState::at(checkpoint.slot, B256::ZERO);
    let ssz = pack(&[
        Part::Variable(header),
        Part::Fixed(committee(period(checkpoint.slot)).members.as_ssz_bytes()),
        Part::Fixed(words::<typenum::U6>(&state.current_branch).as_ssz_bytes()),
    ]);
    (ssz, beacon.tree_hash_root().0)
}

/// Who signs an update or a finality update, and when.
#[derive(Clone, Copy, Debug)]
pub struct Attestation {
    pub attested_slot: u64,
    pub signature_slot: u64,
    /// The first `participants` committee members sign.
    pub participants: u64,
    /// Sign with keys outside the committee.
    pub forged: bool,
}

impl Attestation {
    /// The whole committee signs one slot after a header attested one slot after `finalized`.
    pub fn after(finalized: &FinalizedExec) -> Self {
        Self {
            attested_slot: finalized.slot + 1,
            signature_slot: finalized.slot + 2,
            participants: COMMITTEE_SIZE,
            forged: false,
        }
    }
}

/// An SSZ `LightClientUpdate` that finalizes `finalized` and carries the next sync committee of
/// the attested period.
pub fn update(finalized: &FinalizedExec, attestation: Attestation) -> Vec<u8> {
    let signed = Signed::new(finalized, attestation);
    pack(&[
        Part::Variable(signed.attested),
        Part::Fixed(
            committee(period(attestation.attested_slot) + 1)
                .members
                .as_ssz_bytes(),
        ),
        Part::Fixed(words::<typenum::U6>(&signed.state.next_branch).as_ssz_bytes()),
        Part::Variable(signed.finalized),
        Part::Fixed(words::<typenum::U7>(&signed.state.finality_branch).as_ssz_bytes()),
        Part::Fixed(signed.aggregate.as_ssz_bytes()),
        Part::Fixed(attestation.signature_slot.to_le_bytes().to_vec()),
    ])
}

/// An SSZ `LightClientFinalityUpdate` that finalizes `finalized`.
pub fn finality_update(finalized: &FinalizedExec, attestation: Attestation) -> Vec<u8> {
    let signed = Signed::new(finalized, attestation);
    pack(&[
        Part::Variable(signed.attested),
        Part::Variable(signed.finalized),
        Part::Fixed(words::<typenum::U7>(&signed.state.finality_branch).as_ssz_bytes()),
        Part::Fixed(signed.aggregate.as_ssz_bytes()),
        Part::Fixed(attestation.signature_slot.to_le_bytes().to_vec()),
    ])
}

/// Execution state: accounts by address. Zero storage words are left out of the trie, as
/// Ethereum deletes them.
#[derive(Clone, Debug, Default)]
pub struct State {
    pub accounts: BTreeMap<[u8; 20], Account>,
}

#[derive(Clone, Debug)]
pub struct Account {
    pub nonce: u64,
    pub balance: U256,
    pub code_hash: [u8; 32],
    pub storage: BTreeMap<[u8; 32], [u8; 32]>,
}

impl Default for Account {
    fn default() -> Self {
        Self {
            nonce: 0,
            balance: U256::ZERO,
            code_hash: KECCAK_EMPTY.0,
            storage: BTreeMap::new(),
        }
    }
}

impl State {
    pub fn root(&self) -> [u8; 32] {
        self.account_trie(&[]).0.0
    }

    /// `eth_getProof` results for `accounts` and the `(address, slot)` pairs in `storage`,
    /// present or absent.
    pub fn proofs(
        &self,
        block_number: u64,
        accounts: &[[u8; 20]],
        storage: &[([u8; 20], [u8; 32])],
    ) -> EthProofs {
        let paths: Vec<B256> = accounts.iter().map(keccak256).collect();
        let (_, account_proofs) = self.account_trie(&paths);
        EthProofs {
            block_number,
            accounts: accounts
                .iter()
                .zip(account_proofs)
                .map(|(address, proof)| AccountProof {
                    address: *address,
                    proof,
                })
                .collect(),
            storage: storage
                .iter()
                .map(|(address, slot)| StorageProof {
                    address: *address,
                    slot: *slot,
                    proof: self
                        .accounts
                        .get(address)
                        .map(|account| account.storage_trie(&[keccak256(slot)]).1.remove(0))
                        .unwrap_or_default(),
                })
                .collect(),
        }
    }

    fn account_trie(&self, targets: &[B256]) -> (B256, Vec<Vec<Vec<u8>>>) {
        let leaves = self
            .accounts
            .iter()
            .map(|(address, account)| {
                let value = TrieAccount {
                    nonce: account.nonce,
                    balance: account.balance,
                    storage_root: account.storage_trie(&[]).0,
                    code_hash: account.code_hash.into(),
                };
                (keccak256(address), alloy_rlp::encode(value))
            })
            .collect();
        trie(leaves, targets)
    }
}

impl Account {
    fn storage_trie(&self, targets: &[B256]) -> (B256, Vec<Vec<Vec<u8>>>) {
        let leaves = self
            .storage
            .iter()
            .filter(|(_, word)| **word != [0; 32])
            .map(|(slot, word)| {
                (
                    keccak256(slot),
                    alloy_rlp::encode(U256::from_be_bytes(*word)),
                )
            })
            .collect();
        trie(leaves, targets)
    }
}

/// Root of the trie over `leaves` (path, value) and the proof nodes along each target path.
pub fn trie(mut leaves: Vec<(B256, Vec<u8>)>, targets: &[B256]) -> (B256, Vec<Vec<Vec<u8>>>) {
    leaves.sort();
    let targets: Vec<Nibbles> = targets.iter().map(Nibbles::unpack).collect();
    let mut builder =
        HashBuilder::default().with_proof_retainer(ProofRetainer::new(targets.clone()));
    for (path, value) in &leaves {
        builder.add_leaf(Nibbles::unpack(path), value);
    }
    let root = builder.root();
    let nodes = builder.take_proof_nodes();
    let proofs = targets
        .iter()
        .map(|target| {
            nodes
                .matching_nodes_sorted(target)
                .into_iter()
                .map(|(_, node)| node.to_vec())
                .collect()
        })
        .collect();
    (root, proofs)
}

/// The attested and finalized headers of an update and the aggregate signature over the first.
struct Signed {
    attested: Vec<u8>,
    finalized: Vec<u8>,
    state: BeaconState,
    aggregate: SyncAggregate<Spec>,
}

impl Signed {
    fn new(finalized: &FinalizedExec, attestation: Attestation) -> Self {
        let (finalized_beacon, finalized_header) = light_header(finalized, B256::ZERO);
        let finalized_root = finalized_beacon.tree_hash_root();
        let attested_exec = FinalizedExec {
            block_number: finalized.block_number
                + attestation.attested_slot.saturating_sub(finalized.slot),
            block_hash: [0; 32],
            state_root: [0; 32],
            timestamp: time_of(attestation.attested_slot),
            slot: attestation.attested_slot,
        };
        let (attested_beacon, attested) = light_header(&attested_exec, finalized_root);
        let signer_period = period(attestation.signature_slot);
        let signer = committee(if attestation.forged {
            !signer_period
        } else {
            signer_period
        });
        Self {
            attested,
            finalized: finalized_header,
            state: BeaconState::at(attestation.attested_slot, finalized_root),
            aggregate: signer.sign(
                &attested_beacon,
                attestation.signature_slot,
                attestation.participants,
            ),
        }
    }
}

/// Member `i` of a committee holds the secret key `first + i * step`, so a signature by the
/// first `n` members needs one scalar and one G2 multiplication.
struct Committee {
    first: Scalar,
    step: Scalar,
    members: SyncCommittee<Spec>,
}

fn committee(period: u64) -> Arc<Committee> {
    static COMMITTEES: Mutex<BTreeMap<u64, Arc<Committee>>> = Mutex::new(BTreeMap::new());
    let mut committees = COMMITTEES
        .lock()
        .expect("no fixture panics holding the lock");
    committees
        .entry(period)
        .or_insert_with(|| Arc::new(Committee::new(period)))
        .clone()
}

impl Committee {
    fn new(seed: u64) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let mut scalar = || {
            let mut wide = [0; 64];
            rng.fill_bytes(&mut wide);
            Scalar::from_bytes_wide(&wide)
        };
        let first = scalar();
        let step = scalar();
        let step_point = G1Projective::generator() * step;
        let points: Vec<G1Projective> =
            std::iter::successors(Some(G1Projective::generator() * first), |point| {
                Some(point + step_point)
            })
            .take(COMMITTEE_SIZE as usize)
            .collect();
        let mut affine = vec![G1Affine::identity(); points.len()];
        G1Projective::batch_normalize(&points, &mut affine);
        Self {
            first,
            step,
            members: SyncCommittee {
                pubkeys: FixedVector::new(affine.iter().map(public_key).collect())
                    .expect("the committee has 512 members"),
                aggregate_pubkey: public_key(&points.iter().sum::<G1Projective>().into()),
            },
        }
    }

    /// The sum of the secret keys of the first `n` members.
    fn secret(&self, n: u64) -> Scalar {
        self.first * Scalar::from(n) + self.step * Scalar::from(n * n.saturating_sub(1) / 2)
    }

    fn sign(
        &self,
        header: &BeaconBlockHeader,
        signature_slot: u64,
        participants: u64,
    ) -> SyncAggregate<Spec> {
        let root = signing_root(header.tree_hash_root(), signature_slot);
        let message = <G2Projective as HashToCurve<ExpandMsgXmd<Sha256v9>>>::hash_to_curve(
            root.as_slice(),
            DST,
        );
        let signature = G2Affine::from(message * self.secret(participants));
        let mut bits = BitVector::default();
        for index in 0..participants as usize {
            bits.set(index, true).expect("participants are at most 512");
        }
        SyncAggregate {
            sync_committee_bits: bits,
            sync_committee_signature: Signature::from_ssz_bytes(&signature.to_compressed())
                .expect("a compressed G2 point is a signature"),
        }
    }
}

fn public_key(point: &G1Affine) -> PublicKey {
    PublicKey::from_ssz_bytes(&point.to_compressed()).expect("a compressed G1 point is a key")
}

/// `compute_signing_root` for the sync committee domain of `signature_slot - 1`.
fn signing_root(header_root: B256, signature_slot: u64) -> B256 {
    let forks = forks();
    let epoch = (signature_slot - 1) / Spec::slots_per_epoch();
    let fork = if epoch >= forks.fulu.epoch {
        forks.fulu
    } else {
        forks.electra
    };
    let mut version = [0; 32];
    version[..4].copy_from_slice(fork.fork_version.as_slice());
    let fork_data = sha256_pair(B256::from(version), GENESIS_ROOT);
    let mut domain = [0; 32];
    domain[0] = 7;
    domain[4..].copy_from_slice(&fork_data[..28]);
    sha256_pair(header_root, B256::from(domain))
}

/// The beacon state fields a light client proves, with every other field zero: the current and
/// next sync committees (generalized indices 86 and 87) and the finalized checkpoint root (169).
struct BeaconState {
    root: B256,
    current_branch: [B256; 6],
    next_branch: [B256; 6],
    finality_branch: [B256; 7],
}

impl BeaconState {
    fn at(slot: u64, finalized_root: B256) -> Self {
        let current = committee(period(slot)).members.tree_hash_root();
        let next = committee(period(slot) + 1).members.tree_hash_root();
        let checkpoint = sha256_pair(B256::ZERO, finalized_root);
        let left = sha256_pair(checkpoint, B256::ZERO);
        let right = sha256_pair(current, next);
        let upper = [B256::ZERO; 4];
        let root = fold(sha256_pair(left, right), 0b0101, &upper);
        let z = B256::ZERO;
        Self {
            root,
            current_branch: [next, left, z, z, z, z],
            next_branch: [current, left, z, z, z, z],
            finality_branch: [z, z, right, z, z, z, z],
        }
    }
}

fn period(slot: u64) -> u64 {
    slot / SLOTS_PER_PERIOD
}

/// A `LightClientHeader` for `exec` and its beacon header, whose state commits to
/// `finalized_root`.
fn light_header(exec: &FinalizedExec, finalized_root: B256) -> (BeaconBlockHeader, Vec<u8>) {
    let execution = ExecutionPayloadHeaderElectra {
        parent_hash: B256::ZERO,
        fee_recipient: Address::ZERO,
        state_root: exec.state_root.into(),
        receipts_root: B256::ZERO,
        logs_bloom: LogsBloom::default(),
        prev_randao: B256::ZERO,
        block_number: exec.block_number,
        gas_limit: 0,
        gas_used: 0,
        timestamp: exec.timestamp,
        extra_data: ByteList::default(),
        base_fee_per_gas: U256::ZERO,
        block_hash: exec.block_hash.into(),
        transactions_root: B256::ZERO,
        withdrawals_root: B256::ZERO,
        blob_gas_used: 0,
        excess_blob_gas: 0,
    };
    let execution_branch = [B256::ZERO; 4];
    let beacon = BeaconBlockHeader {
        slot: exec.slot,
        proposer_index: 0,
        parent_root: B256::ZERO,
        state_root: BeaconState::at(exec.slot, finalized_root).root,
        body_root: fold(execution.tree_hash_root(), 9, &execution_branch),
    };
    let bytes = pack(&[
        Part::Fixed(beacon.as_ssz_bytes()),
        Part::Variable(execution.as_ssz_bytes()),
        Part::Fixed(words::<typenum::U4>(&execution_branch).as_ssz_bytes()),
    ]);
    (beacon, bytes)
}

/// The Merkle root over `leaf` at `index` with sibling `branch`, bottom up.
fn fold(leaf: B256, index: usize, branch: &[B256]) -> B256 {
    branch
        .iter()
        .enumerate()
        .fold(leaf, |node, (depth, sibling)| {
            if (index >> depth) & 1 == 0 {
                sha256_pair(node, *sibling)
            } else {
                sha256_pair(*sibling, node)
            }
        })
}

fn sha256_pair(left: B256, right: B256) -> B256 {
    B256::from_slice(
        &Sha256::new()
            .chain_update(left)
            .chain_update(right)
            .finalize(),
    )
}

fn words<N: Unsigned>(branch: &[B256]) -> FixedVector<B256, N> {
    FixedVector::new(branch.to_vec()).expect("branch lengths match their SSZ type")
}

enum Part {
    Fixed(Vec<u8>),
    Variable(Vec<u8>),
}

/// SSZ container encoding: fixed parts and offsets in order, then the variable parts.
fn pack(parts: &[Part]) -> Vec<u8> {
    let fixed_len: usize = parts
        .iter()
        .map(|part| match part {
            Part::Fixed(bytes) => bytes.len(),
            Part::Variable(_) => 4,
        })
        .sum();
    let mut head = Vec::new();
    let mut tail: Vec<u8> = Vec::new();
    for part in parts {
        match part {
            Part::Fixed(bytes) => head.extend(bytes),
            Part::Variable(bytes) => {
                let offset = u32::try_from(fixed_len + tail.len()).expect("fixtures are small");
                head.extend(offset.to_le_bytes());
                tail.extend(bytes);
            }
        }
    }
    head.extend(tail);
    head
}
