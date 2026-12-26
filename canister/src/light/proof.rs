use std::collections::{BTreeMap, btree_map::Entry};

use alloy_primitives::{B256, Bytes, keccak256};
use alloy_rlp::{Decodable, Header};
use alloy_trie::{EMPTY_ROOT_HASH, Nibbles, TrieAccount, nodes::TrieNode, proof::verify_proof};
use candid::{CandidType, Deserialize};

use super::{LightClient, LightError};

/// `eth_getProof` results for one finalized block.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EthProofs {
    pub block_number: u64,
    pub accounts: Vec<AccountProof>,
    pub storage: Vec<StorageProof>,
}

/// EIP-1186 `accountProof`: RLP trie nodes from the state root along `keccak256(address)`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AccountProof {
    pub address: [u8; 20],
    pub proof: Vec<Vec<u8>>,
}

/// EIP-1186 `storageProof` entry. `slot` is the logical key, before the trie hashes it.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StorageProof {
    pub address: [u8; 20],
    pub slot: [u8; 32],
    pub proof: Vec<Vec<u8>>,
}

/// Facts proven at `block_number`. An absent account is `None` and an absent slot is the zero
/// word, each proven by an exclusion proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenState {
    pub block_number: u64,
    pub accounts: BTreeMap<[u8; 20], Option<TrieAccount>>,
    pub slots: BTreeMap<([u8; 20], [u8; 32]), [u8; 32]>,
}

/// Checks `proofs` against the state root of the retained finalized block they name.
pub fn prove(client: &LightClient, proofs: &EthProofs) -> Result<ProvenState, LightError> {
    let exec = client
        .finalized(proofs.block_number)
        .ok_or(LightError::UnknownBlock(proofs.block_number))?;
    let mut accounts = BTreeMap::new();
    for proof in &proofs.accounts {
        let Entry::Vacant(entry) = accounts.entry(proof.address) else {
            return Err(LightError::DuplicateAccount(proof.address));
        };
        let account = account_at(exec.state_root.into(), &proof.address, &proof.proof)
            .ok_or(LightError::AccountProof(proof.address))?;
        entry.insert(account);
    }
    let mut slots = BTreeMap::new();
    for proof in &proofs.storage {
        let account = accounts
            .get(&proof.address)
            .ok_or(LightError::StorageWithoutAccount(proof.address))?;
        let Entry::Vacant(entry) = slots.entry((proof.address, proof.slot)) else {
            return Err(LightError::DuplicateSlot(proof.address, proof.slot));
        };
        let storage_root = account.map_or(EMPTY_ROOT_HASH, |account| account.storage_root);
        let word = word_at(storage_root, &proof.slot, &proof.proof)
            .ok_or(LightError::StorageProof(proof.address, proof.slot))?;
        entry.insert(word);
    }
    Ok(ProvenState {
        block_number: proofs.block_number,
        accounts,
        slots,
    })
}

fn account_at(
    state_root: B256,
    address: &[u8; 20],
    nodes: &[Vec<u8>],
) -> Option<Option<TrieAccount>> {
    match open(state_root, keccak256(address), nodes)? {
        None => Some(None),
        Some(rlp) => decode_exact(&rlp).map(Some),
    }
}

fn word_at(storage_root: B256, slot: &[u8; 32], nodes: &[Vec<u8>]) -> Option<[u8; 32]> {
    match open(storage_root, keccak256(slot), nodes)? {
        None => Some([0; 32]),
        Some(rlp) => storage_word(&rlp),
    }
}

/// The value at `path` under `root`: `Some(None)` when `nodes` prove it absent, `None` when they
/// prove nothing.
fn open(root: B256, path: B256, nodes: &[Vec<u8>]) -> Option<Option<Vec<u8>>> {
    let key = Nibbles::unpack(path);
    let nodes: Vec<Bytes> = nodes.iter().map(|node| node.clone().into()).collect();
    if verify_proof(root, key, None, &nodes).is_ok() {
        return Some(None);
    }
    let mut last: &[u8] = nodes.last()?;
    let TrieNode::Leaf(leaf) = TrieNode::decode(&mut last).ok()? else {
        return None;
    };
    verify_proof(root, key, Some(leaf.value.clone()), &nodes).ok()?;
    Some(Some(leaf.value))
}

fn decode_exact<T: Decodable>(mut rlp: &[u8]) -> Option<T> {
    let value = T::decode(&mut rlp).ok()?;
    rlp.is_empty().then_some(value)
}

fn storage_word(mut rlp: &[u8]) -> Option<[u8; 32]> {
    let bytes = Header::decode_bytes(&mut rlp, false).ok()?;
    if !rlp.is_empty() || bytes.len() > 32 {
        return None;
    }
    let mut word = [0; 32];
    word[32 - bytes.len()..].copy_from_slice(bytes);
    Some(word)
}
