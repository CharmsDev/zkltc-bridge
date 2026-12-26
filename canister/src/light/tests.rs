use alloy_primitives::{B256, U256, b256, keccak256};
use alloy_trie::KECCAK_EMPTY;

use super::{
    fixtures::{
        Account, Attestation, FULU_START_SLOT, SLOTS_PER_PERIOD, State, block, bootstrap,
        finality_update, time_of, trie, update,
    },
    *,
};

const GAS_WALLET: [u8; 20] = [0x9a; 20];
const PROXY: [u8; 20] = [0x7f; 20];
const STRANGER: [u8; 20] = [0x55; 20];
const IMPLEMENTATION_SLOT: [u8; 32] =
    b256!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc").0;
const HEAD_SLOT: [u8; 32] = [0x44; 32];
const EMPTY_SLOT: [u8; 32] = [0x45; 32];
const PROXY_CODE_HASH: [u8; 32] = [0xc0; 32];
const IMPLEMENTATION: [u8; 32] =
    b256!("000000000000000000000000c0ffee254729296a45a3885639ac7e10f9d54979").0;
const HEAD: [u8; 32] = [0x11; 32];

const PERIOD: u64 = FULU_START_SLOT / SLOTS_PER_PERIOD;
const CHECKPOINT_SLOT: u64 = FULU_START_SLOT + 64;

fn state() -> State {
    let mut state = State::default();
    state.accounts.insert(
        GAS_WALLET,
        Account {
            nonce: 7,
            balance: U256::from(1_000_000_000u64),
            ..Account::default()
        },
    );
    let proxy = Account {
        code_hash: PROXY_CODE_HASH,
        storage: [(IMPLEMENTATION_SLOT, IMPLEMENTATION), (HEAD_SLOT, HEAD)].into(),
        ..Account::default()
    };
    state.accounts.insert(PROXY, proxy);
    state
}

fn checkpointed(checkpoint: &FinalizedExec) -> LightClient {
    let (ssz, root) = bootstrap(checkpoint);
    let mut client = LightClient::new();
    client
        .set_checkpoint(&ssz, root, time_of(checkpoint.slot))
        .unwrap();
    client
}

fn checkpoint() -> FinalizedExec {
    block(CHECKPOINT_SLOT, 1_000, state().root())
}

fn after(exec: &FinalizedExec) -> u64 {
    time_of(exec.slot + 2)
}

fn round_trip(client: &LightClient) -> LightClient {
    charms_data::util::read_exact(&charms_data::util::write(client).unwrap()).unwrap()
}

#[test]
fn checkpoint_is_the_first_finalized_block() {
    let checkpoint = checkpoint();
    let client = checkpointed(&checkpoint);
    assert_eq!(client.latest(), Some(&checkpoint));
    assert_eq!(client.finalized(checkpoint.block_number), Some(&checkpoint));
    assert_eq!(client.update_period(), Some(PERIOD));
}

#[test]
fn checkpoint_must_match_the_trusted_root() {
    let (ssz, _) = bootstrap(&checkpoint());
    let mut client = LightClient::new();
    assert_eq!(
        client.set_checkpoint(&ssz, [0xaa; 32], time_of(CHECKPOINT_SLOT)),
        Err(LightError::Rejected(
            Payload::Bootstrap,
            Rejection::CheckpointRoot
        ))
    );
    assert_eq!(client.latest(), None);
}

#[test]
fn checkpoint_must_be_inside_weak_subjectivity() {
    let (ssz, root) = bootstrap(&checkpoint());
    let last_epoch = CHECKPOINT_SLOT / 32 + WS_PERIOD_EPOCHS;
    let mut client = LightClient::new();
    assert_eq!(
        client.set_checkpoint(&ssz, root, time_of((last_epoch + 1) * 32)),
        Err(LightError::OutsideWeakSubjectivity)
    );
    assert_eq!(client.latest(), None);
    assert_eq!(
        client.set_checkpoint(&ssz, root, time_of(last_epoch * 32 + 31)),
        Ok(())
    );
}

#[test]
fn new_checkpoint_replaces_the_old_one() {
    let old = checkpoint();
    let mut client = checkpointed(&old);
    let new = block(CHECKPOINT_SLOT + 32, 2_000, [0; 32]);
    let (ssz, root) = bootstrap(&new);
    client.set_checkpoint(&ssz, root, after(&new)).unwrap();
    assert_eq!(client.latest(), Some(&new));
    assert_eq!(client.finalized(old.block_number), None);
}

#[test]
fn malformed_payloads_do_not_decode() {
    let checkpoint = checkpoint();
    let mut client = checkpointed(&checkpoint);
    let finality = finality_update(
        &block(CHECKPOINT_SLOT + 32, 1_032, [0; 32]),
        Attestation::after(&checkpoint),
    );
    let now = after(&checkpoint);
    assert_eq!(
        LightClient::new().set_checkpoint(&[1, 2, 3], [0; 32], now),
        Err(LightError::Decode(Payload::Bootstrap))
    );
    assert_eq!(
        client.submit(&[], &[1, 2, 3], now),
        Err(LightError::Decode(Payload::Finality))
    );
    assert_eq!(
        client.submit(&[vec![1, 2, 3]], &finality, now),
        Err(LightError::Decode(Payload::Update(0)))
    );
}

#[test]
fn submit_needs_a_checkpoint() {
    let checkpoint = checkpoint();
    let finality = finality_update(&checkpoint, Attestation::after(&checkpoint));
    assert_eq!(
        LightClient::new().submit(&[], &finality, after(&checkpoint)),
        Err(LightError::NoCheckpoint)
    );
}

#[test]
fn submit_must_be_inside_weak_subjectivity() {
    let checkpoint = checkpoint();
    let mut client = checkpointed(&checkpoint);
    let next = block(CHECKPOINT_SLOT + 32, 1_032, [0; 32]);
    let finality = finality_update(&next, Attestation::after(&next));
    let too_late = time_of((CHECKPOINT_SLOT / 32 + WS_PERIOD_EPOCHS + 1) * 32);
    assert_eq!(
        client.submit(&[], &finality, too_late),
        Err(LightError::OutsideWeakSubjectivity)
    );
}

#[test]
fn chain_advances_across_a_committee_rotation() {
    let state = state();
    let checkpoint = checkpoint();
    let mut client = checkpointed(&checkpoint);

    let first = block(CHECKPOINT_SLOT + 32, 1_032, [1; 32]);
    let second = block(CHECKPOINT_SLOT + 64, 1_064, state.root());
    let learn_next = update(&first, Attestation::after(&first));
    let finalize_second = finality_update(&second, Attestation::after(&second));
    assert_eq!(
        client.submit(
            std::slice::from_ref(&learn_next),
            &finalize_second,
            after(&second)
        ),
        Ok(second)
    );
    assert_eq!(client.latest(), Some(&second));
    assert_eq!(client.finalized(first.block_number), Some(&first));
    assert_eq!(client.finalized(checkpoint.block_number), Some(&checkpoint));
    assert_eq!(client.update_period(), Some(PERIOD + 1));

    assert_eq!(
        client.submit(
            std::slice::from_ref(&learn_next),
            &finalize_second,
            after(&second)
        ),
        Ok(second),
        "a repeated submission is accepted without effect"
    );

    let third = block(CHECKPOINT_SLOT + 96, 1_096, [3; 32]);
    let finalize_third = finality_update(&third, Attestation::after(&third));
    assert_eq!(
        client.submit(
            std::slice::from_ref(&learn_next),
            &finalize_third,
            after(&third)
        ),
        Err(LightError::Rejected(
            Payload::Update(0),
            Rejection::NotRelevant
        )),
        "an update attested before the finalized header is stale"
    );
    let no_news = update(&second, Attestation::after(&third));
    assert_eq!(
        client.submit(&[no_news], &finalize_third, after(&third)),
        Err(LightError::NotAdvancing(Payload::Update(0))),
        "a verified update that neither finalizes nor brings a committee is refused"
    );
    assert_eq!(client.latest(), Some(&second));

    let mut client = round_trip(&client);
    let rotated = block(FULU_START_SLOT + SLOTS_PER_PERIOD + 32, 9_000, [4; 32]);
    let rotate = update(
        &rotated,
        Attestation {
            participants: 342,
            ..Attestation::after(&rotated)
        },
    );
    let fourth = block(FULU_START_SLOT + SLOTS_PER_PERIOD + 64, 9_032, state.root());
    let finalize_fourth = finality_update(&fourth, Attestation::after(&fourth));
    assert_eq!(
        client.submit(&[rotate], &finalize_fourth, after(&fourth)),
        Ok(fourth)
    );
    assert_eq!(client.update_period(), Some(PERIOD + 2));

    for exec in [second, fourth] {
        let proofs = state.proofs(exec.block_number, &[GAS_WALLET], &[]);
        assert_eq!(
            prove(&client, &proofs).map(|proven| proven.accounts[&GAS_WALLET].map(|a| a.nonce)),
            Ok(Some(7))
        );
    }
}

#[test]
fn updates_alone_can_reach_the_target() {
    let checkpoint = checkpoint();
    let mut client = checkpointed(&checkpoint);
    let next = block(CHECKPOINT_SLOT + 32, 1_032, [1; 32]);
    let attestation = Attestation::after(&next);
    let finality = finality_update(&next, Attestation::after(&checkpoint));
    assert_eq!(
        client.submit(&[update(&next, attestation)], &finality, after(&next)),
        Ok(next),
        "a finality update for the last update's header is not verified"
    );
}

#[test]
fn under_two_thirds_participation_is_refused() {
    let checkpoint = checkpoint();
    let mut client = checkpointed(&checkpoint);
    let next = block(CHECKPOINT_SLOT + 32, 1_032, [1; 32]);
    let finality = finality_update(
        &next,
        Attestation {
            participants: 341,
            ..Attestation::after(&next)
        },
    );
    assert_eq!(
        client.submit(&[], &finality, after(&next)),
        Err(LightError::Quorum(Payload::Finality, 341))
    );
}

#[test]
fn forged_signature_is_refused_and_nothing_changes() {
    let checkpoint = checkpoint();
    let mut client = checkpointed(&checkpoint);
    let first = block(CHECKPOINT_SLOT + 32, 1_032, [1; 32]);
    let second = block(CHECKPOINT_SLOT + 64, 1_064, [2; 32]);
    let forged = finality_update(
        &second,
        Attestation {
            forged: true,
            ..Attestation::after(&second)
        },
    );
    assert_eq!(
        client.submit(
            &[update(&first, Attestation::after(&first))],
            &forged,
            after(&second)
        ),
        Err(LightError::Rejected(
            Payload::Finality,
            Rejection::Signature
        ))
    );
    assert_eq!(client.latest(), Some(&checkpoint));
    assert_eq!(client.finalized(first.block_number), None);
    assert_eq!(client.update_period(), Some(PERIOD));
}

#[test]
fn older_finalized_header_does_not_advance() {
    let checkpoint = checkpoint();
    let mut client = checkpointed(&checkpoint);
    let older = block(CHECKPOINT_SLOT - 32, 968, [1; 32]);
    let finality = finality_update(&older, Attestation::after(&checkpoint));
    assert_eq!(
        client.submit(&[], &finality, after(&checkpoint)),
        Err(LightError::NotAdvancing(Payload::Finality))
    );
}

#[test]
fn attestation_at_or_before_the_finalized_header_is_stale() {
    let checkpoint = checkpoint();
    let mut client = checkpointed(&checkpoint);
    let older = block(CHECKPOINT_SLOT - 32, 968, [1; 32]);
    let finality = finality_update(
        &older,
        Attestation {
            attested_slot: CHECKPOINT_SLOT,
            signature_slot: CHECKPOINT_SLOT + 1,
            ..Attestation::after(&older)
        },
    );
    assert_eq!(
        client.submit(&[], &finality, after(&checkpoint)),
        Err(LightError::Rejected(
            Payload::Finality,
            Rejection::NotRelevant
        ))
    );
}

#[test]
fn signature_from_the_future_is_refused() {
    let checkpoint = checkpoint();
    let mut client = checkpointed(&checkpoint);
    let next = block(CHECKPOINT_SLOT + 32, 1_032, [1; 32]);
    let finality = finality_update(&next, Attestation::after(&next));
    assert_eq!(
        client.submit(&[], &finality, after(&next) - 12),
        Err(LightError::Rejected(
            Payload::Finality,
            Rejection::Timestamp
        ))
    );
}

#[test]
fn signature_from_an_unknown_period_is_refused() {
    let checkpoint = checkpoint();
    let mut client = checkpointed(&checkpoint);
    let next_period = block(FULU_START_SLOT + SLOTS_PER_PERIOD + 32, 9_000, [1; 32]);
    let finality = finality_update(&next_period, Attestation::after(&next_period));
    assert_eq!(
        client.submit(&[], &finality, after(&next_period)),
        Err(LightError::Rejected(Payload::Finality, Rejection::Period))
    );
}

#[test]
fn state_round_trips_through_cbor() {
    let client = checkpointed(&checkpoint());
    let bytes = charms_data::util::write(&client).unwrap();
    let restored: LightClient = charms_data::util::read_exact(&bytes).unwrap();
    assert_eq!(restored.latest(), client.latest());
    assert_eq!(restored.update_period(), client.update_period());
    assert_eq!(charms_data::util::write(&restored).unwrap(), bytes);
}

#[test]
fn proves_accounts_and_storage_words() {
    let checkpoint = checkpoint();
    let client = checkpointed(&checkpoint);
    let proofs = state().proofs(
        checkpoint.block_number,
        &[GAS_WALLET, PROXY],
        &[(PROXY, IMPLEMENTATION_SLOT), (PROXY, HEAD_SLOT)],
    );
    let proven = prove(&client, &proofs).unwrap();
    assert_eq!(proven.block_number, checkpoint.block_number);
    let wallet = proven.accounts[&GAS_WALLET].unwrap();
    assert_eq!(wallet.nonce, 7);
    assert_eq!(wallet.balance, U256::from(1_000_000_000u64));
    assert_eq!(
        proven.accounts[&PROXY].unwrap().code_hash.0,
        PROXY_CODE_HASH
    );
    assert_eq!(proven.slots[&(PROXY, IMPLEMENTATION_SLOT)], IMPLEMENTATION);
    assert_eq!(proven.slots[&(PROXY, HEAD_SLOT)], HEAD);
}

#[test]
fn proves_absent_accounts_and_slots() {
    let checkpoint = checkpoint();
    let client = checkpointed(&checkpoint);
    let proofs = state().proofs(
        checkpoint.block_number,
        &[STRANGER, PROXY],
        &[(STRANGER, HEAD_SLOT), (PROXY, EMPTY_SLOT)],
    );
    let proven = prove(&client, &proofs).unwrap();
    assert_eq!(proven.accounts[&STRANGER], None);
    assert_eq!(proven.slots[&(STRANGER, HEAD_SLOT)], [0; 32]);
    assert_eq!(proven.slots[&(PROXY, EMPTY_SLOT)], [0; 32]);
}

#[test]
fn absence_needs_a_proof() {
    let checkpoint = checkpoint();
    let client = checkpointed(&checkpoint);
    let mut proofs = state().proofs(checkpoint.block_number, &[STRANGER], &[]);
    proofs.accounts[0].proof.clear();
    assert_eq!(
        prove(&client, &proofs),
        Err(LightError::AccountProof(STRANGER))
    );

    let mut proofs = state().proofs(checkpoint.block_number, &[PROXY], &[(PROXY, EMPTY_SLOT)]);
    proofs.storage[0].proof.clear();
    assert_eq!(
        prove(&client, &proofs),
        Err(LightError::StorageProof(PROXY, EMPTY_SLOT))
    );
}

#[test]
fn tampered_account_proof_is_refused() {
    let checkpoint = checkpoint();
    let client = checkpointed(&checkpoint);
    let mut proofs = state().proofs(checkpoint.block_number, &[GAS_WALLET], &[]);
    let leaf = proofs.accounts[0].proof.last_mut().unwrap();
    *leaf.last_mut().unwrap() ^= 1;
    assert_eq!(
        prove(&client, &proofs),
        Err(LightError::AccountProof(GAS_WALLET))
    );
}

#[test]
fn tampered_storage_proof_is_refused() {
    let checkpoint = checkpoint();
    let client = checkpointed(&checkpoint);
    let mut proofs = state().proofs(checkpoint.block_number, &[PROXY], &[(PROXY, HEAD_SLOT)]);
    let leaf = proofs.storage[0].proof.last_mut().unwrap();
    *leaf.last_mut().unwrap() ^= 1;
    assert_eq!(
        prove(&client, &proofs),
        Err(LightError::StorageProof(PROXY, HEAD_SLOT))
    );
}

#[test]
fn storage_needs_its_account_proof() {
    let checkpoint = checkpoint();
    let client = checkpointed(&checkpoint);
    let proofs = state().proofs(
        checkpoint.block_number,
        &[GAS_WALLET],
        &[(PROXY, HEAD_SLOT)],
    );
    assert_eq!(
        prove(&client, &proofs),
        Err(LightError::StorageWithoutAccount(PROXY))
    );
}

#[test]
fn storage_proof_is_bound_to_its_account() {
    let checkpoint = checkpoint();
    let client = checkpointed(&checkpoint);
    let mut proofs = state().proofs(
        checkpoint.block_number,
        &[GAS_WALLET, PROXY],
        &[(PROXY, HEAD_SLOT)],
    );
    proofs.storage[0].address = GAS_WALLET;
    assert_eq!(
        prove(&client, &proofs),
        Err(LightError::StorageProof(GAS_WALLET, HEAD_SLOT))
    );
}

/// Proves `STRANGER`'s `HEAD_SLOT` in a state whose only account and storage leaves hold the
/// given encodings.
fn prove_leaves(
    account_rlp: impl FnOnce(B256) -> Vec<u8>,
    word_rlp: Vec<u8>,
) -> Result<ProvenState, LightError> {
    let slot_path = keccak256(HEAD_SLOT);
    let (storage_root, mut storage_proofs) = trie(vec![(slot_path, word_rlp)], &[slot_path]);
    let account_path = keccak256(STRANGER);
    let (state_root, mut account_proofs) = trie(
        vec![(account_path, account_rlp(storage_root))],
        &[account_path],
    );
    let checkpoint = block(CHECKPOINT_SLOT, 1_000, state_root.0);
    let proofs = EthProofs {
        block_number: checkpoint.block_number,
        accounts: vec![AccountProof {
            address: STRANGER,
            proof: account_proofs.remove(0),
        }],
        storage: vec![StorageProof {
            address: STRANGER,
            slot: HEAD_SLOT,
            proof: storage_proofs.remove(0),
        }],
    };
    prove(&checkpointed(&checkpoint), &proofs)
}

#[test]
fn malformed_leaf_values_are_refused() {
    let account = |storage_root| {
        alloy_rlp::encode(TrieAccount {
            nonce: 1,
            balance: U256::ZERO,
            storage_root,
            code_hash: KECCAK_EMPTY,
        })
    };
    let word = alloy_rlp::encode(U256::from(5));
    assert_eq!(
        prove_leaves(account, word.clone()).map(|proven| proven.slots[&(STRANGER, HEAD_SLOT)]),
        Ok(U256::from(5).to_be_bytes())
    );

    let mut trailing = word.clone();
    trailing.push(0);
    assert_eq!(
        prove_leaves(account, trailing),
        Err(LightError::StorageProof(STRANGER, HEAD_SLOT))
    );
    let mut wide = vec![0xa1];
    wide.extend([1; 33]);
    assert_eq!(
        prove_leaves(account, wide),
        Err(LightError::StorageProof(STRANGER, HEAD_SLOT))
    );
    let account_with_trailing = |storage_root| {
        let mut rlp = account(storage_root);
        rlp.push(0);
        rlp
    };
    assert_eq!(
        prove_leaves(account_with_trailing, word),
        Err(LightError::AccountProof(STRANGER))
    );
}

#[test]
fn duplicate_proofs_are_refused() {
    let checkpoint = checkpoint();
    let client = checkpointed(&checkpoint);
    let state = state();
    let proofs = state.proofs(checkpoint.block_number, &[PROXY, PROXY], &[]);
    assert_eq!(
        prove(&client, &proofs),
        Err(LightError::DuplicateAccount(PROXY))
    );
    let proofs = state.proofs(
        checkpoint.block_number,
        &[PROXY],
        &[(PROXY, HEAD_SLOT), (PROXY, HEAD_SLOT)],
    );
    assert_eq!(
        prove(&client, &proofs),
        Err(LightError::DuplicateSlot(PROXY, HEAD_SLOT))
    );
}

#[test]
fn proofs_need_a_retained_block() {
    let checkpoint = checkpoint();
    let client = checkpointed(&checkpoint);
    let proofs = state().proofs(checkpoint.block_number + 1, &[GAS_WALLET], &[]);
    assert_eq!(
        prove(&client, &proofs),
        Err(LightError::UnknownBlock(checkpoint.block_number + 1))
    );
}
