use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness, absolute::LockTime,
    consensus::serialize, hashes::Hash, transaction::Version,
};
use candid::CandidType;
use harness::{CERTIFY_CYCLES, Env};
use serde::Deserialize;

const SIGNATURE_LEN: usize = 1_280;

#[derive(CandidType)]
struct FinalityProof {
    tx: Vec<u8>,
    tx_index: u32,
    block_hash: Vec<u8>,
    merkle_branch: Vec<Vec<u8>>,
}

#[derive(CandidType, Deserialize, Debug, PartialEq, Eq)]
struct FinalityCert {
    signature: Vec<u8>,
    block_height: u64,
}

#[derive(CandidType)]
struct CertifyProofs {
    updates: Vec<Vec<u8>>,
    finality: Vec<u8>,
    account_proof: Vec<Vec<u8>>,
    storage_proofs: Vec<StorageProofArg>,
}

#[derive(CandidType)]
struct StorageProofArg {
    key: Vec<u8>,
    proof: Vec<Vec<u8>>,
}

/// A segwit transaction, so its txid differs from its wtxid.
fn segwit_tx(lock_time: u32) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(lock_time),
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![1; 72], vec![2; 33]]),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::new(),
        }],
    }
}

fn certify_ltc(env: &Env, tx: &Transaction, cycles: u128) -> (Result<FinalityCert, String>, u128) {
    let proof = FinalityProof {
        tx: serialize(tx),
        tx_index: 0,
        block_hash: vec![0; 32],
        merkle_branch: Vec::new(),
    };
    env.update_with_cycles(env.finality_litecoin, "certify_final", (proof,), cycles)
        .expect("certify_final replies")
}

fn certify_eth(env: &Env, eth_tx_id: [u8; 32], cycles: u128) -> (Result<Vec<u8>, String>, u128) {
    let args = (eth_tx_id.to_vec(), None::<CertifyProofs>);
    env.update_with_cycles(env.scrolls_ethereum, "certify_final", args, cycles)
        .expect("certify_final replies")
}

fn padded(fact: &[&[u8]]) -> Vec<u8> {
    let mut signature = fact.concat();
    signature.resize(SIGNATURE_LEN, 0);
    signature
}

#[test]
fn finality_litecoin_certifies_only_marked_transactions() {
    let env = Env::start();
    let marked = segwit_tx(1);
    let unmarked = segwit_tx(2);
    env.mark_ltc_final(marked.compute_txid(), 120);

    let (cert, _) = certify_ltc(&env, &marked, CERTIFY_CYCLES);
    let txid = marked.compute_txid().to_byte_array();
    assert_eq!(
        cert,
        Ok(FinalityCert {
            signature: padded(&[&txid, &120u64.to_be_bytes()]),
            block_height: 120,
        })
    );
    let (cert, _) = certify_ltc(&env, &unmarked, CERTIFY_CYCLES);
    assert!(cert.is_err(), "{cert:?}");
}

#[test]
fn finality_litecoin_charges_the_certify_cycles() {
    let env = Env::start();
    let tx = segwit_tx(1);
    env.mark_ltc_final(tx.compute_txid(), 120);

    let (cert, refund) = certify_ltc(&env, &tx, CERTIFY_CYCLES - 1);
    assert!(cert.is_err(), "{cert:?}");
    assert_eq!(refund, CERTIFY_CYCLES - 1);

    let (cert, refund) = certify_ltc(&env, &tx, CERTIFY_CYCLES + 1_000);
    assert!(cert.is_ok(), "{cert:?}");
    assert_eq!(refund, 1_000);
}

#[test]
fn scrolls_ethereum_certifies_only_marked_beam_outs() {
    let env = Env::start();
    env.mark_eth_final([1; 32]);

    let (cert, _) = certify_eth(&env, [1; 32], CERTIFY_CYCLES);
    assert_eq!(cert, Ok(padded(&[&[1; 32]])));
    let (cert, _) = certify_eth(&env, [2; 32], CERTIFY_CYCLES);
    assert!(cert.is_err(), "{cert:?}");
}

#[test]
fn scrolls_ethereum_charges_the_sign_cycles() {
    let env = Env::start();
    env.mark_eth_final([1; 32]);

    let (cert, refund) = certify_eth(&env, [1; 32], CERTIFY_CYCLES - 1);
    assert!(cert.is_err(), "{cert:?}");
    assert_eq!(refund, CERTIFY_CYCLES - 1);

    let (cert, refund) = certify_eth(&env, [1; 32], CERTIFY_CYCLES + 1_000);
    assert!(cert.is_ok(), "{cert:?}");
    assert_eq!(refund, 1_000);
}
