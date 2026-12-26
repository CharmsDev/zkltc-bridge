//! Deterministic keys and transactions for tests, and an independent checker for the signatures
//! the canister returns.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    absolute::LockTime,
    consensus::serialize,
    hashes::{Hash, hash160, sha256d},
    secp256k1::{Message, PublicKey, Secp256k1, SecretKey, ecdsa::Signature},
    transaction::Version,
};
use charms_client::{
    CURRENT_VERSION, NormalizedCharms, NormalizedSpell, NormalizedTransaction,
    attestation::test_support::{keygen_falcon_1024, sign_falcon_1024},
    scrolls::scrolls_p2tr_script_pubkey,
    tx::{Chain, to_serialized_pv},
    utxo_id_hash,
    utxo_tx::{spell_commitment_op_return, spell_ins_for_spell},
};
use charms_data::{Data, NativeOutput, TxId, UtxoId, util};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

use super::{
    LockRules, SpellPins, ZkltcApps,
    check::{SCROLL_INDEX, TOKEN_INDEX},
    p2wpkh_script,
};

/// The secret key behind every deposit address in these fixtures.
pub const DEPOSIT_KEY: [u8; 32] = [0x11; 32];
/// The secret key behind the treasury in these fixtures.
pub const TREASURY_KEY: [u8; 32] = [0x22; 32];

pub const SPELL_VK: [u8; 32] = [0x16; 32];
pub const ZKLTC_IDENTITY: [u8; 32] = [0x2a; 32];
pub const ZKLTC_VK: [u8; 32] = [0x3b; 32];

/// The Falcon-1024 `(secret, public)` key pair standing in for the Charms prover.
pub fn falcon_keypair() -> &'static (Vec<u8>, Vec<u8>) {
    static KEY: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    KEY.get_or_init(|| keygen_falcon_1024(&mut ChaCha20Rng::seed_from_u64(16)))
}

pub fn pins() -> SpellPins {
    SpellPins {
        spell_vk: SPELL_VK,
        falcon_pubkey: falcon_keypair().1.clone(),
    }
}

pub fn apps() -> ZkltcApps {
    ZkltcApps::new(ZKLTC_IDENTITY, ZKLTC_VK)
}

/// An unsigned version 2 transaction spending output 0 of a made-up transaction `[seed; 32]`.
pub fn payment(seed: u8, output: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![unsigned_input(OutPoint::new(
            Txid::from_byte_array([seed; 32]),
            0,
        ))],
        output,
    }
}

pub fn unsigned_input(previous_output: OutPoint) -> TxIn {
    TxIn {
        previous_output,
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
        ..TxIn::default()
    }
}

/// Proves `carried` for `tx` with the fixture Falcon key, replaces the last output of `tx` with
/// the spell's commitment, and returns the spell bytes. The proof covers the inputs and the
/// outputs `carried.tx.outs` reaches, so it stays valid when other fields of `tx` change.
pub fn seal(tx: &mut Transaction, carried: &NormalizedSpell) -> Vec<u8> {
    let outs = carried.tx.outs.len();
    assert!(
        outs < tx.output.len(),
        "the commitment output must lie beyond the spell's outputs"
    );
    let mut committed = carried.clone();
    committed.tx.ins =
        Some(spell_ins_for_spell(tx).expect("fixture transactions are not coinbases"));
    committed.tx.coins = Some(
        tx.output[..outs]
            .iter()
            .map(|out| NativeOutput {
                amount: out.value.to_sat(),
                dest: out.script_pubkey.to_bytes(),
                content: None,
            })
            .collect(),
    );
    let public_values = to_serialized_pv(CURRENT_VERSION, &SPELL_VK, Chain::Litecoin, &committed);
    let proof = sign_falcon_1024(
        &falcon_keypair().0,
        &public_values,
        &mut ChaCha20Rng::seed_from_u64(1),
    )
    .expect("the fixture Falcon key decodes");
    let spell = util::write(&(carried, proof)).expect("spells serialize to CBOR");
    let last = tx.output.len() - 1;
    tx.output[last] = TxOut {
        value: Amount::ZERO,
        script_pubkey: spell_commitment_op_return(&spell),
    };
    spell
}

/// The P2TR script of a scroll keyed by the x-only public key of secret `[seed; 32]`.
pub fn scroll_script(seed: u8) -> ScriptBuf {
    let secp = Secp256k1::signing_only();
    let (key, _) = PublicKey::from_secret_key(&secp, &secret_key(&[seed; 32])).x_only_public_key();
    scrolls_p2tr_script_pubkey(&key)
}

fn pay(value: u64, script: &ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(value),
        script_pubkey: script.clone(),
    }
}

fn commitment_slot() -> TxOut {
    pay(0, &ScriptBuf::new())
}

/// A v16 spell over zkLTC and its scrolls, with no public inputs.
fn zkltc_spell(apps: &ZkltcApps, tx: NormalizedTransaction) -> NormalizedSpell {
    NormalizedSpell {
        tx,
        app_public_inputs: BTreeMap::from([
            (apps.scroll().clone(), Data::empty()),
            (apps.token().clone(), Data::empty()),
        ]),
        ..NormalizedSpell::default()
    }
}

/// `spells/lock.yaml` for `rules`: `net` zkLTC on output 0, beamed to the placeholder, and the
/// scroll holding the LTC on output 1.
pub fn lock_spell(rules: &LockRules) -> NormalizedSpell {
    zkltc_spell(
        &rules.apps,
        NormalizedTransaction {
            outs: vec![
                NormalizedCharms::from([(TOKEN_INDEX, Data::from(&rules.net))]),
                NormalizedCharms::from([(SCROLL_INDEX, Data::empty())]),
            ],
            beamed_outs: Some(BTreeMap::from([(0, utxo_id_hash(&rules.placeholder))])),
            scrolls: Some(BTreeSet::from([1])),
            ..NormalizedTransaction::default()
        },
    )
}

/// A lock of `rules` that pays `miner_fee` to miners, with its sealed spell.
pub fn lock_tx(rules: &LockRules, miner_fee: u64) -> (Transaction, Vec<u8>) {
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: rules
            .deposits
            .iter()
            .map(|(outpoint, _, _)| unsigned_input(*outpoint))
            .collect(),
        output: vec![
            pay(rules.dust, &rules.treasury),
            pay(rules.net, &scroll_script(0x5c)),
            pay(rules.fee - rules.dust - miner_fee, &rules.treasury),
            commitment_slot(),
        ],
    };
    let spell = seal(&mut tx, &lock_spell(rules));
    (tx, spell)
}

pub struct LockFixture {
    pub rules: LockRules,
    pub tx: Transaction,
    pub spell: Vec<u8>,
}

/// The miner fee of [`lock`], exactly the cap its fee rate allows for two deposits.
pub const LOCK_MINER_FEE: u64 = 3_000;

/// Deposits of 0.6 and 0.45 LTC locked for a 0.5% fee at 10,000 litoshis per kvB.
pub fn lock() -> LockFixture {
    let deposit = p2wpkh_script(&public_key(&DEPOSIT_KEY));
    let rules = LockRules {
        deposits: vec![
            (
                OutPoint::new(Txid::from_byte_array([0xd1; 32]), 0),
                60_000_000,
                deposit.clone(),
            ),
            (
                OutPoint::new(Txid::from_byte_array([0xd2; 32]), 3),
                45_000_000,
                deposit,
            ),
        ],
        treasury: p2wpkh_script(&public_key(&TREASURY_KEY)),
        net: 104_475_000,
        fee: 525_000,
        dust: 2_940,
        fee_remaining: 400_000,
        feerate_kvb: 10_000,
        placeholder: UtxoId(TxId([0x77; 32]), 0),
        apps: apps(),
    };
    let (tx, spell) = lock_tx(&rules, LOCK_MINER_FEE);
    LockFixture { rules, tx, spell }
}

fn secret_key(secret: &[u8; 32]) -> SecretKey {
    SecretKey::from_slice(secret).expect("fixture keys are valid scalars")
}

/// The compressed public key of `secret`.
pub fn public_key(secret: &[u8; 32]) -> [u8; 33] {
    PublicKey::from_secret_key(&Secp256k1::signing_only(), &secret_key(secret)).serialize()
}

/// A compact RFC 6979 signature of `digest`, as threshold ECDSA would return it.
pub fn sign(secret: &[u8; 32], digest: &[u8; 32]) -> [u8; 64] {
    Secp256k1::signing_only()
        .sign_ecdsa(&Message::from_digest(*digest), &secret_key(secret))
        .serialize_compact()
}

/// The BIP-143 `SIGHASH_ALL` digest of input `index` spending the P2WPKH output `prevout`, built
/// from the preimage layout in the BIP rather than through `SighashCache`.
pub fn bip143_sighash(tx: &Transaction, index: usize, prevout: &TxOut) -> [u8; 32] {
    let digest = |data: &[u8]| sha256d::Hash::hash(data).to_byte_array();
    let prevouts: Vec<u8> = tx
        .input
        .iter()
        .flat_map(|input| serialize(&input.previous_output))
        .collect();
    let sequences: Vec<u8> = tx
        .input
        .iter()
        .flat_map(|input| input.sequence.0.to_le_bytes())
        .collect();
    let outputs: Vec<u8> = tx.output.iter().flat_map(serialize).collect();
    let input = &tx.input[index];
    let key_hash = &prevout.script_pubkey.as_bytes()[2..];

    let mut preimage = Vec::new();
    preimage.extend(tx.version.0.to_le_bytes());
    preimage.extend(digest(&prevouts));
    preimage.extend(digest(&sequences));
    preimage.extend(serialize(&input.previous_output));
    preimage.extend([0x19, 0x76, 0xa9, 0x14]);
    preimage.extend(key_hash);
    preimage.extend([0x88, 0xac]);
    preimage.extend(prevout.value.to_sat().to_le_bytes());
    preimage.extend(input.sequence.0.to_le_bytes());
    preimage.extend(digest(&outputs));
    preimage.extend(tx.lock_time.to_consensus_u32().to_le_bytes());
    preimage.extend(1u32.to_le_bytes());
    digest(&preimage)
}

/// Checks that input `index` of `tx` spends the P2WPKH output `prevout` the way Litecoin Core's
/// standardness rules require: a `[signature, key]` witness, the key hashing to the program, a
/// strict low-S DER signature with `SIGHASH_ALL`, valid over the BIP-143 digest.
pub fn verify_p2wpkh_input(tx: &Transaction, index: usize, prevout: &TxOut) -> Result<(), String> {
    let script = prevout.script_pubkey.as_bytes();
    if !prevout.script_pubkey.is_p2wpkh() {
        return Err(format!(
            "prevout script {} is not P2WPKH",
            hex::encode(script)
        ));
    }
    let input = tx.input.get(index).ok_or("no such input")?;
    if !input.script_sig.is_empty() {
        return Err("P2WPKH spends carry an empty scriptSig".into());
    }
    let items: Vec<&[u8]> = input.witness.iter().collect();
    let [sig, key] = items[..] else {
        return Err(format!("witness has {} items, want 2", items.len()));
    };
    if hash160::Hash::hash(key).as_byte_array()[..] != script[2..] {
        return Err("witness key does not hash to the program".into());
    }
    let key = PublicKey::from_slice(key).map_err(|err| err.to_string())?;
    let Some((&0x01, der)) = sig.split_last() else {
        return Err("signature does not end in SIGHASH_ALL".into());
    };
    let signature = Signature::from_der(der).map_err(|err| err.to_string())?;
    if signature.serialize_der()[..] != *der {
        return Err("signature is not canonical DER".into());
    }
    let mut low = signature;
    low.normalize_s();
    if low != signature {
        return Err("signature has a high S".into());
    }
    let digest = Message::from_digest(bip143_sighash(tx, index, prevout));
    Secp256k1::verification_only()
        .verify_ecdsa(&digest, &signature, &key)
        .map_err(|err| err.to_string())
}
