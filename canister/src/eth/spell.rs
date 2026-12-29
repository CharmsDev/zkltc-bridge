//! The spells the canister builds, as `ICharms.Spell`, with the CBOR `SpellCodec` commits.

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::{SolCall, sol};
use candid::{CandidType, Deserialize};
use charms_client::{
    ethereum_tx::{ETH_V16_PROOF_LEN, eth_verifier_digest},
    verify_spell_proof,
};
use charms_data::{TxId, UtxoId};
use k256::{
    Scalar,
    elliptic_curve::PrimeField,
    schnorr::{Signature, VerifyingKey},
};

use super::{EthAddress, EthError, ZkltcToken, storage::TAG_T, utxo_key};

/// `CharmsApply.SPELL_VERSION` of the pinned implementation.
pub const SPELL_VERSION: u32 = 16;
const CBOR_NULL: u8 = 0xf6;

sol! {
    #[sol(all_derives)]
    interface ICharms {
        struct App { uint32 tag; bytes32 identity; bytes32 vk; }
        struct Pin { bytes32 vk; uint32 version; bytes32 wasmHash; }
        struct Charm { uint32 app; uint64 amount; bytes data; }
        struct UtxoRef { bytes32 txId; uint32 index; }
        struct Input { UtxoRef utxo; Charm[] charms; Pin[] pins; }
        struct Output { address owner; Charm[] charms; }
        struct BeamedOut { uint32 index; bytes32 destHash; }
        struct Spell {
            uint32 version;
            App[] apps;
            bytes[] publicInputs;
            Pin[] versionedApps;
            Input[] ins;
            UtxoRef[] refs;
            Output[] outs;
            BeamedOut[] beamedOuts;
            uint32[] scrolls;
        }
        function transact(Spell spell, bytes32 salt, bytes proof, bytes[] signatures)
            external returns (bytes32 txId);
    }
}

use ICharms::{App, BeamedOut, Charm, Input, Output, Spell, UtxoRef};

/// `ICharms.UtxoRef`: `tx_id` is the `ethTxId` in keccak byte order.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EthUtxoRef {
    pub tx_id: [u8; 32],
    pub index: u32,
}

impl EthUtxoRef {
    /// The id other chains use for this output, such as a Litecoin spell's `beamed_outs`. Its
    /// `TxId` is the `ethTxId` reversed.
    pub fn utxo_id(&self) -> UtxoId {
        let mut tx_id = self.tx_id;
        tx_id.reverse();
        UtxoId(TxId(tx_id), self.index)
    }

    fn abi(&self) -> UtxoRef {
        UtxoRef {
            txId: self.tx_id.into(),
            index: self.index,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EthSpell(Spell);

/// One empty output owned by the gas wallet, so `transact` takes it as a placeholder.
pub fn placeholder_spell(gas_wallet: EthAddress) -> EthSpell {
    EthSpell(Spell {
        version: SPELL_VERSION,
        outs: vec![Output {
            owner: gas_wallet.alloy(),
            charms: vec![],
        }],
        ..Default::default()
    })
}

/// Spends the placeholder, whose Empty head opens with no charms, and mints `net` zkLTC to `dest`.
/// The gas wallet owns the placeholder and sends the transaction, so it needs no signature.
pub fn claim_spell(
    token: &ZkltcToken,
    placeholder: EthUtxoRef,
    dest: EthAddress,
    net: u64,
) -> EthSpell {
    EthSpell(Spell {
        version: SPELL_VERSION,
        apps: vec![token_app(token)],
        publicInputs: vec![Bytes::from_static(&[CBOR_NULL])],
        ins: vec![Input {
            utxo: placeholder.abi(),
            charms: vec![],
            pins: vec![],
        }],
        outs: vec![Output {
            owner: dest.alloy(),
            charms: vec![token_charm(net)],
        }],
        ..Default::default()
    })
}

/// Spends Plain zkLTC `inputs` and beams their sum out of output 0 to `dest_hash`. The inputs
/// are sorted by `utxo_key`, so one set of deposits always gives one spell and one `ethTxId`.
pub fn beam_out_spell(
    token: &ZkltcToken,
    inputs: &[(EthUtxoRef, u64)],
    dest_hash: [u8; 32],
) -> Result<EthSpell, EthError> {
    let mut inputs = inputs.to_vec();
    inputs.sort_by_key(|(utxo, _)| utxo_key(&utxo.tx_id, utxo.index));
    let gross = inputs
        .iter()
        .try_fold(0u64, |sum, (_, amount)| sum.checked_add(*amount))
        .ok_or(EthError::AmountOverflow)?;
    Ok(EthSpell(Spell {
        version: SPELL_VERSION,
        apps: vec![token_app(token)],
        publicInputs: vec![Bytes::from_static(&[CBOR_NULL])],
        ins: inputs
            .iter()
            .map(|(utxo, amount)| Input {
                utxo: utxo.abi(),
                charms: vec![token_charm(*amount)],
                pins: vec![],
            })
            .collect(),
        outs: vec![Output {
            owner: Address::ZERO,
            charms: vec![token_charm(gross)],
        }],
        beamedOuts: vec![BeamedOut {
            index: 0,
            destHash: dest_hash.into(),
        }],
        ..Default::default()
    }))
}

fn token_app(token: &ZkltcToken) -> App {
    App {
        tag: TAG_T,
        identity: token.identity.into(),
        vk: token.vk.into(),
    }
}

fn token_charm(amount: u64) -> Charm {
    Charm {
        app: 0,
        amount,
        data: Bytes::new(),
    }
}

impl EthSpell {
    /// `SpellCodec.encode`: `charms_data::util::write` of the `NormalizedSpell` with `tx.ins` from
    /// `ins` and one zero-amount coin per output. The spell must already be canonical, as
    /// `CharmsApply._checkShape` requires.
    pub fn cbor(&self) -> Vec<u8> {
        let s = &self.0;
        let mut out = Vec::new();
        let pinned = !s.versionedApps.is_empty();
        head(&mut out, MAP, if pinned { 4 } else { 3 });
        text(&mut out, "version");
        head(&mut out, UINT, s.version.into());
        text(&mut out, "tx");
        encode_tx(&mut out, s);
        text(&mut out, "app_public_inputs");
        head(&mut out, MAP, s.apps.len() as u64);
        for (app, input) in s.apps.iter().zip(&s.publicInputs) {
            head(&mut out, ARRAY, 3);
            tag(&mut out, app.tag);
            b32(&mut out, &app.identity);
            b32(&mut out, &app.vk);
            out.extend_from_slice(input);
        }
        if pinned {
            text(&mut out, "versioned_apps");
            head(&mut out, MAP, s.versionedApps.len() as u64);
            for pin in &s.versionedApps {
                b32(&mut out, &pin.vk);
                head(&mut out, MAP, 2);
                text(&mut out, "version");
                head(&mut out, UINT, pin.version.into());
                text(&mut out, "wasm_hash");
                b32(&mut out, &pin.wasmHash);
            }
        }
        out
    }

    /// `CharmsIds.ethTxId`. `anchor` is the placeholder anchor, and `None` for a spell with
    /// inputs, which `transact` gives a zero anchor.
    pub fn tx_id(&self, chain_id: u64, proxy: EthAddress, anchor: Option<[u8; 32]>) -> [u8; 32] {
        keccak256(
            [
                b"charms/ethereum/tx/v1".as_slice(),
                &U256::from(chain_id).to_be_bytes::<32>(),
                &proxy.bytes(),
                &anchor.unwrap_or_default(),
                &self.cbor(),
            ]
            .concat(),
        )
        .0
    }
}

/// `keccak256(abi.encode(msg.sender, salt))`, the anchor `transact` gives a spell without inputs.
pub fn placeholder_anchor(gas_wallet: EthAddress, salt: &[u8; 32]) -> [u8; 32] {
    keccak256([[0; 12].as_slice(), &gas_wallet.bytes(), salt].concat()).0
}

/// The spell inside `transact` calldata, if `call` decodes.
pub fn call_spell(call: &[u8]) -> Option<EthSpell> {
    ICharms::transactCall::abi_decode(call)
        .ok()
        .map(|decoded| EthSpell(decoded.spell))
}

/// `transact(spell, salt, proof, signatures)` calldata. Each signature is `r ‖ s ‖ v`.
pub fn transact_calldata(
    spell: &EthSpell,
    salt: [u8; 32],
    proof: &[u8],
    signatures: &[[u8; 65]],
) -> Vec<u8> {
    ICharms::transactCall {
        spell: spell.0.clone(),
        salt: B256::from(salt),
        proof: Bytes::copy_from_slice(proof),
        signatures: signatures
            .iter()
            .map(|sig| Bytes::copy_from_slice(sig))
            .collect(),
    }
    .abi_encode()
}

/// `transact`'s proof for a v16 proved spell: the spell vk, the BIP-340 signature by the
/// implementation's `ETH_VERIFIER_PUBKEY`, and the Falcon-1024 proof.
pub const CLAIM_PROOF_LEN: usize = 32 + ETH_V16_PROOF_LEN;
pub(super) const FALCON_OFFSET: usize = 96;

/// A BIP-340 x-only public key that `Bip340.isValidPubkey` accepts: the x coordinate of a curve
/// point, below the group order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifierKey([u8; 32]);

impl VerifierKey {
    pub fn parse(bytes: &[u8]) -> Result<Self, EthError> {
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| EthError::VerifierKey)?;
        let below_order = bool::from(Scalar::from_repr(bytes.into()).is_some());
        if !below_order || VerifyingKey::from_bytes(&bytes).is_err() {
            return Err(EthError::VerifierKey);
        }
        Ok(Self(bytes))
    }

    pub fn bytes(&self) -> [u8; 32] {
        self.0
    }

    fn verify(&self, digest: &[u8; 32], signature: &[u8]) -> Result<(), EthError> {
        let key = VerifyingKey::from_bytes(&self.0).map_err(|_| EthError::VerifierKey)?;
        let signature = Signature::try_from(signature).map_err(|_| EthError::ProofSignature)?;
        key.verify_raw(digest, &signature)
            .map_err(|_| EthError::ProofSignature)
    }
}

/// Checks a claim proof as the pinned implementation will, before the canister signs the claim:
/// the pinned spell vk, the BIP-340 signature by `verifier` (see [`check_claim_signature`]), and a
/// Falcon proof over the claim's public values for host chain Ethereum.
pub fn check_claim_proof(
    proof: &[u8],
    spell: &EthSpell,
    spell_vk: &[u8; 32],
    falcon_pubkey: &[u8],
    verifier: &VerifierKey,
    chain_id: u64,
    proxy: EthAddress,
) -> Result<(), EthError> {
    if proof.len() != CLAIM_PROOF_LEN {
        return Err(EthError::ProofLength(proof.len()));
    }
    if proof[..32] != spell_vk[..] {
        return Err(EthError::ProofVk);
    }
    check_claim_signature(proof, spell, verifier, chain_id, proxy)?;
    verify_spell_proof(
        &proof[FALCON_OFFSET..],
        &public_values(spell_vk, &spell.cbor()),
        spell_vk,
        SPELL_VERSION,
        Some(falcon_pubkey),
    )
    .map_err(|_| EthError::ProofInvalid)
}

/// `CharmsApply._verifyProof`: the proof's `r || s` is a BIP-340 signature by `verifier`, the
/// implementation's `ETH_VERIFIER_PUBKEY`, over the digest of the chain, the proxy, the claim's
/// public values under the proof's spell vk, and the proof's Falcon part.
pub fn check_claim_signature(
    proof: &[u8],
    spell: &EthSpell,
    verifier: &VerifierKey,
    chain_id: u64,
    proxy: EthAddress,
) -> Result<(), EthError> {
    if proof.len() != CLAIM_PROOF_LEN {
        return Err(EthError::ProofLength(proof.len()));
    }
    let spell_vk: [u8; 32] = proof[..32].try_into().expect("the proof holds 32 bytes");
    let digest = eth_verifier_digest(
        chain_id,
        &proxy.bytes(),
        &public_values(&spell_vk, &spell.cbor()),
        &proof[FALCON_OFFSET..],
    );
    verifier.verify(&digest, &proof[32..FALCON_OFFSET])
}

/// `SpellCodec.publicValues`: CBOR of `(spell_vk, Chain::Ethereum, spell)` with the spell CBOR
/// spliced in. A v16 Falcon proof of an Ethereum spell signs these bytes.
pub(super) fn public_values(spell_vk: &[u8; 32], spell_cbor: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    head(&mut out, ARRAY, 3);
    b32(&mut out, spell_vk);
    text(&mut out, "ethereum");
    out.extend_from_slice(spell_cbor);
    out
}

const UINT: u8 = 0;
const BYTES: u8 = 2;
const TEXT: u8 = 3;
const ARRAY: u8 = 4;
const MAP: u8 = 5;

fn encode_tx(out: &mut Vec<u8>, s: &Spell) {
    let optional = [
        !s.refs.is_empty(),
        !s.beamedOuts.is_empty(),
        !s.scrolls.is_empty(),
    ];
    head(
        out,
        MAP,
        3 + optional.iter().filter(|set| **set).count() as u64,
    );
    text(out, "ins");
    head(out, ARRAY, s.ins.len() as u64);
    for input in &s.ins {
        utxo_id(out, &input.utxo);
    }
    if !s.refs.is_empty() {
        text(out, "refs");
        head(out, ARRAY, s.refs.len() as u64);
        for utxo in &s.refs {
            utxo_id(out, utxo);
        }
    }
    text(out, "outs");
    head(out, ARRAY, s.outs.len() as u64);
    for output in &s.outs {
        head(out, MAP, output.charms.len() as u64);
        for charm in &output.charms {
            head(out, UINT, charm.app.into());
            match s.apps.get(charm.app as usize) {
                Some(app) if app.tag == TAG_T => head(out, UINT, charm.amount),
                _ => out.extend_from_slice(&charm.data),
            }
        }
    }
    if !s.beamedOuts.is_empty() {
        text(out, "beamed_outs");
        head(out, MAP, s.beamedOuts.len() as u64);
        for beamed in &s.beamedOuts {
            head(out, UINT, beamed.index.into());
            b32(out, &beamed.destHash);
        }
    }
    text(out, "coins");
    head(out, ARRAY, s.outs.len() as u64);
    for output in &s.outs {
        head(out, MAP, 2);
        text(out, "amount");
        head(out, UINT, 0);
        text(out, "dest");
        byte_array(out, output.owner.as_slice());
    }
    if !s.scrolls.is_empty() {
        text(out, "scrolls");
        head(out, ARRAY, s.scrolls.len() as u64);
        for index in &s.scrolls {
            head(out, UINT, (*index).into());
        }
    }
}

/// Shortest-form head, as ciborium writes it.
fn head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    match value {
        0..24 => out.push(major | value as u8),
        24..0x100 => out.extend([major | 24, value as u8]),
        0x100..0x1_0000 => {
            out.push(major | 25);
            out.extend((value as u16).to_be_bytes());
        }
        0x1_0000..0x1_0000_0000 => {
            out.push(major | 26);
            out.extend((value as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend(value.to_be_bytes());
        }
    }
}

fn text(out: &mut Vec<u8>, value: &str) {
    head(out, TEXT, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

/// A `char` tag as a text string of its UTF-8 bytes. `_checkShape` rejects tags that are not
/// Unicode scalar values, so this mirrors `SpellCodec._tag` instead of going through `char`.
fn tag(out: &mut Vec<u8>, c: u32) {
    let bytes: &[u8] = match c {
        0..0x80 => &[c as u8],
        0x80..0x800 => &[0xc0 | (c >> 6) as u8, 0x80 | (c & 0x3f) as u8],
        0x800..0x1_0000 => &[
            0xe0 | (c >> 12) as u8,
            0x80 | ((c >> 6) & 0x3f) as u8,
            0x80 | (c & 0x3f) as u8,
        ],
        _ => &[
            0xf0 | (c >> 18) as u8,
            0x80 | ((c >> 12) & 0x3f) as u8,
            0x80 | ((c >> 6) & 0x3f) as u8,
            0x80 | (c & 0x3f) as u8,
        ],
    };
    head(out, TEXT, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// `[u8; 32]` and `B32` serialize as an array of 32 uints, not a byte string.
fn b32(out: &mut Vec<u8>, bytes: &[u8; 32]) {
    byte_array(out, bytes);
}

fn byte_array(out: &mut Vec<u8>, bytes: &[u8]) {
    head(out, ARRAY, bytes.len() as u64);
    for byte in bytes {
        head(out, UINT, (*byte).into());
    }
}

/// `UtxoId` is a 36-byte string: the reversed `txId`, then the index little-endian.
fn utxo_id(out: &mut Vec<u8>, utxo: &UtxoRef) {
    let id = EthUtxoRef {
        tx_id: utxo.txId.0,
        index: utxo.index,
    }
    .utxo_id();
    head(out, BYTES, 36);
    out.extend_from_slice(&id.to_bytes());
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use alloy_primitives::hex;
    use charms_client::{
        CURRENT_VERSION, NormalizedSpell,
        attestation::test_support::{keygen_falcon_1024, sign_falcon_1024},
        ethereum_tx::{self, PlaceholderRequest},
        tx::{Chain, to_serialized_pv},
        utxo_id_hash_with_nonce,
    };
    use charms_data::{App as DataApp, B32, util};
    use k256::schnorr::SigningKey;
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

    use super::*;
    use crate::eth::{
        fixtures::{VERIFIER_SECRET, claim_proof, sign_claim_proof, verifier_pubkey},
        vectors::{
            self, Json, PROVED_CLAIM_CALL, PROVED_CLAIM_CBOR, SPELLS_JSON, V16_CLAIM_CBOR, hex_file,
        },
    };

    const CHAIN_ID: u64 = 1;
    const TOKEN: ZkltcToken = ZkltcToken {
        identity: [0x1d; 32],
        vk: hex!("1cc52ae3ced5413dc0aed252a68f0b7f707cfbd8ab739b0bfba4f883013927c3"),
    };

    fn address(byte: u8) -> EthAddress {
        EthAddress::new([byte; 20]).unwrap()
    }

    fn proxy() -> EthAddress {
        EthAddress::new(hex!("7f7ab9224782de7a20e89e6fc0de52ff6b48d8f0")).unwrap()
    }

    fn decode(spell: &EthSpell) -> NormalizedSpell {
        let cbor = spell.cbor();
        let decoded: NormalizedSpell = util::read(cbor.as_slice()).unwrap();
        assert_eq!(util::write(&decoded).unwrap(), cbor, "CBOR is canonical");
        decoded
    }

    fn token_app_data() -> DataApp {
        DataApp {
            tag: 't',
            identity: B32(TOKEN.identity),
            vk: B32(TOKEN.vk),
        }
    }

    fn utxo(byte: u8, index: u32) -> EthUtxoRef {
        EthUtxoRef {
            tx_id: [byte; 32],
            index,
        }
    }

    #[test]
    fn spell_version_is_the_charms_client_version() {
        assert_eq!(SPELL_VERSION, CURRENT_VERSION);
    }

    #[test]
    fn transact_signature_is_the_charms_client_signature() {
        assert_eq!(
            ICharms::transactCall::SIGNATURE,
            ethereum_tx::TRANSACT_SIGNATURE
        );
    }

    #[test]
    fn golden_spells_reproduce_cbor_public_values_and_tx_id() {
        let json = Json::parse(SPELLS_JSON);
        let vectors = json.get("spells").items();
        assert_eq!(vectors.len(), 46);
        let mut v16 = 0;
        for vector in vectors {
            let name = vector.get("name").str();
            let spell = EthSpell(vectors::spell(vector.get("spell")));
            let cbor = spell.cbor();
            assert_eq!(cbor, vector.get("spellCbor").bytes(), "{name}");
            if spell.0.version == SPELL_VERSION {
                v16 += 1;
                let pv = public_values(&vector.get("programVKey").array(), &cbor);
                assert_eq!(pv, vector.get("publicValues").bytes(), "{name}");
            }
            let proxy = EthAddress::new(vector.get("charms").array()).unwrap();
            let tx_id = spell.tx_id(
                vector.get("chainId").num(),
                proxy,
                Some(vector.get("anchor").array()),
            );
            assert_eq!(tx_id, vector.get("ethTxId").array::<32>(), "{name}");
        }
        assert!(v16 > 0);
    }

    #[test]
    fn proved_claim_call_reproduces_calldata_and_cbor() {
        let data = hex_file(PROVED_CLAIM_CALL);
        let spell = EthSpell(ICharms::transactCall::abi_decode(&data).unwrap().spell);
        assert_eq!(spell.cbor(), hex_file(PROVED_CLAIM_CBOR));
        assert_eq!(transact_calldata(&spell, [0; 32], &hex!("abcd"), &[]), data);
    }

    // `Deploy.t.sol`: a two-output placeholder at the CREATE2 proxy on chain 31337, salt 1, then a
    // claim that spends output 0 and references output 1.
    #[test]
    fn deploy_claim_reproduces_the_placeholder_id_and_claim_cbor() {
        let proxy = EthAddress::new(hex!("2d4ecAdc8eeD495c0aD037bcd876Ec180A011EeE")).unwrap();
        let caller = address(0x11);
        let salt = U256::from(1).to_be_bytes();
        let empty = |owner: EthAddress| Output {
            owner: owner.alloy(),
            charms: vec![],
        };
        let placeholder = EthSpell(Spell {
            version: SPELL_VERSION,
            outs: vec![empty(caller), empty(address(0x22))],
            ..Default::default()
        });
        let tx_id = placeholder.tx_id(31_337, proxy, Some(placeholder_anchor(caller, &salt)));
        assert_eq!(
            tx_id,
            hex!("75d0f9e998a69ba877030d2f146931e1d0fc51b8d9aafd7475415a1e8c79b7a3")
        );

        let claim = EthSpell(Spell {
            version: SPELL_VERSION,
            ins: vec![Input {
                utxo: EthUtxoRef { tx_id, index: 0 }.abi(),
                charms: vec![],
                pins: vec![],
            }],
            refs: vec![EthUtxoRef { tx_id, index: 1 }.abi()],
            outs: vec![empty(address(0x33))],
            ..Default::default()
        });
        assert_eq!(claim.cbor(), hex_file(V16_CLAIM_CBOR));
    }

    // `plan_placeholder` builds the record, id, Litecoin-side UtxoId, and calldata with its own
    // code, so each must equal what the canister computes.
    #[test]
    fn placeholder_matches_charms_client_plan() {
        let gas_wallet = address(0x9a);
        let salt = [0x5c; 32];
        let spell = placeholder_spell(gas_wallet);
        let decoded = decode(&spell);
        assert!(ethereum_tx::is_placeholder(&decoded));
        let plan = ethereum_tx::plan_placeholder(
            &decoded,
            &PlaceholderRequest {
                chain_id: CHAIN_ID,
                charms: proxy().bytes(),
                caller: gas_wallet.bytes(),
                salt,
                nonce: None,
            },
        )
        .unwrap();

        let anchor = placeholder_anchor(gas_wallet, &salt);
        assert_eq!(plan.record.anchor, Some(anchor));
        let tx_id = spell.tx_id(CHAIN_ID, proxy(), Some(anchor));
        assert_eq!(plan.record.eth_tx_id(), tx_id);
        let output = EthUtxoRef { tx_id, index: 0 }.utxo_id();
        assert_eq!(plan.utxo_ids, [output.to_string()]);
        assert_eq!(
            plan.beamed_outs["0"],
            hex::encode(utxo_id_hash_with_nonce(&output, None).0)
        );
        assert_eq!(
            plan.call.from,
            format!("0x{}", hex::encode(gas_wallet.bytes()))
        );
        assert_eq!(
            plan.call.data,
            format!(
                "0x{}",
                hex::encode(transact_calldata(&spell, salt, &[], &[]))
            )
        );
    }

    #[test]
    fn claim_spends_the_placeholder_and_mints_net_to_the_destination() {
        let placeholder = utxo(0x70, 0);
        let dest = address(0xde);
        let spell = claim_spell(&TOKEN, placeholder, dest, 99_500_000);
        let decoded = decode(&spell);

        assert_eq!(decoded.version, CURRENT_VERSION);
        assert_eq!(
            decoded.app_public_inputs.iter().collect::<Vec<_>>(),
            [(&token_app_data(), &charms_data::Data::empty())]
        );
        assert!(decoded.versioned_apps.is_empty());
        assert_eq!(decoded.tx.ins, Some(vec![placeholder.utxo_id()]));
        assert_eq!(decoded.tx.refs, None);
        assert_eq!(decoded.tx.outs.len(), 1);
        assert_eq!(decoded.tx.outs[0][&0].value::<u64>().unwrap(), 99_500_000);
        let coins = decoded.tx.coins.as_ref().unwrap();
        assert_eq!(coins.len(), 1);
        assert_eq!(coins[0].dest, dest.bytes());
        assert_eq!(decoded.tx.beamed_outs, None);
        assert_eq!(decoded.tx.scrolls, None);
        assert!(!ethereum_tx::is_placeholder(&decoded));

        let call = transact_calldata(&spell, [0; 32], &[7; 1376], &[]);
        let decoded_call = ICharms::transactCall::abi_decode(&call).unwrap();
        assert_eq!(decoded_call.spell.outs[0].owner, dest.alloy());
        assert_eq!(
            call,
            ethereum_tx::transact_calldata(&decoded, [0; 32], &[7; 1376]).unwrap()
        );
    }

    #[test]
    fn beam_out_burns_the_deposits_into_one_beamed_output() {
        let inputs = [(utxo(0x01, 0), 600), (utxo(0x02, 3), 400)];
        let dest_hash = [0xd5; 32];
        let spell = beam_out_spell(&TOKEN, &inputs, dest_hash).unwrap();
        let decoded = decode(&spell);
        ethereum_tx::ensure_ethereum_output_coins(&decoded).unwrap();

        let mut ins = decoded.tx.ins.clone().unwrap();
        ins.sort();
        let mut expected = inputs.map(|(utxo, _)| utxo.utxo_id()).to_vec();
        expected.sort();
        assert_eq!(ins, expected);
        for input in &spell.0.ins {
            assert_eq!(input.charms.len(), 1);
            assert!(input.pins.is_empty());
        }
        assert_eq!(decoded.tx.outs.len(), 1);
        assert_eq!(decoded.tx.outs[0][&0].value::<u64>().unwrap(), 1_000);
        assert_eq!(decoded.tx.coins.unwrap()[0].dest, [0; 20]);
        assert_eq!(
            decoded.tx.beamed_outs,
            Some([(0, B32(dest_hash))].into_iter().collect())
        );
        assert!(decoded.tx.scrolls.is_none());
    }

    #[test]
    fn beam_out_inputs_are_ordered_by_utxo_key() {
        let a = (utxo(0x01, 0), 600);
        let b = (utxo(0x02, 3), 400);
        let forward = beam_out_spell(&TOKEN, &[a, b], [0; 32]).unwrap();
        let backward = beam_out_spell(&TOKEN, &[b, a], [0; 32]).unwrap();
        assert_eq!(forward, backward);
        let keys: Vec<_> = forward
            .0
            .ins
            .iter()
            .map(|input| utxo_key(&input.utxo.txId, input.utxo.index))
            .collect();
        assert!(keys.is_sorted());
    }

    #[test]
    fn beam_out_rejects_an_overflowing_sum() {
        let inputs = [(utxo(0x01, 0), u64::MAX), (utxo(0x02, 0), 1)];
        assert_eq!(
            beam_out_spell(&TOKEN, &inputs, [0; 32]),
            Err(EthError::AmountOverflow)
        );
    }

    #[test]
    fn tx_id_without_an_anchor_matches_charms_client() {
        let spell = claim_spell(&TOKEN, utxo(0x70, 0), address(0xde), 1);
        assert_eq!(
            spell.tx_id(CHAIN_ID, proxy(), None),
            ethereum_tx::eth_tx_id(CHAIN_ID, &proxy().bytes(), None, &spell.cbor())
        );
    }

    const SPELL_VK: [u8; 32] = [0x5e; 32];

    static FALCON: LazyLock<(Vec<u8>, Vec<u8>)> =
        LazyLock::new(|| keygen_falcon_1024(&mut ChaCha20Rng::seed_from_u64(16)));

    fn claim() -> EthSpell {
        claim_spell(&TOKEN, utxo(0x70, 0), address(0xde), 99_500_000)
    }

    fn verifier() -> VerifierKey {
        VerifierKey::parse(&verifier_pubkey(&VERIFIER_SECRET)).unwrap()
    }

    fn check(proof: &[u8]) -> Result<(), EthError> {
        check_claim_proof(
            proof,
            &claim(),
            &SPELL_VK,
            &FALCON.1,
            &verifier(),
            CHAIN_ID,
            proxy(),
        )
    }

    fn proof_of(spell: &EthSpell, falcon_secret_key: &[u8]) -> Vec<u8> {
        claim_proof(spell, &SPELL_VK, falcon_secret_key, CHAIN_ID, proxy())
    }

    fn resigned(secret: &[u8; 32], chain_id: u64, proxy: EthAddress) -> Vec<u8> {
        let proof = proof_of(&claim(), &FALCON.0);
        sign_claim_proof(&proof, &claim(), secret, &[0; 32], chain_id, proxy)
    }

    /// `proof` with a valid BIP-340 part for `claim()`, so only its Falcon part can fail.
    fn signed_for_claim(proof: &[u8]) -> Vec<u8> {
        sign_claim_proof(
            proof,
            &claim(),
            &VERIFIER_SECRET,
            &[0; 32],
            CHAIN_ID,
            proxy(),
        )
    }

    #[test]
    fn claim_proof_is_1376_bytes() {
        assert_eq!(CLAIM_PROOF_LEN, 1_376);
        assert_eq!(proof_of(&claim(), &FALCON.0).len(), 1_376);
    }

    #[test]
    fn public_values_match_charms_client() {
        assert_eq!(
            public_values(&SPELL_VK, &claim().cbor()),
            to_serialized_pv(
                CURRENT_VERSION,
                &SPELL_VK,
                Chain::Ethereum,
                &decode(&claim())
            )
        );
    }

    #[test]
    fn accepts_a_falcon_proof_of_the_claim() {
        assert_eq!(check(&proof_of(&claim(), &FALCON.0)), Ok(()));
    }

    #[test]
    fn rejects_a_proof_of_the_wrong_length() {
        let proof = proof_of(&claim(), &FALCON.0);
        assert_eq!(check(&proof[1..]), Err(EthError::ProofLength(1_375)));
        let longer = [proof.as_slice(), &[0]].concat();
        assert_eq!(check(&longer), Err(EthError::ProofLength(1_377)));
    }

    // The Falcon part still verifies, because the public values use the pinned vk.
    #[test]
    fn rejects_a_proof_that_names_another_spell_vk() {
        let mut proof = proof_of(&claim(), &FALCON.0);
        proof[0] ^= 1;
        assert_eq!(check(&proof), Err(EthError::ProofVk));
    }

    #[test]
    fn rejects_a_tampered_falcon_proof() {
        let mut proof = proof_of(&claim(), &FALCON.0);
        proof[FALCON_OFFSET + 40] ^= 1;
        assert_eq!(check(&proof), Err(EthError::ProofSignature));
        assert_eq!(
            check(&signed_for_claim(&proof)),
            Err(EthError::ProofInvalid)
        );
    }

    #[test]
    fn rejects_a_proof_of_another_destination() {
        let other = claim_spell(&TOKEN, utxo(0x70, 0), address(0xee), 99_500_000);
        let proof = proof_of(&other, &FALCON.0);
        assert_eq!(check(&proof), Err(EthError::ProofSignature));
        assert_eq!(
            check(&signed_for_claim(&proof)),
            Err(EthError::ProofInvalid)
        );
    }

    #[test]
    fn rejects_a_proof_under_another_falcon_key() {
        let (other, _) = keygen_falcon_1024(&mut ChaCha20Rng::seed_from_u64(17));
        assert_eq!(
            check(&proof_of(&claim(), &other)),
            Err(EthError::ProofInvalid)
        );
    }

    #[test]
    fn rejects_a_proof_for_another_host_chain() {
        let litecoin = to_serialized_pv(
            CURRENT_VERSION,
            &SPELL_VK,
            Chain::Litecoin,
            &decode(&claim()),
        );
        let falcon =
            sign_falcon_1024(&FALCON.0, &litecoin, &mut ChaCha20Rng::seed_from_u64(0)).unwrap();
        let proof = [SPELL_VK.as_slice(), &[0; 64], &falcon].concat();
        let proof = sign_claim_proof(
            &proof,
            &claim(),
            &VERIFIER_SECRET,
            &[0; 32],
            CHAIN_ID,
            proxy(),
        );
        assert_eq!(check(&proof), Err(EthError::ProofInvalid));
    }

    #[test]
    fn rejects_a_tampered_bip340_signature() {
        for index in [32, 63, 64, 95] {
            let mut proof = proof_of(&claim(), &FALCON.0);
            proof[index] ^= 1;
            assert_eq!(check(&proof), Err(EthError::ProofSignature), "byte {index}");
        }
    }

    #[test]
    fn rejects_a_bip340_signature_by_another_key_chain_or_proxy() {
        assert_eq!(
            check(&resigned(&VERIFIER_SECRET, CHAIN_ID, proxy())),
            Ok(())
        );
        for (case, proof) in [
            ("key", resigned(&[0x3f; 32], CHAIN_ID, proxy())),
            ("chain", resigned(&VERIFIER_SECRET, 2, proxy())),
            ("proxy", resigned(&VERIFIER_SECRET, CHAIN_ID, address(0x7e))),
        ] {
            assert_eq!(check(&proof), Err(EthError::ProofSignature), "{case}");
        }
    }

    #[test]
    fn the_signature_check_alone_skips_the_falcon_proof() {
        let mut proof = proof_of(&claim(), &FALCON.0);
        proof[FALCON_OFFSET + 40] ^= 1;
        let proof = sign_claim_proof(
            &proof,
            &claim(),
            &VERIFIER_SECRET,
            &[0; 32],
            CHAIN_ID,
            proxy(),
        );
        assert_eq!(
            check_claim_signature(&proof, &claim(), &verifier(), CHAIN_ID, proxy()),
            Ok(())
        );
        assert_eq!(check(&proof), Err(EthError::ProofInvalid));
    }

    /// The official BIP-340 vectors with 32-byte messages, the only messages `Bip340.verify`
    /// takes. Keys 5 (off the curve) and 14 (past the field size) do not parse.
    #[test]
    fn verifies_the_bip340_vectors() {
        let json = Json::parse(vectors::BIP340_JSON);
        let (mut digests, mut valid, mut signed) = (0, 0, 0);
        for vector in json.get("vectors").items() {
            let index = vector.get("index").num();
            let Ok(message) = <[u8; 32]>::try_from(vector.get("message").bytes()) else {
                continue;
            };
            digests += 1;
            let expected = vector.get("valid").bool();
            valid += usize::from(expected);
            let key = VerifierKey::parse(&vector.get("publicKey").bytes());
            assert_eq!(key.is_err(), [5, 14].contains(&index), "vector {index}");
            let verified =
                key.and_then(|key| key.verify(&message, &vector.get("signature").bytes()));
            assert_eq!(verified.is_ok(), expected, "vector {index}");
            if let Ok(secret) = <[u8; 32]>::try_from(vector.get("secretKey").bytes()) {
                signed += 1;
                assert_eq!(
                    verifier_pubkey(&secret),
                    vector.get("publicKey").array::<32>(),
                    "vector {index}"
                );
                let signature = SigningKey::from_bytes(&secret)
                    .unwrap()
                    .sign_raw(&message, &vector.get("auxRand").array())
                    .unwrap();
                assert_eq!(
                    signature.to_bytes().to_vec(),
                    vector.get("signature").bytes(),
                    "vector {index}"
                );
            }
        }
        assert_eq!((digests, valid, signed), (15, 5, 4));
    }

    #[test]
    fn verifier_keys_are_curve_points_below_the_group_order() {
        const P: [u8; 32] =
            hex!("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
        const N: [u8; 32] =
            hex!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        assert!(
            VerifyingKey::from_bytes(&N).is_ok(),
            "x = N is on the curve"
        );
        let mut p_less_one = P;
        p_less_one[31] -= 1;
        for (case, key) in [
            ("zero", [0; 32].as_slice()),
            ("N", &N),
            ("P - 1", &p_less_one),
            ("P", &P),
            ("31 bytes", &verifier().bytes()[1..]),
        ] {
            assert_eq!(
                VerifierKey::parse(key),
                Err(EthError::VerifierKey),
                "{case}"
            );
        }
        assert_eq!(VerifierKey::parse(&verifier().bytes()), Ok(verifier()));
    }

    #[test]
    fn utxo_id_reverses_the_eth_tx_id() {
        let mut tx_id = [0; 32];
        tx_id[0] = 0xaa;
        let id = EthUtxoRef { tx_id, index: 2 }.utxo_id();
        assert_eq!(id.0.0[31], 0xaa);
        assert_eq!(id.1, 2);
    }
}
