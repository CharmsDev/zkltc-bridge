//! Threshold ECDSA on secp256k1 under the configured key, one key per derivation path.

use bitcoin::Script;
use candid::{CandidType, Deserialize, Principal};
use hmac::{Hmac, Mac};
use ic_cdk::call::Call;
use k256::{
    AffinePoint, EncodedPoint, ProjectivePoint, Scalar,
    elliptic_curve::{
        Group, PrimeField,
        ops::MulByGenerator,
        sec1::{FromEncodedPoint, ToEncodedPoint},
    },
};
use sha2::Sha512;

use crate::{
    calls::{self, CallError},
    config,
    eth::EthAddress,
    model::{PublicKey, RootKey},
};

const DOMAIN: &[u8] = b"zkltc-bridge/v1";

/// The derivation path of one key in the DESIGN "Custody" table. No other path can be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivationPath(Vec<Vec<u8>>);

impl DerivationPath {
    /// The Litecoin deposit key for an Ethereum destination.
    pub fn ltc_deposit(destination: &EthAddress) -> Self {
        Self::deposit(0x01, &destination.bytes())
    }

    /// The Ethereum deposit key for a Litecoin destination, given as its `scriptPubKey`.
    pub fn eth_deposit(destination: &Script) -> Self {
        Self::deposit(0x02, destination.as_bytes())
    }

    pub fn gas_wallet() -> Self {
        Self(vec![DOMAIN.to_vec(), b"eth-gas".to_vec()])
    }

    pub fn treasury() -> Self {
        Self(vec![DOMAIN.to_vec(), b"ltc-treasury".to_vec()])
    }

    /// The canister's own key, which every other path derives from.
    pub fn root() -> Self {
        Self(vec![])
    }

    fn deposit(tag: u8, destination: &[u8]) -> Self {
        Self(vec![
            DOMAIN.to_vec(),
            b"deposit".to_vec(),
            vec![tag],
            destination.to_vec(),
        ])
    }

    pub fn as_slice(&self) -> &[Vec<u8>] {
        &self.0
    }
}

#[cfg(test)]
impl DerivationPath {
    /// The same path for `ic_secp256k1`, the reference derivation.
    pub fn reference(&self) -> ic_secp256k1::DerivationPath {
        ic_secp256k1::DerivationPath::new(
            self.0
                .iter()
                .cloned()
                .map(ic_secp256k1::DerivationIndex)
                .collect(),
        )
    }
}

#[derive(CandidType, Deserialize, Clone, Copy)]
enum EcdsaCurve {
    #[serde(rename = "secp256k1")]
    Secp256k1,
}

#[derive(CandidType)]
struct EcdsaKeyId {
    curve: EcdsaCurve,
    name: String,
}

#[derive(CandidType)]
struct EcdsaPublicKeyArgs<'a> {
    canister_id: Option<Principal>,
    derivation_path: &'a [Vec<u8>],
    key_id: EcdsaKeyId,
}

#[derive(CandidType, Deserialize)]
struct EcdsaPublicKeyResult {
    public_key: Vec<u8>,
    chain_code: Vec<u8>,
}

#[derive(CandidType)]
struct SignWithEcdsaArgs<'a> {
    message_hash: &'a [u8],
    derivation_path: &'a [Vec<u8>],
    key_id: EcdsaKeyId,
}

#[derive(CandidType, Deserialize)]
struct SignWithEcdsaResult {
    signature: Vec<u8>,
}

fn key_id() -> EcdsaKeyId {
    EcdsaKeyId {
        curve: EcdsaCurve::Secp256k1,
        name: config::read(|config| config.ecdsa_key_name.clone()),
    }
}

/// The key at `path` and its chain code. The public key is a curve point.
pub async fn public_key(path: &DerivationPath) -> Result<RootKey, CallError> {
    let args = EcdsaPublicKeyArgs {
        canister_id: None,
        derivation_path: path.as_slice(),
        key_id: key_id(),
    };
    let call =
        Call::bounded_wait(Principal::management_canister(), "ecdsa_public_key").with_arg(&args);
    let reply: EcdsaPublicKeyResult = calls::reply(call).await?;
    let public_key: [u8; 33] = reply.public_key.try_into().map_err(|key: Vec<u8>| {
        CallError::Reply(format!("public key has {} bytes, not 33", key.len()))
    })?;
    point(&public_key)
        .ok_or_else(|| CallError::Reply("public key is no curve point".to_string()))?;
    let chain_code = reply.chain_code.try_into().map_err(|code: Vec<u8>| {
        CallError::Reply(format!("chain code has {} bytes, not 32", code.len()))
    })?;
    Ok(RootKey {
        public_key: PublicKey(public_key),
        chain_code,
    })
}

/// The key at `path` below `root`, as the management canister derives it: one `ckd_pub` step
/// per path element, each an HMAC-SHA512 keyed by the chain code over the compressed point and
/// the element. `root` must hold a curve point, as [`public_key`] returns.
pub fn derive(root: &RootKey, path: &DerivationPath) -> PublicKey {
    let mut key = point(&root.public_key.0).expect("a root key is a curve point");
    let mut chain_code = root.chain_code;
    for index in path.as_slice() {
        (chain_code, key) = ckd_pub(index, key, &chain_code);
    }
    PublicKey(compressed(&key))
}

fn ckd_pub(
    index: &[u8],
    key: ProjectivePoint,
    chain_code: &[u8; 32],
) -> ([u8; 32], ProjectivePoint) {
    let mut input = compressed(&key);
    loop {
        let (next_chain_code, offset) = ckd(index, &input, chain_code);
        let next = key + ProjectivePoint::mul_by_generator(&offset);
        if !bool::from(next.is_identity()) {
            return (next_chain_code, next);
        }
        input[0] = 0x01;
        input[1..].copy_from_slice(&next_chain_code);
    }
}

/// The next chain code and key offset. SLIP-10 retries with `0x01 || chain code` while the
/// offset is not below the group order.
fn ckd(index: &[u8], input: &[u8; 33], chain_code: &[u8; 32]) -> ([u8; 32], Scalar) {
    let mut input = *input;
    loop {
        let mut mac = Hmac::<Sha512>::new_from_slice(chain_code).expect("HMAC takes any key");
        mac.update(&input);
        mac.update(index);
        let output = mac.finalize().into_bytes();
        let (offset, next_chain_code) = output.split_at(32);
        let next_chain_code: [u8; 32] = next_chain_code.try_into().expect("32 bytes");
        let offset: [u8; 32] = offset.try_into().expect("32 bytes");
        if let Some(offset) = Option::<Scalar>::from(Scalar::from_repr(offset.into())) {
            return (next_chain_code, offset);
        }
        input[0] = 0x01;
        input[1..].copy_from_slice(&next_chain_code);
    }
}

fn point(key: &[u8; 33]) -> Option<ProjectivePoint> {
    let encoded = EncodedPoint::from_bytes(key).ok()?;
    Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&encoded))
        .map(ProjectivePoint::from)
}

fn compressed(key: &ProjectivePoint) -> [u8; 33] {
    key.to_affine()
        .to_encoded_point(true)
        .as_bytes()
        .try_into()
        .expect("a compressed point has 33 bytes")
}

/// The `(r, s)` signature of `digest` by the key at `path`. `s` is not normalized.
pub async fn sign(path: &DerivationPath, digest: &[u8; 32]) -> Result<[u8; 64], CallError> {
    let key_id = key_id();
    let cycles = ic_cdk::api::cost_sign_with_ecdsa(&key_id.name, EcdsaCurve::Secp256k1 as u32)
        .map_err(|err| CallError::Call(format!("cannot price the signature: {err}")))?;
    let args = SignWithEcdsaArgs {
        message_hash: digest,
        derivation_path: path.as_slice(),
        key_id,
    };
    let call = Call::unbounded_wait(Principal::management_canister(), "sign_with_ecdsa")
        .with_arg(&args)
        .with_cycles(cycles);
    let reply: SignWithEcdsaResult = calls::reply(call).await?;
    reply.signature.try_into().map_err(|signature: Vec<u8>| {
        CallError::Reply(format!("signature has {} bytes, not 64", signature.len()))
    })
}

#[cfg(test)]
mod tests {
    use bitcoin::ScriptBuf;
    use candid::Encode;
    use ic_secp256k1::PrivateKey;
    use proptest::prelude::*;

    use super::*;

    fn custody_paths() -> [DerivationPath; 4] {
        [
            DerivationPath::ltc_deposit(&EthAddress::new([0xab; 20]).unwrap()),
            DerivationPath::eth_deposit(&ScriptBuf::from_bytes(vec![0x00, 0x14, 0xcd])),
            DerivationPath::gas_wallet(),
            DerivationPath::treasury(),
        ]
    }

    fn root_of(secret: &PrivateKey, chain_code: [u8; 32]) -> RootKey {
        RootKey {
            public_key: PublicKey(secret.public_key().serialize_sec1(true).try_into().unwrap()),
            chain_code,
        }
    }

    proptest! {
        #[test]
        fn derive_matches_ic_secp256k1(seed in any::<[u8; 32]>(), chain_code in any::<[u8; 32]>()) {
            let secret = PrivateKey::generate_from_seed(&seed);
            let root = root_of(&secret, chain_code);
            for path in custody_paths() {
                let (expected, _) = secret
                    .public_key()
                    .derive_subkey_with_chain_code(&path.reference(), &chain_code);
                prop_assert_eq!(derive(&root, &path).0.to_vec(), expected.serialize_sec1(true));
                let (signer, _) = secret.derive_subkey_with_chain_code(&path.reference(), &chain_code);
                prop_assert_eq!(
                    derive(&root, &path).0.to_vec(),
                    signer.public_key().serialize_sec1(true)
                );
            }
        }
    }

    #[test]
    fn the_root_path_derives_the_root_key() {
        let root = root_of(&PrivateKey::generate_from_seed(&[7; 32]), [9; 32]);
        assert_eq!(derive(&root, &DerivationPath::root()), root.public_key);
    }

    fn path(elements: &[&[u8]]) -> Vec<Vec<u8>> {
        elements.iter().map(|element| element.to_vec()).collect()
    }

    #[test]
    fn paths_match_the_custody_table() {
        let address = EthAddress::new([0xab; 20]).unwrap();
        let script = ScriptBuf::from_bytes(vec![0x00, 0x14, 0xcd]);
        assert_eq!(
            DerivationPath::ltc_deposit(&address).as_slice(),
            path(&[b"zkltc-bridge/v1", b"deposit", &[0x01], &[0xab; 20]])
        );
        assert_eq!(
            DerivationPath::eth_deposit(&script).as_slice(),
            path(&[b"zkltc-bridge/v1", b"deposit", &[0x02], &[0x00, 0x14, 0xcd]])
        );
        assert_eq!(
            DerivationPath::gas_wallet().as_slice(),
            path(&[b"zkltc-bridge/v1", b"eth-gas"])
        );
        assert_eq!(
            DerivationPath::treasury().as_slice(),
            path(&[b"zkltc-bridge/v1", b"ltc-treasury"])
        );
    }

    #[test]
    fn a_litecoin_and_an_ethereum_destination_with_the_same_bytes_get_different_keys() {
        let bytes = [0x11; 20];
        assert_ne!(
            DerivationPath::ltc_deposit(&EthAddress::new(bytes).unwrap()),
            DerivationPath::eth_deposit(&ScriptBuf::from_bytes(bytes.to_vec()))
        );
    }

    #[test]
    fn curve_encodes_as_the_management_canister_variant() {
        let curve = Encode!(&EcdsaCurve::Secp256k1).unwrap();
        let expected = candid_parser::parse_idl_args("(variant { secp256k1 })")
            .unwrap()
            .to_bytes()
            .unwrap();
        assert_eq!(curve, expected);
    }
}
