//! Threshold ECDSA on secp256k1 under the configured key, one key per derivation path.

use bitcoin::Script;
use candid::{CandidType, Deserialize, Principal};
use ic_cdk::call::Call;

use crate::{
    calls::{self, CallError},
    config,
    eth::EthAddress,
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

/// The compressed SEC1 public key at `path`.
pub async fn public_key(path: &DerivationPath) -> Result<[u8; 33], CallError> {
    let args = EcdsaPublicKeyArgs {
        canister_id: None,
        derivation_path: path.as_slice(),
        key_id: key_id(),
    };
    let call =
        Call::bounded_wait(Principal::management_canister(), "ecdsa_public_key").with_arg(&args);
    let reply: EcdsaPublicKeyResult = calls::reply(call).await?;
    reply.public_key.try_into().map_err(|key: Vec<u8>| {
        CallError::Reply(format!("public key has {} bytes, not 33", key.len()))
    })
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

    use super::*;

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
