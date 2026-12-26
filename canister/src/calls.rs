//! Calls to the Charms finality canisters. The types mirror `canister/candid/finality_litecoin.did`
//! and `canister/candid/scrolls_ethereum.did`.

use std::fmt;

use candid::{CandidType, Deserialize, Principal};
use ic_cdk::call::{Call, CallFailed, CandidDecodeFailed};

/// Cycles `certify_final` charges per new certificate on both canisters.
pub const CERTIFY_CYCLES: u128 = 5_000_000_000;

/// The most `scrolls_ethereum` charges on top of [`CERTIFY_CYCLES`] when the caller omits the
/// proofs: three HTTPS outcalls with 128 KiB responses on a 34-node subnet. It accepts only its
/// quote and refunds the rest.
pub const FETCH_CYCLES: u128 = 12_000_000_000;

/// `finality_litecoin.certify_final` input.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FinalityProof {
    /// Consensus-encoded raw transaction.
    pub tx: Vec<u8>,
    pub tx_index: u32,
    /// Internal byte order.
    pub block_hash: [u8; 32],
    /// Sibling hashes from leaf to root, internal byte order.
    pub merkle_branch: Vec<[u8; 32]>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FinalityCert {
    /// Hedged Falcon-1024 signature over the finality message.
    pub signature: Vec<u8>,
    pub block_height: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StorageProofArg {
    pub key: Vec<u8>,
    pub proof: Vec<Vec<u8>>,
}

/// Proofs a caller supplies so `scrolls_ethereum` need not fetch them.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CertifyProofs {
    pub updates: Vec<Vec<u8>>,
    pub finality: Vec<u8>,
    pub account_proof: Vec<Vec<u8>>,
    pub storage_proofs: Vec<StorageProofArg>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallError {
    /// The call failed or timed out. A timed-out callee may still have acted.
    Call(String),
    /// The callee answered with an error.
    Callee(String),
    /// The reply did not have the expected type or shape.
    Reply(String),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Call(err) => write!(f, "call failed: {err}"),
            Self::Callee(err) => write!(f, "callee refused: {err}"),
            Self::Reply(err) => write!(f, "unexpected reply: {err}"),
        }
    }
}

impl From<CallFailed> for CallError {
    fn from(err: CallFailed) -> Self {
        Self::Call(err.to_string())
    }
}

impl From<CandidDecodeFailed> for CallError {
    fn from(err: CandidDecodeFailed) -> Self {
        Self::Reply(err.to_string())
    }
}

pub(crate) async fn reply<R>(call: Call<'_, '_>) -> Result<R, CallError>
where
    R: CandidType + for<'de> Deserialize<'de>,
{
    Ok(call.await?.candid()?)
}

/// Certifies that `proof.tx` is final on the Litecoin chain.
pub async fn certify_litecoin(
    canister: Principal,
    proof: &FinalityProof,
) -> Result<FinalityCert, CallError> {
    let call = Call::bounded_wait(canister, "certify_final")
        .with_arg(proof)
        .with_cycles(CERTIFY_CYCLES);
    reply::<Result<FinalityCert, String>>(call)
        .await?
        .map_err(CallError::Callee)
}

/// Certifies that the beam-out `tx_id` is final on Ethereum and returns the Falcon-1024 signature.
/// `tx_id` is in keccak order.
pub async fn certify_beam_out(
    canister: Principal,
    tx_id: &[u8; 32],
    proofs: Option<&CertifyProofs>,
) -> Result<Vec<u8>, CallError> {
    let call = Call::bounded_wait(canister, "certify_final")
        .with_args(&(tx_id, proofs))
        .with_cycles(beam_out_cycles(proofs));
    reply::<Result<Vec<u8>, String>>(call)
        .await?
        .map_err(CallError::Callee)
}

fn beam_out_cycles(proofs: Option<&CertifyProofs>) -> u128 {
    match proofs {
        Some(_) => CERTIFY_CYCLES,
        None => CERTIFY_CYCLES + FETCH_CYCLES,
    }
}

#[cfg(test)]
mod tests {
    use candid::{
        Decode, Encode,
        types::{Type, TypeEnv, internal::TypeContainer, subtype::equal},
    };
    use candid_parser::utils::CandidSource;

    use super::*;

    type RustType = fn(&mut TypeEnv) -> Type;

    fn rust_type<T: CandidType>(env: &mut TypeEnv) -> Type {
        let mut rust = TypeContainer::new();
        let ty = rust.add::<T>();
        env.merge_type(rust.env, ty)
    }

    fn assert_method(did: &str, method: &str, args: &[RustType], rets: &[RustType]) {
        let (mut env, service) = CandidSource::Text(did).load().unwrap();
        let func = env.get_method(&service.unwrap(), method).unwrap().clone();
        assert_eq!(func.args.len(), args.len(), "{method} arguments");
        assert_eq!(func.rets.len(), rets.len(), "{method} results");
        let pairs = func.args.iter().zip(args).chain(func.rets.iter().zip(rets));
        for (did_type, rust) in pairs {
            let ty = rust(&mut env);
            equal(&mut Default::default(), &env, did_type, &ty)
                .unwrap_or_else(|err| panic!("{method}: {err}"));
        }
    }

    #[test]
    fn types_match_the_committed_interfaces() {
        assert_method(
            include_str!("../candid/finality_litecoin.did"),
            "certify_final",
            &[rust_type::<FinalityProof>],
            &[rust_type::<Result<FinalityCert, String>>],
        );
        assert_method(
            include_str!("../candid/scrolls_ethereum.did"),
            "certify_final",
            &[rust_type::<[u8; 32]>, rust_type::<Option<CertifyProofs>>],
            &[rust_type::<Result<Vec<u8>, String>>],
        );
    }

    #[derive(CandidType)]
    struct UpstreamProof {
        tx: Vec<u8>,
        tx_index: u32,
        block_hash: Vec<u8>,
        merkle_branch: Vec<Vec<u8>>,
    }

    fn upstream_proof(block_hash: usize, sibling: usize) -> Vec<u8> {
        Encode!(&UpstreamProof {
            tx: vec![1, 2, 3],
            tx_index: 4,
            block_hash: vec![5; block_hash],
            merkle_branch: vec![vec![6; 32], vec![7; sibling]],
        })
        .unwrap()
    }

    #[test]
    fn decodes_proofs_whose_hashes_are_32_bytes() {
        let proof = Decode!(&upstream_proof(32, 32), FinalityProof).unwrap();
        assert_eq!(
            proof,
            FinalityProof {
                tx: vec![1, 2, 3],
                tx_index: 4,
                block_hash: [5; 32],
                merkle_branch: vec![[6; 32], [7; 32]],
            }
        );
        for (block_hash, sibling) in [(31, 32), (33, 32), (32, 31), (32, 33)] {
            let bytes = upstream_proof(block_hash, sibling);
            assert!(Decode!(&bytes, FinalityProof).is_err());
        }
    }

    #[test]
    fn beam_out_without_proofs_also_pays_for_the_fetches() {
        let proofs = CertifyProofs {
            updates: vec![],
            finality: vec![],
            account_proof: vec![],
            storage_proofs: vec![],
        };
        assert_eq!(beam_out_cycles(Some(&proofs)), CERTIFY_CYCLES);
        assert_eq!(beam_out_cycles(None), CERTIFY_CYCLES + FETCH_CYCLES);
    }
}
