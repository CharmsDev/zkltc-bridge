//! teeVM over the relayer's IC seam. `teevm_core` wants `Send` futures and the Worker's are not,
//! so each call runs inside a `SendWrapper`: the Worker has one thread, and the wrapper panics if
//! a call ever leaves it.

use std::{collections::BTreeSet, future::Future};

use anyhow::{Context, anyhow};
use candid::Principal;
use charms::spell::prove::{SealedRun, TEEVM_CALL_FAILED, TeeVmTransport};
use charms_client::attestation::PublicKeyAttestation;
use getrandom_04::{SysRng, rand_core::UnwrapErr};
use send_wrapper::SendWrapper;
use teevm_core::{Client, RunOptions, SignatureScheme, SigningNonce, Transport, TransportError};

use crate::ic::Canister;

/// `teevm_core`'s transport over a [`Canister`]. Queries take the update path, as every call the
/// relayer makes does, so each reply carries a verified certificate.
pub struct IcTransport<C>(SendWrapper<C>);

impl<C: Canister> IcTransport<C> {
    pub fn new(canister: C) -> Self {
        Self(SendWrapper::new(canister))
    }

    fn call<'a>(
        &'a self,
        canister: Principal,
        method: &'a str,
        args: &'a [u8],
    ) -> impl Future<Output = Result<Vec<u8>, TransportError>> + Send + 'a {
        SendWrapper::new(async move {
            (self.0.call(canister, method, args.to_vec()).await)
                .map_err(|error| TransportError::new(error.to_string()))
        })
    }
}

impl<C: Canister> Transport for IcTransport<C> {
    fn caller(&self) -> Principal {
        self.0.caller()
    }

    fn query<'a>(
        &'a self,
        canister: Principal,
        method: &'a str,
        args: &'a [u8],
    ) -> impl Future<Output = Result<Vec<u8>, TransportError>> + Send + 'a {
        self.call(canister, method, args)
    }

    fn update<'a>(
        &'a self,
        canister: Principal,
        method: &'a str,
        args: &'a [u8],
    ) -> impl Future<Output = Result<Vec<u8>, TransportError>> + Send + 'a {
        self.call(canister, method, args)
    }
}

/// teeVM as Charms proves with it. The relayer's principal pays for every call, and the client
/// checks each reply against the attestation key this build pins.
pub struct TeeVm<C> {
    client: Client<IcTransport<C>>,
}

impl<C: Canister> TeeVm<C> {
    pub fn new(canister: C, teevm: Principal, ledger: Principal) -> Self {
        Self {
            client: Client::new(IcTransport::new(canister), teevm, ledger),
        }
    }
}

impl<C: Canister> TeeVmTransport for TeeVm<C> {
    async fn public_keys(
        &self,
        vk: &[u8; 32],
        signing_nonce: &[u8; 32],
        schemes: BTreeSet<SignatureScheme>,
    ) -> anyhow::Result<PublicKeyAttestation> {
        let keys = (self.client.public_keys(*vk, *signing_nonce, &schemes).await)
            .map_err(|error| anyhow!("{error}"))
            .context(TEEVM_CALL_FAILED)?;
        Ok(PublicKeyAttestation {
            keys: keys.keys().clone(),
            attestation: keys.attestation().to_vec(),
        })
    }

    async fn run_sealed(
        &self,
        vk: &[u8; 32],
        private_input: &[u8],
        schemes: BTreeSet<SignatureScheme>,
        signing_nonce: &[u8; 32],
        committed: Option<Vec<u8>>,
    ) -> anyhow::Result<SealedRun> {
        let options = RunOptions {
            nonce: None,
            signing_nonce: Some(SigningNonce::new(*signing_nonce)),
            schemes: Some(schemes),
            expected_stdout: committed,
        };
        let run = (self.client)
            .run_with(*vk, private_input, options, &mut UnwrapErr(SysRng))
            .await
            .map_err(|error| anyhow!("{error}"))
            .context(TEEVM_CALL_FAILED)?;
        Ok(SealedRun {
            committed: run.committed().to_vec(),
            signatures: run.signatures().clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use futures::executor::block_on;

    use super::*;
    use crate::ic::IcError;

    /// Answers every call with `reply` and records it.
    struct FakeCanister {
        caller: Principal,
        reply: Result<Vec<u8>, IcError>,
        calls: RefCell<Vec<(Principal, String, Vec<u8>)>>,
    }

    impl FakeCanister {
        fn new(reply: Result<Vec<u8>, IcError>) -> Self {
            Self {
                caller: Principal::from_slice(&[7; 29]),
                reply,
                calls: RefCell::default(),
            }
        }

        fn methods(&self) -> Vec<(Principal, String)> {
            (self.calls.borrow().iter())
                .map(|(canister, method, _)| (*canister, method.clone()))
                .collect()
        }
    }

    impl Canister for &FakeCanister {
        fn caller(&self) -> Principal {
            self.caller
        }

        async fn call(
            &self,
            canister: Principal,
            method: &str,
            arg: Vec<u8>,
        ) -> Result<Vec<u8>, IcError> {
            (self.calls.borrow_mut()).push((canister, method.to_string(), arg));
            self.reply.clone()
        }
    }

    fn schnorr() -> BTreeSet<SignatureScheme> {
        BTreeSet::from([SignatureScheme::Schnorr_Secp256k1])
    }

    #[test]
    fn transport_makes_queries_and_updates_as_calls() {
        let canister = FakeCanister::new(Ok(b"reply".to_vec()));
        let transport = IcTransport::new(&canister);
        let target = Principal::from_slice(&[1; 10]);

        assert_eq!(transport.caller(), canister.caller);
        assert_eq!(
            block_on(transport.query(target, "prices", b"q")),
            Ok(b"reply".to_vec())
        );
        assert_eq!(
            block_on(transport.update(target, "run", b"u")),
            Ok(b"reply".to_vec())
        );
        assert_eq!(
            *canister.calls.borrow(),
            [
                (target, "prices".to_string(), b"q".to_vec()),
                (target, "run".to_string(), b"u".to_vec()),
            ]
        );
    }

    #[test]
    fn transport_keeps_the_ic_error_text() {
        let reject = IcError::Reject {
            code: 5,
            message: "out of cycles".into(),
        };
        let canister = FakeCanister::new(Err(reject.clone()));
        assert_eq!(
            block_on(IcTransport::new(&canister).update(Principal::anonymous(), "run", &[])),
            Err(TransportError::new(reject.to_string()))
        );
    }

    #[test]
    fn teevm_uses_the_configured_principals() {
        let canister = FakeCanister::new(Ok(vec![]));
        let (teevm, ledger) = (
            Principal::from_slice(&[1; 10]),
            Principal::from_slice(&[2; 10]),
        );
        let configured = TeeVm::new(&canister, teevm, ledger);
        assert_eq!(
            (configured.client.teevm(), configured.client.ledger()),
            (teevm, ledger)
        );
    }

    #[test]
    fn failed_teevm_calls_are_teevm_call_failures() {
        let canister = FakeCanister::new(Err(IcError::Reject {
            code: 5,
            message: "no".into(),
        }));
        let teevm = Principal::from_slice(&[1; 10]);
        let client = TeeVm::new(&canister, teevm, Principal::from_slice(&[2; 10]));

        let keys = block_on(client.public_keys(&[0x53; 32], &[1; 32], schnorr())).err();
        let run =
            block_on(client.run_sealed(&[0x51; 32], b"input", schnorr(), &[0; 32], None)).err();
        for error in [keys, run] {
            let error = error.expect("the call fails");
            assert_eq!(error.to_string(), TEEVM_CALL_FAILED);
            assert!(format!("{error:#}").contains("reject 5: no"), "{error:#}");
        }
        let public_keys = (teevm, "public_keys".to_string());
        assert_eq!(canister.methods(), [public_keys.clone(), public_keys]);
    }

    #[test]
    fn an_anonymous_caller_calls_nothing() {
        let canister = FakeCanister {
            caller: Principal::anonymous(),
            ..FakeCanister::new(Ok(vec![]))
        };
        let client = TeeVm::new(
            &canister,
            Principal::from_slice(&[1; 10]),
            Principal::from_slice(&[2; 10]),
        );
        assert!(block_on(client.public_keys(&[0x53; 32], &[1; 32], schnorr())).is_err());
        assert!(canister.calls.borrow().is_empty());
    }
}
