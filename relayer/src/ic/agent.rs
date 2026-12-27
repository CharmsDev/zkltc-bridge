//! [`Canister`] over the IC HTTP API. Every call is a signed replicated call, so its reply arrives
//! in a certificate the agent checks against the IC root key before returning it.

#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};
use std::{borrow::Cow, time::Duration};

use candid::Principal;
use ed25519_dalek::{Signer as _, SigningKey};
use ic_cbor::CertificateToCbor as _;
use ic_certification::{Certificate, HashTree, LookupResult};
use ic_transport_types::{
    Envelope, EnvelopeContent, ReadStateResponse, RequestId, TransportCallResponse,
};
use serde::de::DeserializeOwned;
pub use teevm_core::RootKey;
use teevm_core::{CERTIFICATE_MAX_AGE, verify_certificate};

use super::{Canister, IcError};
use crate::http::{Http, Request, Response};

pub const MAINNET_URL: &str = "https://icp-api.io";

/// How long a request stays valid. The IC refuses an expiry more than five minutes ahead.
const INGRESS_EXPIRY_NANOS: u64 = 240 * 1_000_000_000;

/// The DER `SubjectPublicKeyInfo` prefix of an Ed25519 public key.
const ED25519_DER_PREFIX: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";

#[derive(Clone)]
pub struct IcConfig {
    /// The boundary node, such as [`MAINNET_URL`].
    pub url: String,
    /// The Ed25519 seed of the identity that signs every call.
    pub identity_seed: [u8; 32],
    /// The root key every certificate must chain to.
    pub root_key: RootKey,
    /// How many times to poll `read_state` for a call the node accepted without answering.
    pub polls: u32,
    /// The wait before the first poll. Each later wait doubles.
    pub poll_delay_ms: u64,
}

impl IcConfig {
    /// Mainnet, polling for up to 31.5 seconds.
    pub fn mainnet(identity_seed: [u8; 32]) -> Self {
        Self {
            url: MAINNET_URL.to_string(),
            identity_seed,
            root_key: RootKey::mainnet(),
            polls: 6,
            poll_delay_ms: 500,
        }
    }
}

pub struct IcAgent<H> {
    http: H,
    url: String,
    key: SigningKey,
    public_key: Vec<u8>,
    sender: Principal,
    root_key: RootKey,
    polls: u32,
    poll_delay_ms: u64,
}

/// The principal of the identity whose Ed25519 seed is `seed`.
pub fn principal_of(seed: &[u8; 32]) -> Principal {
    Principal::self_authenticating(der_public_key(&SigningKey::from_bytes(seed)))
}

fn der_public_key(key: &SigningKey) -> Vec<u8> {
    [ED25519_DER_PREFIX, key.verifying_key().as_bytes()].concat()
}

impl<H: Http> IcAgent<H> {
    pub fn new(http: H, config: IcConfig) -> Self {
        let key = SigningKey::from_bytes(&config.identity_seed);
        let public_key = der_public_key(&key);
        Self {
            http,
            url: config.url.trim_end_matches('/').to_string(),
            sender: Principal::self_authenticating(&public_key),
            key,
            public_key,
            root_key: config.root_key,
            polls: config.polls,
            poll_delay_ms: config.poll_delay_ms,
        }
    }

    fn envelope(&self, content: EnvelopeContent) -> (RequestId, Vec<u8>) {
        let request_id = content.to_request_id();
        let signature = self.key.sign(&request_id.signable());
        let envelope = Envelope {
            content: Cow::Owned(content),
            sender_pubkey: Some(self.public_key.clone()),
            sender_sig: Some(signature.to_bytes().to_vec()),
            sender_delegation: None,
        };
        (request_id, envelope.encode_bytes())
    }

    async fn post(&self, path: &str, body: Vec<u8>) -> Result<Response, IcError> {
        let request = Request::post(format!("{}{path}", self.url), body)
            .header("Content-Type", "application/cbor");
        self.http
            .send(request)
            .await
            .map_err(|err| IcError::Transport(err.0))
    }

    /// Polls for the reply to a call the node accepted. Each poll is one more subrequest.
    async fn poll(&self, canister: Principal, request_id: &RequestId) -> Result<Vec<u8>, IcError> {
        let path = format!("/api/v2/canister/{canister}/read_state");
        let mut delay = self.poll_delay_ms;
        for _ in 0..self.polls {
            sleep(delay).await;
            delay = delay.saturating_mul(2);
            let (_, body) = self.envelope(EnvelopeContent::ReadState {
                ingress_expiry: expiry(),
                sender: self.sender,
                paths: vec![vec!["request_status".into(), request_id.to_vec().into()]],
            });
            let response = self.post(&path, body).await?;
            if response.status != 200 {
                return Err(http_status(&response));
            }
            let ReadStateResponse { certificate } = decode(&response.body)?;
            if let Some(reply) = self.request_status(&certificate, canister, request_id)? {
                return Ok(reply);
            }
        }
        Err(IcError::Timeout)
    }

    /// The reply `certificate` holds for `request_id`, or `None` while the call is pending.
    fn request_status(
        &self,
        certificate: &[u8],
        canister: Principal,
        request_id: &RequestId,
    ) -> Result<Option<Vec<u8>>, IcError> {
        verify_certificate(
            certificate,
            &canister,
            &self.root_key,
            u128::from(now_nanos()),
            CERTIFICATE_MAX_AGE,
        )
        .map_err(|err| IcError::Certificate(err.to_string()))?;
        let tree = Certificate::from_cbor(certificate)
            .map_err(|err| IcError::Certificate(err.to_string()))?
            .tree;
        let leaf = |name: &[u8]| status_leaf(&tree, request_id, name);
        match leaf(b"status") {
            None | Some(b"received" | b"processing") => Ok(None),
            Some(b"replied") => leaf(b"reply")
                .map(|reply| Some(reply.to_vec()))
                .ok_or_else(|| IcError::Certificate("replied without a reply".to_string())),
            Some(b"rejected") => Err(IcError::Reject {
                code: leaf(b"reject_code")
                    .and_then(|mut code| leb128::read::unsigned(&mut code).ok())
                    .unwrap_or(0),
                message: leaf(b"reject_message")
                    .map(|message| String::from_utf8_lossy(message).into_owned())
                    .unwrap_or_default(),
            }),
            Some(b"done") => Err(IcError::Transport(format!(
                "request {request_id} is done and its reply is gone"
            ))),
            Some(status) => Err(IcError::Certificate(format!(
                "unknown request status {}",
                String::from_utf8_lossy(status)
            ))),
        }
    }
}

impl<H: Http> Canister for IcAgent<H> {
    fn caller(&self) -> Principal {
        self.sender
    }

    async fn call(
        &self,
        canister: Principal,
        method: &str,
        arg: Vec<u8>,
    ) -> Result<Vec<u8>, IcError> {
        let (request_id, body) = self.envelope(EnvelopeContent::Call {
            nonce: Some(nonce()?),
            ingress_expiry: expiry(),
            sender: self.sender,
            canister_id: canister,
            method_name: method.to_string(),
            arg,
            sender_info: None,
        });
        let response = self
            .post(&format!("/api/v3/canister/{canister}/call"), body)
            .await?;
        let reply = match response.status {
            200 => match decode(&response.body)? {
                TransportCallResponse::Replied { certificate } => {
                    self.request_status(&certificate, canister, &request_id)?
                }
                TransportCallResponse::NonReplicatedRejection(reject) => {
                    return Err(IcError::Reject {
                        code: reject.reject_code as u64,
                        message: reject.reject_message,
                    });
                }
                TransportCallResponse::Accepted => None,
            },
            202 => None,
            _ => return Err(http_status(&response)),
        };
        match reply {
            Some(reply) => Ok(reply),
            None => self.poll(canister, &request_id).await,
        }
    }
}

fn status_leaf<'t>(tree: &'t HashTree, request_id: &RequestId, name: &[u8]) -> Option<&'t [u8]> {
    match tree.lookup_path([b"request_status".as_slice(), request_id.as_slice(), name]) {
        LookupResult::Found(value) => Some(value),
        LookupResult::Absent | LookupResult::Unknown | LookupResult::Error => None,
    }
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, IcError> {
    serde_cbor_2::from_slice(body).map_err(|err| IcError::Transport(format!("CBOR: {err}")))
}

fn http_status(response: &Response) -> IcError {
    let body = &response.body[..response.body.len().min(512)];
    IcError::Transport(format!(
        "HTTP {}: {}",
        response.status,
        String::from_utf8_lossy(body)
    ))
}

fn expiry() -> u64 {
    now_nanos().saturating_add(INGRESS_EXPIRY_NANOS)
}

/// A fresh nonce gives two identical calls inside one expiry window distinct request ids, so the
/// IC runs both instead of answering the second with the first one's reply.
fn nonce() -> Result<Vec<u8>, IcError> {
    let mut nonce = vec![0; 16];
    getrandom_02::getrandom(&mut nonce)
        .map_err(|err| IcError::Transport(format!("no randomness for a nonce: {err}")))?;
    Ok(nonce)
}

#[cfg(target_arch = "wasm32")]
fn now_nanos() -> u64 {
    worker::Date::now().as_millis().saturating_mul(1_000_000)
}

#[cfg(not(target_arch = "wasm32"))]
fn now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos() as u64)
}

#[cfg(target_arch = "wasm32")]
async fn sleep(millis: u64) {
    worker::Delay::from(Duration::from_millis(millis)).await;
}

/// Native builds only run tests, which drive each future on `block_on`.
#[cfg(not(target_arch = "wasm32"))]
async fn sleep(millis: u64) {
    std::thread::sleep(Duration::from_millis(millis));
}
