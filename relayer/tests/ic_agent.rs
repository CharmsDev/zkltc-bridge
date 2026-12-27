//! `IcAgent` against a fake boundary node. The node refuses a request whose signature does not
//! verify, as a real one does, and answers with certificates it signs, so each test sets what
//! the node certifies and checks what the agent returns.

use std::{
    cell::RefCell,
    collections::VecDeque,
    time::{SystemTime, UNIX_EPOCH},
};

use candid::Principal;
use ed25519_dalek::{Signature, SigningKey, Verifier as _, VerifyingKey};
use futures::executor::block_on;
use ic_certification::{Certificate, Delegation, HashTree, fork, labeled, leaf};
use ic_transport_types::{
    Envelope, EnvelopeContent, ReadStateResponse, RejectCode, RejectResponse, RequestId,
    TransportCallResponse,
};
use ic_verify_bls_signature::PrivateKey;
use serde_bytes::ByteBuf;
use zkltc_bridge_relayer::{
    http::{Http, HttpError, Request, Response},
    ic::{
        Canister, IcError,
        agent::{IcAgent, IcConfig, RootKey},
    },
};

const SEED: [u8; 32] = [7; 32];
const URL: &str = "https://node.example";
const POLLS: u32 = 3;
const ED25519_DER_PREFIX: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
/// The time window `IcAgent` allows a certificate's `/time`, in seconds either side of now.
const WINDOW_SECS: i64 = 300;

fn canister() -> Principal {
    Principal::from_text("jgsgy-rqaaa-aaaay-aagka-cai").unwrap()
}

fn other_canister() -> Principal {
    Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai").unwrap()
}

fn bls_key(byte: u8) -> PrivateKey {
    let mut raw = [0; 32];
    raw[31] = byte;
    PrivateKey::deserialize(&raw).unwrap()
}

fn root() -> PrivateKey {
    bls_key(1)
}

fn der(key: &PrivateKey) -> Vec<u8> {
    [
        &RootKey::mainnet().as_bytes()[..37],
        &key.public_key().serialize(),
    ]
    .concat()
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn uleb(value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    leb128::write::unsigned(&mut out, value).unwrap();
    out
}

fn time_leaf(skew_secs: i64) -> HashTree {
    let nanos = (now_secs() + skew_secs) as u64 * 1_000_000_000;
    labeled(b"time", leaf(uleb(nanos)))
}

fn signed(tree: HashTree, key: &PrivateKey, delegation: Option<Delegation>) -> Vec<u8> {
    let message = [b"\x0dic-state-root".as_slice(), &tree.digest()].concat();
    let certificate = Certificate {
        tree,
        signature: key.sign(&message).serialize().to_vec(),
        delegation,
    };
    serde_cbor_2::to_vec(&certificate).unwrap()
}

/// What signs a certificate.
#[derive(Clone, Copy)]
enum Signer {
    Root,
    /// A key that is not the root key the agent trusts.
    Stranger,
    /// A subnet key the root key delegates to, for the canisters from `covers` to itself.
    Subnet {
        covers: Principal,
    },
}

#[derive(Clone, Copy)]
struct Cert {
    /// Seconds from now of the certificate's `/time`.
    skew_secs: i64,
    signer: Signer,
}

const VALID: Cert = Cert {
    skew_secs: 0,
    signer: Signer::Root,
};

enum Status {
    Processing,
    Replied(Vec<u8>),
    Rejected(u64, &'static str),
}

/// The node's answer to the next request.
enum Answer {
    /// HTTP 202 to a call.
    Accepted,
    NonReplicated(RejectCode, &'static str),
    /// The request's status, certified. A call gets it as a v3 reply, a poll as a `read_state`
    /// reply.
    Certified(Status, Cert),
}

fn certificate(request_id: &RequestId, status: &Status, cert: Cert) -> Vec<u8> {
    let entries = match status {
        Status::Processing => labeled(b"status", leaf(b"processing".to_vec())),
        Status::Replied(reply) => fork(
            labeled(b"reply", leaf(reply.clone())),
            labeled(b"status", leaf(b"replied".to_vec())),
        ),
        Status::Rejected(code, message) => fork(
            fork(
                labeled(b"reject_code", leaf(uleb(*code))),
                labeled(b"reject_message", leaf(message.as_bytes().to_vec())),
            ),
            labeled(b"status", leaf(b"rejected".to_vec())),
        ),
    };
    let tree = fork(
        labeled(b"request_status", labeled(request_id.as_slice(), entries)),
        time_leaf(cert.skew_secs),
    );
    match cert.signer {
        Signer::Root => signed(tree, &root(), None),
        Signer::Stranger => signed(tree, &bls_key(2), None),
        Signer::Subnet { covers } => {
            let subnet = bls_key(3);
            let id = b"subnet-1".to_vec();
            let ranges = serde_cbor_2::to_vec(&vec![(
                ByteBuf::from(covers.as_slice()),
                ByteBuf::from(covers.as_slice()),
            )])
            .unwrap();
            let delegation_tree = fork(
                labeled(
                    b"subnet",
                    labeled(
                        id.as_slice(),
                        fork(
                            labeled(b"canister_ranges", leaf(ranges)),
                            labeled(b"public_key", leaf(der(&subnet))),
                        ),
                    ),
                ),
                time_leaf(0),
            );
            let delegation = Delegation {
                subnet_id: id,
                certificate: signed(delegation_tree, &root(), None),
            };
            signed(tree, &subnet, Some(delegation))
        }
    }
}

/// Whether the envelope is signed by its sender's key over its request id, which is what a
/// boundary node accepts.
fn signed_by_sender(envelope: &Envelope) -> bool {
    let (Some(public_key), Some(signature)) = (&envelope.sender_pubkey, &envelope.sender_sig)
    else {
        return false;
    };
    let Some(key) = public_key
        .strip_prefix(ED25519_DER_PREFIX)
        .and_then(|key| VerifyingKey::from_bytes(key.try_into().ok()?).ok())
    else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    *envelope.content.sender() == Principal::self_authenticating(public_key)
        && key
            .verify(&envelope.content.to_request_id().signable(), &signature)
            .is_ok()
}

struct Seen {
    url: String,
    envelope: Envelope<'static>,
}

struct Node {
    answers: RefCell<VecDeque<Answer>>,
    seen: RefCell<Vec<Seen>>,
}

impl Node {
    fn new(answers: impl IntoIterator<Item = Answer>) -> Self {
        Self {
            answers: RefCell::new(answers.into_iter().collect()),
            seen: RefCell::default(),
        }
    }

    fn urls(&self) -> Vec<String> {
        self.seen
            .borrow()
            .iter()
            .map(|seen| seen.url.clone())
            .collect()
    }
}

fn cbor(value: &impl serde::Serialize) -> Vec<u8> {
    serde_cbor_2::to_vec(value).unwrap()
}

impl Http for Node {
    async fn send(&self, request: Request) -> Result<Response, HttpError> {
        let envelope: Envelope<'static> = serde_cbor_2::from_slice(&request.body).unwrap();
        let valid = signed_by_sender(&envelope);
        let request_id = match envelope.content.as_ref() {
            EnvelopeContent::ReadState { paths, .. } => {
                RequestId::new(paths[0][1].as_bytes().try_into().unwrap())
            }
            content => content.to_request_id(),
        };
        self.seen.borrow_mut().push(Seen {
            url: request.url.clone(),
            envelope,
        });
        if !valid {
            return Ok(Response {
                status: 400,
                body: b"invalid signature".to_vec(),
            });
        }
        let answer = self.answers.borrow_mut().pop_front();
        Ok(match answer.expect("a request the test did not expect") {
            Answer::Accepted => Response {
                status: 202,
                body: Vec::new(),
            },
            Answer::NonReplicated(reject_code, message) => Response {
                status: 200,
                body: cbor(&TransportCallResponse::NonReplicatedRejection(
                    RejectResponse {
                        reject_code,
                        reject_message: message.to_string(),
                        error_code: None,
                    },
                )),
            },
            Answer::Certified(status, cert) => {
                let certificate = certificate(&request_id, &status, cert);
                let body = if request.url.ends_with("/call") {
                    cbor(&TransportCallResponse::Replied { certificate })
                } else {
                    cbor(&ReadStateResponse { certificate })
                };
                Response { status: 200, body }
            }
        })
    }
}

fn agent(node: &Node) -> IcAgent<&Node> {
    IcAgent::new(
        node,
        IcConfig {
            url: format!("{URL}/"),
            identity_seed: SEED,
            root_key: RootKey::from_der(der(&root())).unwrap(),
            polls: POLLS,
            poll_delay_ms: 0,
        },
    )
}

fn call(node: &Node) -> Result<Vec<u8>, IcError> {
    block_on(agent(node).call(canister(), "order", b"DIDL\x00\x01\x78\x07".to_vec()))
}

fn replied(cert: Cert) -> Answer {
    Answer::Certified(Status::Replied(b"DIDL\x00\x00".to_vec()), cert)
}

fn call_url() -> String {
    format!("{URL}/api/v3/canister/{}/call", canister())
}

fn read_state_url() -> String {
    format!("{URL}/api/v2/canister/{}/read_state", canister())
}

#[test]
fn a_certified_reply_is_returned() {
    let node = Node::new([replied(VALID)]);

    assert_eq!(call(&node), Ok(b"DIDL\x00\x00".to_vec()));
    assert_eq!(node.urls(), [call_url()]);
}

#[test]
fn an_accepted_call_polls_read_state_until_replied() {
    let node = Node::new([
        Answer::Accepted,
        Answer::Certified(Status::Processing, VALID),
        replied(VALID),
    ]);

    assert_eq!(call(&node), Ok(b"DIDL\x00\x00".to_vec()));
    assert_eq!(
        node.urls(),
        [call_url(), read_state_url(), read_state_url()]
    );
    let seen = node.seen.borrow();
    let call_id = seen[0].envelope.content.to_request_id();
    for poll in &seen[1..] {
        let EnvelopeContent::ReadState { paths, sender, .. } = poll.envelope.content.as_ref()
        else {
            panic!("a poll that is not a read_state");
        };
        assert_eq!(*sender, agent(&node).caller());
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0][0].as_bytes(), b"request_status");
        assert_eq!(paths[0][1].as_bytes(), call_id.as_slice());
    }
}

#[test]
fn a_rejected_call_is_a_reject() {
    let certified = Node::new([Answer::Certified(
        Status::Rejected(5, "canister trapped"),
        VALID,
    )]);
    let unreplicated = Node::new([Answer::NonReplicated(
        RejectCode::DestinationInvalid,
        "no such canister",
    )]);

    assert_eq!(
        call(&certified),
        Err(IcError::Reject {
            code: 5,
            message: "canister trapped".to_string()
        })
    );
    assert_eq!(
        call(&unreplicated),
        Err(IcError::Reject {
            code: 3,
            message: "no such canister".to_string()
        })
    );
}

#[test]
fn a_certificate_under_another_root_key_is_refused() {
    let node = Node::new([replied(Cert {
        signer: Signer::Stranger,
        ..VALID
    })]);

    assert!(matches!(call(&node), Err(IcError::Certificate(_))));
}

#[test]
fn a_certificate_outside_the_time_window_is_refused() {
    for (skew_secs, inside) in [
        (-WINDOW_SECS + 60, true),
        (WINDOW_SECS - 60, true),
        (-WINDOW_SECS - 60, false),
        (WINDOW_SECS + 60, false),
    ] {
        let node = Node::new([replied(Cert { skew_secs, ..VALID })]);
        let reply = call(&node);
        if inside {
            assert!(reply.is_ok(), "{skew_secs}s: {reply:?}");
        } else {
            assert!(
                matches!(reply, Err(IcError::Certificate(_))),
                "{skew_secs}s: {reply:?}"
            );
        }
    }
}

#[test]
fn a_delegation_must_cover_the_canister() {
    let covering = Node::new([replied(Cert {
        signer: Signer::Subnet { covers: canister() },
        ..VALID
    })]);
    let elsewhere = Node::new([replied(Cert {
        signer: Signer::Subnet {
            covers: other_canister(),
        },
        ..VALID
    })]);

    assert_eq!(call(&covering), Ok(b"DIDL\x00\x00".to_vec()));
    assert!(matches!(call(&elsewhere), Err(IcError::Certificate(_))));
}

#[test]
fn polling_stops_with_timeout_after_its_attempts() {
    let node = Node::new(
        std::iter::once(Answer::Accepted)
            .chain((0..POLLS).map(|_| Answer::Certified(Status::Processing, VALID))),
    );

    assert_eq!(call(&node), Err(IcError::Timeout));
    assert_eq!(node.seen.borrow().len(), 1 + POLLS as usize);
}

#[test]
fn calls_are_signed_by_the_seed_identity() {
    let node = Node::new([replied(VALID)]);
    let agent = agent(&node);
    block_on(agent.call(canister(), "order", Vec::new())).unwrap();

    let seen = node.seen.borrow();
    let envelope = &seen[0].envelope;
    let public_key = envelope.sender_pubkey.clone().unwrap();
    let seed_key = SigningKey::from_bytes(&SEED).verifying_key();
    assert_eq!(
        public_key,
        [ED25519_DER_PREFIX, seed_key.as_bytes()].concat()
    );
    assert_eq!(
        *envelope.content.sender(),
        Principal::self_authenticating(&public_key)
    );
    assert_eq!(agent.caller(), Principal::self_authenticating(&public_key));
    let signature = Signature::from_slice(envelope.sender_sig.as_deref().unwrap()).unwrap();
    seed_key
        .verify(&envelope.content.to_request_id().signable(), &signature)
        .unwrap();
}

#[test]
fn identical_calls_carry_distinct_nonces() {
    let node = Node::new([replied(VALID), replied(VALID)]);
    let agent = agent(&node);
    for _ in 0..2 {
        block_on(agent.call(canister(), "order", Vec::new())).unwrap();
    }

    let seen = node.seen.borrow();
    let nonces: Vec<Vec<u8>> = seen
        .iter()
        .map(|seen| match seen.envelope.content.as_ref() {
            EnvelopeContent::Call { nonce, .. } => nonce.clone().unwrap(),
            other => panic!("not a call: {other:?}"),
        })
        .collect();
    assert_ne!(nonces[0], nonces[1]);
    assert_ne!(
        seen[0].envelope.content.to_request_id(),
        seen[1].envelope.content.to_request_id()
    );
}
