//! `POST /destinations`, where the UI sends each destination it opens a route to. DESIGN.md
//! (Relayer) pins the request and every response; the UI depends on them.

use std::pin::pin;

use futures::{Stream, TryStreamExt as _};
use serde::Serialize;

use crate::{
    bridge::{
        CallError,
        types::{BridgeError, DestinationArg, RouteView},
    },
    hints::RegisterError,
};

pub const PATH: &str = "/destinations";

/// The largest request body, in bytes. A destination address is under 100 characters.
pub const MAX_BODY: usize = 1_024;

/// Seconds a `503` asks the UI to wait before it sends the destination again.
pub const RETRY_AFTER_SECS: u32 = 60;

/// Headers on every response from `PATH`, including the preflight.
pub const CORS: [(&str, &str); 1] = [("Access-Control-Allow-Origin", "*")];

/// Headers the `OPTIONS` preflight adds to `CORS`.
pub const PREFLIGHT: [(&str, &str); 3] = [
    ("Access-Control-Allow-Methods", "POST, OPTIONS"),
    ("Access-Control-Allow-Headers", "Content-Type"),
    ("Access-Control-Max-Age", "86400"),
];

/// One response: a status and a JSON body, with `Retry-After` on a `503`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub body: serde_json::Value,
    pub retry_after: Option<u32>,
}

#[derive(Serialize)]
struct Accepted<'a> {
    deposit_address: &'a str,
    destination: &'a str,
}

/// The `200` body: the route's deposit address and its destination, as the canister prints
/// them.
pub fn accepted(route: &RouteView) -> Reply {
    Reply {
        status: 200,
        body: serde_json::json!(Accepted {
            deposit_address: &route.deposit_address,
            destination: &route.destination,
        }),
        retry_after: None,
    }
}

fn error(status: u16, message: impl Into<String>) -> Reply {
    Reply {
        status,
        body: serde_json::json!({ "error": message.into() }),
        retry_after: (status == 503).then_some(RETRY_AFTER_SECS),
    }
}

/// The body whose chunks `chunks` yields, or `too_large()` as soon as more than `MAX_BODY` bytes
/// arrive, without reading the rest.
pub async fn read_body<E>(
    chunks: impl Stream<Item = Result<Vec<u8>, E>>,
) -> Result<Result<Vec<u8>, Reply>, E> {
    let mut chunks = pin!(chunks);
    let mut body = Vec::new();
    while let Some(chunk) = chunks.try_next().await? {
        if body.len() + chunk.len() > MAX_BODY {
            return Ok(Err(too_large()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Ok(body))
}

/// The destination in `body`, `{"Ethereum": "0x…"}` or `{"Litecoin": "ltc1…"}`.
pub fn parse(body: &[u8]) -> Result<DestinationArg, Reply> {
    if body.len() > MAX_BODY {
        return Err(too_large());
    }
    serde_json::from_slice(body).map_err(|err| {
        error(
            400,
            format!(r#"expected {{"Ethereum": "0x…"}} or {{"Litecoin": "ltc1…"}}: {err}"#),
        )
    })
}

/// `200` for a registration, `400` for a rejected destination, `503` while the canister
/// waits for its root key, and `502` for any other failure.
pub fn reply(result: Result<RouteView, RegisterError>) -> Reply {
    match result {
        Ok(route) => accepted(&route),
        Err(RegisterError::Route(CallError::Bridge(BridgeError::Rejected(reason)))) => {
            error(400, reason)
        }
        Err(RegisterError::Route(CallError::Bridge(BridgeError::Waiting(reason)))) => {
            error(503, reason)
        }
        Err(RegisterError::Route(err)) => error(502, format!("open_route: {err}")),
        Err(RegisterError::Store(err)) => error(502, format!("{err:#}")),
    }
}

/// The response to a body over `MAX_BODY` bytes.
pub fn too_large() -> Reply {
    error(413, format!("the body is over {MAX_BODY} bytes"))
}

/// The response while the relayer has no bridge configured.
pub fn disabled() -> Reply {
    error(503, "the relayer is not configured")
}

/// The response when the relayer's own configuration is broken.
pub fn misconfigured(err: &anyhow::Error) -> Reply {
    error(500, format!("{err:#}"))
}

/// The response to a method other than `POST` or `OPTIONS`.
pub fn not_allowed() -> Reply {
    error(405, "use POST")
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use futures::{StreamExt as _, executor::block_on, stream};

    use super::*;
    use crate::{
        bridge::types::{DepositAddress, Destination, EthAddress, PublicKey, Route, RouteId},
        ic::IcError,
    };

    fn route() -> RouteView {
        RouteView {
            id: RouteId([1; 32]),
            destination: "0xd0d0".to_string(),
            deposit_address: "ltc1qdeposit".to_string(),
            route: Route {
                dest: Destination::Ethereum(EthAddress([0xd0; 20])),
                deposit: DepositAddress::Litecoin(vec![0, 20]),
                deposit_key: PublicKey([2; 33]),
            },
            quote: None,
        }
    }

    #[test]
    fn parses_both_destination_kinds() {
        assert_eq!(
            parse(br#"{"Ethereum": "0xd0"}"#),
            Ok(DestinationArg::Ethereum("0xd0".to_string()))
        );
        assert_eq!(
            parse(br#"{"Litecoin": "ltc1q"}"#),
            Ok(DestinationArg::Litecoin("ltc1q".to_string()))
        );
    }

    #[test]
    fn refuses_other_bodies() {
        for body in [
            &b""[..],
            b"0xd0",
            br#"{"Bitcoin": "bc1q"}"#,
            br#"{"Ethereum": 7}"#,
        ] {
            let reply = parse(body).unwrap_err();
            assert_eq!(reply.status, 400, "{}", String::from_utf8_lossy(body));
            assert!(reply.body["error"].is_string());
        }
        let long = format!(r#"{{"Litecoin": "{}"}}"#, "q".repeat(MAX_BODY));
        assert_eq!(parse(long.as_bytes()).unwrap_err().status, 413);
    }

    #[test]
    fn stops_reading_a_body_once_it_passes_the_limit() {
        let read = |chunks: Vec<Vec<u8>>| {
            block_on(read_body(stream::iter(chunks).map(Ok::<_, ()>))).unwrap()
        };
        assert_eq!(
            read(vec![b"{\"Ethereum\"".to_vec(), b": \"0xd0\"}".to_vec()]),
            Ok(br#"{"Ethereum": "0xd0"}"#.to_vec())
        );
        assert_eq!(read(vec![]), Ok(Vec::new()));
        assert_eq!(
            read(vec![vec![b'q'; MAX_BODY - 1], vec![b'q']]),
            Ok(vec![b'q'; MAX_BODY])
        );
        assert_eq!(
            read(vec![vec![b'q'; MAX_BODY], vec![b'q']]),
            Err(too_large())
        );

        let pulled = Cell::new(0);
        let endless = stream::repeat_with(|| {
            pulled.set(pulled.get() + 1);
            Ok::<_, ()>(vec![b'q'; 100])
        });
        assert_eq!(block_on(read_body(endless)), Ok(Err(too_large())));
        assert_eq!(pulled.get(), MAX_BODY / 100 + 1);
        let failing = stream::iter([Ok(b"{".to_vec()), Err("reset")]);
        assert_eq!(block_on(read_body(failing)), Err("reset"));
    }

    #[test]
    fn maps_each_outcome_to_its_status() {
        let ok = reply(Ok(route()));
        assert_eq!(ok.status, 200);
        assert_eq!(
            ok.body,
            serde_json::json!({ "deposit_address": "ltc1qdeposit", "destination": "0xd0d0" })
        );
        assert_eq!(ok.retry_after, None);

        let bridge = |err| reply(Err(RegisterError::Route(CallError::Bridge(err))));
        let rejected = bridge(BridgeError::Rejected("not an address".into()));
        assert_eq!(rejected.status, 400);
        assert_eq!(rejected.body["error"], "not an address");
        let waiting = bridge(BridgeError::Waiting(
            "the root key is not cached yet".into(),
        ));
        assert_eq!((waiting.status, waiting.retry_after), (503, Some(60)));
        assert_eq!(bridge(BridgeError::Unauthorized).status, 502);

        let ic = reply(Err(RegisterError::Route(CallError::Ic(
            IcError::Transport("502".into()),
        ))));
        assert_eq!((ic.status, ic.retry_after), (502, None));
        let store = reply(Err(RegisterError::Store(anyhow::anyhow!("kv down"))));
        assert_eq!(store.status, 502);
        assert_eq!(store.body["error"], "kv down");

        assert_eq!((disabled().status, disabled().retry_after), (503, Some(60)));
        assert_eq!(misconfigured(&anyhow::anyhow!("IC_ROOT_KEY")).status, 500);
        assert_eq!(not_allowed().status, 405);
    }
}
