//! Cloudflare Worker that drives zkLTC bridge orders. The bridge canister is the source of
//! truth; the relayer keeps only caches in Workers KV: a destination hint per deposit address
//! until the canister stores the route, the unsigned bytes of each Litecoin variant it builds,
//! and Charms records plus log-scan cursors so a later tick does not repeat Ethereum reads.
//!
//! Exposes:
//! - Cron Trigger (`#[event(scheduled)]`): runs one tick, which credits deposits, drives every
//!   order, and broadcasts what the canister signed, then logs what it did.
//! - `GET /health` (`#[event(fetch)]`): reports the relayer's non-secret configuration.
//! - `POST /destinations` (`#[event(fetch)]`): keeps the destination the UI opened a route to.

pub mod beacon;
pub mod blobs;
pub mod bridge;
pub mod config;
pub mod destinations;
pub mod engine;
pub mod ethereum;
#[cfg(test)]
mod fake_http;
pub mod fees;
pub mod finality;
pub mod hints;
pub mod http;
pub mod ic;
pub mod litecoin;
pub mod prover;
pub mod records;
pub mod relay;
pub mod unsigned;

use serde::Serialize;
use worker::{
    ByteStream, Context, Date, Env, Method, Request, Response, ScheduleContext, ScheduledEvent,
    console_error, console_log, event,
};

use crate::{
    config::Config,
    destinations::{CORS, PREFLIGHT, Reply},
    http::FetchHttp,
    ic::agent::principal_of,
};

/// The Workers KV namespace that holds destination hints and unsigned variants.
const HINTS: &str = "HINTS";

#[derive(Serialize)]
struct Health {
    enabled: bool,
    bridge_canister_id: Option<String>,
    /// The principal the bridge must allow-list as its relayer.
    relayer_principal: Option<String>,
    ic_url: Option<String>,
    max_subrequests: Option<u32>,
}

fn load_config(env: &Env) -> Result<Config, String> {
    Config::parse(|key| {
        env.var(key)
            .or_else(|_| env.secret(key))
            .ok()
            .map(|value| value.to_string())
    })
    .map_err(|err| err.to_string())
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> worker::Result<Response> {
    match (req.method(), req.path().as_str()) {
        (Method::Get, "/health") => health(&env),
        (Method::Options, destinations::PATH) => {
            let mut response = Response::empty()?.with_status(204);
            for (name, value) in CORS.iter().chain(&PREFLIGHT) {
                response.headers_mut().set(name, value)?;
            }
            Ok(response)
        }
        (Method::Post, destinations::PATH) => {
            let declared = req
                .headers()
                .get("Content-Length")?
                .and_then(|length| length.parse::<usize>().ok());
            if declared.is_some_and(|length| length > destinations::MAX_BODY) {
                return respond(destinations::too_large());
            }
            let body = match req.inner().body() {
                Some(stream) => destinations::read_body(ByteStream::from(stream)).await?,
                None => Ok(Vec::new()),
            };
            match body {
                Ok(body) => respond(register(&env, &body).await),
                Err(reply) => respond(reply),
            }
        }
        (_, destinations::PATH) => {
            let mut response = respond(destinations::not_allowed())?;
            response.headers_mut().set("Allow", "POST, OPTIONS")?;
            Ok(response)
        }
        _ => Response::error("Not Found", 404),
    }
}

fn health(env: &Env) -> worker::Result<Response> {
    let live = load_config(env).map_err(worker::Error::RustError)?.live;
    Response::from_json(&Health {
        enabled: live.is_some(),
        bridge_canister_id: live.as_ref().map(|live| live.bridge.to_text()),
        relayer_principal: live
            .as_ref()
            .map(|live| principal_of(&live.identity_seed).to_text()),
        ic_url: live.as_ref().map(|live| live.ic_url.clone()),
        max_subrequests: live.as_ref().map(|live| live.max_subrequests),
    })
}

async fn register(env: &Env, body: &[u8]) -> Reply {
    let live = match load_config(env) {
        Ok(Config { live: Some(live) }) => live,
        Ok(Config { live: None }) => return destinations::disabled(),
        Err(err) => return destinations::misconfigured(&anyhow::anyhow!(err)),
    };
    match env.kv(HINTS) {
        Ok(kv) => relay::register(&live, FetchHttp, kv, body).await,
        Err(err) => destinations::misconfigured(&anyhow::anyhow!("the {HINTS} binding: {err}")),
    }
}

fn respond(reply: Reply) -> worker::Result<Response> {
    let mut response = Response::from_json(&reply.body)?.with_status(reply.status);
    for (name, value) in CORS {
        response.headers_mut().set(name, value)?;
    }
    if let Some(secs) = reply.retry_after {
        response
            .headers_mut()
            .set("Retry-After", &secs.to_string())?;
    }
    Ok(response)
}

#[event(scheduled)]
async fn scheduled(event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    let cron = event.cron();
    let live = match load_config(&env) {
        Ok(Config { live: Some(live) }) => live,
        Ok(Config { live: None }) => return console_log!("cron {cron}: disabled"),
        Err(err) => return console_error!("cron {cron}: {err}"),
    };
    let kv = match env.kv(HINTS) {
        Ok(kv) => kv,
        Err(err) => return console_error!("cron {cron}: the {HINTS} binding: {err}"),
    };
    let now_ns = Date::now().as_millis().saturating_mul(1_000_000);
    match relay::invoke(&live, FetchHttp, kv, now_ns).await {
        Ok(ran) => {
            for entry in &ran.report.entries {
                console_log!("{entry}");
            }
            let summary = format!(
                "cron {cron}: {} actions, {} subrequests{}",
                ran.report.entries.len(),
                ran.subrequests,
                if ran.report.ended_early {
                    ", out of subrequests"
                } else {
                    ""
                }
            );
            match ran.report.failed() {
                true => console_error!("{summary}, with failures"),
                false => console_log!("{summary}"),
            }
        }
        Err(err) => console_error!("cron {cron}: {err:#}"),
    }
}
