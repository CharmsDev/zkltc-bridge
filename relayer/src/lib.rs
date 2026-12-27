//! Cloudflare Worker that drives zkLTC bridge orders. The bridge canister is the source of
//! truth; the relayer's only state is a destination hint per deposit address, in Workers KV,
//! until the canister stores the route.
//!
//! Exposes:
//! - Cron Trigger (`#[event(scheduled)]`): runs one tick, which credits deposits, drives every
//!   order, and broadcasts what the canister signed, then logs what it did.
//! - `GET /health` (`#[event(fetch)]`): reports the relayer's non-secret configuration.

pub mod beacon;
pub mod blobs;
pub mod bridge;
pub mod config;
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
pub mod relay;

use serde::Serialize;
use worker::{
    Context, Date, Env, Method, Request, Response, ScheduleContext, ScheduledEvent, console_error,
    console_log, event,
};

use crate::{
    config::Config,
    http::FetchHttp,
    ic::agent::principal_of,
};

/// The Workers KV namespace that holds destination hints.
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
