//! Cloudflare Worker that will drive zkLTC bridge orders. It holds no state of its own: the bridge
//! canister is the source of truth.
//!
//! Exposes:
//! - Cron Trigger (`#[event(scheduled)]`): parses the config. The stub has no work to do.
//! - `GET /health` (`#[event(fetch)]`): reports whether the relayer is enabled.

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

use serde::Serialize;
use worker::{
    Context, Env, Method, Request, Response, ScheduleContext, ScheduledEvent, console_error,
    console_log, event,
};

use crate::config::Config;

#[derive(Serialize)]
struct Health {
    enabled: bool,
    bridge_canister_id: Option<String>,
}

fn load_config(env: &Env) -> Result<Config, String> {
    Config::parse(|key| env.var(key).ok().map(|var| var.to_string()))
        .map_err(|err| format!("invalid BRIDGE_CANISTER_ID: {err}"))
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> worker::Result<Response> {
    if req.method() != Method::Get || req.path() != "/health" {
        return Response::error("Not Found", 404);
    }
    let config = load_config(&env).map_err(worker::Error::RustError)?;
    Response::from_json(&Health {
        enabled: config.bridge_canister_id.is_some(),
        bridge_canister_id: config.bridge_canister_id.map(|id| id.to_text()),
    })
}

#[event(scheduled)]
async fn scheduled(event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    match load_config(&env) {
        Ok(config) => console_log!(
            "cron {}: bridge canister {}, the stub has no work",
            event.cron(),
            config
                .bridge_canister_id
                .map_or("disabled".to_string(), |id| id.to_text())
        ),
        Err(err) => console_error!("cron {}: {err}", event.cron()),
    }
}
