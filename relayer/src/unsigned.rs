//! The unsigned bytes of each new Litecoin variant. The canister records a variant before it
//! signs its inputs in batches, and finishes a partly signed one only when `sign_lock` or
//! `sign_unlock` gets the same transaction again, which the canister does not store. A lost entry
//! only leaves the variant to be replaced once the sign budget admits a new one.

use std::future::Future;

use anyhow::{Context as _, anyhow};
use candid::CandidType;
use serde::Deserialize;
use worker::kv::KvStore;

use crate::{http::Budget, litecoin::display_hex};

/// How long an unsigned variant is kept after it was built.
pub const UNSIGNED_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// What `sign_lock` or `sign_unlock` took for one variant. A lock has no `scroll_txs`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UnsignedTx {
    pub tx: Vec<u8>,
    pub spell: Vec<u8>,
    pub scroll_txs: Vec<Vec<u8>>,
}

/// Where unsigned variants live between ticks, by txid.
pub trait Unsigned {
    fn get(&self, txid: &[u8; 32]) -> impl Future<Output = anyhow::Result<Option<UnsignedTx>>>;

    fn put(&self, txid: &[u8; 32], tx: &UnsignedTx) -> impl Future<Output = anyhow::Result<()>>;
}

/// The KV key of an unsigned variant: `tx:` and the display-order txid.
pub fn key(txid: &[u8; 32]) -> String {
    format!("tx:{}", display_hex(txid))
}

/// [`Unsigned`] in a Workers KV namespace, with every operation counted against `budget`.
pub struct KvUnsigned<'a, H> {
    kv: KvStore,
    budget: &'a Budget<H>,
}

impl<'a, H> KvUnsigned<'a, H> {
    pub fn new(kv: KvStore, budget: &'a Budget<H>) -> Self {
        Self { kv, budget }
    }
}

impl<H> Unsigned for KvUnsigned<'_, H> {
    async fn get(&self, txid: &[u8; 32]) -> anyhow::Result<Option<UnsignedTx>> {
        self.budget.charge()?;
        let Some(bytes) = self
            .kv
            .get(&key(txid))
            .bytes()
            .await
            .map_err(|err| anyhow!("{err}"))
            .context("reading an unsigned variant")?
        else {
            return Ok(None);
        };
        Ok(Some(
            candid::decode_one(&bytes).context("decoding an unsigned variant")?,
        ))
    }

    async fn put(&self, txid: &[u8; 32], tx: &UnsignedTx) -> anyhow::Result<()> {
        self.budget.charge()?;
        let bytes = candid::encode_one(tx)?;
        self.kv
            .put_bytes(&key(txid), &bytes)
            .map_err(|err| anyhow!("{err}"))?
            .expiration_ttl(UNSIGNED_TTL_SECS)
            .execute()
            .await
            .map_err(|err| anyhow!("{err}"))
            .context("storing an unsigned variant")
    }
}
