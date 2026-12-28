//! Charms records the relayer has already read, and the next block a bounded log scan resumes
//! from. Losing either only repeats Ethereum reads.

use std::future::Future;

use anyhow::{Context as _, anyhow};
use worker::kv::KvStore;

use crate::{ethereum::EthRecord, http::Budget};

/// Records and scan cursors kept between ticks.
pub trait Records {
    fn get(&self, tx_id: &[u8; 32]) -> impl Future<Output = anyhow::Result<Option<EthRecord>>>;

    fn put(&self, tx_id: &[u8; 32], record: &EthRecord)
    -> impl Future<Output = anyhow::Result<()>>;

    fn cursor(&self, tx_id: &[u8; 32]) -> impl Future<Output = anyhow::Result<Option<u64>>>;

    fn set_cursor(&self, tx_id: &[u8; 32], to: u64) -> impl Future<Output = anyhow::Result<()>>;

    /// Cached gas-wallet hashes of `order`, and the nonce the cache was read through.
    fn order_hashes(
        &self,
        order: u64,
    ) -> impl Future<Output = anyhow::Result<Option<(u64, Vec<[u8; 32]>)>>>;

    fn set_order_hashes(
        &self,
        order: u64,
        nonce: u64,
        hashes: &[[u8; 32]],
    ) -> impl Future<Output = anyhow::Result<()>>;

    /// Subrequests still available for Ethereum reads and the cursor write that follows them.
    fn spare(&self) -> u32;
}

/// [`Records`] in a Workers KV namespace, with every operation counted against `budget`.
pub struct KvRecords<'a, H> {
    kv: KvStore,
    budget: &'a Budget<H>,
}

impl<'a, H> KvRecords<'a, H> {
    pub fn new(kv: KvStore, budget: &'a Budget<H>) -> Self {
        Self { kv, budget }
    }
}

fn record_key(tx_id: &[u8; 32]) -> String {
    format!("ethrec:{}", hex::encode(tx_id))
}

fn cursor_key(tx_id: &[u8; 32]) -> String {
    format!("ethscan:{}", hex::encode(tx_id))
}

fn hashes_key(order: u64) -> String {
    format!("ethhash:{order}")
}

impl<H> Records for KvRecords<'_, H> {
    async fn get(&self, tx_id: &[u8; 32]) -> anyhow::Result<Option<EthRecord>> {
        self.budget.charge()?;
        let Some(bytes) = self
            .kv
            .get(&record_key(tx_id))
            .bytes()
            .await
            .map_err(|err| anyhow!("{err}"))
            .context("reading a Charms record")?
        else {
            return Ok(None);
        };
        let (anchor, spell): ([u8; 32], Vec<u8>) =
            candid::decode_one(&bytes).context("decoding a Charms record")?;
        Ok(Some(EthRecord { anchor, spell }))
    }

    async fn put(&self, tx_id: &[u8; 32], record: &EthRecord) -> anyhow::Result<()> {
        self.budget.charge()?;
        let bytes = candid::encode_one((record.anchor, record.spell.as_slice()))?;
        self.kv
            .put_bytes(&record_key(tx_id), &bytes)
            .map_err(|err| anyhow!("{err}"))?
            .execute()
            .await
            .map_err(|err| anyhow!("{err}"))
            .context("storing a Charms record")
    }

    async fn cursor(&self, tx_id: &[u8; 32]) -> anyhow::Result<Option<u64>> {
        self.budget.charge()?;
        let Some(text) = self
            .kv
            .get(&cursor_key(tx_id))
            .text()
            .await
            .map_err(|err| anyhow!("{err}"))
            .context("reading a log scan cursor")?
        else {
            return Ok(None);
        };
        Ok(Some(text.parse().context("a log scan cursor")?))
    }

    async fn set_cursor(&self, tx_id: &[u8; 32], to: u64) -> anyhow::Result<()> {
        self.budget.charge()?;
        self.kv
            .put(&cursor_key(tx_id), to.to_string())
            .map_err(|err| anyhow!("{err}"))?
            .execute()
            .await
            .map_err(|err| anyhow!("{err}"))
            .context("storing a log scan cursor")
    }

    async fn order_hashes(&self, order: u64) -> anyhow::Result<Option<(u64, Vec<[u8; 32]>)>> {
        self.budget.charge()?;
        let Some(bytes) = self
            .kv
            .get(&hashes_key(order))
            .bytes()
            .await
            .map_err(|err| anyhow!("{err}"))
            .context("reading cached gas-wallet hashes")?
        else {
            return Ok(None);
        };
        candid::decode_one(&bytes)
            .map(Some)
            .context("decoding cached gas-wallet hashes")
    }

    async fn set_order_hashes(
        &self,
        order: u64,
        nonce: u64,
        hashes: &[[u8; 32]],
    ) -> anyhow::Result<()> {
        self.budget.charge()?;
        let bytes = candid::encode_one((nonce, hashes))?;
        self.kv
            .put_bytes(&hashes_key(order), &bytes)
            .map_err(|err| anyhow!("{err}"))?
            .execute()
            .await
            .map_err(|err| anyhow!("{err}"))
            .context("storing cached gas-wallet hashes")
    }

    fn spare(&self) -> u32 {
        self.budget.remaining()
    }
}
