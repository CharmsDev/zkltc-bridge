//! Destinations the UI sends for routes the canister has not stored. The canister stores a
//! route at its first credit, and only when the relayer names the route's destination, so the
//! relayer keeps each destination until then. A hint is untrusted: the canister derives the
//! deposit address from the destination again, so a wrong hint can only fail to credit.

use std::future::Future;

use anyhow::{Context as _, anyhow};
use serde::{Deserialize, Serialize};
use worker::kv::KvStore;

use crate::{
    bridge::{
        BridgeClient, CallError,
        types::{DepositAddress, DestinationArg, EthAddress, RouteView},
    },
    http::Budget,
    ic::Canister,
};

/// How long a hint lives after the UI last sent its destination.
pub const HINT_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// Hints one Workers KV list call returns at most.
const KV_PAGE: u64 = 1_000;

/// What every hint key starts with. Listings take only these keys, so the namespace's other
/// entries cost a listing nothing.
const PREFIX: &str = "hint:";

/// The KV key of the list cursor where the next batch of hints starts.
const CURSOR: &str = "cursor";

/// The destination of the route whose deposit address is `deposit`, as `open_route` prints it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hint {
    pub deposit: DepositAddress,
    pub destination: String,
}

/// Where hints live between ticks.
pub trait Hints {
    /// Up to `limit` hints after those the last call returned. Once a call reaches the last hint,
    /// the next one starts again from the first.
    fn next(&self, limit: usize) -> impl Future<Output = anyhow::Result<Vec<Hint>>>;

    /// Stores `hint`, or renews it for another `HINT_TTL_SECS`.
    fn put(&self, hint: &Hint) -> impl Future<Output = anyhow::Result<()>>;

    fn remove(&self, deposit: &DepositAddress) -> impl Future<Output = anyhow::Result<()>>;
}

/// Why `register` stored no hint.
#[derive(Debug)]
pub enum RegisterError {
    Route(CallError),
    Store(anyhow::Error),
}

/// Asks the canister for the route to `dest` and keeps its destination as the hint for its
/// deposit address. A hint for a route the canister already stores is harmless: a later tick
/// removes it.
pub async fn register<C: Canister>(
    bridge: &BridgeClient<C>,
    hints: &impl Hints,
    dest: DestinationArg,
) -> Result<RouteView, RegisterError> {
    let route = bridge
        .open_route(dest)
        .await
        .map_err(RegisterError::Route)?;
    hints
        .put(&Hint {
            deposit: route.route.deposit.clone(),
            destination: route.destination.clone(),
        })
        .await
        .map_err(RegisterError::Store)?;
    Ok(route)
}

/// The KV key of a hint: `hint:ltc:` and the deposit `scriptPubKey`, or `hint:eth:` and the
/// deposit address, in lowercase hex.
pub fn key(deposit: &DepositAddress) -> String {
    match deposit {
        DepositAddress::Litecoin(script) => format!("{PREFIX}ltc:{}", hex::encode(script)),
        DepositAddress::Ethereum(address) => format!("{PREFIX}eth:{}", hex::encode(address.0)),
    }
}

/// The deposit address `key` names, if it is a hint key.
pub fn parse_key(key: &str) -> Option<DepositAddress> {
    let (chain, bytes) = key.strip_prefix(PREFIX)?.split_once(':')?;
    let bytes = hex::decode(bytes).ok()?;
    match chain {
        "ltc" => Some(DepositAddress::Litecoin(bytes)),
        "eth" => Some(DepositAddress::Ethereum(EthAddress(bytes.try_into().ok()?))),
        _ => None,
    }
}

/// The KV metadata of a hint, which a list call returns with each key.
#[derive(Serialize, Deserialize)]
struct Metadata {
    destination: String,
}

/// [`Hints`] in a Workers KV namespace, with every operation counted against `budget`.
pub struct KvHints<'a, H> {
    kv: KvStore,
    budget: &'a Budget<H>,
}

impl<'a, H> KvHints<'a, H> {
    pub fn new(kv: KvStore, budget: &'a Budget<H>) -> Self {
        Self { kv, budget }
    }

    /// The hints among the next `limit` hint keys from `cursor` on, and the cursor after them
    /// unless the listing reached the last key.
    async fn list(
        &self,
        mut cursor: Option<String>,
        limit: usize,
    ) -> anyhow::Result<(Vec<Hint>, Option<String>)> {
        let mut hints = Vec::new();
        let mut listed = 0;
        while listed < limit {
            self.budget.charge()?;
            let wanted = (limit - listed) as u64;
            let mut list = self
                .kv
                .list()
                .prefix(PREFIX.to_string())
                .limit(KV_PAGE.min(wanted));
            if let Some(cursor) = cursor.take() {
                list = list.cursor(cursor);
            }
            let page = list
                .execute()
                .await
                .map_err(|err| anyhow!("{err}"))
                .context("listing hints")?;
            listed += page.keys.len();
            hints.extend(page.keys.into_iter().filter_map(|key| {
                let metadata: Metadata = serde_json::from_value(key.metadata?).ok()?;
                Some(Hint {
                    deposit: parse_key(&key.name)?,
                    destination: metadata.destination,
                })
            }));
            match page.cursor {
                Some(next) if !page.list_complete => cursor = Some(next),
                _ => return Ok((hints, None)),
            }
        }
        Ok((hints, cursor))
    }
}

impl<H> Hints for KvHints<'_, H> {
    async fn next(&self, limit: usize) -> anyhow::Result<Vec<Hint>> {
        self.budget.charge()?;
        let saved = self
            .kv
            .get(CURSOR)
            .text()
            .await
            .map_err(|err| anyhow!("{err}"))
            .context("reading the hint cursor")?;
        let (hints, cursor) = match self.list(saved.clone(), limit).await {
            Err(_) if saved.is_some() => self.list(None, limit).await?,
            listed => listed?,
        };
        match (cursor, saved) {
            (Some(cursor), _) => {
                self.budget.charge()?;
                self.kv
                    .put(CURSOR, cursor.as_str())
                    .map_err(|err| anyhow!("{err}"))?
                    .execute()
                    .await
                    .map_err(|err| anyhow!("{err}"))
                    .context("saving the hint cursor")?;
            }
            (None, Some(_)) => {
                self.budget.charge()?;
                self.kv
                    .delete(CURSOR)
                    .await
                    .map_err(|err| anyhow!("{err}"))
                    .context("clearing the hint cursor")?;
            }
            (None, None) => {}
        }
        Ok(hints)
    }

    async fn put(&self, hint: &Hint) -> anyhow::Result<()> {
        self.budget.charge()?;
        self.kv
            .put(&key(&hint.deposit), hint.destination.as_str())
            .map_err(|err| anyhow!("{err}"))?
            .metadata(Metadata {
                destination: hint.destination.clone(),
            })
            .map_err(|err| anyhow!("{err}"))?
            .expiration_ttl(HINT_TTL_SECS)
            .execute()
            .await
            .map_err(|err| anyhow!("{err}"))
            .context("storing a hint")
    }

    async fn remove(&self, deposit: &DepositAddress) -> anyhow::Result<()> {
        self.budget.charge()?;
        self.kv
            .delete(&key(deposit))
            .await
            .map_err(|err| anyhow!("{err}"))
            .context("removing a hint")
    }
}

#[cfg(test)]
mod tests {
    use futures::executor::block_on;

    use super::*;
    use crate::{
        bridge::types::{BridgeError, RouteId},
        engine::{
            Ports,
            fakes::{Fakes, TO_ETH, World},
        },
        unsigned,
    };

    const DEST: &str = "0xd0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0";

    fn unstored() -> Fakes {
        let mut world = World::new();
        world.unstore(TO_ETH, DEST);
        Fakes::new(world)
    }

    fn register_dest(fakes: &Fakes, dest: &str) -> Result<RouteView, RegisterError> {
        block_on(register(
            fakes.bridge(),
            fakes.hints(),
            DestinationArg::Ethereum(dest.to_string()),
        ))
    }

    #[test]
    fn registers_the_destination_of_the_route_the_canister_derives() {
        let fakes = unstored();
        let route = register_dest(&fakes, DEST).unwrap();
        assert_eq!(route.id, TO_ETH);
        let world = fakes.world.borrow();
        assert_eq!(
            world.hints.get(&route.route.deposit),
            Some(&DEST.to_string())
        );
        assert!(!world.stores(RouteId(TO_ETH.0)));
    }

    #[test]
    fn a_rejected_destination_stores_no_hint() {
        let fakes = unstored();
        let err = register_dest(&fakes, "0xnot").unwrap_err();
        assert!(matches!(
            err,
            RegisterError::Route(CallError::Bridge(BridgeError::Rejected(_)))
        ));
        assert!(fakes.world.borrow().hints.is_empty());
    }

    #[test]
    fn a_failing_store_fails_the_registration() {
        let fakes = unstored();
        fakes.world.borrow_mut().hints_down = Some("KV is down".to_string());
        let err = register_dest(&fakes, DEST).unwrap_err();
        assert!(matches!(err, RegisterError::Store(_)), "{err:?}");
    }

    #[test]
    fn keys_round_trip_both_deposit_kinds() {
        let litecoin = DepositAddress::Litecoin(vec![0x00, 0x14, 0xab]);
        let ethereum = DepositAddress::Ethereum(EthAddress([0xcd; 20]));
        assert_eq!(key(&litecoin), "hint:ltc:0014ab");
        assert_eq!(key(&ethereum), format!("hint:eth:{}", "cd".repeat(20)));
        assert_eq!(parse_key(&key(&litecoin)), Some(litecoin));
        assert_eq!(parse_key(&key(&ethereum)), Some(ethereum));
    }

    #[test]
    fn foreign_keys_are_not_hints() {
        let unsigned = unsigned::key(&[0xab; 32]);
        for key in [
            "",
            "hint:",
            "hint:ltc",
            "hint:ltc:zz",
            "hint:eth:00",
            "hint:eth:",
            "hint:btc:00",
            "ltc:0014ab",
            CURSOR,
            &unsigned,
        ] {
            assert_eq!(parse_key(key), None, "{key}");
        }
        assert!(!CURSOR.starts_with(PREFIX));
        assert!(!unsigned.starts_with(PREFIX));
    }
}
