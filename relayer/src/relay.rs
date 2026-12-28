//! One invocation: every port built from the config over one subrequest budget, then a cron
//! tick or one `POST /destinations` registration.

use std::{cell::OnceCell, collections::BTreeMap};

use anyhow::{Context as _, anyhow, ensure};
use candid::Principal;
use charms::spell::prove::{
    TeeVmSpellProver, TeeVmTransport, deployment_pins_from, deployment_pins_overridden_by,
};
use charms_client::pins::V16DeploymentPins;
use worker::kv::KvStore;

use crate::{
    beacon::{Beacon, api::BeaconApi},
    blobs::{CharmsBlobs, CyclesWallet, SpellStore},
    bridge::{BridgeClient, types::EthAddress},
    config::Live,
    destinations::{self, Reply},
    engine::{self, Ports, Report, TickConfig},
    ethereum::{Ethereum, rpc::JsonRpc},
    fees::{Coinbase, Prices},
    hints::{self, Hints, KvHints},
    http::{Budget, Http, MAX_RESPONSE_BYTES, Request, host},
    ic::{
        Canister,
        agent::{IcAgent, IcConfig, RootKey},
    },
    litecoin::{Litecoin, esplora::Esplora},
    prover::{CharmsProver, ClaimPlan, Deployment, LockPlan, Prover, SpellTx, TeeVm, UnlockPlan},
    records::{KvRecords, Records},
    unsigned::{KvUnsigned, Unsigned},
};

/// What one invocation did.
pub struct Invocation {
    pub report: Report,
    /// Subrequests the invocation sent, of the `MAX_SUBREQUESTS` budget.
    pub subrequests: u32,
}

/// Runs one tick at `now_ns`, Unix nanoseconds, with every request going through `http` and
/// destination hints and unsigned variants in `kv`.
pub async fn invoke<H: Http>(
    live: &Live,
    http: H,
    kv: KvStore,
    now_ns: u64,
) -> anyhow::Result<Invocation> {
    let http = Budget::new(http, live.max_subrequests);
    let agent = IcAgent::new(&http, ic_config(live)?);
    let bridge = BridgeClient::new(&agent, live.bridge);
    let config =
        (bridge.config().await).map_err(|err| anyhow!("reading the bridge config: {err:?}"))?;
    let deployment = Deployment::from_config(&config)?;
    let pins = pins(live.v16_pins.as_deref())?;
    let teevm = Principal::try_from_slice(pins.teevm_canister_id())
        .context("the Charms pins name no valid teeVM canister")?;
    let ports = Wired {
        bridge,
        litecoin: Esplora::new(&http, &live.esplora_url),
        ethereum: JsonRpc::new(
            &http,
            &live.ethereum_rpc_url,
            EthAddress(deployment.proxy),
            deployment.chain_id,
        ),
        beacon: BeaconApi::new(&http, &live.beacon_url),
        prices: Coinbase::new(&http, &live.price_url),
        prover: LazyProver {
            http: &http,
            app_url: live.zkltc_app_url.as_deref(),
            deployment,
            spells: || {
                TeeVmSpellProver::new(TeeVm::new(&agent, teevm, live.teevm_ledger), pins.clone())
            },
            built: OnceCell::new(),
        },
        spells: CharmsBlobs::new(
            &agent,
            live.charms_blobs,
            live.cycles_wallet.map(|canister| CyclesWallet {
                canister,
                max_cycles: live.blobs_cycles,
            }),
        ),
        unsigned: KvUnsigned::new(kv.clone(), &http),
        records: KvRecords::new(kv.clone(), &http),
        hints: KvHints::new(kv, &http),
    };
    let tick = TickConfig {
        proving: live.proving_fee,
        ..TickConfig::default()
    };
    let report = engine::tick(&ports, &tick, now_ns).await;
    Ok(Invocation {
        report,
        subrequests: http.used(),
    })
}

/// Answers one `POST /destinations` request with `body`: asks the canister for the route and
/// keeps its destination in `kv` until the route's first credit.
pub async fn register<H: Http>(live: &Live, http: H, kv: KvStore, body: &[u8]) -> Reply {
    let dest = match destinations::parse(body) {
        Ok(dest) => dest,
        Err(reply) => return reply,
    };
    let config = match ic_config(live) {
        Ok(config) => config,
        Err(err) => return destinations::misconfigured(&err),
    };
    let http = Budget::new(http, live.max_subrequests);
    let agent = IcAgent::new(&http, config);
    let bridge = BridgeClient::new(&agent, live.bridge);
    destinations::reply(hints::register(&bridge, &KvHints::new(kv, &http), dest).await)
}

fn ic_config(live: &Live) -> anyhow::Result<IcConfig> {
    let mut config = IcConfig::mainnet(live.identity_seed);
    config.url = live.ic_url.clone();
    if let Some(der) = &live.ic_root_key {
        config.root_key =
            RootKey::from_der(der.clone()).map_err(|err| anyhow!("IC_ROOT_KEY: {err}"))?;
    }
    Ok(config)
}

/// The compiled Charms pins, with every pin in `overrides`, `CHARMS_V16_PINS` JSON, replaced.
fn pins(overrides: Option<&str>) -> anyhow::Result<V16DeploymentPins> {
    match overrides {
        Some(json) => deployment_pins_overridden_by(json).context("CHARMS_V16_PINS"),
        None => deployment_pins_from(|_| None),
    }
}

struct Wired<C, L, E, B, P, R, S, K, U, Rec> {
    bridge: BridgeClient<C>,
    litecoin: L,
    ethereum: E,
    beacon: B,
    prices: P,
    prover: R,
    spells: S,
    hints: K,
    unsigned: U,
    records: Rec,
}

impl<C, L, E, B, P, R, S, K, U, Rec> Ports for Wired<C, L, E, B, P, R, S, K, U, Rec>
where
    C: Canister,
    L: Litecoin,
    E: Ethereum,
    B: Beacon,
    P: Prices,
    R: Prover,
    S: SpellStore,
    K: Hints,
    U: Unsigned,
    Rec: Records,
{
    type Ic = C;
    type Litecoin = L;
    type Ethereum = E;
    type Beacon = B;
    type Prices = P;
    type Prover = R;
    type Spells = S;
    type Hints = K;
    type Unsigned = U;
    type Records = Rec;

    fn bridge(&self) -> &BridgeClient<C> {
        &self.bridge
    }

    fn litecoin(&self) -> &L {
        &self.litecoin
    }

    fn ethereum(&self) -> &E {
        &self.ethereum
    }

    fn beacon(&self) -> &B {
        &self.beacon
    }

    fn prices(&self) -> &P {
        &self.prices
    }

    fn prover(&self) -> &R {
        &self.prover
    }

    fn spells(&self) -> &S {
        &self.spells
    }

    fn hints(&self) -> &K {
        &self.hints
    }

    fn unsigned(&self) -> &U {
        &self.unsigned
    }

    fn records(&self) -> &Rec {
        &self.records
    }
}

/// The Charms prover, built on first use: building it downloads the zkLTC app's wasm, which a
/// tick with nothing to prove does not need.
struct LazyProver<'a, H, F, T> {
    http: &'a H,
    app_url: Option<&'a str>,
    deployment: Deployment,
    spells: F,
    built: OnceCell<CharmsProver<T>>,
}

impl<H, F, T> LazyProver<'_, H, F, T>
where
    H: Http,
    F: Fn() -> TeeVmSpellProver<T>,
    T: TeeVmTransport,
{
    async fn get(&self) -> anyhow::Result<&CharmsProver<T>> {
        if let Some(prover) = self.built.get() {
            return Ok(prover);
        }
        let url = self.app_url.context("proving needs ZKLTC_APP_WASM_URL")?;
        let response = self.http.send(Request::get(url)).await?;
        ensure!(
            response.body.len() <= MAX_RESPONSE_BYTES,
            "GET {}: body is over {MAX_RESPONSE_BYTES} bytes",
            host(url)
        );
        ensure!(
            response.status == 200,
            "GET {}: HTTP {}",
            host(url),
            response.status
        );
        let binaries = BTreeMap::from([(self.deployment.zkltc.vk.clone(), response.body)]);
        let prover = CharmsProver::new((self.spells)(), self.deployment.clone(), binaries)?;
        Ok(self.built.get_or_init(|| prover))
    }
}

impl<H, F, T> Prover for LazyProver<'_, H, F, T>
where
    H: Http,
    F: Fn() -> TeeVmSpellProver<T>,
    T: TeeVmTransport,
{
    async fn lock(&self, plan: &LockPlan) -> anyhow::Result<SpellTx> {
        self.get().await?.lock(plan).await
    }

    async fn unlock(&self, plan: &UnlockPlan) -> anyhow::Result<SpellTx> {
        self.get().await?.unlock(plan).await
    }

    async fn claim(&self, plan: &ClaimPlan) -> anyhow::Result<Vec<u8>> {
        self.get().await?.claim(plan).await
    }
}

#[cfg(test)]
mod tests {
    use charms::spell::prove::test_transport::{FakeTeeVm, pins as fake_pins};
    use charms_data::B32;
    use futures::executor::block_on;
    use teevm_core::MAINNET_TEEVM_PRINCIPAL;

    use super::*;
    use crate::{
        config::Config,
        fake_http::{FakeHttp, get_routes},
        prover::{Zkltc, app_vk},
    };

    const APP_URL: &str = "https://apps.example/zkltc.wasm";
    const APP: &[u8] = b"\0asm zkLTC";

    fn live(extra: &[(&str, &str)]) -> Live {
        let mut vars = vec![
            ("BRIDGE_CANISTER_ID", "aaaaa-aa".to_string()),
            ("RELAYER_IDENTITY", "11".repeat(32)),
            ("ETHEREUM_RPC_URL", "https://eth.example".to_string()),
            ("BEACON_API_URL", "https://beacon.example".to_string()),
        ];
        vars.extend(extra.iter().map(|(key, value)| (*key, value.to_string())));
        let config = Config::parse(|key| {
            vars.iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value.clone())
        });
        config.unwrap().live.unwrap()
    }

    fn lazy<'a, H: Http>(
        http: &'a H,
        app_url: Option<&'a str>,
    ) -> LazyProver<'a, H, impl Fn() -> TeeVmSpellProver<FakeTeeVm>, FakeTeeVm> {
        LazyProver {
            http,
            app_url,
            deployment: Deployment {
                chain_id: 1,
                proxy: [0x7f; 20],
                zkltc: Zkltc {
                    identity: B32([0x2a; 32]),
                    vk: app_vk(APP),
                },
            },
            spells: || {
                let pins = fake_pins();
                TeeVmSpellProver::new(FakeTeeVm::new(pins.teevm_canister_id()), pins)
            },
            built: OnceCell::new(),
        }
    }

    #[test]
    fn the_prover_downloads_the_zkltc_app_once() {
        let http = get_routes(vec![(APP_URL.to_string(), 200, APP.to_vec())]);
        let client = &http;
        let prover = lazy(&client, Some(APP_URL));

        block_on(prover.get()).unwrap();
        block_on(prover.get()).unwrap();

        assert_eq!(http.sent().len(), 1);
    }

    #[test]
    fn the_prover_refuses_an_app_that_is_not_the_bridges() {
        let http = get_routes(vec![(APP_URL.to_string(), 200, b"another app".to_vec())]);
        let err = block_on(lazy(&&http, Some(APP_URL)).get()).err().unwrap();
        assert!(err.to_string().contains("hashes to"), "{err:#}");

        let missing = get_routes(Vec::new());
        let err = block_on(lazy(&&missing, Some(APP_URL)).get())
            .err()
            .unwrap();
        assert!(err.to_string().contains("HTTP 404"), "{err:#}");
        assert!(!format!("{err:#}").contains("/zkltc.wasm"), "{err:#}");
    }

    #[test]
    fn the_prover_refuses_an_oversized_app() {
        let http = get_routes(vec![(
            APP_URL.to_string(),
            200,
            vec![0; MAX_RESPONSE_BYTES + 1],
        )]);
        let err = block_on(lazy(&&http, Some(APP_URL)).get()).err().unwrap();
        assert!(err.to_string().contains("body is over"), "{err:#}");
    }

    #[test]
    fn without_an_app_url_the_prover_fails_without_a_request() {
        let http = FakeHttp::new(|request: &Request| panic!("sent {}", request.url));
        let client = &http;
        let err = block_on(lazy(&client, None).get()).err().unwrap();
        assert!(err.to_string().contains("ZKLTC_APP_WASM_URL"), "{err:#}");
    }

    #[test]
    fn the_compiled_pins_name_mainnet_teevm() {
        let compiled = pins(None).unwrap();
        assert_eq!(
            compiled.teevm_canister_id(),
            MAINNET_TEEVM_PRINCIPAL.as_slice()
        );
        assert!(pins(Some("not json")).is_err());
    }

    #[test]
    fn the_ic_root_key_overrides_mainnets() {
        let mainnet = ic_config(&live(&[])).unwrap();
        assert_eq!(mainnet.root_key.as_bytes(), RootKey::mainnet().as_bytes());

        let local_key = hex::encode([0x30; 133]);
        let local = ic_config(&live(&[
            ("IC_URL", "http://127.0.0.1:4943"),
            ("IC_ROOT_KEY", &local_key),
        ]))
        .unwrap();
        assert_eq!(local.url, "http://127.0.0.1:4943");
        assert_eq!(local.root_key.as_bytes(), [0x30; 133]);

        assert!(ic_config(&live(&[("IC_ROOT_KEY", "3081")])).is_err());
    }
}
