//! Environment configuration for the zkLTC bridge relayer. Vars and secrets share one namespace:
//! the lookup tries a var, then a secret.

use std::fmt;

use candid::Principal;

pub const DEFAULT_IC_URL: &str = "https://icp-api.io";
pub const DEFAULT_ESPLORA_URL: &str = "https://litecoinspace.org/api";
pub const DEFAULT_PRICE_URL: &str = "https://api.coinbase.com";
/// The credit ledger that bills mainnet teeVM runs.
pub const DEFAULT_TEEVM_LEDGER: &str = "thdmq-qqaaa-aaaay-aae4a-cai";
pub const DEFAULT_CHARMS_BLOBS: &str = "jknlo-iqaaa-aaaak-qzqgq-cai";
/// The most cycles one `charms_blobs` `put` may attach. A spell whose fee is higher is not
/// published.
pub const DEFAULT_BLOBS_CYCLES: u128 = 20_000_000_000;
/// Workers Paid allows 10,000 subrequests per invocation by default. A tick makes at most this
/// many, so it ends with a report instead of an exception.
pub const DEFAULT_MAX_SUBREQUESTS: u32 = 9_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// `None` when `BRIDGE_CANISTER_ID` is empty or unset, which disables the relayer.
    pub live: Option<Live>,
}

/// The configuration of an enabled relayer.
#[derive(Clone, PartialEq, Eq)]
pub struct Live {
    pub bridge: Principal,
    pub ic_url: String,
    /// DER `SubjectPublicKeyInfo` of the IC root key, for a local replica. `None` is mainnet's.
    pub ic_root_key: Option<Vec<u8>>,
    /// Ed25519 seed of the relayer's ICP identity, which the bridge allow-lists and teeVM bills.
    pub identity_seed: [u8; 32],
    pub esplora_url: String,
    pub ethereum_rpc_url: String,
    pub beacon_url: String,
    /// Coinbase's API, which quotes LTC per ETH.
    pub price_url: String,
    /// The ledger that bills the runs of the teeVM canister the Charms pins name.
    pub teevm_ledger: Principal,
    pub charms_blobs: Principal,
    /// The cycles wallet that forwards `charms_blobs` `put` with cycles attached. Proving needs
    /// one, since a lock or unlock whose spell is not published cannot be signed.
    pub cycles_wallet: Option<Principal>,
    pub blobs_cycles: u128,
    /// Where to fetch the zkLTC app's wasm, which must hash to the bridge's `zkltc_vk`.
    pub zkltc_app_url: Option<String>,
    /// JSON `DeploymentPins` overriding the charms defaults, as `charms` reads them.
    pub v16_pins: Option<String>,
    /// The `proving` fee input the relayer posts, in litoshis per order.
    pub proving_fee: u64,
    pub max_subrequests: u32,
}

impl fmt::Debug for Live {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Live")
            .field("bridge", &self.bridge.to_text())
            .field("ic_url", &self.ic_url)
            .field("ic_root_key", &self.ic_root_key.is_some())
            .field("esplora_url", &self.esplora_url)
            .field("price_url", &self.price_url)
            .field("teevm_ledger", &self.teevm_ledger.to_text())
            .field("charms_blobs", &self.charms_blobs.to_text())
            .field("cycles_wallet", &self.cycles_wallet.map(|id| id.to_text()))
            .field("blobs_cycles", &self.blobs_cycles)
            .field("zkltc_app_url", &self.zkltc_app_url)
            .field("v16_pins", &self.v16_pins.is_some())
            .field("proving_fee", &self.proving_fee)
            .field("max_subrequests", &self.max_subrequests)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    Missing(&'static str),
    Invalid { key: &'static str, reason: String },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(key) => write!(f, "{key} is required when BRIDGE_CANISTER_ID is set"),
            Self::Invalid { key, reason } => write!(f, "invalid {key}: {reason}"),
        }
    }
}

impl std::error::Error for ConfigError {}

struct Lookup<F>(F);

impl<F: Fn(&str) -> Option<String>> Lookup<F> {
    fn get(&self, key: &'static str) -> Option<String> {
        (self.0)(key)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    }

    fn required(&self, key: &'static str) -> Result<String, ConfigError> {
        self.get(key).ok_or(ConfigError::Missing(key))
    }

    fn or(&self, key: &'static str, default: &str) -> String {
        self.get(key).unwrap_or_else(|| default.to_string())
    }

    fn parsed<T>(
        &self,
        key: &'static str,
        parse: impl FnOnce(&str) -> Result<T, String>,
    ) -> Result<Option<T>, ConfigError> {
        self.get(key)
            .map(|text| parse(&text).map_err(|reason| ConfigError::Invalid { key, reason }))
            .transpose()
    }

    fn principal(&self, key: &'static str, default: &str) -> Result<Principal, ConfigError> {
        Ok(self.parsed(key, principal)?.unwrap_or_else(|| {
            Principal::from_text(default).expect("the default principals parse")
        }))
    }
}

fn principal(text: &str) -> Result<Principal, String> {
    Principal::from_text(text).map_err(|err| err.to_string())
}

fn url(text: &str) -> Result<String, String> {
    match text.starts_with("https://") || text.starts_with("http://") {
        true => Ok(text.trim_end_matches('/').to_string()),
        false => Err("not an http(s) URL".to_string()),
    }
}

fn hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    hex::decode(text).map_err(|err| err.to_string())
}

fn seed(text: &str) -> Result<[u8; 32], String> {
    hex_bytes(text)?
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("{} bytes, not 32", bytes.len()))
}

fn number<T: std::str::FromStr<Err: fmt::Display>>(text: &str) -> Result<T, String> {
    text.replace('_', "")
        .parse()
        .map_err(|err: T::Err| err.to_string())
}

impl Config {
    pub fn parse(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let env = Lookup(lookup);
        let Some(bridge) = env.parsed("BRIDGE_CANISTER_ID", principal)? else {
            return Ok(Self { live: None });
        };
        let url_or = |key, default| {
            url(&env.or(key, default)).map_err(|reason| ConfigError::Invalid { key, reason })
        };
        let live = Live {
            bridge,
            ic_url: url_or("IC_URL", DEFAULT_IC_URL)?,
            ic_root_key: env.parsed("IC_ROOT_KEY", hex_bytes)?,
            identity_seed: env
                .parsed("RELAYER_IDENTITY", seed)?
                .ok_or(ConfigError::Missing("RELAYER_IDENTITY"))?,
            esplora_url: url_or("LITECOIN_ESPLORA_URL", DEFAULT_ESPLORA_URL)?,
            ethereum_rpc_url: url(&env.required("ETHEREUM_RPC_URL")?).map_err(|reason| {
                ConfigError::Invalid {
                    key: "ETHEREUM_RPC_URL",
                    reason,
                }
            })?,
            beacon_url: url(&env.required("BEACON_API_URL")?).map_err(|reason| {
                ConfigError::Invalid {
                    key: "BEACON_API_URL",
                    reason,
                }
            })?,
            price_url: url_or("PRICE_API_URL", DEFAULT_PRICE_URL)?,
            teevm_ledger: env.principal("TEEVM_LEDGER_ID", DEFAULT_TEEVM_LEDGER)?,
            charms_blobs: env.principal("CHARMS_BLOBS_CANISTER_ID", DEFAULT_CHARMS_BLOBS)?,
            cycles_wallet: env.parsed("CYCLES_WALLET_ID", principal)?,
            blobs_cycles: env
                .parsed("BLOBS_CYCLES", number)?
                .unwrap_or(DEFAULT_BLOBS_CYCLES),
            zkltc_app_url: env.parsed("ZKLTC_APP_WASM_URL", url)?,
            v16_pins: env.get("CHARMS_V16_PINS"),
            proving_fee: env.parsed("PROVING_FEE", number)?.unwrap_or(0),
            max_subrequests: env
                .parsed("MAX_SUBREQUESTS", number)?
                .unwrap_or(DEFAULT_MAX_SUBREQUESTS),
        };
        if live.zkltc_app_url.is_some() && live.cycles_wallet.is_none() {
            return Err(ConfigError::Invalid {
                key: "ZKLTC_APP_WASM_URL",
                reason: "proving needs CYCLES_WALLET_ID to publish the spells it proves".into(),
            });
        }
        Ok(Self { live: Some(live) })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    const BRIDGE: &str = "jgsgy-rqaaa-aaaay-aagka-cai";

    fn parse(vars: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let vars: BTreeMap<String, String> = vars
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        Config::parse(|key| vars.get(key).cloned())
    }

    fn enabled(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
        let mut vars = vec![
            ("BRIDGE_CANISTER_ID", BRIDGE),
            ("RELAYER_IDENTITY", "11".repeat(32).leak()),
            ("ETHEREUM_RPC_URL", "https://eth.example/v2/key"),
            ("BEACON_API_URL", "https://beacon.example/"),
        ];
        vars.extend_from_slice(extra);
        vars
    }

    #[test]
    fn empty_or_unset_canister_id_disables() {
        assert_eq!(
            parse(&[("BRIDGE_CANISTER_ID", "")]),
            Ok(Config { live: None })
        );
        assert_eq!(
            parse(&[("BRIDGE_CANISTER_ID", "  ")]),
            Ok(Config { live: None })
        );
        assert_eq!(parse(&[]), Ok(Config { live: None }));
    }

    #[test]
    fn rejects_invalid_canister_id() {
        assert!(matches!(
            parse(&[("BRIDGE_CANISTER_ID", "not-a-principal")]),
            Err(ConfigError::Invalid {
                key: "BRIDGE_CANISTER_ID",
                ..
            })
        ));
    }

    #[test]
    fn an_enabled_relayer_needs_its_identity_and_ethereum_endpoints() {
        for key in ["RELAYER_IDENTITY", "ETHEREUM_RPC_URL", "BEACON_API_URL"] {
            let vars: Vec<_> = enabled(&[])
                .into_iter()
                .filter(|(k, _)| *k != key)
                .collect();
            assert_eq!(parse(&vars), Err(ConfigError::Missing(key)));
        }
    }

    #[test]
    fn proving_needs_a_cycles_wallet() {
        assert!(matches!(
            parse(&enabled(&[(
                "ZKLTC_APP_WASM_URL",
                "https://example.com/zkltc.wasm"
            )])),
            Err(ConfigError::Invalid {
                key: "ZKLTC_APP_WASM_URL",
                ..
            })
        ));
    }

    #[test]
    fn defaults_fill_everything_else() {
        let live = parse(&enabled(&[])).unwrap().live.unwrap();
        assert_eq!(live.bridge, Principal::from_text(BRIDGE).unwrap());
        assert_eq!(live.identity_seed, [0x11; 32]);
        assert_eq!(live.ic_url, DEFAULT_IC_URL);
        assert_eq!(live.ic_root_key, None);
        assert_eq!(live.esplora_url, DEFAULT_ESPLORA_URL);
        assert_eq!(live.beacon_url, "https://beacon.example");
        assert_eq!(live.price_url, DEFAULT_PRICE_URL);
        assert_eq!(live.teevm_ledger.to_text(), DEFAULT_TEEVM_LEDGER);
        assert_eq!(live.charms_blobs.to_text(), DEFAULT_CHARMS_BLOBS);
        assert_eq!(live.cycles_wallet, None);
        assert_eq!(live.blobs_cycles, DEFAULT_BLOBS_CYCLES);
        assert_eq!(live.zkltc_app_url, None);
        assert_eq!(live.v16_pins, None);
        assert_eq!(live.proving_fee, 0);
        assert_eq!(live.max_subrequests, DEFAULT_MAX_SUBREQUESTS);
    }

    #[test]
    fn overrides_parse() {
        let live = parse(&enabled(&[
            ("IC_URL", "http://127.0.0.1:8000"),
            ("IC_ROOT_KEY", "3081"),
            ("CYCLES_WALLET_ID", "aaaaa-aa"),
            ("BLOBS_CYCLES", "1_000"),
            ("MAX_SUBREQUESTS", "40"),
            ("PROVING_FEE", "250_000"),
            ("ZKLTC_APP_WASM_URL", "https://example.com/zkltc.wasm"),
        ]))
        .unwrap()
        .live
        .unwrap();
        assert_eq!(live.ic_url, "http://127.0.0.1:8000");
        assert_eq!(live.ic_root_key, Some(vec![0x30, 0x81]));
        assert_eq!(live.cycles_wallet, Some(Principal::management_canister()));
        assert_eq!(live.blobs_cycles, 1_000);
        assert_eq!(live.max_subrequests, 40);
        assert_eq!(live.proving_fee, 250_000);
        assert_eq!(
            live.zkltc_app_url.as_deref(),
            Some("https://example.com/zkltc.wasm")
        );
    }

    #[test]
    fn rejects_a_short_seed_and_a_bad_url() {
        assert!(matches!(
            parse(&enabled(&[("RELAYER_IDENTITY", "1111")])),
            Err(ConfigError::Invalid {
                key: "RELAYER_IDENTITY",
                ..
            })
        ));
        assert!(matches!(
            parse(&enabled(&[("LITECOIN_ESPLORA_URL", "litecoinspace.org")])),
            Err(ConfigError::Invalid {
                key: "LITECOIN_ESPLORA_URL",
                ..
            })
        ));
    }

    #[test]
    fn the_debug_form_leaves_secrets_out() {
        let live = parse(&enabled(&[])).unwrap().live.unwrap();
        let shown = format!("{live:?}");
        assert!(!shown.contains("1111"), "{shown}");
        assert!(!shown.contains("eth.example"), "{shown}");
    }
}
