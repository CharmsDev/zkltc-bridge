//! zkLTC bridge canister: holds the bridge configuration in stable memory and serves it.

pub mod budget;
pub mod eth;
pub mod fees;
pub mod gas;
pub mod light;
pub mod ltc;
pub mod selection;

use std::{borrow::Cow, cell::RefCell, fmt};

use candid::{CandidType, Decode, Deserialize, Encode, Principal};
use ic_cdk::{init, post_upgrade, query};
use ic_stable_structures::{
    DefaultMemoryImpl, StableCell, Storable,
    memory_manager::{MemoryId, MemoryManager, VirtualMemory},
    storable::Bound,
};

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum LitecoinNetwork {
    Mainnet,
    Testnet,
    Regtest,
}

/// The bridge configuration in Candid form: the install argument and the `config` reply.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InitArgs {
    pub ecdsa_key_name: String,
    pub litecoin_network: LitecoinNetwork,
    pub ethereum_chain_id: u64,
    pub charms_proxy: String,
    pub finality_litecoin: Principal,
    pub scrolls_ethereum: Principal,
    pub zkltc_vk: Vec<u8>,
    pub zkltc_identity: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthAddress([u8; 20]);

impl EthAddress {
    fn parse(text: &str) -> Option<Self> {
        let mut bytes = [0; 20];
        hex::decode_to_slice(text.strip_prefix("0x")?, &mut bytes).ok()?;
        Some(Self(bytes))
    }
}

impl fmt::Display for EthAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}

/// Verification key of the zkLTC Charms app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppVk([u8; 32]);

/// Identity of the deployed zkLTC Charms app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppIdentity([u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub ecdsa_key_name: String,
    pub litecoin_network: LitecoinNetwork,
    pub ethereum_chain_id: u64,
    pub charms_proxy: EthAddress,
    pub finality_litecoin: Principal,
    pub scrolls_ethereum: Principal,
    pub zkltc_vk: AppVk,
    pub zkltc_identity: Option<AppIdentity>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    InvalidCharmsProxy,
    ZkltcVkLength(usize),
    ZkltcIdentityLength(usize),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCharmsProxy => f.write_str("charms_proxy must be 0x and 40 hex digits"),
            Self::ZkltcVkLength(len) => write!(f, "zkltc_vk must be 32 bytes, got {len}"),
            Self::ZkltcIdentityLength(len) => {
                write!(f, "zkltc_identity must be 32 bytes, got {len}")
            }
        }
    }
}

impl TryFrom<InitArgs> for Config {
    type Error = ConfigError;

    fn try_from(args: InitArgs) -> Result<Self, ConfigError> {
        let charms_proxy =
            EthAddress::parse(&args.charms_proxy).ok_or(ConfigError::InvalidCharmsProxy)?;
        let zkltc_vk = args
            .zkltc_vk
            .as_slice()
            .try_into()
            .map(AppVk)
            .map_err(|_| ConfigError::ZkltcVkLength(args.zkltc_vk.len()))?;
        let zkltc_identity = args
            .zkltc_identity
            .map(|id| {
                id.as_slice()
                    .try_into()
                    .map(AppIdentity)
                    .map_err(|_| ConfigError::ZkltcIdentityLength(id.len()))
            })
            .transpose()?;
        Ok(Self {
            ecdsa_key_name: args.ecdsa_key_name,
            litecoin_network: args.litecoin_network,
            ethereum_chain_id: args.ethereum_chain_id,
            charms_proxy,
            finality_litecoin: args.finality_litecoin,
            scrolls_ethereum: args.scrolls_ethereum,
            zkltc_vk,
            zkltc_identity,
        })
    }
}

impl From<&Config> for InitArgs {
    fn from(config: &Config) -> Self {
        Self {
            ecdsa_key_name: config.ecdsa_key_name.clone(),
            litecoin_network: config.litecoin_network,
            ethereum_chain_id: config.ethereum_chain_id,
            charms_proxy: config.charms_proxy.to_string(),
            finality_litecoin: config.finality_litecoin,
            scrolls_ethereum: config.scrolls_ethereum,
            zkltc_vk: config.zkltc_vk.0.to_vec(),
            zkltc_identity: config.zkltc_identity.map(|id| id.0.to_vec()),
        }
    }
}

/// Stable-memory encoding of `Config`. A released variant never changes. A new layout adds a
/// variant, so `InitArgs` can evolve without breaking stored records.
#[derive(CandidType, Deserialize)]
enum StoredConfig {
    V1(ConfigV1),
}

#[derive(CandidType, Deserialize)]
struct ConfigV1 {
    ecdsa_key_name: String,
    litecoin_network: LitecoinNetwork,
    ethereum_chain_id: u64,
    charms_proxy: String,
    finality_litecoin: Principal,
    scrolls_ethereum: Principal,
    zkltc_vk: Vec<u8>,
    zkltc_identity: Option<Vec<u8>>,
}

impl From<&Config> for StoredConfig {
    fn from(config: &Config) -> Self {
        let args = InitArgs::from(config);
        Self::V1(ConfigV1 {
            ecdsa_key_name: args.ecdsa_key_name,
            litecoin_network: args.litecoin_network,
            ethereum_chain_id: args.ethereum_chain_id,
            charms_proxy: args.charms_proxy,
            finality_litecoin: args.finality_litecoin,
            scrolls_ethereum: args.scrolls_ethereum,
            zkltc_vk: args.zkltc_vk,
            zkltc_identity: args.zkltc_identity,
        })
    }
}

impl TryFrom<StoredConfig> for Config {
    type Error = ConfigError;

    fn try_from(stored: StoredConfig) -> Result<Self, ConfigError> {
        match stored {
            StoredConfig::V1(v1) => Self::try_from(InitArgs {
                ecdsa_key_name: v1.ecdsa_key_name,
                litecoin_network: v1.litecoin_network,
                ethereum_chain_id: v1.ethereum_chain_id,
                charms_proxy: v1.charms_proxy,
                finality_litecoin: v1.finality_litecoin,
                scrolls_ethereum: v1.scrolls_ethereum,
                zkltc_vk: v1.zkltc_vk,
                zkltc_identity: v1.zkltc_identity,
            }),
        }
    }
}

impl Storable for Config {
    const BOUND: Bound = Bound::Unbounded;

    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(Encode!(&StoredConfig::from(self)).expect("config encodes as Candid"))
    }

    fn into_bytes(self) -> Vec<u8> {
        self.to_bytes().into_owned()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let stored = Decode!(&bytes, StoredConfig).expect("stored config decodes");
        Self::try_from(stored).expect("stored config was valid when written")
    }
}

const CONFIG_MEMORY: MemoryId = MemoryId::new(0);

thread_local! {
    static MEMORY_MANAGER: MemoryManager<DefaultMemoryImpl> =
        MemoryManager::init(DefaultMemoryImpl::default());

    static CONFIG: RefCell<StableCell<Option<Config>, VirtualMemory<DefaultMemoryImpl>>> =
        RefCell::new(StableCell::init(
            MEMORY_MANAGER.with(|manager| manager.get(CONFIG_MEMORY)),
            None,
        ));
}

#[init]
fn init(args: InitArgs) {
    let config = Config::try_from(args)
        .unwrap_or_else(|err| ic_cdk::trap(format!("invalid init args: {err}")));
    CONFIG.with_borrow_mut(|cell| cell.set(Some(config)));
}

#[post_upgrade]
fn post_upgrade() {
    // Decode the stored config now so an unreadable one rolls the upgrade back.
    config();
}

#[query]
fn config() -> InitArgs {
    CONFIG.with_borrow(|cell| InitArgs::from(cell.get().as_ref().expect("config is set at init")))
}

// A canister has no entropy source. A dependency that asks for randomness gets an error instead
// of a JS import that would stop the module from installing.
getrandom::register_custom_getrandom!(no_entropy);

fn no_entropy(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use std::path::Path;

    use candid_parser::utils::{CandidSource, service_equal};

    use super::*;

    const ZKLTC_VK: &str = "1cc52ae3ced5413dc0aed252a68f0b7f707cfbd8ab739b0bfba4f883013927c3";

    fn mainnet_args() -> InitArgs {
        InitArgs {
            ecdsa_key_name: "key_1".to_string(),
            litecoin_network: LitecoinNetwork::Mainnet,
            ethereum_chain_id: 1,
            charms_proxy: "0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0".to_string(),
            finality_litecoin: Principal::from_text("jgsgy-rqaaa-aaaay-aagka-cai").unwrap(),
            scrolls_ethereum: Principal::from_text("j2w4j-gqaaa-aaaay-aagia-cai").unwrap(),
            zkltc_vk: hex::decode(ZKLTC_VK).unwrap(),
            zkltc_identity: None,
        }
    }

    #[test]
    fn parses_valid_mainnet_args() {
        let config = Config::try_from(mainnet_args()).unwrap();
        assert_eq!(
            InitArgs::from(&config),
            InitArgs {
                ecdsa_key_name: "key_1".to_string(),
                litecoin_network: LitecoinNetwork::Mainnet,
                ethereum_chain_id: 1,
                charms_proxy: "0x7f7ab9224782de7a20e89e6fc0de52ff6b48d8f0".to_string(),
                finality_litecoin: Principal::from_text("jgsgy-rqaaa-aaaay-aagka-cai").unwrap(),
                scrolls_ethereum: Principal::from_text("j2w4j-gqaaa-aaaay-aagia-cai").unwrap(),
                zkltc_vk: hex::decode(ZKLTC_VK).unwrap(),
                zkltc_identity: None,
            }
        );
    }

    #[test]
    fn rejects_bad_charms_proxy() {
        for proxy in [
            "7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0",
            "0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8",
            "0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8zz",
        ] {
            let args = InitArgs {
                charms_proxy: proxy.to_string(),
                ..mainnet_args()
            };
            assert_eq!(
                Config::try_from(args),
                Err(ConfigError::InvalidCharmsProxy),
                "{proxy}"
            );
        }
    }

    #[test]
    fn rejects_wrong_vk_length() {
        let args = InitArgs {
            zkltc_vk: vec![0; 31],
            ..mainnet_args()
        };
        assert_eq!(Config::try_from(args), Err(ConfigError::ZkltcVkLength(31)));
    }

    #[test]
    fn rejects_wrong_identity_length() {
        let args = InitArgs {
            zkltc_identity: Some(vec![0; 33]),
            ..mainnet_args()
        };
        assert_eq!(
            Config::try_from(args),
            Err(ConfigError::ZkltcIdentityLength(33))
        );
    }

    #[test]
    fn stored_config_round_trips() {
        let config = Config::try_from(InitArgs {
            zkltc_identity: Some(vec![7; 32]),
            ..mainnet_args()
        })
        .unwrap();
        assert_eq!(Config::from_bytes(config.to_bytes()), config);
    }

    #[test]
    fn reads_v1_records() {
        let record = hex::decode(include_str!("../fixtures/config_v1.hex").trim()).unwrap();
        let expected = Config::try_from(InitArgs {
            zkltc_identity: Some(vec![7; 32]),
            ..mainnet_args()
        })
        .unwrap();
        assert_eq!(Config::from_bytes(Cow::Owned(record)), expected);
    }

    #[test]
    fn committed_candid_matches_interface() {
        let committed = Path::new(env!("CARGO_MANIFEST_DIR")).join("zkltc_bridge.did");
        service_equal(
            CandidSource::Text(&__export_service()),
            CandidSource::File(&committed),
        )
        .unwrap_or_else(|err| {
            panic!(
                "{} differs from the generated interface: {err}\n{}",
                committed.display(),
                __export_service()
            )
        });
    }
}
