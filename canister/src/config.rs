//! The bridge configuration: install arguments, their parsed form, and its stable-memory encoding.

use std::{borrow::Cow, cell::RefCell, fmt};

use candid::{CandidType, Decode, Deserialize, Encode, Principal};
use charms_client::pins::{FALCON_1024_PUBKEY_LEN, V16DeploymentPins};
use ic_stable_structures::{StableCell, Storable, storable::Bound};

use crate::memory::{self, Memory, Region};

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum LitecoinNetwork {
    Mainnet,
    Testnet,
    Regtest,
}

/// The bridge configuration in Candid form: the install argument and the `config` reply. Fields
/// added after the first release are `opt`, so install arguments written before them still decode.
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
    pub spell_vk: Option<Vec<u8>>,
    pub v16_falcon_pubkey: Option<Vec<u8>>,
    pub implementation: Option<String>,
}

/// The `post_upgrade` argument. Each field sets a write-once pin that is still unset.
#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct UpgradeArgs {
    pub zkltc_identity: Option<Vec<u8>>,
    pub spell_vk: Option<Vec<u8>>,
    pub v16_falcon_pubkey: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthAddress(pub [u8; 20]);

impl EthAddress {
    pub fn parse(text: &str) -> Option<Self> {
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
pub struct AppVk(pub [u8; 32]);

/// Identity of the deployed zkLTC Charms app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppIdentity(pub [u8; 32]);

/// Verification key of the immutable Charms v16 spell checker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpellVk(pub [u8; 32]);

/// Falcon-1024 key that v16 spell proofs verify under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FalconPubkey(Vec<u8>);

impl FalconPubkey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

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
    pub spell_vk: Option<SpellVk>,
    pub v16_falcon_pubkey: Option<FalconPubkey>,
    /// The Charms implementation the proxy must run. The one value a controller may change.
    pub implementation: Option<EthAddress>,
}

/// A write-once value that an upgrade argument may set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pin {
    ZkltcIdentity,
    SpellVk,
    V16FalconPubkey,
}

impl fmt::Display for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ZkltcIdentity => "zkltc_identity",
            Self::SpellVk => "spell_vk",
            Self::V16FalconPubkey => "v16_falcon_pubkey",
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    InvalidCharmsProxy,
    InvalidImplementation,
    ZkltcVkLength(usize),
    ZkltcIdentityLength(usize),
    SpellVkLength(usize),
    InvalidFalconPubkey,
    PinChanged(Pin),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCharmsProxy => f.write_str("charms_proxy must be 0x and 40 hex digits"),
            Self::InvalidImplementation => {
                f.write_str("implementation must be 0x and 40 hex digits")
            }
            Self::ZkltcVkLength(len) => write!(f, "zkltc_vk must be 32 bytes, got {len}"),
            Self::ZkltcIdentityLength(len) => {
                write!(f, "zkltc_identity must be 32 bytes, got {len}")
            }
            Self::SpellVkLength(len) => write!(f, "spell_vk must be 32 bytes, got {len}"),
            Self::InvalidFalconPubkey => write!(
                f,
                "v16_falcon_pubkey must be a {FALCON_1024_PUBKEY_LEN}-byte Falcon-1024 verifying key"
            ),
            Self::PinChanged(pin) => write!(f, "{pin} is already set to a different value"),
        }
    }
}

fn bytes32(bytes: &[u8], err: fn(usize) -> ConfigError) -> Result<[u8; 32], ConfigError> {
    bytes.try_into().map_err(|_| err(bytes.len()))
}

fn identity(bytes: Vec<u8>) -> Result<AppIdentity, ConfigError> {
    bytes32(&bytes, ConfigError::ZkltcIdentityLength).map(AppIdentity)
}

fn spell_vk(bytes: Vec<u8>) -> Result<SpellVk, ConfigError> {
    bytes32(&bytes, ConfigError::SpellVkLength).map(SpellVk)
}

fn falcon_pubkey(bytes: Vec<u8>) -> Result<FalconPubkey, ConfigError> {
    // charms-client checks a Falcon-1024 key only while it parses deployment pins.
    let pins = format!(r#"{{"v16_falcon_pubkey":"{}"}}"#, hex::encode(&bytes));
    V16DeploymentPins::from_json(&pins).map_err(|_| ConfigError::InvalidFalconPubkey)?;
    Ok(FalconPubkey(bytes))
}

/// Sets `slot` to `value` when `slot` is empty and returns `pin` if it did.
fn write_once<T: PartialEq>(
    slot: &mut Option<T>,
    value: Option<T>,
    pin: Pin,
) -> Result<Option<Pin>, ConfigError> {
    match (slot.as_ref(), value) {
        (_, None) => Ok(None),
        (None, value) => {
            *slot = value;
            Ok(Some(pin))
        }
        (Some(current), Some(value)) if *current == value => Ok(None),
        (Some(_), Some(_)) => Err(ConfigError::PinChanged(pin)),
    }
}

impl Config {
    /// Sets each pin that `args` carries and `self` lacks, and returns the pins it set. Repeating
    /// a pin's current value changes nothing. A different value fails and leaves `self` unchanged.
    pub fn apply_upgrade(&mut self, args: UpgradeArgs) -> Result<Vec<Pin>, ConfigError> {
        let mut next = self.clone();
        let set = [
            write_once(
                &mut next.zkltc_identity,
                args.zkltc_identity.map(identity).transpose()?,
                Pin::ZkltcIdentity,
            )?,
            write_once(
                &mut next.spell_vk,
                args.spell_vk.map(spell_vk).transpose()?,
                Pin::SpellVk,
            )?,
            write_once(
                &mut next.v16_falcon_pubkey,
                args.v16_falcon_pubkey.map(falcon_pubkey).transpose()?,
                Pin::V16FalconPubkey,
            )?,
        ];
        *self = next;
        Ok(set.into_iter().flatten().collect())
    }
}

impl TryFrom<InitArgs> for Config {
    type Error = ConfigError;

    fn try_from(args: InitArgs) -> Result<Self, ConfigError> {
        let charms_proxy =
            EthAddress::parse(&args.charms_proxy).ok_or(ConfigError::InvalidCharmsProxy)?;
        let implementation = args
            .implementation
            .map(|text| EthAddress::parse(&text).ok_or(ConfigError::InvalidImplementation))
            .transpose()?;
        Ok(Self {
            ecdsa_key_name: args.ecdsa_key_name,
            litecoin_network: args.litecoin_network,
            ethereum_chain_id: args.ethereum_chain_id,
            charms_proxy,
            finality_litecoin: args.finality_litecoin,
            scrolls_ethereum: args.scrolls_ethereum,
            zkltc_vk: AppVk(bytes32(&args.zkltc_vk, ConfigError::ZkltcVkLength)?),
            zkltc_identity: args.zkltc_identity.map(identity).transpose()?,
            spell_vk: args.spell_vk.map(spell_vk).transpose()?,
            v16_falcon_pubkey: args.v16_falcon_pubkey.map(falcon_pubkey).transpose()?,
            implementation,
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
            spell_vk: config.spell_vk.map(|vk| vk.0.to_vec()),
            v16_falcon_pubkey: config.v16_falcon_pubkey.as_ref().map(|key| key.0.clone()),
            implementation: config.implementation.map(|address| address.to_string()),
        }
    }
}

/// Stable-memory encoding of `Config`. A released variant never changes. A new layout adds a
/// variant, so `InitArgs` can evolve without breaking stored records.
#[derive(CandidType, Deserialize)]
enum StoredConfig {
    V1(ConfigV1),
    V2(ConfigV2),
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

#[derive(CandidType, Deserialize)]
struct ConfigV2 {
    ecdsa_key_name: String,
    litecoin_network: LitecoinNetwork,
    ethereum_chain_id: u64,
    charms_proxy: String,
    finality_litecoin: Principal,
    scrolls_ethereum: Principal,
    zkltc_vk: Vec<u8>,
    zkltc_identity: Option<Vec<u8>>,
    spell_vk: Option<Vec<u8>>,
    v16_falcon_pubkey: Option<Vec<u8>>,
    implementation: Option<String>,
}

impl From<&Config> for StoredConfig {
    fn from(config: &Config) -> Self {
        let args = InitArgs::from(config);
        Self::V2(ConfigV2 {
            ecdsa_key_name: args.ecdsa_key_name,
            litecoin_network: args.litecoin_network,
            ethereum_chain_id: args.ethereum_chain_id,
            charms_proxy: args.charms_proxy,
            finality_litecoin: args.finality_litecoin,
            scrolls_ethereum: args.scrolls_ethereum,
            zkltc_vk: args.zkltc_vk,
            zkltc_identity: args.zkltc_identity,
            spell_vk: args.spell_vk,
            v16_falcon_pubkey: args.v16_falcon_pubkey,
            implementation: args.implementation,
        })
    }
}

impl TryFrom<StoredConfig> for Config {
    type Error = ConfigError;

    fn try_from(stored: StoredConfig) -> Result<Self, ConfigError> {
        Self::try_from(match stored {
            StoredConfig::V1(v1) => InitArgs {
                ecdsa_key_name: v1.ecdsa_key_name,
                litecoin_network: v1.litecoin_network,
                ethereum_chain_id: v1.ethereum_chain_id,
                charms_proxy: v1.charms_proxy,
                finality_litecoin: v1.finality_litecoin,
                scrolls_ethereum: v1.scrolls_ethereum,
                zkltc_vk: v1.zkltc_vk,
                zkltc_identity: v1.zkltc_identity,
                spell_vk: None,
                v16_falcon_pubkey: None,
                implementation: None,
            },
            StoredConfig::V2(v2) => InitArgs {
                ecdsa_key_name: v2.ecdsa_key_name,
                litecoin_network: v2.litecoin_network,
                ethereum_chain_id: v2.ethereum_chain_id,
                charms_proxy: v2.charms_proxy,
                finality_litecoin: v2.finality_litecoin,
                scrolls_ethereum: v2.scrolls_ethereum,
                zkltc_vk: v2.zkltc_vk,
                zkltc_identity: v2.zkltc_identity,
                spell_vk: v2.spell_vk,
                v16_falcon_pubkey: v2.v16_falcon_pubkey,
                implementation: v2.implementation,
            },
        })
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

thread_local! {
    static CONFIG: RefCell<StableCell<Option<Config>, Memory>> =
        RefCell::new(StableCell::init(memory::get(Region::Config), None));
}

/// Stores the config a fresh install starts with.
pub fn install(config: Config) {
    CONFIG.with_borrow_mut(|cell| cell.set(Some(config)));
}

pub fn read<R>(f: impl FnOnce(&Config) -> R) -> R {
    CONFIG.with_borrow(|cell| f(cell.get().as_ref().expect("config is set at init")))
}

/// Applies `args` to the stored config and returns the pins it set. On an error the stored config
/// stays as it was.
pub fn upgrade(args: UpgradeArgs) -> Result<Vec<Pin>, ConfigError> {
    CONFIG.with_borrow_mut(|cell| {
        let mut config = cell.get().clone().expect("config is set at init");
        let set = config.apply_upgrade(args)?;
        if !set.is_empty() {
            cell.set(Some(config));
        }
        Ok(set)
    })
}

/// Pins the Charms implementation behind the proxy and returns the previous pin.
pub fn set_implementation(implementation: EthAddress) -> Option<EthAddress> {
    CONFIG.with_borrow_mut(|cell| {
        let mut config = cell.get().clone().expect("config is set at init");
        let previous = config.implementation.replace(implementation);
        cell.set(Some(config));
        previous
    })
}

#[cfg(test)]
mod tests {
    use charms_client::attestation::test_support::keygen_falcon_1024;
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

    use super::*;

    const ZKLTC_VK: &str = "1cc52ae3ced5413dc0aed252a68f0b7f707cfbd8ab739b0bfba4f883013927c3";
    const IMPLEMENTATION: &str = "0x1111111111111111111111111111111111111111";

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
            spell_vk: None,
            v16_falcon_pubkey: None,
            implementation: None,
        }
    }

    fn falcon_key(seed: u64) -> Vec<u8> {
        keygen_falcon_1024(&mut ChaCha20Rng::seed_from_u64(seed)).1
    }

    fn pinned_args() -> InitArgs {
        InitArgs {
            zkltc_identity: Some(vec![7; 32]),
            spell_vk: Some(vec![9; 32]),
            v16_falcon_pubkey: Some(falcon_key(16)),
            implementation: Some(IMPLEMENTATION.to_string()),
            ..mainnet_args()
        }
    }

    fn installed(args: InitArgs) -> Config {
        install(Config::try_from(args).unwrap());
        read(Config::clone)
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
                spell_vk: None,
                v16_falcon_pubkey: None,
                implementation: None,
            }
        );
    }

    #[test]
    fn parses_pins_and_implementation() {
        let config = Config::try_from(pinned_args()).unwrap();
        assert_eq!(config.zkltc_identity, Some(AppIdentity([7; 32])));
        assert_eq!(config.spell_vk, Some(SpellVk([9; 32])));
        assert_eq!(
            config
                .v16_falcon_pubkey
                .as_ref()
                .map(FalconPubkey::as_bytes),
            Some(falcon_key(16).as_slice())
        );
        assert_eq!(config.implementation, Some(EthAddress([0x11; 20])));
        assert_eq!(
            InitArgs::from(&config),
            InitArgs {
                charms_proxy: "0x7f7ab9224782de7a20e89e6fc0de52ff6b48d8f0".to_string(),
                ..pinned_args()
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
    fn rejects_bad_implementation() {
        let args = InitArgs {
            implementation: Some("0x11".to_string()),
            ..mainnet_args()
        };
        assert_eq!(
            Config::try_from(args),
            Err(ConfigError::InvalidImplementation)
        );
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
    fn rejects_wrong_spell_vk_length() {
        let args = InitArgs {
            spell_vk: Some(vec![0; 31]),
            ..mainnet_args()
        };
        assert_eq!(Config::try_from(args), Err(ConfigError::SpellVkLength(31)));
    }

    #[test]
    fn rejects_invalid_falcon_pubkey() {
        let mut truncated = falcon_key(16);
        truncated.pop();
        for key in [vec![9; 32], truncated, vec![0; FALCON_1024_PUBKEY_LEN]] {
            let args = InitArgs {
                v16_falcon_pubkey: Some(key),
                ..mainnet_args()
            };
            assert_eq!(
                Config::try_from(args),
                Err(ConfigError::InvalidFalconPubkey)
            );
        }
    }

    #[test]
    fn stored_config_round_trips() {
        for args in [mainnet_args(), pinned_args()] {
            let config = Config::try_from(args).unwrap();
            assert_eq!(Config::from_bytes(config.to_bytes()), config);
        }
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
    fn reads_v2_records() {
        let record = hex::decode(include_str!("../fixtures/config_v2.hex").trim()).unwrap();
        let expected = Config::try_from(pinned_args()).unwrap();
        assert_eq!(Config::from_bytes(Cow::Owned(record)), expected);
    }

    #[test]
    fn upgrade_sets_unset_pins() {
        installed(mainnet_args());
        let args = UpgradeArgs {
            zkltc_identity: Some(vec![7; 32]),
            spell_vk: Some(vec![9; 32]),
            v16_falcon_pubkey: Some(falcon_key(16)),
        };
        assert_eq!(
            upgrade(args),
            Ok(vec![Pin::ZkltcIdentity, Pin::SpellVk, Pin::V16FalconPubkey])
        );
        assert_eq!(
            read(Config::clone),
            Config::try_from(InitArgs {
                implementation: None,
                ..pinned_args()
            })
            .unwrap()
        );
    }

    #[test]
    fn upgrade_without_args_keeps_config() {
        let before = installed(pinned_args());
        assert_eq!(upgrade(UpgradeArgs::default()), Ok(vec![]));
        assert_eq!(read(Config::clone), before);
    }

    #[test]
    fn upgrade_repeating_a_pin_changes_nothing() {
        let before = installed(pinned_args());
        let args = UpgradeArgs {
            zkltc_identity: Some(vec![7; 32]),
            spell_vk: Some(vec![9; 32]),
            v16_falcon_pubkey: Some(falcon_key(16)),
        };
        assert_eq!(upgrade(args), Ok(vec![]));
        assert_eq!(read(Config::clone), before);
    }

    #[test]
    fn upgrade_rejects_a_changed_pin() {
        let changes = [
            (
                Pin::ZkltcIdentity,
                UpgradeArgs {
                    zkltc_identity: Some(vec![8; 32]),
                    ..UpgradeArgs::default()
                },
            ),
            (
                Pin::SpellVk,
                UpgradeArgs {
                    spell_vk: Some(vec![8; 32]),
                    ..UpgradeArgs::default()
                },
            ),
            (
                Pin::V16FalconPubkey,
                UpgradeArgs {
                    v16_falcon_pubkey: Some(falcon_key(17)),
                    ..UpgradeArgs::default()
                },
            ),
        ];
        for (pin, args) in changes {
            let before = installed(pinned_args());
            assert_eq!(upgrade(args), Err(ConfigError::PinChanged(pin)));
            assert_eq!(read(Config::clone), before, "{pin}");
        }
    }

    #[test]
    fn rejected_upgrade_sets_no_other_pin() {
        let before = installed(InitArgs {
            zkltc_identity: Some(vec![7; 32]),
            ..mainnet_args()
        });
        let args = UpgradeArgs {
            zkltc_identity: Some(vec![8; 32]),
            spell_vk: Some(vec![9; 32]),
            v16_falcon_pubkey: Some(falcon_key(16)),
        };
        assert_eq!(
            upgrade(args),
            Err(ConfigError::PinChanged(Pin::ZkltcIdentity))
        );
        assert_eq!(read(Config::clone), before);
    }

    #[test]
    fn upgrade_rejects_invalid_pins() {
        let before = installed(mainnet_args());
        let args = UpgradeArgs {
            spell_vk: Some(vec![9; 32]),
            v16_falcon_pubkey: Some(vec![9; 32]),
            ..UpgradeArgs::default()
        };
        assert_eq!(upgrade(args), Err(ConfigError::InvalidFalconPubkey));
        assert_eq!(read(Config::clone), before);
    }

    #[test]
    fn v1_record_takes_pins_from_an_upgrade() {
        let record = hex::decode(include_str!("../fixtures/config_v1.hex").trim()).unwrap();
        let mut config = Config::from_bytes(Cow::Owned(record));
        let args = UpgradeArgs {
            spell_vk: Some(vec![9; 32]),
            v16_falcon_pubkey: Some(falcon_key(16)),
            ..UpgradeArgs::default()
        };
        assert_eq!(
            config.apply_upgrade(args),
            Ok(vec![Pin::SpellVk, Pin::V16FalconPubkey])
        );
        let expected = Config::try_from(InitArgs {
            implementation: None,
            ..pinned_args()
        })
        .unwrap();
        assert_eq!(Config::from_bytes(config.to_bytes()), expected);
    }

    #[test]
    fn controller_changes_the_implementation() {
        installed(pinned_args());
        assert_eq!(
            set_implementation(EthAddress([0x22; 20])),
            Some(EthAddress([0x11; 20]))
        );
        assert_eq!(
            read(|config| config.implementation),
            Some(EthAddress([0x22; 20]))
        );
    }

    #[test]
    fn empty_upgrade_argument_decodes_as_none() {
        let empty = Encode!().unwrap();
        assert_eq!(Decode!(&empty, Option<UpgradeArgs>).unwrap(), None);
    }
}
