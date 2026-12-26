//! PocketIC harness for the zkLTC bridge: an instance with the bridge and both mock certifiers
//! installed, and small helpers to call them.
//!
//! The PocketIC server is the binary at `POCKET_IC_BIN`. Each wasm is read from the path in its
//! [`Wasm::env_var`], else from its [`Wasm::target_dir`] in the root workspace.

use std::{
    any::type_name,
    path::{Path, PathBuf},
    time::Duration,
};

use bitcoin::{Txid, hashes::Hash};
use candid::{
    CandidType, Deserialize, Principal, decode_one, encode_args, encode_one, utils::ArgumentEncoder,
};
use pocket_ic::{
    ErrorCode, LATEST_SERVER_VERSION, PocketIc, PocketIcBuilder, RejectResponse, Time,
    query_candid_as, update_candid_as,
};
use zkltc_bridge::{
    config::{InitArgs, LitecoinNetwork},
    light::fixtures::{FULU_START_SLOT, time_of},
};

/// The threshold ECDSA key the test bridge signs with.
pub const DFX_TEST_KEY: &str = "dfx_test_key";

/// What `finality_litecoin` and `scrolls_ethereum`, and so the mocks, charge per certificate.
pub const CERTIFY_CYCLES: u128 = 5_000_000_000;

/// The beacon slot whose time every instance starts at, so light client fixtures near it are
/// inside the weak subjectivity period.
pub const START_SLOT: u64 = FULU_START_SLOT + 64;

const NANOS_PER_SEC: u64 = 1_000_000_000;

const INSTALL_RATE_LIMIT_ROUNDS: usize = 20;

const RELEASE_BUILD: &str = "cargo build --locked --release --target wasm32-unknown-unknown";

/// A canister module: the variable that names its path, and where the root workspace's wasm
/// release build puts it.
pub struct Wasm {
    pub env_var: &'static str,
    pub file_name: &'static str,
    pub target_dir: &'static str,
    /// The command, run in the repository root, that builds it into `target_dir`.
    pub build: &'static str,
}

pub const BRIDGE_WASM: Wasm = Wasm {
    env_var: "ZKLTC_BRIDGE_WASM",
    file_name: "zkltc_bridge.wasm",
    target_dir: "target",
    build: RELEASE_BUILD,
};
/// The bridge built with its `fixtures` feature, which adds the `fixture_*` methods.
pub const BRIDGE_FIXTURES_WASM: Wasm = Wasm {
    env_var: "ZKLTC_BRIDGE_FIXTURES_WASM",
    file_name: "zkltc_bridge.wasm",
    target_dir: "target/fixtures",
    build: "cargo build --locked --release --target wasm32-unknown-unknown -p zkltc_bridge \
            --features fixtures --target-dir target/fixtures",
};
pub const FINALITY_LITECOIN_WASM: Wasm = Wasm {
    env_var: "MOCK_FINALITY_LITECOIN_WASM",
    file_name: "mock_finality_litecoin.wasm",
    target_dir: "target",
    build: RELEASE_BUILD,
};
pub const SCROLLS_ETHEREUM_WASM: Wasm = Wasm {
    env_var: "MOCK_SCROLLS_ETHEREUM_WASM",
    file_name: "mock_scrolls_ethereum.wasm",
    target_dir: "target",
    build: RELEASE_BUILD,
};

impl Wasm {
    pub fn read(&self) -> Vec<u8> {
        let path = std::env::var_os(self.env_var).map_or_else(
            || {
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("..")
                    .join(self.target_dir)
                    .join("wasm32-unknown-unknown/release")
                    .join(self.file_name)
            },
            PathBuf::from,
        );
        std::fs::read(&path).unwrap_or_else(|err| {
            panic!(
                "cannot read {} at {}: {err}. Run `{}` in the repository root, or set {} to the \
                 wasm's path.",
                self.file_name,
                path.display(),
                self.build,
                self.env_var
            )
        })
    }
}

/// Init args for a Regtest bridge that signs with [`DFX_TEST_KEY`] and asks the given canisters
/// for finality certificates.
pub fn test_init_args(finality_litecoin: Principal, scrolls_ethereum: Principal) -> InitArgs {
    InitArgs {
        ecdsa_key_name: DFX_TEST_KEY.to_string(),
        litecoin_network: LitecoinNetwork::Regtest,
        ethereum_chain_id: 1,
        charms_proxy: "0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0".to_string(),
        finality_litecoin,
        scrolls_ethereum,
        zkltc_vk: hex::decode("1cc52ae3ced5413dc0aed252a68f0b7f707cfbd8ab739b0bfba4f883013927c3")
            .expect("the vk is hex"),
        zkltc_identity: None,
        spell_vk: None,
        v16_falcon_pubkey: None,
        implementation: None,
        eth_verifier_pubkey: None,
    }
}

/// A PocketIC instance with two subnets: the test threshold keys subnet, which hosts
/// [`DFX_TEST_KEY`], and one application subnet that holds every canister below. Each canister
/// starts with 100T cycles and has [`Env::controller`] as its controller. Time starts at
/// [`START_SLOT`].
pub struct Env {
    pub pic: PocketIc,
    pub controller: Principal,
    pub bridge: Principal,
    pub finality_litecoin: Principal,
    pub scrolls_ethereum: Principal,
    /// The caller that [`Env::update_with_cycles`] calls from.
    pub forwarder: Principal,
    bridge_wasm: &'static Wasm,
}

impl Env {
    /// Starts an instance whose bridge is installed with [`test_init_args`].
    pub fn start() -> Self {
        Self::start_with(|args| args)
    }

    /// Starts an instance whose bridge is installed with `edit(test_init_args(..))`.
    pub fn start_with(edit: impl FnOnce(InitArgs) -> InitArgs) -> Self {
        Self::start_with_wasm(&BRIDGE_WASM, edit)
    }

    /// Starts an instance whose bridge runs `bridge_wasm`, installed and upgraded with it.
    pub fn start_with_wasm(
        bridge_wasm: &'static Wasm,
        edit: impl FnOnce(InitArgs) -> InitArgs,
    ) -> Self {
        let server = std::env::var_os("POCKET_IC_BIN").unwrap_or_else(|| {
            panic!("set POCKET_IC_BIN to the path of the PocketIC {LATEST_SERVER_VERSION} server")
        });
        let pic = PocketIcBuilder::new()
            .with_server_binary(server.into())
            .with_test_threshold_keys_subnet()
            .with_application_subnet()
            .with_initial_time(Time::from_nanos_since_unix_epoch(
                time_of(START_SLOT) * NANOS_PER_SEC,
            ))
            .build();
        let controller = Principal::from_slice(&[0xc0; 29]);
        let subnet = pic.topology().get_app_subnets()[0];
        let install = |wasm: Vec<u8>, arg: Vec<u8>| {
            let id = pic.create_canister_on_subnet(Some(controller), None, subnet);
            pic.install_canister(id, wasm, arg, Some(controller));
            id
        };
        let finality_litecoin = install(FINALITY_LITECOIN_WASM.read(), Vec::new());
        let scrolls_ethereum = install(SCROLLS_ETHEREUM_WASM.read(), Vec::new());
        let forwarder = install(
            wat::parse_str(FORWARDER_WAT).expect("the forwarder compiles"),
            Vec::new(),
        );
        let init_args = edit(test_init_args(finality_litecoin, scrolls_ethereum));
        let bridge = install(
            bridge_wasm.read(),
            encode_one(init_args).expect("init args encode"),
        );
        Self {
            pic,
            controller,
            bridge,
            finality_litecoin,
            scrolls_ethereum,
            forwarder,
            bridge_wasm,
        }
    }

    /// Calls update `method` of `canister` as `sender` and decodes the one value it replies.
    pub fn update<R>(
        &self,
        canister: Principal,
        sender: Principal,
        method: &str,
        args: impl ArgumentEncoder,
    ) -> Result<R, RejectResponse>
    where
        R: CandidType + for<'de> Deserialize<'de>,
    {
        update_candid_as(&self.pic, canister, sender, method, args).map(|(reply,)| reply)
    }

    /// Calls query `method` of `canister` as `sender` and decodes the one value it replies.
    pub fn query<R>(
        &self,
        canister: Principal,
        sender: Principal,
        method: &str,
        args: impl ArgumentEncoder,
    ) -> Result<R, RejectResponse>
    where
        R: CandidType + for<'de> Deserialize<'de>,
    {
        query_candid_as(&self.pic, canister, sender, method, args).map(|(reply,)| reply)
    }

    /// Calls update `method` of `canister` from [`Env::forwarder`] with `cycles` attached, which an
    /// ingress message cannot carry. Returns the one reply value and the cycles `canister` left
    /// unaccepted. A reject from `canister` comes back as the forwarder's, with its message.
    pub fn update_with_cycles<R>(
        &self,
        canister: Principal,
        method: &str,
        args: impl ArgumentEncoder,
        cycles: u128,
    ) -> Result<(R, u128), RejectResponse>
    where
        R: CandidType + for<'de> Deserialize<'de>,
    {
        let callee = canister.as_slice();
        let mut payload = cycles.to_le_bytes().to_vec();
        payload.push(u8::try_from(callee.len()).expect("a principal has at most 29 bytes"));
        payload.extend_from_slice(callee);
        payload.push(
            u8::try_from(method.len()).expect("the forwarder takes method names under 256 bytes"),
        );
        payload.extend_from_slice(method.as_bytes());
        payload.extend(encode_args(args).expect("arguments encode"));
        let reply = self
            .pic
            .update_call(self.forwarder, self.controller, "forward", payload)?;
        let (refund, reply) = reply.split_at(16);
        let reply = decode_one(reply).unwrap_or_else(|err| {
            panic!(
                "{method} replied with something other than {}: {err}",
                type_name::<R>()
            )
        });
        let refund = u128::from_le_bytes(refund.try_into().expect("the split took 16 bytes"));
        Ok((reply, refund))
    }

    /// Upgrades the bridge to the same wasm, passing `args` to `post_upgrade`.
    pub fn upgrade_bridge(&self, args: impl ArgumentEncoder) -> Result<(), RejectResponse> {
        let arg = encode_args(args).expect("upgrade args encode");
        let wasm = self.bridge_wasm.read();
        // A costly install rate-limits the next one until enough rounds pass. A subnet runs rounds
        // on its own; PocketIC runs one per tick.
        for _ in 0..INSTALL_RATE_LIMIT_ROUNDS {
            match self.pic.upgrade_canister(
                self.bridge,
                wasm.clone(),
                arg.clone(),
                Some(self.controller),
            ) {
                Err(reject) if reject.error_code == ErrorCode::CanisterInstallCodeRateLimited => {
                    self.pic.tick();
                }
                result => return result,
            }
        }
        panic!("the bridge stayed install-rate-limited for {INSTALL_RATE_LIMIT_ROUNDS} rounds")
    }

    /// Makes the `finality_litecoin` mock certify `txid` at `block_height` from now on.
    pub fn mark_ltc_final(&self, txid: Txid, block_height: u64) {
        let args = (txid.to_byte_array().to_vec(), block_height);
        self.update::<()>(self.finality_litecoin, self.controller, "mark_final", args)
            .expect("the finality_litecoin mock marks the txid");
    }

    /// Makes the `scrolls_ethereum` mock certify the beam-out `eth_tx_id` from now on.
    pub fn mark_eth_final(&self, eth_tx_id: [u8; 32]) {
        let args = (eth_tx_id.to_vec(),);
        self.update::<()>(self.scrolls_ethereum, self.controller, "mark_final", args)
            .expect("the scrolls_ethereum mock marks the beam-out");
    }

    pub fn now_secs(&self) -> u64 {
        self.pic.get_time().as_nanos_since_unix_epoch() / NANOS_PER_SEC
    }

    /// Sets the time every canister sees from the next message on. PocketIC time never goes back.
    pub fn set_time_secs(&self, secs: u64) {
        self.pic
            .set_time(Time::from_nanos_since_unix_epoch(secs * NANOS_PER_SEC));
    }

    pub fn advance_secs(&self, secs: u64) {
        self.pic.advance_time(Duration::from_secs(secs));
    }
}

/// Canister that calls another with cycles attached and replies with the refund and the reply.
///
/// `forward` takes `[cycles: u128 LE (16 B)] [callee_len: u8] [callee] [method_len: u8] [method]
/// [arg...]` and replies `[refunded cycles: u128 LE (16 B)] [reply...]`.
const FORWARDER_WAT: &str = r#"
(module
  (import "ic0" "msg_arg_data_size" (func $arg_size (result i32)))
  (import "ic0" "msg_arg_data_copy" (func $arg_copy (param i32 i32 i32)))
  (import "ic0" "msg_reply_data_append" (func $reply_append (param i32 i32)))
  (import "ic0" "msg_reply" (func $reply))
  (import "ic0" "msg_reject" (func $reject (param i32 i32)))
  (import "ic0" "msg_reject_msg_size" (func $reject_msg_size (result i32)))
  (import "ic0" "msg_reject_msg_copy" (func $reject_msg_copy (param i32 i32 i32)))
  (import "ic0" "msg_cycles_refunded128" (func $cycles_refunded128 (param i32)))
  (import "ic0" "call_new"
    (func $call_new (param i32 i32 i32 i32 i32 i32 i32 i32)))
  (import "ic0" "call_data_append" (func $call_data_append (param i32 i32)))
  (import "ic0" "call_cycles_add128" (func $call_cycles_add128 (param i64 i64)))
  (import "ic0" "call_perform" (func $call_perform (result i32)))
  (memory 64)
  (data (i32.const 0) "call_perform")
  (table 2 funcref)
  (elem (i32.const 0) func $on_reply $on_reject)
  (func $on_reply (param $env i32)
    (local $n i32)
    (call $cycles_refunded128 (i32.const 16))
    (call $reply_append (i32.const 16) (i32.const 16))
    (local.set $n (call $arg_size))
    (call $arg_copy (i32.const 64) (i32.const 0) (local.get $n))
    (call $reply_append (i32.const 64) (local.get $n))
    (call $reply))
  (func $on_reject (param $env i32)
    (local $n i32)
    (local.set $n (call $reject_msg_size))
    (call $reject_msg_copy (i32.const 64) (i32.const 0) (local.get $n))
    (call $reject (i32.const 64) (local.get $n)))
  (func $forward
    (local $total i32)
    (local $callee_len i32)
    (local $method_len_off i32)
    (local $method_len i32)
    (local $method_off i32)
    (local $arg_off i32)
    (local $arg_len i32)
    (local.set $total (call $arg_size))
    (call $arg_copy (i32.const 64) (i32.const 0) (local.get $total))
    (local.set $callee_len (i32.load8_u (i32.const 80)))
    (local.set $method_len_off (i32.add (i32.const 81) (local.get $callee_len)))
    (local.set $method_len (i32.load8_u (local.get $method_len_off)))
    (local.set $method_off (i32.add (local.get $method_len_off) (i32.const 1)))
    (local.set $arg_off (i32.add (local.get $method_off) (local.get $method_len)))
    (local.set $arg_len (i32.sub (i32.add (i32.const 64) (local.get $total)) (local.get $arg_off)))
    (call $call_new
      (i32.const 81) (local.get $callee_len)
      (local.get $method_off) (local.get $method_len)
      (i32.const 0) (i32.const 0)
      (i32.const 1) (i32.const 0))
    (call $call_cycles_add128
      (i64.load (i32.const 72))
      (i64.load (i32.const 64)))
    (call $call_data_append (local.get $arg_off) (local.get $arg_len))
    (if (call $call_perform)
      (then (call $reject (i32.const 0) (i32.const 12)))))
  (export "canister_update forward" (func $forward)))
"#;
