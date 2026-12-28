//! `Ethereum` over an execution node's JSON-RPC API.

use alloy_primitives::{Address, U256};
use alloy_sol_types::{SolCall, SolEvent, sol};
use anyhow::{Context, anyhow, bail, ensure};
use charms_client::ethereum_tx::eth_tx_id;
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::{Value, json};

use super::{Broadcast, EthRecord, Ethereum, ProofRequest};
use crate::{
    bridge::types::{AccountProof, EthAddress, EthFees, EthProofs, EthUtxoRef, StorageProof},
    http::{Http, Request, host},
};

sol! {
    interface ICharms {
        struct UtxoRef { bytes32 txId; uint32 index; }
        function utxosOf(bytes32 appKey, address owner, uint256 cursor, uint256 limit)
            external view returns (UtxoRef[] page, uint256 nextCursor);
        event Transaction(bytes32 indexed txId, bytes32 anchor, bytes spell);
    }
}

/// UTXOs per `utxosOf` page.
const PAGE: u64 = 256;
/// Pages `utxos_of` reads before it gives up on a list that never ends.
const MAX_PAGES: usize = 64;
/// Blocks in one `eth_getLogs` request. Alchemy's free tier rejects a wider range.
const LOG_RANGE: u64 = 10;

/// Substrings of node errors that mean the transaction or its nonce is already in the pool or a
/// block, across Geth, Erigon, Nethermind, Besu, and Reth.
const KNOWN: [&str; 6] = [
    "already known",
    "known transaction",
    "alreadyknown",
    "nonce too low",
    "nonce_too_low",
    "oldnonce",
];

/// JSON-RPC errors about the request or the provider rather than the transaction: parse error,
/// invalid request, method not found, and limit exceeded.
const TRANSPORT_CODES: [i64; 4] = [-32700, -32600, -32601, -32005];

pub struct JsonRpc<H> {
    http: H,
    url: String,
    proxy: EthAddress,
    chain_id: u64,
}

/// A JSON-RPC `error` object.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
struct RpcError {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
struct RpcReply {
    /// JSON-RPC `null` and a missing field both decode as `None`. Receipts use that for a
    /// transaction the node has not mined.
    result: Option<Value>,
    error: Option<RpcError>,
}

impl<H: Http> JsonRpc<H> {
    /// `proxy` is the Charms proxy, `InitArgs.charms_proxy`, and `chain_id` is
    /// `InitArgs.ethereum_chain_id`; record ids commit to both.
    pub fn new(http: H, url: impl Into<String>, proxy: EthAddress, chain_id: u64) -> Self {
        Self {
            http,
            url: url.into(),
            proxy,
            chain_id,
        }
    }

    /// The node's reply: its `result`, or its `error` object. A JSON `null` result is
    /// `Ok(Ok(None))`. Transport failures, HTTP errors without a JSON-RPC error, and malformed
    /// replies are `Err`.
    async fn call(
        &self,
        method: &str,
        params: Value,
    ) -> anyhow::Result<Result<Option<Value>, RpcError>> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let request = Request::post(&self.url, body.to_string().into_bytes())
            .header("Content-Type", "application/json");
        let response = self
            .http
            .send(request)
            .await
            .with_context(|| format!("{method} {}: transport", host(&self.url)))?;
        let reply: Option<RpcReply> = serde_json::from_slice(&response.body).ok();
        match reply {
            Some(RpcReply {
                error: Some(error), ..
            }) => Ok(Err(error)),
            Some(RpcReply { result, .. }) if (200..300).contains(&response.status) => {
                Ok(Ok(result.filter(|value| !value.is_null())))
            }
            _ => bail!(
                "{method}: HTTP {}: {}",
                response.status,
                String::from_utf8_lossy(&response.body).trim()
            ),
        }
    }

    async fn result<T: DeserializeOwned>(&self, method: &str, params: Value) -> anyhow::Result<T> {
        self.optional_result(method, params)
            .await?
            .ok_or_else(|| anyhow!("{method}: result"))
    }

    /// Like [`Self::result`], but a JSON `null` result is `None`.
    async fn optional_result<T: DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> anyhow::Result<Option<T>> {
        let Some(result) = self
            .call(method, params)
            .await?
            .map_err(|error| anyhow!("{method}: error {}: {}", error.code, error.message))?
        else {
            return Ok(None);
        };
        serde_json::from_value(result)
            .map(Some)
            .with_context(|| format!("{method}: result"))
    }

    async fn proof(
        &self,
        address: [u8; 20],
        slots: &[[u8; 32]],
        block: u64,
    ) -> anyhow::Result<(AccountProof, Vec<StorageProof>)> {
        let keys: Vec<String> = slots.iter().map(prefixed).collect();
        let reply: ProofJson = self
            .result(
                "eth_getProof",
                json!([prefixed(address), keys, quantity(block.into())]),
            )
            .await?;
        let storage = slots
            .iter()
            .map(|slot| {
                let entry = reply
                    .storage_proof
                    .iter()
                    .find(|entry| entry.key.0 == *slot)
                    .ok_or_else(|| {
                        anyhow!(
                            "eth_getProof for {} has no proof of slot {}",
                            prefixed(address),
                            prefixed(slot)
                        )
                    })?;
                Ok(StorageProof {
                    address,
                    slot: *slot,
                    proof: entry.proof.iter().map(|node| node.0.clone()).collect(),
                })
            })
            .collect::<anyhow::Result<_>>()?;
        let account = AccountProof {
            address,
            proof: reply.account_proof.into_iter().map(|node| node.0).collect(),
        };
        Ok((account, storage))
    }
}

impl<H: Http> Ethereum for JsonRpc<H> {
    async fn utxos_of(
        &self,
        app_key: [u8; 32],
        owner: EthAddress,
        block: u64,
    ) -> anyhow::Result<Vec<EthUtxoRef>> {
        let mut utxos = Vec::new();
        let mut cursor = U256::ZERO;
        for _ in 0..MAX_PAGES {
            let call = ICharms::utxosOfCall {
                appKey: app_key.into(),
                owner: Address::from(owner.0),
                cursor,
                limit: U256::from(PAGE),
            };
            let data: HexBytes = self
                .result(
                    "eth_call",
                    json!([
                        { "to": prefixed(self.proxy.0), "data": prefixed(call.abi_encode()) },
                        quantity(block.into()),
                    ]),
                )
                .await?;
            let page = ICharms::utxosOfCall::abi_decode_returns(&data.0)
                .context("utxosOf returned malformed data")?;
            utxos.extend(page.page.iter().map(|utxo| EthUtxoRef {
                tx_id: utxo.txId.0,
                index: utxo.index,
            }));
            if page.nextCursor.is_zero() {
                return Ok(utxos);
            }
            cursor = page.nextCursor;
        }
        bail!("utxosOf did not end within {MAX_PAGES} pages of {PAGE}")
    }

    async fn proofs(&self, block: u64, request: &ProofRequest) -> anyhow::Result<EthProofs> {
        let mut proofs = EthProofs {
            block_number: block,
            accounts: Vec::new(),
            storage: Vec::new(),
        };
        for (address, slots) in targets(request) {
            let (account, storage) = self.proof(address, &slots, block).await?;
            proofs.accounts.push(account);
            proofs.storage.extend(storage);
        }
        Ok(proofs)
    }

    async fn included(&self, tx_hash: [u8; 32]) -> anyhow::Result<bool> {
        let receipt: Option<ReceiptJson> = self
            .optional_result("eth_getTransactionReceipt", json!([prefixed(tx_hash)]))
            .await?;
        Ok(receipt.is_some_and(|receipt| {
            receipt.block_number.0 > 0 && receipt.status.as_ref().is_none_or(|status| status.0 != 0)
        }))
    }

    async fn broadcast(&self, raw: &[u8]) -> anyhow::Result<Broadcast> {
        match self
            .call("eth_sendRawTransaction", json!([prefixed(raw)]))
            .await?
        {
            Ok(Some(_)) => Ok(Broadcast::Accepted),
            Ok(None) => bail!("eth_sendRawTransaction: result"),
            Err(error) => broadcast_outcome(error),
        }
    }

    /// The next block's base fee from `eth_feeHistory` and the node's suggested tip from
    /// `eth_maxPriorityFeePerGas`, with `max_fee_per_gas = 2 * base_fee + tip` so the
    /// transaction stays includable through six full blocks of base fee rises.
    async fn fees(&self) -> anyhow::Result<EthFees> {
        let history: FeeHistoryJson = self
            .result("eth_feeHistory", json!(["0x1", "latest", []]))
            .await?;
        let base_fee = history
            .base_fee_per_gas
            .last()
            .ok_or_else(|| anyhow!("eth_feeHistory returned no base fee"))?
            .0;
        let tip: Quantity = self.result("eth_maxPriorityFeePerGas", json!([])).await?;
        Ok(EthFees {
            max_fee_per_gas: base_fee.saturating_mul(2).saturating_add(tip.0),
            max_priority_fee_per_gas: tip.0,
        })
    }

    /// The earliest live `Transaction` log for `tx_id`, refused unless its anchor and spell hash
    /// back to `tx_id`, so a node cannot pass off another spell as the record.
    ///
    /// A known Ethereum `tx_hash` reads that receipt. Otherwise the node is asked for at most
    /// [`LOG_RANGE`] blocks at a time, walking back from `block`.
    async fn record(
        &self,
        tx_id: [u8; 32],
        block: u64,
        tx_hash: Option<[u8; 32]>,
    ) -> anyhow::Result<Option<EthRecord>> {
        let logs = match tx_hash {
            Some(hash) => self.receipt_logs(hash, block).await?,
            None => self.scan_logs(tx_id, block).await?,
        };
        self.record_from_logs(tx_id, logs)
    }

    async fn record_window(&self, tx_id: [u8; 32], to: u64) -> anyhow::Result<Option<EthRecord>> {
        let from = to.saturating_sub(LOG_RANGE - 1);
        let logs = self.logs_in(tx_id, from, to).await?;
        self.record_from_logs(tx_id, logs)
    }
}

impl<H: Http> JsonRpc<H> {
    async fn receipt_logs(&self, hash: [u8; 32], block: u64) -> anyhow::Result<Vec<LogJson>> {
        let receipt: Option<ReceiptJson> = self
            .optional_result("eth_getTransactionReceipt", json!([prefixed(hash)]))
            .await?;
        let Some(receipt) = receipt else {
            return Ok(Vec::new());
        };
        if receipt.block_number.0 > u128::from(block) {
            return Ok(Vec::new());
        }
        if receipt.status.as_ref().is_some_and(|status| status.0 == 0) {
            return Ok(Vec::new());
        }
        Ok(receipt.logs)
    }

    async fn scan_logs(&self, tx_id: [u8; 32], block: u64) -> anyhow::Result<Vec<LogJson>> {
        let mut to = block;
        loop {
            let from = to.saturating_sub(LOG_RANGE - 1);
            let logs = self.logs_in(tx_id, from, to).await?;
            if logs
                .iter()
                .any(|log| !log.removed && log.is_record(self.proxy, tx_id))
            {
                return Ok(logs);
            }
            if from == 0 {
                return Ok(Vec::new());
            }
            to = from - 1;
        }
    }

    async fn logs_in(&self, tx_id: [u8; 32], from: u64, to: u64) -> anyhow::Result<Vec<LogJson>> {
        ensure!(
            to >= from && to - from < LOG_RANGE,
            "eth_getLogs range {from}..={to} is wider than {LOG_RANGE} blocks"
        );
        let filter = json!({
            "address": prefixed(self.proxy.0),
            "topics": [prefixed(ICharms::Transaction::SIGNATURE_HASH), prefixed(tx_id)],
            "fromBlock": quantity(from.into()),
            "toBlock": quantity(to.into()),
        });
        self.result("eth_getLogs", json!([filter])).await
    }

    fn record_from_logs(
        &self,
        tx_id: [u8; 32],
        logs: Vec<LogJson>,
    ) -> anyhow::Result<Option<EthRecord>> {
        let Some(log) = logs
            .into_iter()
            .filter(|log| !log.removed)
            .filter(|log| log.is_record(self.proxy, tx_id))
            .min_by_key(|log| (log.block_number.0, log.log_index.0))
        else {
            return Ok(None);
        };
        let (anchor, spell) = ICharms::Transaction::abi_decode_data(&log.data.0)
            .with_context(|| format!("Transaction log for {} is malformed", prefixed(tx_id)))?;
        let record = EthRecord {
            anchor: anchor.0,
            spell: spell.to_vec(),
        };
        let id = eth_tx_id(
            self.chain_id,
            &self.proxy.0,
            Some(record.anchor),
            &record.spell,
        );
        ensure!(
            id == tx_id,
            "the Transaction log for {} carries the record {}",
            prefixed(tx_id),
            prefixed(id)
        );
        Ok(Some(record))
    }
}

/// Each address once, in first-seen order, with its slots deduplicated: the canister refuses a
/// repeated account or slot.
fn targets(request: &ProofRequest) -> Vec<([u8; 20], Vec<[u8; 32]>)> {
    let mut targets: Vec<([u8; 20], Vec<[u8; 32]>)> = Vec::new();
    let accounts = request.accounts.iter().map(|address| (address, &[][..]));
    let storage = request
        .storage
        .iter()
        .map(|(address, slots)| (address, slots.as_slice()));
    for (address, slots) in accounts.chain(storage) {
        let index = match targets.iter().position(|(known, _)| known == address) {
            Some(index) => index,
            None => {
                targets.push((*address, Vec::new()));
                targets.len() - 1
            }
        };
        for slot in slots {
            if !targets[index].1.contains(slot) {
                targets[index].1.push(*slot);
            }
        }
    }
    targets
}

fn broadcast_outcome(error: RpcError) -> anyhow::Result<Broadcast> {
    let message = error.message.to_ascii_lowercase();
    if KNOWN.iter().any(|known| message.contains(known)) {
        Ok(Broadcast::Known)
    } else if TRANSPORT_CODES.contains(&error.code) {
        bail!(
            "eth_sendRawTransaction: error {}: {}",
            error.code,
            error.message
        )
    } else {
        Ok(Broadcast::Refused(error.message))
    }
}

fn prefixed(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn quantity(value: u128) -> String {
    format!("{value:#x}")
}

/// `0x`-prefixed hex data.
#[derive(PartialEq, Eq)]
struct HexBytes(Vec<u8>);

impl<'de> Deserialize<'de> for HexBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        parse_hex(&text).map(Self).map_err(serde::de::Error::custom)
    }
}

/// A storage key, which nodes may send without leading zeros.
struct Word([u8; 32]);

impl<'de> Deserialize<'de> for Word {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let digits = text.strip_prefix("0x").unwrap_or(&text);
        let bytes = parse_hex(&format!("{digits:0>64}")).map_err(serde::de::Error::custom)?;
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| serde::de::Error::custom(format!("{text} is longer than 32 bytes")))
    }
}

/// A JSON-RPC quantity: `0x` and hex digits without leading zeros.
struct Quantity(u128);

impl<'de> Deserialize<'de> for Quantity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let digits = text
            .strip_prefix("0x")
            .filter(|digits| !digits.is_empty())
            .ok_or_else(|| serde::de::Error::custom(format!("{text} is not a quantity")))?;
        u128::from_str_radix(digits, 16)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

fn parse_hex(text: &str) -> anyhow::Result<Vec<u8>> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    ensure!(digits.len() % 2 == 0, "{text} has an odd number of digits");
    hex::decode(digits).with_context(|| format!("{text} is not hex"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProofJson {
    account_proof: Vec<HexBytes>,
    storage_proof: Vec<StorageJson>,
}

#[derive(Deserialize)]
struct StorageJson {
    key: Word,
    proof: Vec<HexBytes>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FeeHistoryJson {
    base_fee_per_gas: Vec<Quantity>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReceiptJson {
    block_number: Quantity,
    #[serde(default)]
    status: Option<Quantity>,
    logs: Vec<LogJson>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogJson {
    address: HexBytes,
    topics: Vec<HexBytes>,
    data: HexBytes,
    block_number: Quantity,
    log_index: Quantity,
    #[serde(default)]
    removed: bool,
}

impl LogJson {
    fn is_record(&self, proxy: EthAddress, tx_id: [u8; 32]) -> bool {
        self.address.0 == proxy.0
            && self.topics.first().map(|topic| topic.0.as_slice())
                == Some(ICharms::Transaction::SIGNATURE_HASH.as_slice())
            && self.topics.get(1).map(|topic| topic.0.as_slice()) == Some(tx_id.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use alloy_primitives::{FixedBytes, hex, keccak256};
    use futures::executor::block_on;
    use zkltc_bridge::{
        eth as canister_eth,
        light::{
            self as canister_light, LightClient,
            fixtures::{Account, FULU_START_SLOT, State, block as exec_block, bootstrap, time_of},
        },
    };

    use super::*;
    use crate::{
        ethereum::slots::{IMPLEMENTATION_SLOT, head_slots},
        fake_http::{FakeHttp, reply},
        http::{HttpError, Response},
    };

    const URL: &str = "https://eth.example/v2/key";
    const PROXY: EthAddress = EthAddress([0x7f; 20]);
    const OWNER: EthAddress = EthAddress([0x9a; 20]);
    const APP_KEY: [u8; 32] = [0x5e; 32];
    const CHAIN_ID: u64 = 1;

    fn rpc(body: &[u8]) -> (String, Value) {
        let request: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(request["jsonrpc"], "2.0");
        (
            request["method"].as_str().unwrap().to_string(),
            request["params"].clone(),
        )
    }

    fn result(value: Value) -> Result<Response, HttpError> {
        reply(
            200,
            json!({ "jsonrpc": "2.0", "id": 1, "result": value }).to_string(),
        )
    }

    fn error(code: i64, message: &str) -> Result<Response, HttpError> {
        reply(
            200,
            json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": code, "message": message } })
                .to_string(),
        )
    }

    fn word(hex_text: &str) -> [u8; 32] {
        let mut word = [0; 32];
        hex::decode_to_slice(hex_text, &mut word).unwrap();
        word
    }

    #[test]
    fn utxos_of_sends_the_abi_call_and_decodes_one_page() {
        let selector = &keccak256("utxosOf(bytes32,address,uint256,uint256)")[..4];
        let expected_data = [
            selector,
            &APP_KEY,
            &[[0; 12].as_slice(), &OWNER.0].concat(),
            &[0; 32],
            &U256::from(PAGE).to_be_bytes::<32>(),
        ]
        .concat();
        // (UtxoRef[] page, uint256 nextCursor) with two entries and a zero cursor, by hand.
        let returned = [
            U256::from(0x40).to_be_bytes::<32>(),
            [0; 32],
            U256::from(2).to_be_bytes::<32>(),
            [0xaa; 32],
            U256::from(3).to_be_bytes::<32>(),
            [0xbb; 32],
            U256::from(u32::MAX).to_be_bytes::<32>(),
        ]
        .concat();
        let http = FakeHttp::new(move |request: &Request| {
            let (method, params) = rpc(&request.body);
            assert_eq!(method, "eth_call");
            assert_eq!(params[0]["to"], prefixed(PROXY.0));
            assert_eq!(params[0]["data"], prefixed(&expected_data));
            assert_eq!(params[1], "0x1234");
            result(json!(prefixed(&returned)))
        });
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        assert_eq!(
            block_on(node.utxos_of(APP_KEY, OWNER, 0x1234)).unwrap(),
            vec![
                EthUtxoRef {
                    tx_id: [0xaa; 32],
                    index: 3
                },
                EthUtxoRef {
                    tx_id: [0xbb; 32],
                    index: u32::MAX
                },
            ]
        );
        assert_eq!(http.sent().len(), 1);
    }

    /// A node holding `count` UTXOs whose cursors are their positions plus `1 << 200`.
    fn paging_node(count: usize) -> impl Fn(&Request) -> Result<Response, HttpError> {
        let utxos: Vec<ICharms::UtxoRef> = (0..count)
            .map(|i| ICharms::UtxoRef {
                txId: FixedBytes(keccak256(i.to_be_bytes()).0),
                index: i as u32,
            })
            .collect();
        let base: U256 = U256::from(1u8) << 200usize;
        move |request: &Request| {
            let (method, params) = rpc(&request.body);
            assert_eq!(method, "eth_call");
            assert_eq!(params[1], "0x10", "every page reads the same block");
            let data = parse_hex(params[0]["data"].as_str().unwrap()).unwrap();
            let call = ICharms::utxosOfCall::abi_decode(&data).unwrap();
            assert_eq!(call.appKey.0, APP_KEY);
            assert_eq!(call.owner, Address::from(OWNER.0));
            let start = if call.cursor.is_zero() {
                0
            } else {
                (call.cursor - base).to::<usize>()
            };
            let end = (start + call.limit.to::<usize>()).min(utxos.len());
            let next = if end == utxos.len() {
                U256::ZERO
            } else {
                base + U256::from(end)
            };
            let returned = ICharms::utxosOfCall::abi_encode_returns(&ICharms::utxosOfReturn {
                page: utxos[start..end].to_vec(),
                nextCursor: next,
            });
            result(json!(prefixed(returned)))
        }
    }

    #[test]
    fn utxos_of_follows_cursors_to_the_end() {
        for (count, calls) in [(0, 1), (1, 1), (256, 1), (257, 2), (700, 3)] {
            let http = FakeHttp::new(paging_node(count));
            let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
            let utxos = block_on(node.utxos_of(APP_KEY, OWNER, 16)).unwrap();
            let expected: Vec<EthUtxoRef> = (0..count)
                .map(|i| EthUtxoRef {
                    tx_id: keccak256(i.to_be_bytes()).0,
                    index: i as u32,
                })
                .collect();
            assert_eq!(utxos, expected, "{count} UTXOs");
            assert_eq!(http.sent().len(), calls, "{count} UTXOs");
        }
    }

    #[test]
    fn utxos_of_gives_up_on_a_list_that_never_ends() {
        let http = FakeHttp::new(|_: &Request| {
            let returned = ICharms::utxosOfCall::abi_encode_returns(&ICharms::utxosOfReturn {
                page: Vec::new(),
                nextCursor: U256::from(1),
            });
            result(json!(prefixed(returned)))
        });
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        assert!(block_on(node.utxos_of(APP_KEY, OWNER, 16)).is_err());
        assert_eq!(http.sent().len(), MAX_PAGES);
    }

    #[test]
    fn utxos_of_fails_on_a_revert() {
        let http = FakeHttp::new(|_: &Request| error(3, "execution reverted"));
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        assert!(block_on(node.utxos_of(APP_KEY, OWNER, 16)).is_err());
    }

    #[test]
    fn calls_post_json_to_the_node_url() {
        let http = FakeHttp::new(|request: &Request| match rpc(&request.body).0.as_str() {
            "eth_feeHistory" => result(json!({
                "oldestBlock": "0x1",
                "baseFeePerGas": ["0x1", "0x1"],
                "gasUsedRatio": [0.5]
            })),
            _ => result(json!("0x1")),
        });
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        block_on(node.fees()).unwrap();
        for request in http.sent() {
            assert_eq!(request.url, URL);
            assert!(
                request
                    .headers
                    .contains(&("Content-Type".to_string(), "application/json".to_string()))
            );
        }
    }

    #[test]
    fn transport_errors_name_the_host_not_the_url() {
        let http = FakeHttp::new(|_: &Request| Err(HttpError("reset".to_string())));
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        let err = format!("{:#}", block_on(node.fees()).unwrap_err());
        assert!(err.contains("eth.example"), "{err}");
        assert!(!err.contains("/v2/key"), "{err}");
    }

    #[test]
    fn fees_double_the_next_base_fee_and_add_the_tip() {
        let http = FakeHttp::new(|request: &Request| {
            let (method, params) = rpc(&request.body);
            match method.as_str() {
                "eth_feeHistory" => {
                    assert_eq!(params, json!(["0x1", "latest", []]));
                    result(json!({
                        "oldestBlock": "0x15f9e3a",
                        "baseFeePerGas": ["0x3b9aca00", "0x4190ab00"],
                        "gasUsedRatio": [0.9872]
                    }))
                }
                "eth_maxPriorityFeePerGas" => result(json!("0x59682f00")),
                other => panic!("unexpected {other}"),
            }
        });
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        assert_eq!(
            block_on(node.fees()).unwrap(),
            EthFees {
                max_fee_per_gas: 2 * 1_100_000_000 + 1_500_000_000,
                max_priority_fee_per_gas: 1_500_000_000,
            }
        );
    }

    #[test]
    fn broadcast_maps_node_errors() {
        let refused = |message: &str| Some(Broadcast::Refused(message.to_string()));
        let cases: [(Result<Response, HttpError>, Option<Broadcast>); 11] = [
            (
                result(json!(
                    "0xe670ec64341771606e55d6b4ca35a1a6b75ee3d5145a99d05921026d1527331"
                )),
                Some(Broadcast::Accepted),
            ),
            (error(-32000, "already known"), Some(Broadcast::Known)),
            (
                error(-32000, "nonce too low: next nonce 8, tx nonce 7"),
                Some(Broadcast::Known),
            ),
            (
                error(-32010, "Known transaction (0xabc)"),
                Some(Broadcast::Known),
            ),
            (error(-32010, "AlreadyKnown"), Some(Broadcast::Known)),
            (error(-32000, "OldNonce"), Some(Broadcast::Known)),
            (
                error(-32000, "replacement transaction underpriced"),
                refused("replacement transaction underpriced"),
            ),
            (
                error(
                    -32000,
                    "insufficient funds for gas * price + value: balance 0, tx cost 1",
                ),
                refused("insufficient funds for gas * price + value: balance 0, tx cost 1"),
            ),
            (error(-32005, "daily request count exceeded"), None),
            (reply(502, "Bad Gateway"), None),
            (Err(HttpError("connection reset".to_string())), None),
        ];
        for (answer, expected) in cases {
            let http = FakeHttp::new(move |request: &Request| {
                let (method, params) = rpc(&request.body);
                assert_eq!(method, "eth_sendRawTransaction");
                assert_eq!(params, json!(["0x02f86b0180"]));
                answer.clone()
            });
            let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
            let outcome = block_on(node.broadcast(&hex!("02f86b0180")));
            assert_eq!(outcome.ok(), expected);
        }
    }

    #[test]
    fn a_json_rpc_error_under_an_http_error_is_still_the_node_verdict() {
        let http = FakeHttp::new(|_: &Request| {
            reply(
                400,
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"already known"}}"#,
            )
        });
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        assert_eq!(block_on(node.broadcast(&[1])).unwrap(), Broadcast::Known);
    }

    const GAS_WALLET: [u8; 20] = [0x9a; 20];
    const HEAD: [u8; 32] = [0x11; 32];

    fn utxo() -> EthUtxoRef {
        EthUtxoRef {
            tx_id: [0x42; 32],
            index: 0,
        }
    }

    fn short_slot() -> [u8; 32] {
        word("0000000000000000000000000000000000000000000000000000000000000004")
    }

    fn state() -> State {
        let mut state = State::default();
        state.accounts.insert(
            GAS_WALLET,
            Account {
                nonce: 7,
                ..Account::default()
            },
        );
        let [head0, _, _] = head_slots(&utxo());
        let implementation =
            word("000000000000000000000000c0ffee254729296a45a3885639ac7e10f9d54979");
        let proxy = Account {
            code_hash: [0xc0; 32],
            storage: BTreeMap::from([
                (IMPLEMENTATION_SLOT, implementation),
                (head0, HEAD),
                (short_slot(), [0x01; 32]),
            ]),
            ..Account::default()
        };
        state.accounts.insert(PROXY.0, proxy);
        state
    }

    /// An `eth_getProof` node over `state` at `block`. It sends keys back without leading zeros,
    /// as some clients do.
    fn proof_node(state: State, block: u64) -> impl Fn(&Request) -> Result<Response, HttpError> {
        move |request: &Request| {
            let (method, params) = rpc(&request.body);
            assert_eq!(method, "eth_getProof");
            assert_eq!(params[2], quantity(block.into()));
            let address: [u8; 20] = parse_hex(params[0].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let slots: Vec<[u8; 32]> = params[1]
                .as_array()
                .unwrap()
                .iter()
                .map(|key| {
                    parse_hex(key.as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap()
                })
                .collect();
            let storage: Vec<([u8; 20], [u8; 32])> =
                slots.iter().map(|slot| (address, *slot)).collect();
            let proofs = state.proofs(block, &[address], &storage);
            let nodes = |proof: &[Vec<u8>]| -> Vec<String> { proof.iter().map(prefixed).collect() };
            let storage_proof: Vec<Value> = proofs
                .storage
                .iter()
                .rev()
                .map(|entry| {
                    let key = hex::encode(entry.slot);
                    let key = key.trim_start_matches('0');
                    json!({
                        "key": format!("0x{}", if key.is_empty() { "0" } else { key }),
                        "value": "0x0",
                        "proof": nodes(&entry.proof),
                    })
                })
                .collect();
            result(json!({
                "address": prefixed(address),
                "accountProof": nodes(&proofs.accounts[0].proof),
                "balance": "0x0",
                "codeHash": prefixed([0xc0; 32]),
                "nonce": "0x7",
                "storageHash": prefixed([0; 32]),
                "storageProof": storage_proof,
            }))
        }
    }

    #[test]
    fn proofs_verify_against_the_canister_light_client() {
        let state = state();
        let checkpoint = exec_block(FULU_START_SLOT + 64, 1_000, state.root());
        let (ssz, root) = bootstrap(&checkpoint);
        let mut client = LightClient::new();
        client
            .set_checkpoint(&ssz, root, time_of(checkpoint.slot))
            .unwrap();

        let http = FakeHttp::new(proof_node(state, checkpoint.block_number));
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        let mut slots = head_slots(&utxo()).to_vec();
        slots.extend([IMPLEMENTATION_SLOT, short_slot()]);
        let request = ProofRequest {
            accounts: vec![GAS_WALLET, PROXY.0, GAS_WALLET],
            storage: vec![
                (PROXY.0, slots.clone()),
                (PROXY.0, vec![IMPLEMENTATION_SLOT]),
            ],
        };
        let proofs = block_on(node.proofs(checkpoint.block_number, &request)).unwrap();

        assert_eq!(http.sent().len(), 2, "one eth_getProof per address");
        assert_eq!(
            proofs
                .accounts
                .iter()
                .map(|proof| proof.address)
                .collect::<Vec<_>>(),
            vec![GAS_WALLET, PROXY.0]
        );
        assert_eq!(
            proofs
                .storage
                .iter()
                .map(|proof| (proof.address, proof.slot))
                .collect::<Vec<_>>(),
            slots
                .iter()
                .map(|slot| (PROXY.0, *slot))
                .collect::<Vec<_>>(),
            "storage proofs follow the requested slots, each once"
        );

        let canister_proofs: canister_light::EthProofs =
            candid::decode_one(&candid::encode_one(&proofs).unwrap()).unwrap();
        let proven = canister_light::prove(&client, &canister_proofs).unwrap();
        assert_eq!(proven.accounts[&GAS_WALLET].map(|a| a.nonce), Some(7));
        let [head0, head1, head2] = head_slots(&utxo());
        assert_eq!(proven.slots[&(PROXY.0, head0)], HEAD);
        assert_eq!(proven.slots[&(PROXY.0, head1)], [0; 32]);
        assert_eq!(proven.slots[&(PROXY.0, head2)], [0; 32]);
        assert_eq!(proven.slots[&(PROXY.0, short_slot())], [0x01; 32]);
        assert_eq!(
            proven.slots[&(PROXY.0, IMPLEMENTATION_SLOT)][12..],
            hex!("c0ffee254729296a45a3885639ac7e10f9d54979")
        );
    }

    #[test]
    fn proofs_fail_when_the_node_skips_a_slot() {
        let http = FakeHttp::new(|_: &Request| {
            result(json!({
                "address": prefixed(PROXY.0),
                "accountProof": ["0xf8518080"],
                "balance": "0x0",
                "codeHash": prefixed([0; 32]),
                "nonce": "0x0",
                "storageHash": prefixed([0; 32]),
                "storageProof": [],
            }))
        });
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        let request = ProofRequest {
            accounts: Vec::new(),
            storage: vec![(PROXY.0, vec![IMPLEMENTATION_SLOT])],
        };
        assert!(block_on(node.proofs(1, &request)).is_err());
    }

    /// A record and its id as the canister computes them.
    struct Record {
        tx_id: [u8; 32],
        anchor: [u8; 32],
        spell: Vec<u8>,
    }

    fn canister_proxy() -> canister_eth::EthAddress {
        canister_eth::EthAddress::new(PROXY.0).unwrap()
    }

    fn beam_out() -> Record {
        let token = canister_eth::ZkltcToken {
            identity: [7; 32],
            vk: [9; 32],
        };
        let deposit = canister_eth::EthUtxoRef {
            tx_id: [0x42; 32],
            index: 0,
        };
        let spell =
            canister_eth::beam_out_spell(&token, &[(deposit, 99_500_000)], [0xde; 32]).unwrap();
        Record {
            tx_id: spell.tx_id(CHAIN_ID, canister_proxy(), None),
            anchor: [0; 32],
            spell: spell.cbor(),
        }
    }

    fn placeholder() -> Record {
        let gas_wallet = canister_eth::EthAddress::new([0x9a; 20]).unwrap();
        let spell = canister_eth::placeholder_spell(gas_wallet);
        let anchor = canister_eth::placeholder_anchor(gas_wallet, &[3; 32]);
        Record {
            tx_id: spell.tx_id(CHAIN_ID, canister_proxy(), Some(anchor)),
            anchor,
            spell: spell.cbor(),
        }
    }

    /// `abi.encode(bytes32 anchor, bytes spell)`, by hand.
    fn event_data(anchor: [u8; 32], spell: &[u8]) -> Vec<u8> {
        let mut data = [
            anchor,
            U256::from(0x40).to_be_bytes(),
            U256::from(spell.len()).to_be_bytes(),
        ]
        .concat();
        data.extend_from_slice(spell);
        data.resize(data.len().next_multiple_of(32), 0);
        data
    }

    fn log(tx_id: [u8; 32], data: &[u8], block: u64, index: u64, removed: bool) -> Value {
        json!({
            "address": prefixed(PROXY.0),
            "topics": [
                prefixed(keccak256("Transaction(bytes32,bytes32,bytes)")),
                prefixed(tx_id),
            ],
            "data": prefixed(data),
            "blockNumber": quantity(block.into()),
            "transactionHash": prefixed([0xee; 32]),
            "transactionIndex": "0x3",
            "blockHash": prefixed([0xbb; 32]),
            "logIndex": quantity(index.into()),
            "removed": removed,
        })
    }

    fn parse_quantity(text: &str) -> u64 {
        u64::from_str_radix(text.strip_prefix("0x").unwrap(), 16).unwrap()
    }

    fn logs_node(logs: Vec<Value>) -> FakeHttp<impl Fn(&Request) -> Result<Response, HttpError>> {
        FakeHttp::new(move |request: &Request| {
            let (method, params) = rpc(&request.body);
            assert_eq!(method, "eth_getLogs");
            let filter = &params[0];
            let from = filter["fromBlock"].as_str().unwrap();
            let to = filter["toBlock"].as_str().unwrap();
            assert_ne!(from, "earliest");
            assert_ne!(to, "latest");
            let from = parse_quantity(from);
            let to = parse_quantity(to);
            assert!(to >= from && to - from < 10, "{from}..={to}");
            let matched: Vec<Value> = logs
                .iter()
                .filter(|log| {
                    let block = parse_quantity(log["blockNumber"].as_str().unwrap());
                    (from..=to).contains(&block)
                })
                .cloned()
                .collect();
            result(json!(matched))
        })
    }

    fn receipt_node(
        hash: [u8; 32],
        receipt: Value,
    ) -> FakeHttp<impl Fn(&Request) -> Result<Response, HttpError>> {
        FakeHttp::new(move |request: &Request| {
            let (method, params) = rpc(&request.body);
            assert_eq!(method, "eth_getTransactionReceipt");
            assert_eq!(params, json!([prefixed(hash)]));
            result(receipt.clone())
        })
    }

    #[test]
    fn record_filters_proxy_logs_by_event_and_tx_id_in_a_ten_block_window() {
        let record = beam_out();
        let data = event_data(record.anchor, &record.spell);
        let http = logs_node(vec![log(record.tx_id, &data, 0x1230, 4, false)]);
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        assert_eq!(
            block_on(node.record(record.tx_id, 0x1234, None)).unwrap(),
            Some(EthRecord {
                anchor: [0; 32],
                spell: record.spell,
            })
        );
        let sent = http.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            rpc(&sent[0].body).1,
            json!([{
                "address": prefixed(PROXY.0),
                "topics": [
                    prefixed(keccak256("Transaction(bytes32,bytes32,bytes)")),
                    prefixed(record.tx_id),
                ],
                "fromBlock": "0x122b",
                "toBlock": "0x1234",
            }])
        );
    }

    #[test]
    fn record_treats_a_null_receipt_as_missing() {
        let hash = [0x11; 32];
        let http = FakeHttp::new(move |request: &Request| {
            let (method, params) = rpc(&request.body);
            assert_eq!(method, "eth_getTransactionReceipt");
            assert_eq!(params, json!([prefixed(hash)]));
            result(Value::Null)
        });
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        assert_eq!(
            block_on(node.record(beam_out().tx_id, 10, Some(hash))).unwrap(),
            None
        );
        assert_eq!(http.sent().len(), 1);
    }

    #[test]
    fn record_reads_the_receipt_when_the_ethereum_hash_is_known() {
        let record = beam_out();
        let data = event_data(record.anchor, &record.spell);
        let hash = [0xab; 32];
        let http = receipt_node(
            hash,
            json!({
                "blockNumber": "0x9",
                "status": "0x1",
                "logs": [log(record.tx_id, &data, 9, 0, false)],
            }),
        );
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        assert_eq!(
            block_on(node.record(record.tx_id, 10, Some(hash))).unwrap(),
            Some(EthRecord {
                anchor: [0; 32],
                spell: record.spell,
            })
        );
        assert_eq!(http.sent().len(), 1);
    }

    #[test]
    fn record_from_a_receipt_ignores_logs_of_another_transaction() {
        let record = beam_out();
        let data = event_data(record.anchor, &record.spell);
        let hash = [0xab; 32];
        let mut other = log(record.tx_id, &data, 9, 0, false);
        other["topics"][1] = json!(prefixed([0x11; 32]));
        let http = receipt_node(
            hash,
            json!({
                "blockNumber": "0x9",
                "status": "0x1",
                "logs": [other],
            }),
        );
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        assert_eq!(
            block_on(node.record(record.tx_id, 10, Some(hash))).unwrap(),
            None
        );
    }

    #[test]
    fn record_walks_back_in_ten_block_windows() {
        let record = beam_out();
        let data = event_data(record.anchor, &record.spell);
        let http = logs_node(vec![log(record.tx_id, &data, 5, 0, false)]);
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        assert_eq!(
            block_on(node.record(record.tx_id, 20, None)).unwrap(),
            Some(EthRecord {
                anchor: [0; 32],
                spell: record.spell,
            })
        );
        let ranges: Vec<(String, String)> = http
            .sent()
            .iter()
            .map(|request| {
                let filter = &rpc(&request.body).1[0];
                (
                    filter["fromBlock"].as_str().unwrap().to_string(),
                    filter["toBlock"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            ranges,
            [
                ("0xb".to_string(), "0x14".to_string()),
                ("0x1".to_string(), "0xa".to_string()),
            ]
        );
    }

    #[test]
    fn record_keeps_a_placeholder_anchor() {
        let record = placeholder();
        let data = event_data(record.anchor, &record.spell);
        let http = logs_node(vec![log(record.tx_id, &data, 9, 0, false)]);
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        assert_eq!(
            block_on(node.record(record.tx_id, 10, None)).unwrap(),
            Some(EthRecord {
                anchor: record.anchor,
                spell: record.spell,
            })
        );
    }

    #[test]
    fn record_is_none_without_a_live_log() {
        let record = beam_out();
        let data = event_data(record.anchor, &record.spell);
        for logs in [vec![], vec![log(record.tx_id, &data, 9, 0, true)]] {
            let http = logs_node(logs);
            let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
            assert_eq!(block_on(node.record(record.tx_id, 10, None)).unwrap(), None);
        }
    }

    #[test]
    fn record_is_the_earliest_live_log() {
        let record = beam_out();
        let genuine = event_data(record.anchor, &record.spell);
        let other = event_data([0; 32], &placeholder().spell);
        let logs = vec![
            log(record.tx_id, &other, 12, 0, false),
            log(record.tx_id, &other, 10, 9, false),
            log(record.tx_id, &other, 9, 0, true),
            log(record.tx_id, &genuine, 10, 2, false),
        ];
        let http = logs_node(logs);
        let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
        assert_eq!(
            block_on(node.record(record.tx_id, 12, None)).unwrap(),
            Some(EthRecord {
                anchor: [0; 32],
                spell: record.spell,
            })
        );
    }

    #[test]
    fn record_refuses_malformed_log_data() {
        let record = beam_out();
        let data = event_data(record.anchor, &record.spell);
        let mut lying_length = data.clone();
        lying_length[64..96].copy_from_slice(&U256::from(1u32 << 20).to_be_bytes::<32>());
        for malformed in [data[..40].to_vec(), lying_length, vec![0x12, 0x34]] {
            let http = logs_node(vec![log(record.tx_id, &malformed, 9, 0, false)]);
            let node = JsonRpc::new(&http, URL, PROXY, CHAIN_ID);
            assert!(block_on(node.record(record.tx_id, 10, None)).is_err());
        }
    }

    #[test]
    fn record_refuses_a_log_that_is_not_the_record() {
        let beam_out = beam_out();
        let placeholder = placeholder();
        let cases = [
            (
                "another spell",
                event_data(beam_out.anchor, &placeholder.spell),
                CHAIN_ID,
            ),
            (
                "another anchor",
                event_data([1; 32], &beam_out.spell),
                CHAIN_ID,
            ),
            (
                "a placeholder without its anchor",
                event_data([0; 32], &placeholder.spell),
                CHAIN_ID,
            ),
            (
                "another chain",
                event_data(beam_out.anchor, &beam_out.spell),
                CHAIN_ID + 1,
            ),
        ];
        for (case, data, chain_id) in cases {
            let tx_id = if case.starts_with("a placeholder") {
                placeholder.tx_id
            } else {
                beam_out.tx_id
            };
            let http = logs_node(vec![log(tx_id, &data, 9, 0, false)]);
            let node = JsonRpc::new(&http, URL, PROXY, chain_id);
            assert!(block_on(node.record(tx_id, 10, None)).is_err(), "{case}");
        }
    }
}
