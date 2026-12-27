//! `Litecoin` over an Esplora REST API, such as Litecoin Space's. Txids are in internal byte
//! order at the port and in display order in URLs and replies.

use std::collections::BTreeMap;

use anyhow::{Context, anyhow, bail, ensure};
use bitcoin::{
    Transaction,
    block::Header,
    consensus,
    hashes::{Hash, sha256d},
};
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use super::{Broadcast, Litecoin, ScriptUtxo, TxStatus, display_hex};
use crate::{
    bridge::types::{FinalityProof, LtcOutPoint},
    http::{Http, Request, Response, host, success},
};

/// Substrings of node errors that mean the transaction is already in the mempool or a block.
const KNOWN: [&str; 4] = [
    "already in block chain",
    "outputs already in utxo set",
    "txn-already-known",
    "txn-already-in-mempool",
];

pub struct Esplora<H> {
    http: H,
    base: String,
}

impl<H: Http> Esplora<H> {
    /// `base` is the API root, such as `https://litecoinspace.org/api`.
    pub fn new(http: H, base: impl Into<String>) -> Self {
        let base = base.into().trim_end_matches('/').to_string();
        Self { http, base }
    }

    async fn get(&self, path: &str) -> anyhow::Result<Response> {
        let url = format!("{}{path}", self.base);
        self.http
            .send(Request::get(&url))
            .await
            .with_context(|| format!("GET {}", host(&url)))
    }

    async fn get_ok(&self, path: &str) -> anyhow::Result<Vec<u8>> {
        success(self.get(path).await?, path)
    }

    async fn get_json<T: DeserializeOwned>(&self, path: &str) -> anyhow::Result<T> {
        let body = self.get_ok(path).await?;
        serde_json::from_slice(&body).with_context(|| format!("GET {path}"))
    }

    async fn get_hex(&self, path: &str) -> anyhow::Result<Vec<u8>> {
        let body = self.get_ok(path).await?;
        let text = std::str::from_utf8(&body).with_context(|| format!("GET {path}"))?;
        hex::decode(text.trim()).with_context(|| format!("GET {path}"))
    }

    async fn esplora_feerate_kvb(&self, blocks: u32) -> anyhow::Result<u64> {
        let estimates: BTreeMap<String, f64> = self.get_json("/fee-estimates").await?;
        let estimates = estimates
            .into_iter()
            .map(|(target, rate)| Ok((target.parse::<u32>()?, rate)))
            .collect::<anyhow::Result<BTreeMap<u32, f64>>>()
            .context("fee estimate targets")?;
        let (_, rate) = estimates
            .range(..=blocks)
            .next_back()
            .or_else(|| estimates.first_key_value())
            .ok_or_else(|| anyhow!("no fee estimates"))?;
        litoshis_per_kvb(*rate)
    }
}

impl<H: Http> Litecoin for Esplora<H> {
    async fn script_utxos(&self, script: &[u8]) -> anyhow::Result<Vec<ScriptUtxo>> {
        let scripthash = hex::encode(Sha256::digest(script));
        let utxos: Vec<UtxoJson> = self
            .get_json(&format!("/scripthash/{scripthash}/utxo"))
            .await?;
        utxos
            .into_iter()
            .map(|utxo| {
                Ok(ScriptUtxo {
                    outpoint: LtcOutPoint {
                        txid: utxo.txid.0,
                        vout: utxo.vout,
                    },
                    value: utxo.value,
                    height: match utxo.status.parse()? {
                        TxStatus::Confirmed { height } => Some(height),
                        TxStatus::Mempool | TxStatus::Unknown => None,
                    },
                })
            })
            .collect()
    }

    async fn tx_status(&self, txid: &[u8; 32]) -> anyhow::Result<TxStatus> {
        let path = format!("/tx/{}/status", display_hex(txid));
        let response = self.get(&path).await?;
        if response.status == 404 {
            return Ok(TxStatus::Unknown);
        }
        let status: StatusJson =
            serde_json::from_slice(&success(response, &path)?).with_context(|| path.clone())?;
        status.parse()
    }

    async fn raw_tx(&self, txid: &[u8; 32]) -> anyhow::Result<Vec<u8>> {
        let raw = self
            .get_hex(&format!("/tx/{}/hex", display_hex(txid)))
            .await?;
        let tx: Transaction = consensus::deserialize(&raw).context("raw transaction")?;
        ensure!(
            tx.compute_txid().to_byte_array() == *txid,
            "the server sent another transaction for {}",
            display_hex(txid)
        );
        Ok(raw)
    }

    async fn finality_proof(&self, txid: &[u8; 32]) -> anyhow::Result<FinalityProof> {
        let tx = self.raw_tx(txid).await?;
        let proof: MerkleProofJson = self
            .get_json(&format!("/tx/{}/merkle-proof", display_hex(txid)))
            .await?;
        let hash_text = self
            .get_ok(&format!("/block-height/{}", proof.block_height))
            .await?;
        let block_hash = parse_display_hash(&String::from_utf8_lossy(&hash_text))?;
        let header_bytes = self
            .get_hex(&format!("/block/{}/header", display_hex(&block_hash)))
            .await?;
        let header: Header = consensus::deserialize(&header_bytes).context("block header")?;
        ensure!(
            header.block_hash().to_byte_array() == block_hash,
            "the header the server sent does not hash to block {}",
            display_hex(&block_hash)
        );
        let merkle_branch: Vec<[u8; 32]> = proof.merkle.into_iter().map(|hash| hash.0).collect();
        ensure!(
            merkle_root(txid, proof.pos, &merkle_branch)
                == Some(header.merkle_root.to_byte_array()),
            "the Merkle branch for {} does not reach block {}'s root",
            display_hex(txid),
            display_hex(&block_hash)
        );
        Ok(FinalityProof {
            tx,
            tx_index: proof.pos,
            block_hash,
            merkle_branch,
        })
    }

    async fn spender(&self, outpoint: &LtcOutPoint) -> anyhow::Result<Option<[u8; 32]>> {
        let outspend: OutspendJson = self
            .get_json(&format!(
                "/tx/{}/outspend/{}",
                display_hex(&outpoint.txid),
                outpoint.vout
            ))
            .await?;
        match (outspend.spent, outspend.txid) {
            (true, Some(txid)) => Ok(Some(txid.0)),
            (true, None) => bail!("outspend says spent but names no transaction"),
            (false, _) => Ok(None),
        }
    }

    async fn broadcast(&self, raw: &[u8]) -> anyhow::Result<Broadcast> {
        let url = format!("{}/tx", self.base);
        let request =
            Request::post(&url, hex::encode(raw).into_bytes()).header("Content-Type", "text/plain");
        let response = self
            .http
            .send(request)
            .await
            .with_context(|| format!("POST {}", host(&url)))?;
        broadcast_outcome(response)
    }

    async fn feerate_kvb(&self, blocks: u32) -> anyhow::Result<u64> {
        let path = "/v1/fees/recommended";
        let response = self.get(path).await?;
        if response.status == 404 {
            return self.esplora_feerate_kvb(blocks).await;
        }
        let fees: RecommendedFees = serde_json::from_slice(&success(response, path)?)
            .with_context(|| format!("GET {path}"))?;
        litoshis_per_kvb(fees.for_blocks(blocks))
    }
}

fn broadcast_outcome(response: Response) -> anyhow::Result<Broadcast> {
    if (200..300).contains(&response.status) {
        return Ok(Broadcast::Accepted);
    }
    let reason = String::from_utf8_lossy(&response.body).trim().to_string();
    let lower = reason.to_ascii_lowercase();
    if KNOWN.iter().any(|known| lower.contains(known)) {
        Ok(Broadcast::Known)
    } else if response.status == 400 {
        Ok(Broadcast::Refused(reason))
    } else {
        bail!("POST /tx: HTTP {}: {reason}", response.status)
    }
}

/// Esplora fee estimates are sat/vB floats. Rounds up, ignoring float noise below a millionth of
/// a litoshi.
fn litoshis_per_kvb(sat_per_vb: f64) -> anyhow::Result<u64> {
    ensure!(
        sat_per_vb.is_finite() && sat_per_vb >= 0.0,
        "fee estimate {sat_per_vb} is not a fee rate"
    );
    let per_kvb = sat_per_vb * 1_000.0;
    let nearest = per_kvb.round();
    let rounded = if (per_kvb - nearest).abs() < 1e-6 {
        nearest
    } else {
        per_kvb.ceil()
    };
    ensure!(
        rounded < u64::MAX as f64,
        "fee estimate {sat_per_vb} overflows"
    );
    Ok(rounded as u64)
}

/// The root `txid` reaches at position `pos` through `branch`, all in internal byte order, or
/// `None` when `pos` does not fit the branch's depth.
fn merkle_root(txid: &[u8; 32], pos: u32, branch: &[[u8; 32]]) -> Option<[u8; 32]> {
    let depth = u32::try_from(branch.len())
        .ok()
        .filter(|depth| *depth <= 32)?;
    if pos.checked_shr(depth).unwrap_or(0) != 0 {
        return None;
    }
    let root = branch
        .iter()
        .enumerate()
        .fold(*txid, |node, (level, sibling)| {
            let (left, right) = if (pos >> level) & 1 == 0 {
                (&node, sibling)
            } else {
                (sibling, &node)
            };
            sha256d::Hash::hash(&[left.as_slice(), right.as_slice()].concat()).to_byte_array()
        });
    Some(root)
}

fn parse_display_hash(text: &str) -> anyhow::Result<[u8; 32]> {
    let mut hash = [0; 32];
    hex::decode_to_slice(text.trim(), &mut hash)
        .with_context(|| format!("{:?} is not a 32-byte hash", text.trim()))?;
    hash.reverse();
    Ok(hash)
}

/// A hash in display-order hex, held in internal byte order.
struct DisplayHash([u8; 32]);

impl<'de> Deserialize<'de> for DisplayHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        parse_display_hash(&text)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Deserialize)]
struct StatusJson {
    confirmed: bool,
    block_height: Option<u64>,
}

impl StatusJson {
    fn parse(&self) -> anyhow::Result<TxStatus> {
        match (self.confirmed, self.block_height) {
            (true, Some(height)) => Ok(TxStatus::Confirmed { height }),
            (true, None) => bail!("confirmed status without a block height"),
            (false, _) => Ok(TxStatus::Mempool),
        }
    }
}

#[derive(Deserialize)]
struct UtxoJson {
    txid: DisplayHash,
    vout: u32,
    value: u64,
    status: StatusJson,
}

#[derive(Deserialize)]
struct MerkleProofJson {
    block_height: u64,
    merkle: Vec<DisplayHash>,
    pos: u32,
}

#[derive(Deserialize)]
struct OutspendJson {
    spent: bool,
    txid: Option<DisplayHash>,
}

#[derive(Deserialize)]
struct RecommendedFees {
    #[serde(rename = "fastestFee")]
    fastest_fee: f64,
    #[serde(rename = "halfHourFee")]
    half_hour_fee: f64,
    #[serde(rename = "hourFee")]
    hour_fee: f64,
    #[serde(rename = "economyFee")]
    economy_fee: f64,
}

impl RecommendedFees {
    /// Mempool maps `fastestFee` to 1 block, `halfHourFee` to 3, and `hourFee` to 6.
    fn for_blocks(&self, blocks: u32) -> f64 {
        match blocks {
            0 | 1 => self.fastest_fee,
            2 | 3 => self.half_hour_fee,
            4..=6 => self.hour_fee,
            _ => self.economy_fee,
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode,
        TxOut, Witness, absolute::LockTime, block, transaction,
    };
    use futures::executor::block_on;

    use super::*;
    use crate::{
        fake_http::{FakeHttp, get_routes, reply},
        http::{HttpError, Method},
    };

    const BASE: &str = "https://litecoinspace.org/api";

    fn url(path: &str) -> String {
        format!("{BASE}{path}")
    }

    fn route(path: &str, status: u16, body: impl Into<Vec<u8>>) -> (String, u16, Vec<u8>) {
        (url(path), status, body.into())
    }

    fn tx(seed: u8) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_byte_array([seed; 32]),
                    vout: u32::from(seed),
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xffff_fffd),
                witness: Witness::from_slice(&[vec![seed; 72], vec![2; 33]]),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(100_000 + u64::from(seed)),
                script_pubkey: ScriptBuf::from_bytes([vec![0x00, 0x14], vec![seed; 20]].concat()),
            }],
        }
    }

    fn block_of(count: u8) -> Block {
        let txdata: Vec<Transaction> = (1..=count).map(tx).collect();
        let mut block = Block {
            header: block::Header {
                version: block::Version::from_consensus(0x2000_0000),
                prev_blockhash: BlockHash::from_byte_array([0x11; 32]),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 1_766_000_000,
                bits: CompactTarget::from_consensus(0x1a01_2345),
                nonce: 42,
            },
            txdata,
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        block
    }

    /// The Merkle branch of leaf `pos`, built level by level as Esplora's `merkle-proof` does.
    fn branch(block: &Block, pos: usize) -> Vec<[u8; 32]> {
        let mut level: Vec<[u8; 32]> = block
            .txdata
            .iter()
            .map(|tx| tx.compute_txid().to_byte_array())
            .collect();
        let mut index = pos;
        let mut branch = Vec::new();
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                level.push(*level.last().unwrap());
            }
            branch.push(level[index ^ 1]);
            level = level
                .chunks(2)
                .map(|pair| sha256d::Hash::hash(&pair.concat()).to_byte_array())
                .collect();
            index /= 2;
        }
        branch
    }

    fn merkle_json(height: u64, branch: &[[u8; 32]], pos: usize) -> String {
        let merkle: Vec<String> = branch.iter().map(display_hex).collect();
        serde_json::json!({ "block_height": height, "merkle": merkle, "pos": pos }).to_string()
    }

    /// Routes for every endpoint `finality_proof` reads, for the transaction at `pos`.
    fn proof_routes(block: &Block, pos: usize, merkle: String) -> Vec<(String, u16, Vec<u8>)> {
        let tx = &block.txdata[pos];
        let txid = display_hex(&tx.compute_txid().to_byte_array());
        let hash = display_hex(&block.block_hash().to_byte_array());
        vec![
            route(
                &format!("/tx/{txid}/hex"),
                200,
                consensus::encode::serialize_hex(tx),
            ),
            route(&format!("/tx/{txid}/merkle-proof"), 200, merkle),
            route("/block-height/2900123", 200, hash.clone()),
            route(
                &format!("/block/{hash}/header"),
                200,
                consensus::encode::serialize_hex(&block.header),
            ),
        ]
    }

    fn txid_of(block: &Block, pos: usize) -> [u8; 32] {
        block.txdata[pos].compute_txid().to_byte_array()
    }

    #[test]
    fn finality_proof_is_in_internal_byte_order_and_reaches_the_root() {
        for (count, pos) in [(1u8, 0usize), (2, 1), (5, 4), (7, 2), (8, 5)] {
            let block = block_of(count);
            let branch = branch(&block, pos);
            let http = get_routes(proof_routes(
                &block,
                pos,
                merkle_json(2_900_123, &branch, pos),
            ));
            let esplora = Esplora::new(&http, BASE);
            let proof = block_on(esplora.finality_proof(&txid_of(&block, pos))).unwrap();
            assert_eq!(
                proof,
                FinalityProof {
                    tx: consensus::serialize(&block.txdata[pos]),
                    tx_index: pos as u32,
                    block_hash: block.block_hash().to_byte_array(),
                    merkle_branch: branch,
                },
                "{count} transactions, position {pos}"
            );
        }
    }

    #[test]
    fn finality_proof_refuses_a_branch_that_misses_the_root() {
        let block = block_of(6);
        let pos = 3;
        let good = branch(&block, pos);
        let mut tampered = good.clone();
        tampered[1][0] ^= 1;
        let mut unreversed = good.clone();
        unreversed[0].reverse();
        let cases = [
            ("a tampered sibling", merkle_json(2_900_123, &tampered, pos)),
            ("the wrong position", merkle_json(2_900_123, &good, 2)),
            (
                "a position past the branch",
                merkle_json(2_900_123, &good, 8 + pos),
            ),
            (
                "a sibling in the wrong byte order",
                merkle_json(2_900_123, &unreversed, pos),
            ),
            ("a short branch", merkle_json(2_900_123, &good[..2], pos)),
        ];
        for (case, merkle) in cases {
            let http = get_routes(proof_routes(&block, pos, merkle));
            let esplora = Esplora::new(&http, BASE);
            assert!(
                block_on(esplora.finality_proof(&txid_of(&block, pos))).is_err(),
                "{case}"
            );
        }
    }

    #[test]
    fn finality_proof_refuses_a_header_that_is_not_the_block() {
        let block = block_of(4);
        let other = block_of(5);
        let pos = 1;
        let mut routes = proof_routes(
            &block,
            pos,
            merkle_json(2_900_123, &branch(&block, pos), pos),
        );
        let hash = display_hex(&block.block_hash().to_byte_array());
        routes.retain(|(url, _, _)| !url.ends_with("/header"));
        routes.push(route(
            &format!("/block/{hash}/header"),
            200,
            consensus::encode::serialize_hex(&other.header),
        ));
        let http = get_routes(routes);
        let esplora = Esplora::new(&http, BASE);
        assert!(block_on(esplora.finality_proof(&txid_of(&block, pos))).is_err());
    }

    #[test]
    fn raw_tx_refuses_another_transaction() {
        let wanted = tx(1).compute_txid().to_byte_array();
        let http = get_routes(vec![route(
            &format!("/tx/{}/hex", display_hex(&wanted)),
            200,
            consensus::encode::serialize_hex(&tx(2)),
        )]);
        let esplora = Esplora::new(&http, BASE);
        assert!(block_on(esplora.raw_tx(&wanted)).is_err());
    }

    #[test]
    fn raw_tx_asks_in_display_order() {
        let tx = tx(3);
        let txid = tx.compute_txid();
        let http = get_routes(vec![route(
            &format!("/tx/{txid}/hex"),
            200,
            consensus::encode::serialize_hex(&tx),
        )]);
        let esplora = Esplora::new(&http, BASE);
        assert_eq!(
            block_on(esplora.raw_tx(&txid.to_byte_array())).unwrap(),
            consensus::serialize(&tx)
        );
    }

    #[test]
    fn script_utxos_reads_the_scripthash_utxo_list() {
        let script = hex::decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let scripthash = hex::encode(Sha256::digest(&script));
        let body = r#"[
            {"txid":"4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b","vout":1,
             "status":{"confirmed":true,"block_height":2900100,
                       "block_hash":"12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2",
                       "block_time":1766700000},
             "value":150000000},
            {"txid":"0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098","vout":0,
             "status":{"confirmed":false},"value":2500000}
        ]"#;
        let http = get_routes(vec![route(
            &format!("/scripthash/{scripthash}/utxo"),
            200,
            body,
        )]);
        let esplora = Esplora::new(&http, BASE);
        let mut first = [0; 32];
        hex::decode_to_slice(
            "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
            &mut first,
        )
        .unwrap();
        first.reverse();
        let mut second = [0; 32];
        hex::decode_to_slice(
            "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098",
            &mut second,
        )
        .unwrap();
        second.reverse();
        assert_eq!(
            block_on(esplora.script_utxos(&script)).unwrap(),
            vec![
                ScriptUtxo {
                    outpoint: LtcOutPoint {
                        txid: first,
                        vout: 1
                    },
                    value: 150_000_000,
                    height: Some(2_900_100),
                },
                ScriptUtxo {
                    outpoint: LtcOutPoint {
                        txid: second,
                        vout: 0
                    },
                    value: 2_500_000,
                    height: None,
                },
            ]
        );
    }

    #[test]
    fn tx_status_maps_each_reply() {
        let txid = [0xab; 32];
        let path = format!("/tx/{}/status", display_hex(&txid));
        for (status, body, expected) in [
            (
                200,
                r#"{"confirmed":true,"block_height":2900001,"block_hash":"12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2","block_time":1766700000}"#,
                TxStatus::Confirmed { height: 2_900_001 },
            ),
            (200, r#"{"confirmed":false}"#, TxStatus::Mempool),
            (404, "Transaction not found", TxStatus::Unknown),
        ] {
            let http = get_routes(vec![route(&path, status, body)]);
            let esplora = Esplora::new(&http, BASE);
            assert_eq!(
                block_on(esplora.tx_status(&txid)).unwrap(),
                expected,
                "{body}"
            );
        }
    }

    #[test]
    fn tx_status_fails_on_a_server_error() {
        let txid = [0xab; 32];
        let path = format!("/tx/{}/status", display_hex(&txid));
        let http = get_routes(vec![route(&path, 502, "Bad Gateway")]);
        let esplora = Esplora::new(&http, BASE);
        assert!(block_on(esplora.tx_status(&txid)).is_err());
    }

    #[test]
    fn spender_reads_outspend_in_internal_byte_order() {
        let outpoint = LtcOutPoint {
            txid: [0x01; 32],
            vout: 2,
        };
        let path = format!("/tx/{}/outspend/2", display_hex(&outpoint.txid));
        let spender = "e2bf047e7e5a191aa4ef34d314979dc9986e0f19251edaba5940fd1fe365a712";
        let mut internal = [0; 32];
        hex::decode_to_slice(spender, &mut internal).unwrap();
        internal.reverse();
        for (body, expected) in [
            (
                format!(
                    r#"{{"spent":true,"txid":"{spender}","vin":0,"status":{{"confirmed":false}}}}"#
                ),
                Some(internal),
            ),
            (r#"{"spent":false}"#.to_string(), None),
        ] {
            let http = get_routes(vec![route(&path, 200, body.clone())]);
            let esplora = Esplora::new(&http, BASE);
            assert_eq!(
                block_on(esplora.spender(&outpoint)).unwrap(),
                expected,
                "{body}"
            );
        }
    }

    #[test]
    fn broadcast_posts_hex_and_maps_node_replies() {
        let cases: [(u16, &str, Option<Broadcast>); 10] = [
            (
                200,
                "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098",
                Some(Broadcast::Accepted),
            ),
            (
                400,
                r#"sendrawtransaction RPC error: {"code":-27,"message":"Transaction already in block chain"}"#,
                Some(Broadcast::Known),
            ),
            (
                400,
                r#"sendrawtransaction RPC error: {"code":-27,"message":"Transaction outputs already in utxo set"}"#,
                Some(Broadcast::Known),
            ),
            (
                400,
                r#"sendrawtransaction RPC error: {"code":-26,"message":"txn-already-known"}"#,
                Some(Broadcast::Known),
            ),
            (
                400,
                r#"sendrawtransaction RPC error: {"code":-26,"message":"txn-already-in-mempool"}"#,
                Some(Broadcast::Known),
            ),
            (
                400,
                r#"sendrawtransaction RPC error: {"code":-26,"message":"insufficient fee, rejecting replacement"}"#,
                Some(Broadcast::Refused(
                    r#"sendrawtransaction RPC error: {"code":-26,"message":"insufficient fee, rejecting replacement"}"#
                        .to_string(),
                )),
            ),
            (503, "Service Unavailable", None),
            (500, "Internal Server Error", None),
            (404, "Not Found", None),
            (429, "Too Many Requests", None),
        ];
        let raw = consensus::serialize(&tx(9));
        for (status, body, expected) in cases {
            let http = FakeHttp::new(move |_: &Request| reply(status, body));
            let esplora = Esplora::new(&http, format!("{BASE}/"));
            let outcome = block_on(esplora.broadcast(&raw));
            assert_eq!(outcome.ok(), expected, "{body}");
            let sent = http.sent();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].method, Method::Post);
            assert_eq!(sent[0].url, url("/tx"));
            assert_eq!(sent[0].body, hex::encode(&raw).into_bytes());
        }
    }

    #[test]
    fn broadcast_fails_on_a_transport_error() {
        let http = FakeHttp::new(|_: &Request| Err(crate::http::HttpError("reset".to_string())));
        let esplora = Esplora::new(&http, BASE);
        assert!(block_on(esplora.broadcast(&[1, 2, 3])).is_err());
    }

    #[test]
    fn transport_errors_name_the_host_not_the_url() {
        let http = FakeHttp::new(|_: &Request| Err(HttpError("reset".to_string())));
        let esplora = Esplora::new(&http, "https://esplora.example/v1/secret-key");
        let err = format!("{:#}", block_on(esplora.feerate_kvb(1)).unwrap_err());
        assert!(err.contains("esplora.example"), "{err}");
        assert!(!err.contains("secret-key"), "{err}");
        assert!(!err.contains("/v1/"), "{err}");
        let err = format!("{:#}", block_on(esplora.broadcast(&[1, 2, 3])).unwrap_err());
        assert!(err.contains("esplora.example"), "{err}");
        assert!(!err.contains("secret-key"), "{err}");
    }

    const FEE_ESTIMATES: &str = r#"{"1":87.882,"2":87.882,"3":87.882,"4":64.336,"5":43.128,
        "6":20.03,"144":1.027,"504":1.0,"1008":1.0,"10":12.0005,"25":4.2}"#;

    #[test]
    fn feerate_picks_the_nearest_target_at_or_below_and_rounds_up() {
        let http = get_routes(vec![route("/fee-estimates", 200, FEE_ESTIMATES)]);
        let esplora = Esplora::new(&http, BASE);
        for (blocks, expected) in [
            (0, 87_882),
            (1, 87_882),
            (4, 64_336),
            (6, 20_030),
            (9, 20_030),
            (10, 12_001),
            (24, 12_001),
            (25, 4_200),
            (143, 4_200),
            (144, 1_027),
            (2_000, 1_000),
        ] {
            assert_eq!(
                block_on(esplora.feerate_kvb(blocks)).unwrap(),
                expected,
                "{blocks} blocks"
            );
        }
    }

    #[test]
    fn feerate_refuses_an_empty_or_negative_estimate() {
        for body in ["{}", r#"{"1":-1.0}"#, r#"{"soon":2.0}"#] {
            let http = get_routes(vec![route("/fee-estimates", 200, body)]);
            let esplora = Esplora::new(&http, BASE);
            assert!(block_on(esplora.feerate_kvb(6)).is_err(), "{body}");
        }
    }

    const RECOMMENDED_FEES: &str = r#"{"fastestFee":4,"halfHourFee":3,"hourFee":2,
        "economyFee":1.5,"minimumFee":1}"#;

    #[test]
    fn feerate_reads_recommended_fees_for_the_confirmation_target() {
        let http = get_routes(vec![route("/v1/fees/recommended", 200, RECOMMENDED_FEES)]);
        let esplora = Esplora::new(&http, BASE);
        for (blocks, expected) in [
            (0, 4_000),
            (1, 4_000),
            (2, 3_000),
            (3, 3_000),
            (4, 2_000),
            (6, 2_000),
            (7, 1_500),
        ] {
            assert_eq!(
                block_on(esplora.feerate_kvb(blocks)).unwrap(),
                expected,
                "{blocks} blocks"
            );
        }
        let sent = http.sent();
        assert!(
            sent.iter()
                .all(|request| request.url == url("/v1/fees/recommended")),
            "{sent:?}"
        );
    }

    #[test]
    fn feerate_converts_one_sat_per_vb_to_the_canister_minimum() {
        let body = r#"{"fastestFee":1,"halfHourFee":1,"hourFee":1,"economyFee":1,"minimumFee":1}"#;
        let http = get_routes(vec![route("/v1/fees/recommended", 200, body)]);
        let esplora = Esplora::new(&http, BASE);
        assert_eq!(block_on(esplora.feerate_kvb(3)).unwrap(), 1_000);
    }

    #[test]
    fn feerate_falls_back_to_esplora_estimates_when_recommended_is_missing() {
        let http = get_routes(vec![
            route("/v1/fees/recommended", 404, "not found"),
            route("/fee-estimates", 200, FEE_ESTIMATES),
        ]);
        let esplora = Esplora::new(&http, BASE);
        assert_eq!(block_on(esplora.feerate_kvb(6)).unwrap(), 20_030);
        let sent = http.sent();
        assert_eq!(sent[0].url, url("/v1/fees/recommended"));
        assert_eq!(sent[1].url, url("/fee-estimates"));
    }

    #[test]
    fn feerate_does_not_fall_back_when_recommended_fails_for_another_reason() {
        let http = get_routes(vec![
            route("/v1/fees/recommended", 500, "boom"),
            route("/fee-estimates", 200, FEE_ESTIMATES),
        ]);
        let esplora = Esplora::new(&http, BASE);
        assert!(block_on(esplora.feerate_kvb(6)).is_err());
        let sent = http.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].url, url("/v1/fees/recommended"));
    }
}
