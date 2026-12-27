//! `Beacon` over a Beacon node's REST API. The canister decodes each payload as bare Electra SSZ
//! (Fulu keeps the Electra light client containers), so the relayer strips the Beacon API's
//! length and fork digest framing and passes the payload bytes through unchanged.

use anyhow::{Context, bail, ensure};

use super::{Beacon, FinalityUpdate};
use crate::http::{Http, Request, Response, host, success};

const SLOTS_PER_PERIOD: u64 = 8_192;
/// The fixed part of an Electra `LightClientFinalityUpdate`: two header offsets, a 7-deep
/// finality branch, the sync aggregate (512 bits and a BLS signature), and the signature slot.
const FINALITY_FIXED: usize = 4 + 4 + 7 * 32 + (64 + 96) + 8;
/// The fixed part of a `LightClientHeader`: the beacon header, the execution header's offset,
/// and a 4-deep execution branch.
const HEADER_FIXED: usize = 112 + 4 + 4 * 32;
/// Where `block_number` sits in an `ExecutionPayloadHeader`, after the parent hash, fee
/// recipient, state and receipts roots, logs bloom, and prev_randao.
const BLOCK_NUMBER_AT: usize = 32 + 20 + 32 + 32 + 256 + 32;

pub struct BeaconApi<H> {
    http: H,
    base: String,
}

impl<H: Http> BeaconApi<H> {
    /// `base` is the node's root URL, such as `https://lodestar-mainnet.chainsafe.io`.
    pub fn new(http: H, base: impl Into<String>) -> Self {
        let base = base.into().trim_end_matches('/').to_string();
        Self { http, base }
    }

    async fn get_ssz(&self, path: &str) -> anyhow::Result<Response> {
        let url = format!("{}{path}", self.base);
        let request = Request::get(&url).header("Accept", "application/octet-stream");
        self.http
            .send(request)
            .await
            .with_context(|| format!("GET {}", host(&url)))
    }
}

impl<H: Http> Beacon for BeaconApi<H> {
    /// A node without updates for `start_period` yet answers 404, which is no updates.
    async fn updates(&self, start_period: u64, count: u64) -> anyhow::Result<Vec<Vec<u8>>> {
        let path = format!(
            "/eth/v1/beacon/light_client/updates?start_period={start_period}&count={count}"
        );
        let response = self.get_ssz(&path).await?;
        if response.status == 404 {
            return Ok(Vec::new());
        }
        chunks(&success(response, &path)?)
    }

    async fn finality_update(&self) -> anyhow::Result<FinalityUpdate> {
        let path = "/eth/v1/beacon/light_client/finality_update";
        let body = success(self.get_ssz(path).await?, path)?;
        let ssz = if finality_facts(&body).is_ok() {
            body
        } else {
            match <[Vec<u8>; 1]>::try_from(chunks(&body)?) {
                Ok([payload]) => payload,
                Err(chunks) => bail!("finality update in {} chunks", chunks.len()),
            }
        };
        let (attested_slot, execution_block) = finality_facts(&ssz)?;
        Ok(FinalityUpdate {
            ssz,
            period: attested_slot / SLOTS_PER_PERIOD,
            execution_block,
        })
    }
}

/// The payloads of Beacon API response chunks, each a little-endian `u64` length that counts the
/// 4-byte fork digest and the payload, the digest, then the payload.
fn chunks(mut body: &[u8]) -> anyhow::Result<Vec<Vec<u8>>> {
    let mut payloads = Vec::new();
    while !body.is_empty() {
        let (len, rest) = body
            .split_first_chunk::<8>()
            .context("truncated chunk length")?;
        let len = usize::try_from(u64::from_le_bytes(*len)).context("chunk length")?;
        ensure!(
            (4..=rest.len()).contains(&len),
            "chunk of {len} bytes in {} remaining",
            rest.len()
        );
        payloads.push(rest[4..len].to_vec());
        body = &rest[len..];
    }
    Ok(payloads)
}

/// The attested beacon slot and the finalized execution block number of an Electra
/// `LightClientFinalityUpdate`.
fn finality_facts(ssz: &[u8]) -> anyhow::Result<(u64, u64)> {
    let attested_at = offset(ssz, 0)?;
    let finalized_at = offset(ssz, 4)?;
    ensure!(
        attested_at == FINALITY_FIXED && attested_at <= finalized_at && finalized_at <= ssz.len(),
        "not an Electra finality update"
    );
    let attested_slot = le_u64(&ssz[attested_at..finalized_at], 0)?;
    let finalized = &ssz[finalized_at..];
    let execution_at = offset(finalized, 112)?;
    ensure!(
        execution_at == HEADER_FIXED,
        "finalized header has no Electra execution header"
    );
    let execution = finalized
        .get(execution_at..)
        .context("truncated finalized header")?;
    let execution_block = le_u64(execution, BLOCK_NUMBER_AT)?;
    Ok((attested_slot, execution_block))
}

fn offset(bytes: &[u8], at: usize) -> anyhow::Result<usize> {
    let word = bytes
        .get(at..at + 4)
        .context("truncated SSZ offset")?
        .try_into()
        .expect("4 bytes");
    Ok(u32::from_le_bytes(word) as usize)
}

fn le_u64(bytes: &[u8], at: usize) -> anyhow::Result<u64> {
    let word = bytes
        .get(at..at + 8)
        .context("truncated SSZ integer")?
        .try_into()
        .expect("8 bytes");
    Ok(u64::from_le_bytes(word))
}

#[cfg(test)]
mod tests {
    use futures::executor::block_on;
    use zkltc_bridge::light::{
        LightClient,
        fixtures::{
            Attestation, FULU_START_SLOT, SLOTS_PER_PERIOD as PERIOD_SLOTS, block, bootstrap,
            finality_update, time_of, update,
        },
    };

    use super::*;
    use crate::{
        fake_http::{FakeHttp, get_routes},
        http::{HttpError, Request},
    };

    const BASE: &str = "https://beacon.example";
    /// Mainnet's Fulu fork digest bytes are irrelevant to the canister; any 4 bytes do.
    const DIGEST: [u8; 4] = [0x6a, 0x95, 0xa1, 0xa9];
    const CHECKPOINT_SLOT: u64 = FULU_START_SLOT + 64;

    fn chunked(payloads: &[&[u8]]) -> Vec<u8> {
        payloads
            .iter()
            .flat_map(|payload| {
                [
                    ((payload.len() + 4) as u64).to_le_bytes().as_slice(),
                    &DIGEST,
                    payload,
                ]
                .concat()
            })
            .collect()
    }

    fn updates_url(start: u64, count: u64) -> String {
        format!("{BASE}/eth/v1/beacon/light_client/updates?start_period={start}&count={count}")
    }

    fn finality_url() -> String {
        format!("{BASE}/eth/v1/beacon/light_client/finality_update")
    }

    #[test]
    fn payloads_are_the_bytes_the_canister_light_client_applies() {
        let checkpoint = block(CHECKPOINT_SLOT, 1_000, [9; 32]);
        let first = block(CHECKPOINT_SLOT + 32, 1_032, [1; 32]);
        let second = block(CHECKPOINT_SLOT + 64, 1_064, [2; 32]);
        let learn_next = update(&first, Attestation::after(&first));
        let rotated = block(FULU_START_SLOT + PERIOD_SLOTS + 32, 9_000, [4; 32]);
        let rotate = update(&rotated, Attestation::after(&rotated));
        let attestation = Attestation::after(&second);
        let finalize_second = finality_update(&second, attestation);
        let period = FULU_START_SLOT / PERIOD_SLOTS;

        let http = get_routes(vec![
            (
                updates_url(period, 2),
                200,
                chunked(&[&learn_next, &rotate]),
            ),
            (finality_url(), 200, finalize_second.clone()),
        ]);
        let beacon = BeaconApi::new(&http, format!("{BASE}/"));
        let updates = block_on(beacon.updates(period, 2)).unwrap();
        let finality = block_on(beacon.finality_update()).unwrap();

        assert_eq!(updates, vec![learn_next.clone(), rotate]);
        assert_eq!(
            finality,
            FinalityUpdate {
                ssz: finalize_second,
                period: attestation.attested_slot / PERIOD_SLOTS,
                execution_block: second.block_number,
            }
        );
        assert!(http.sent().iter().all(|request| request.headers
            == [("Accept".to_string(), "application/octet-stream".to_string())]));

        let (bootstrap, root) = bootstrap(&checkpoint);
        let mut client = LightClient::new();
        client
            .set_checkpoint(&bootstrap, root, time_of(checkpoint.slot))
            .unwrap();
        let applied = client.submit(
            &updates[..1],
            &finality.ssz,
            time_of(attestation.signature_slot),
        );
        assert_eq!(
            applied.map(|exec| exec.block_number),
            Ok(second.block_number)
        );
    }

    #[test]
    fn finality_update_accepts_a_single_chunk() {
        let finalized = block(CHECKPOINT_SLOT + 64, 1_064, [2; 32]);
        let attestation = Attestation {
            attested_slot: FULU_START_SLOT + 3 * PERIOD_SLOTS + 5,
            ..Attestation::after(&finalized)
        };
        let ssz = finality_update(&finalized, attestation);
        let http = get_routes(vec![(finality_url(), 200, chunked(&[&ssz]))]);
        let beacon = BeaconApi::new(&http, BASE);
        assert_eq!(
            block_on(beacon.finality_update()).unwrap(),
            FinalityUpdate {
                ssz,
                period: FULU_START_SLOT / PERIOD_SLOTS + 3,
                execution_block: 1_064,
            }
        );
    }

    #[test]
    fn finality_update_refuses_what_is_not_an_electra_update() {
        let finalized = block(CHECKPOINT_SLOT, 1_000, [2; 32]);
        let ssz = finality_update(&finalized, Attestation::after(&finalized));
        for body in [
            Vec::new(),
            ssz[..FINALITY_FIXED].to_vec(),
            chunked(&[&ssz, &ssz]),
            br#"{"version":"electra","data":{}}"#.to_vec(),
        ] {
            let http = get_routes(vec![(finality_url(), 200, body)]);
            let beacon = BeaconApi::new(&http, BASE);
            assert!(block_on(beacon.finality_update()).is_err());
        }
    }

    #[test]
    fn a_finalized_header_cut_before_its_execution_header_is_an_error() {
        let finalized = block(CHECKPOINT_SLOT, 1_000, [2; 32]);
        let ssz = finality_update(&finalized, Attestation::after(&finalized));
        let finalized_at = offset(&ssz, 4).unwrap();
        let truncated = &ssz[..finalized_at + HEADER_FIXED - 1];
        assert!(finality_facts(truncated).is_err());
        let http = get_routes(vec![(finality_url(), 200, truncated.to_vec())]);
        let beacon = BeaconApi::new(&http, BASE);
        assert!(block_on(beacon.finality_update()).is_err());
    }

    #[test]
    fn updates_maps_statuses_and_framing() {
        let cases = [
            (404, b"not found".to_vec(), Some(Vec::new())),
            (200, Vec::new(), Some(Vec::new())),
            (200, chunked(&[&[1, 2, 3]]), Some(vec![vec![1, 2, 3]])),
            (200, chunked(&[&[1, 2, 3]])[..10].to_vec(), None),
            (503, b"syncing".to_vec(), None),
        ];
        for (status, body, expected) in cases {
            let http = get_routes(vec![(updates_url(7, 1), status, body)]);
            let beacon = BeaconApi::new(&http, BASE);
            assert_eq!(block_on(beacon.updates(7, 1)).ok(), expected, "{status}");
        }
    }

    #[test]
    fn transport_errors_name_the_host_not_the_url() {
        let http = FakeHttp::new(|_: &Request| Err(HttpError("reset".to_string())));
        let beacon = BeaconApi::new(&http, "https://beacon.example/v1/secret-key");
        let err = format!("{:#}", block_on(beacon.finality_update()).unwrap_err());
        assert!(err.contains("beacon.example"), "{err}");
        assert!(!err.contains("secret-key"), "{err}");
        assert!(!err.contains("/v1/"), "{err}");
    }
}
