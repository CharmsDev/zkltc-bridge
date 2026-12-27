//! The beam-out's Ethereum transaction id. The `Unlock` step drops it, but the unlock's spell
//! names it as the anchor's beam source, so a tick recomputes it as the canister did when it
//! opened the order.

use std::collections::BTreeMap;

use charms_client::{NormalizedSpell, NormalizedTransaction, ethereum_tx::eth_tx_id, utxo_id_hash};
use charms_data::{App, B32, Data, NativeOutput, TOKEN, util};

use crate::{
    bridge::types::{EthUtxoRef, LtcOutPoint},
    ethereum::slots::utxo_key,
    prover::build::{eth_utxo_id, ltc_utxo_id},
};

/// `eth::SPELL_VERSION`.
const SPELL_VERSION: u32 = 16;

/// The zkLTC token app the bridge pins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token {
    pub identity: [u8; 32],
    pub vk: [u8; 32],
}

/// `spell.tx_id(chain_id, proxy, None)` of `eth::beam_out_spell(token, deposits, dest)`, where
/// `dest` is the anchor's `beam_dest_hash`.
pub fn beam_out_tx_id(
    chain_id: u64,
    proxy: &[u8; 20],
    token: &Token,
    deposits: &[(EthUtxoRef, u64)],
    anchor: &LtcOutPoint,
) -> anyhow::Result<[u8; 32]> {
    let mut inputs = deposits.to_vec();
    inputs.sort_by_key(|(utxo, _)| utxo_key(utxo));
    let gross = inputs
        .iter()
        .try_fold(0u64, |sum, (_, amount)| sum.checked_add(*amount))
        .ok_or_else(|| anyhow::anyhow!("the deposits overflow u64"))?;
    let app = App {
        tag: TOKEN,
        identity: B32(token.identity),
        vk: B32(token.vk),
    };
    let dest = utxo_id_hash(&ltc_utxo_id(anchor));
    let spell = NormalizedSpell {
        version: SPELL_VERSION,
        tx: NormalizedTransaction {
            ins: Some(inputs.iter().map(|(utxo, _)| eth_utxo_id(utxo)).collect()),
            refs: None,
            outs: vec![BTreeMap::from([(0, Data::from(&gross))])],
            beamed_outs: Some(BTreeMap::from([(0, dest)])),
            coins: Some(vec![NativeOutput {
                amount: 0,
                dest: vec![0; 20],
                content: None,
            }]),
            scrolls: None,
        },
        app_public_inputs: BTreeMap::from([(app, Data::empty())]),
        versioned_apps: BTreeMap::new(),
    };
    let cbor = util::write(&spell)?;
    Ok(eth_tx_id(chain_id, proxy, None, &cbor))
}

#[cfg(test)]
mod tests {
    use charms_data::{TxId, UtxoId};
    use zkltc_bridge::{
        eth::{self, ZkltcToken},
        ltc::fixtures,
    };

    use super::*;

    const PROXY: &str = "0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0";

    fn canister_tx_id(
        chain_id: u64,
        deposits: &[(EthUtxoRef, u64)],
        anchor: &LtcOutPoint,
    ) -> [u8; 32] {
        let token = ZkltcToken {
            identity: fixtures::ZKLTC_IDENTITY,
            vk: fixtures::ZKLTC_VK,
        };
        let inputs: Vec<(eth::EthUtxoRef, u64)> = deposits
            .iter()
            .map(|(utxo, amount)| {
                (
                    eth::EthUtxoRef {
                        tx_id: utxo.tx_id,
                        index: utxo.index,
                    },
                    *amount,
                )
            })
            .collect();
        let dest = utxo_id_hash(&UtxoId(TxId(anchor.txid), anchor.vout)).0;
        eth::beam_out_spell(&token, &inputs, dest).unwrap().tx_id(
            chain_id,
            eth::parse_address(PROXY).unwrap(),
            None,
        )
    }

    #[test]
    fn matches_the_canister_beam_out_spell() {
        let proxy = eth::parse_address(PROXY).unwrap().bytes();
        let token = Token {
            identity: fixtures::ZKLTC_IDENTITY,
            vk: fixtures::ZKLTC_VK,
        };
        let anchor = LtcOutPoint {
            txid: [0x5a; 32],
            vout: 2,
        };
        let utxo = |n: u8, index| EthUtxoRef {
            tx_id: [n; 32],
            index,
        };
        let cases = [
            vec![(utxo(1, 0), 50_000_000)],
            vec![(utxo(1, 0), 50_000_000), (utxo(2, 3), 7)],
            vec![
                (utxo(9, 1), 1),
                (utxo(3, 0), u64::MAX / 4),
                (utxo(3, 1), 300),
            ],
        ];
        for deposits in cases {
            for chain_id in [1, 11_155_111] {
                assert_eq!(
                    beam_out_tx_id(chain_id, &proxy, &token, &deposits, &anchor).unwrap(),
                    canister_tx_id(chain_id, &deposits, &anchor),
                    "{deposits:?} on {chain_id}"
                );
            }
        }
    }

    #[test]
    fn input_order_does_not_matter() {
        let token = Token {
            identity: [1; 32],
            vk: [2; 32],
        };
        let anchor = LtcOutPoint {
            txid: [3; 32],
            vout: 0,
        };
        let a = (
            EthUtxoRef {
                tx_id: [4; 32],
                index: 0,
            },
            10,
        );
        let b = (
            EthUtxoRef {
                tx_id: [5; 32],
                index: 1,
            },
            20,
        );
        assert_eq!(
            beam_out_tx_id(1, &[6; 20], &token, &[a, b], &anchor).unwrap(),
            beam_out_tx_id(1, &[6; 20], &token, &[b, a], &anchor).unwrap()
        );
    }
}
