//! [`Prover`] on the Charms library. Each spell is built here, checked locally the way teeVM's
//! spell checker checks it, and proven on teeVM.

use std::{
    collections::{BTreeMap, BTreeSet},
    iter,
};

use anyhow::{Context, anyhow, bail, ensure};
use bitcoin::{
    ScriptBuf, Transaction,
    consensus::{deserialize, serialize},
    hashes::Hash,
};
use charms::{
    spell::prove::{TeeVmSpellProver, TeeVmTransport},
    tx::scrolls_bitcoin::{detect_scrolls_inputs, scrolls_scheme, scrolls_vk, sign_scrolls_inputs},
};
use charms_client::{
    BeamSource, NormalizedSpell, SpellProverInput,
    attestation::PublicKeyAttestation,
    ethereum_tx::{EthereumTx, InputSource, placeholder_anchor},
    finality::FinalityCert,
    scrolls::{ScrollsPubkey, scrolls_signing_nonce},
    tx::{Chain, EnchantedTx, Tx, by_txid},
    utxo_id_hash,
    utxo_tx::LitecoinTx,
};
use charms_data::{AppInput, B32, TxId, UtxoId, util};

use super::{
    ClaimPlan, EthRecord, LockPlan, LtcTx, Prover, SpellTx, UnlockPlan,
    build::{self, Zkltc},
};
use crate::bridge::types::InitArgs;

/// The Charms contract and the zkLTC app that the canister's `config` pins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deployment {
    pub chain_id: u64,
    pub proxy: [u8; 20],
    pub zkltc: Zkltc,
}

impl Deployment {
    pub fn from_config(config: &InitArgs) -> anyhow::Result<Self> {
        let proxy = hex::decode(config.charms_proxy.trim_start_matches("0x"))
            .context("charms_proxy is not hex")?;
        let identity = (config.zkltc_identity.as_deref()).context("zkltc_identity is unset")?;
        Ok(Self {
            chain_id: config.ethereum_chain_id,
            proxy: (proxy.try_into()).map_err(|_| anyhow!("charms_proxy is not 20 bytes"))?,
            zkltc: Zkltc {
                identity: b32(identity).context("zkltc_identity is not 32 bytes")?,
                vk: b32(&config.zkltc_vk).context("zkltc_vk is not 32 bytes")?,
            },
        })
    }
}

pub struct CharmsProver<T> {
    spells: TeeVmSpellProver<T>,
    deployment: Deployment,
    binaries: BTreeMap<B32, Vec<u8>>,
}

impl<T: TeeVmTransport> CharmsProver<T> {
    /// `binaries` holds app Wasm binaries by verification key and must include the zkLTC app's.
    pub fn new(
        spells: TeeVmSpellProver<T>,
        deployment: Deployment,
        binaries: BTreeMap<B32, Vec<u8>>,
    ) -> anyhow::Result<Self> {
        for (vk, binary) in &binaries {
            let hash = build::app_vk(binary);
            ensure!(
                hash == *vk,
                "the binary given for app vk {vk} hashes to {hash}"
            );
        }
        ensure!(
            binaries.contains_key(&deployment.zkltc.vk),
            "no binary for the zkLTC app vk {}",
            deployment.zkltc.vk
        );
        Ok(Self {
            spells,
            deployment,
            binaries,
        })
    }

    /// teeVM's attested scroll key for output `vout` of a spell whose first input is
    /// `first_input`, and the P2TR script that pays it.
    async fn scroll(
        &self,
        first_input: &UtxoId,
        vout: u32,
    ) -> anyhow::Result<(ScriptBuf, PublicKeyAttestation)> {
        let scheme = scrolls_scheme(Chain::Litecoin)?;
        let attestation = (self.spells.transport)
            .public_keys(
                &scrolls_vk(&self.spells.pins, Chain::Litecoin)?,
                &scrolls_signing_nonce(first_input, vout),
                BTreeSet::from([scheme]),
            )
            .await?;
        let key = (attestation.key(scheme)).context("teeVM attested no scroll key")?;
        let script = ScrollsPubkey::from_bytes(scheme, key)?.script_pubkey();
        Ok((script, attestation))
    }

    fn app_input(&self) -> AppInput {
        AppInput {
            app_binaries: self.binaries.clone(),
            app_private_inputs: BTreeMap::new(),
            app_signatures: BTreeMap::new(),
        }
    }

    fn eth_tx(&self, anchor: [u8; 32], spell: Vec<u8>) -> EthereumTx {
        EthereumTx {
            chain_id: self.deployment.chain_id,
            charms: self.deployment.proxy,
            anchor: (anchor != [0; 32]).then_some(anchor),
            spell,
            proof: vec![],
            spell_vk: None,
            caller: None,
            salt: None,
            finality: None,
            input_sources: vec![],
        }
    }

    /// The placeholder record the gas wallet sent for the order.
    fn placeholder(&self, plan: &ClaimPlan) -> anyhow::Result<EthereumTx> {
        let caller = plan.gas_wallet.0;
        let salt = build::placeholder_salt(plan.order);
        let record = EthereumTx {
            caller: Some(caller),
            salt: Some(salt),
            ..self.eth_tx(
                placeholder_anchor(caller, salt),
                util::write(&build::placeholder_spell(&plan.gas_wallet))?,
            )
        };
        ensure!(
            record.eth_tx_id() == plan.placeholder.tx_id,
            "order {}'s placeholder from gas wallet {} is {}, not {}",
            plan.order,
            hex::encode(caller),
            hex::encode(record.eth_tx_id()),
            hex::encode(plan.placeholder.tx_id)
        );
        Ok(record)
    }

    /// The final beam-out record, opened by the records that created its inputs, and the output
    /// it beams to `anchor`.
    fn beam_source(&self, plan: &UnlockPlan, anchor: &UtxoId) -> anyhow::Result<(Tx, BeamSource)> {
        let spell: NormalizedSpell = util::read(plan.beam_out.spell.as_slice())
            .context("the beam-out spell does not decode")?;
        let creators: BTreeMap<TxId, &EthRecord> = (plan.beam_inputs.iter())
            .map(|record| {
                (
                    self.eth_tx(record.anchor, record.spell.clone()).tx_id(),
                    record,
                )
            })
            .collect();
        let input_sources = (spell.tx.ins.iter().flatten())
            .map(|utxo| {
                let creator = (creators.get(&utxo.0))
                    .with_context(|| format!("no record created beam-out input {utxo}"))?;
                Ok(InputSource {
                    chain_id: self.deployment.chain_id,
                    charms: self.deployment.proxy,
                    anchor: (creator.anchor != [0; 32]).then_some(creator.anchor),
                    spell: creator.spell.clone(),
                })
            })
            .collect::<anyhow::Result<_>>()?;
        let record = EthereumTx {
            finality: Some(FinalityCert {
                block_height: 0,
                signature: plan.beam_signature.clone(),
            }),
            input_sources,
            ..self.eth_tx(plan.beam_out.anchor, plan.beam_out.spell.clone())
        };
        ensure!(
            record.eth_tx_id() == plan.beam_tx_id,
            "the beam-out record is {}, not {}",
            hex::encode(record.eth_tx_id()),
            hex::encode(plan.beam_tx_id)
        );
        let dest = utxo_id_hash(anchor);
        let index = (spell.tx.beamed_outs.iter().flatten())
            .find_map(|(index, hash)| (*hash == dest).then_some(*index))
            .context("the beam-out beams nothing to the anchor")?;
        let source = BeamSource(UtxoId(record.tx_id(), index), None);
        Ok((Tx::Ethereum(record), source))
    }

    /// Has teeVM sign every scroll input of the sealed unlock `tx`.
    async fn sign_scrolls(
        &self,
        tx: &mut Transaction,
        prev_txs: &[Tx],
        spell: &[u8],
    ) -> anyhow::Result<()> {
        let (transport, pins) = (&self.spells.transport, &self.spells.pins);
        let prev_txs = by_txid(prev_txs);
        let detected =
            detect_scrolls_inputs(transport, pins, Chain::Litecoin, tx, &prev_txs).await?;
        if let Some(index) = (1..tx.input.len()).find(|index| !detected.contains_key(index)) {
            bail!("unlock input {index} does not pay a scroll of teeVM's key");
        }
        sign_scrolls_inputs(
            transport,
            pins,
            Chain::Litecoin,
            tx,
            &prev_txs,
            &detected,
            Some(spell),
        )
        .await
    }
}

impl<T: TeeVmTransport> Prover for CharmsProver<T> {
    async fn lock(&self, plan: &LockPlan) -> anyhow::Result<SpellTx> {
        let (first, _) = (plan.deposits.first()).context("the lock spends no deposits")?;
        let (scroll, attestation) =
            (self.scroll(&build::ltc_utxo_id(first), build::LOCK_SCROLL)).await?;
        let unproven = build::lock(plan, &self.deployment.zkltc, &scroll)?;
        let proof = (self.spells)
            .prove(SpellProverInput {
                self_spell_vk: self.spells.spell_vk()?,
                prev_txs: ltc_prev_txs(&plan.deposit_txs)?,
                spell: unproven.spell.clone(),
                tx_ins_beamed_source_utxos: BTreeMap::new(),
                app_input: Some(self.app_input()),
                v16_pubkey_attestation: None,
                scroll_attestations: Some(BTreeMap::from([(build::LOCK_SCROLL, attestation)])),
                scroll_chain: None,
            })
            .await?;
        let (tx, spell) = build::seal(unproven, proof)?;
        Ok(SpellTx {
            tx: serialize(&tx),
            spell,
        })
    }

    async fn unlock(&self, plan: &UnlockPlan) -> anyhow::Result<SpellTx> {
        let anchor = build::ltc_utxo_id(&plan.anchor);
        let (rest_scroll, scroll_attestations) = match build::unlock_rest(plan)? {
            0 => (None, None),
            _ => {
                let (script, attestation) = self.scroll(&anchor, build::UNLOCK_REST).await?;
                let attestations = BTreeMap::from([(build::UNLOCK_REST, attestation)]);
                (Some(script), Some(attestations))
            }
        };
        let unproven = build::unlock(plan, &self.deployment.zkltc, rest_scroll.as_deref())?;
        let (beam_out, beam_source) = self.beam_source(plan, &anchor)?;
        let creators = (plan.scrolls.iter()).map(|scroll| &scroll.creating_tx);
        let mut prev_txs = ltc_prev_txs(iter::once(&plan.anchor_tx).chain(creators))?;
        prev_txs.push(beam_out);
        let proof = (self.spells)
            .prove(SpellProverInput {
                self_spell_vk: self.spells.spell_vk()?,
                prev_txs: prev_txs.clone(),
                spell: unproven.spell.clone(),
                tx_ins_beamed_source_utxos: BTreeMap::from([(0, beam_source)]),
                app_input: Some(self.app_input()),
                v16_pubkey_attestation: None,
                scroll_attestations,
                scroll_chain: None,
            })
            .await?;
        let (mut tx, spell) = build::seal(unproven, proof)?;
        self.sign_scrolls(&mut tx, &prev_txs, &spell).await?;
        Ok(SpellTx {
            tx: serialize(&tx),
            spell,
        })
    }

    async fn claim(&self, plan: &ClaimPlan) -> anyhow::Result<Vec<u8>> {
        let placeholder = self.placeholder(plan)?;
        let lock: Transaction =
            deserialize(&plan.lock_tx).context("the lock transaction does not decode")?;
        let lock_txid = TxId(lock.compute_txid().to_byte_array());
        ensure!(
            lock_txid.0 == plan.lock.txid,
            "the lock certificate is for another transaction"
        );
        let finality = FinalityCert {
            block_height: plan.lock.block_height,
            signature: plan.lock.signature.clone(),
        };
        let lock = LitecoinTx::extended(lock, Some(plan.lock_spell.clone()), Some(finality));
        let spell = build::claim_spell(
            &self.deployment.zkltc,
            &plan.placeholder,
            &plan.dest,
            plan.net,
        );
        let spell_vk = self.spells.spell_vk()?;
        let beam_source = BeamSource(UtxoId(lock_txid, build::LOCK_BEAM), None);
        let falcon = (self.spells)
            .prove(SpellProverInput {
                self_spell_vk: spell_vk,
                prev_txs: vec![Tx::Ethereum(placeholder), Tx::Litecoin(lock)],
                spell: spell.clone(),
                tx_ins_beamed_source_utxos: BTreeMap::from([(0, beam_source)]),
                app_input: None,
                v16_pubkey_attestation: None,
                scroll_attestations: None,
                scroll_chain: None,
            })
            .await?;
        let Deployment {
            chain_id, proxy, ..
        } = self.deployment;
        let bip340 = (self.spells)
            .sign_eth_proof(chain_id, proxy, &spell, &falcon)
            .await?;
        Ok([spell_vk.as_slice(), &bip340, &falcon].concat())
    }
}

/// Each distinct transaction once, as a spell's `prev_txs` must list them.
fn ltc_prev_txs<'a>(txs: impl IntoIterator<Item = &'a LtcTx>) -> anyhow::Result<Vec<Tx>> {
    let mut by_id = BTreeMap::new();
    for ltc in txs {
        let tx: Transaction =
            deserialize(&ltc.raw).context("a previous Litecoin transaction does not decode")?;
        let tx = match &ltc.spell {
            Some(spell) => LitecoinTx::extended(tx, Some(spell.clone()), None),
            None => LitecoinTx::new(tx),
        };
        by_id.insert(tx.tx_id(), Tx::Litecoin(tx));
    }
    Ok(by_id.into_values().collect())
}

fn b32(bytes: &[u8]) -> Option<B32> {
    Some(B32(bytes.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use bitcoin::{
        Amount, OutPoint, TxOut, Txid,
        secp256k1::{
            Message, Secp256k1,
            rand::{SeedableRng, rngs::StdRng},
            schnorr,
        },
    };
    use candid::Principal;
    use charms::spell::prove::test_transport::{FakeTeeVm, falcon_keypair, pins as fake_pins};
    use charms_client::{
        attestation::test_support::{keygen_falcon_1024, sign_falcon_1024},
        ethereum_tx::{ETHEREUM_FINALITY, finality_message},
        finality::litecoin_finality_message,
        pins::V16DeploymentPins,
        scrolls::scrolls_witness,
    };
    use futures::executor::block_on;
    use zkltc_bridge::{
        eth::{self as canister, VerifierKey, ZkltcToken, check_claim_proof},
        ltc::{
            LockRules, SpellPins, UnlockRules, ZkltcApps, check_lock, check_unlock,
            fixtures::{DEPOSIT_KEY, TREASURY_KEY, payment, public_key},
            p2wpkh_script,
        },
        orders,
    };

    use super::*;
    use crate::{
        bridge::types::{EthAddress, EthUtxoRef, LtcFinal, LtcOutPoint, Network},
        prover::Scroll,
    };

    /// A Wasm module whose `_start` returns at once, so every contract it stands for holds.
    const ACCEPT_ALL: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00, 0x03,
        0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, b'm', b'e', b'm',
        b'o', b'r', b'y', 0x02, 0x00, 0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00, 0x0a,
        0x04, 0x01, 0x02, 0x00, 0x0b,
    ];
    const IDENTITY: [u8; 32] = [0x2a; 32];
    const ORDER: u64 = 7;
    const GAS_WALLET: [u8; 20] = [0x9a; 20];
    const DEST: [u8; 20] = [0xde; 20];
    const NET: u64 = 104_475_000;
    const FEE: u64 = 525_000;
    const DUST: u64 = 2_940;
    const LOCK_MINER_FEE: u64 = 3_000;
    const LOCK_HEIGHT: u64 = 2_800_000;

    static LITECOIN_FINALITY: LazyLock<(Vec<u8>, Vec<u8>)> =
        LazyLock::new(|| keygen_falcon_1024(&mut StdRng::seed_from_u64(30)));
    static ETHEREUM_FINALITY_KEY: LazyLock<(Vec<u8>, Vec<u8>)> =
        LazyLock::new(|| keygen_falcon_1024(&mut StdRng::seed_from_u64(31)));
    static LOCKED: LazyLock<(LockPlan, LockRules, SpellTx)> = LazyLock::new(|| {
        let (plan, rules) = lock_plan();
        let lock = block_on(prover().lock(&plan)).unwrap();
        (plan, rules, lock)
    });

    /// `FakeTeeVm`'s pins, with finality keys for Litecoin and mainnet Ethereum.
    fn pins() -> V16DeploymentPins {
        V16DeploymentPins {
            litecoin_finality_vkey: Some(LITECOIN_FINALITY.1.clone()),
            ethereum_finality_vkey: Some(ETHEREUM_FINALITY_KEY.1.clone()),
            ..fake_pins()
        }
    }

    fn zkltc_vk() -> B32 {
        build::app_vk(ACCEPT_ALL)
    }

    fn deployment() -> Deployment {
        Deployment {
            chain_id: ETHEREUM_FINALITY.chain_id,
            proxy: ETHEREUM_FINALITY.charms,
            zkltc: Zkltc {
                identity: B32(IDENTITY),
                vk: zkltc_vk(),
            },
        }
    }

    fn prover() -> CharmsProver<FakeTeeVm> {
        let pins = pins();
        let spells = TeeVmSpellProver::new(FakeTeeVm::new(pins.teevm_canister_id()), pins)
            .with_test_attestation_key(falcon_keypair().1.clone());
        let binaries = BTreeMap::from([(zkltc_vk(), ACCEPT_ALL.to_vec())]);
        CharmsProver::new(spells, deployment(), binaries).unwrap()
    }

    /// The pins the canister checks `FakeTeeVm`'s proofs under.
    fn spell_pins() -> SpellPins {
        SpellPins {
            spell_vk: fake_pins().spell_vk.unwrap(),
            falcon_pubkey: falcon_keypair().1.clone(),
        }
    }

    fn token() -> ZkltcToken {
        ZkltcToken {
            identity: IDENTITY,
            vk: zkltc_vk().0,
        }
    }

    fn address(bytes: [u8; 20]) -> canister::EthAddress {
        canister::EthAddress::new(bytes).unwrap()
    }

    fn proxy() -> canister::EthAddress {
        address(ETHEREUM_FINALITY.charms)
    }

    fn canister_ref(utxo: EthUtxoRef) -> canister::EthUtxoRef {
        canister::EthUtxoRef {
            tx_id: utxo.tx_id,
            index: utxo.index,
        }
    }

    fn ltc_outpoint(txid: Txid, vout: u32) -> LtcOutPoint {
        LtcOutPoint {
            txid: txid.to_byte_array(),
            vout,
        }
    }

    fn pay(value: u64, script: &ScriptBuf) -> TxOut {
        TxOut {
            value: Amount::from_sat(value),
            script_pubkey: script.clone(),
        }
    }

    /// The placeholder the gas wallet sends for `ORDER`.
    fn placeholder() -> EthUtxoRef {
        let anchor = canister::placeholder_anchor(address(GAS_WALLET), &orders::salt(ORDER));
        let spell = canister::placeholder_spell(address(GAS_WALLET));
        EthUtxoRef {
            tx_id: spell.tx_id(ETHEREUM_FINALITY.chain_id, proxy(), Some(anchor)),
            index: 0,
        }
    }

    /// Deposits of 0.6 and 0.45 LTC locked for a 525,000 litoshi fee at 10,000 litoshis per kvB.
    fn lock_plan() -> (LockPlan, LockRules) {
        let deposit = p2wpkh_script(&public_key(&DEPOSIT_KEY));
        let treasury = p2wpkh_script(&public_key(&TREASURY_KEY));
        let first = payment(0xd1, vec![pay(60_000_000, &deposit)]);
        let second = payment(0xd2, vec![pay(5_000, &treasury), pay(45_000_000, &deposit)]);
        let deposits = [
            (OutPoint::new(first.compute_txid(), 0), 60_000_000),
            (OutPoint::new(second.compute_txid(), 1), 45_000_000),
        ];
        let plan = LockPlan {
            order: ORDER,
            deposits: (deposits.iter())
                .map(|(outpoint, value)| (ltc_outpoint(outpoint.txid, outpoint.vout), *value))
                .collect(),
            deposit_txs: [first, second]
                .iter()
                .map(|tx| LtcTx {
                    raw: serialize(tx),
                    spell: None,
                })
                .collect(),
            deposit_script: deposit.to_bytes(),
            treasury_script: treasury.to_bytes(),
            net: NET,
            fee: FEE,
            dust: DUST,
            miner_fee: LOCK_MINER_FEE,
            placeholder: placeholder(),
        };
        let rules = LockRules {
            deposits: (deposits.iter())
                .map(|(outpoint, value)| (*outpoint, *value, deposit.clone()))
                .collect(),
            treasury,
            net: NET,
            fee: FEE,
            dust: DUST,
            fee_remaining: 400_000,
            feerate_kvb: 10_000,
            placeholder: canister_ref(placeholder()).utxo_id(),
            apps: ZkltcApps::new(IDENTITY, zkltc_vk().0),
        };
        (plan, rules)
    }

    #[test]
    fn lock_passes_the_canister_check() {
        let (_, rules, lock) = &*LOCKED;
        let tx: Transaction = deserialize(&lock.tx).unwrap();
        let variant = check_lock(rules, &tx, &lock.spell, &spell_pins()).unwrap();
        assert_eq!(variant.miner_fee, LOCK_MINER_FEE);
    }

    #[test]
    fn claim_proof_passes_the_canister_check() {
        let (lock_plan, _, lock) = &*LOCKED;
        let txid = deserialize::<Transaction>(&lock.tx)
            .unwrap()
            .compute_txid()
            .to_byte_array();
        let signature = sign_falcon_1024(
            &LITECOIN_FINALITY.0,
            &litecoin_finality_message(&txid, LOCK_HEIGHT),
            &mut StdRng::seed_from_u64(3),
        )
        .unwrap();
        let plan = ClaimPlan {
            order: ORDER,
            placeholder: lock_plan.placeholder,
            gas_wallet: EthAddress(GAS_WALLET),
            dest: EthAddress(DEST),
            net: NET,
            lock_tx: lock.tx.clone(),
            lock_spell: lock.spell.clone(),
            lock: LtcFinal {
                txid,
                block_height: LOCK_HEIGHT,
                signature,
            },
        };
        let proof = block_on(prover().claim(&plan)).unwrap();
        let spell =
            canister::claim_spell(&token(), canister_ref(plan.placeholder), address(DEST), NET);
        let verifier = VerifierKey::parse(&pins().eth_verifier_pubkey.unwrap()).unwrap();
        assert_eq!(
            check_claim_proof(
                &proof,
                &spell,
                &spell_pins().spell_vk,
                &falcon_keypair().1,
                &verifier,
                ETHEREUM_FINALITY.chain_id,
                address(ETHEREUM_FINALITY.charms),
            ),
            Ok(())
        );
    }

    #[test]
    fn claim_refuses_a_placeholder_from_another_gas_wallet() {
        let plan = ClaimPlan {
            order: ORDER,
            placeholder: placeholder(),
            gas_wallet: EthAddress([0x9b; 20]),
            dest: EthAddress(DEST),
            net: NET,
            lock_tx: vec![],
            lock_spell: vec![],
            lock: LtcFinal {
                txid: [0; 32],
                block_height: LOCK_HEIGHT,
                signature: vec![],
            },
        };
        let error = block_on(prover().claim(&plan)).unwrap_err();
        assert!(error.to_string().contains("placeholder"), "{error}");
    }

    /// Releases 1 LTC from the lock's scroll for a 500,000 litoshi fee. The lock's change is the anchor,
    /// and a claim's zkLTC beamed out to it.
    #[test]
    fn unlock_passes_the_canister_check_with_signed_scrolls() {
        const GROSS: u64 = 100_000_000;
        const UNLOCK_MINER_FEE: u64 = 3_000;
        let (lock_plan, lock_rules, lock) = &*LOCKED;
        let lock_tx: Transaction = deserialize(&lock.tx).unwrap();
        let lock_txid = lock_tx.compute_txid();
        let lock_record = LtcTx {
            raw: lock.tx.clone(),
            spell: Some(lock.spell.clone()),
        };
        let anchor = ltc_outpoint(lock_txid, 2);
        let anchor_value = FEE - DUST - LOCK_MINER_FEE;

        let chain_id = ETHEREUM_FINALITY.chain_id;
        let held = canister::claim_spell(
            &token(),
            canister::EthUtxoRef {
                tx_id: [0x70; 32],
                index: 0,
            },
            address(DEST),
            GROSS,
        );
        let held_utxo = canister::EthUtxoRef {
            tx_id: held.tx_id(chain_id, proxy(), None),
            index: 0,
        };
        let anchor_hash = utxo_id_hash(&build::ltc_utxo_id(&anchor)).0;
        let beam_out =
            canister::beam_out_spell(&token(), &[(held_utxo, GROSS)], anchor_hash).unwrap();
        let beam_tx_id = beam_out.tx_id(chain_id, proxy(), None);
        let beam_signature = sign_falcon_1024(
            &ETHEREUM_FINALITY_KEY.0,
            &finality_message(chain_id, &ETHEREUM_FINALITY.charms, &beam_tx_id),
            &mut StdRng::seed_from_u64(4),
        )
        .unwrap();

        let dest = p2wpkh_script(&public_key(&[0x55; 32]));
        let plan = UnlockPlan {
            order: ORDER,
            anchor,
            anchor_value,
            anchor_tx: lock_record.clone(),
            beam_tx_id,
            beam_signature,
            beam_out: EthRecord {
                anchor: [0; 32],
                spell: beam_out.cbor(),
            },
            beam_inputs: vec![EthRecord {
                anchor: [0; 32],
                spell: held.cbor(),
            }],
            treasury_script: lock_rules.treasury.to_bytes(),
            dest_script: dest.to_bytes(),
            gross: GROSS,
            net: 99_500_000,
            fee: 500_000,
            miner_fee: UNLOCK_MINER_FEE,
            scrolls: vec![Scroll {
                outpoint: ltc_outpoint(lock_txid, build::LOCK_SCROLL),
                value: NET,
                creating_tx: lock_record,
            }],
        };
        let unlock = block_on(prover().unlock(&plan)).unwrap();
        let tx: Transaction = deserialize(&unlock.tx).unwrap();

        let rules = UnlockRules {
            anchor: (OutPoint::new(lock_txid, 2), anchor_value),
            treasury: lock_rules.treasury.clone(),
            dest,
            gross: GROSS,
            net: 99_500_000,
            fee: 500_000,
            fee_remaining: 400_000,
            feerate_kvb: 10_000,
            apps: lock_rules.apps.clone(),
            max_scroll_inputs: 16,
        };
        let variant = check_unlock(
            &rules,
            &tx,
            &unlock.spell,
            std::slice::from_ref(&lock.tx),
            &spell_pins(),
        )
        .unwrap();
        assert_eq!(variant.miner_fee, UNLOCK_MINER_FEE);
        assert_eq!(tx.output[2].value.to_sat(), NET - GROSS);

        let nonce = scrolls_signing_nonce(
            &build::ltc_utxo_id(&lock_plan.deposits[0].0),
            build::LOCK_SCROLL,
        );
        let scrolls_vk = fake_pins().scrolls_litecoin_vk.unwrap();
        let key = FakeTeeVm::schnorr_keypair(&scrolls_vk, &nonce)
            .x_only_public_key()
            .0;
        let scroll = ScrollsPubkey::Schnorr(key);
        assert_eq!(scroll.script_pubkey(), lock_tx.output[1].script_pubkey);
        let prevouts = [lock_tx.output[2].clone(), lock_tx.output[1].clone()];
        let digest = scroll.sighash(&tx, 1, &prevouts).unwrap();
        let witness: Vec<&[u8]> = tx.input[1].witness.iter().collect();
        let signature: [u8; 64] = witness[0].try_into().unwrap();
        Secp256k1::verification_only()
            .verify_schnorr(
                &schnorr::Signature::from_slice(&signature).unwrap(),
                &Message::from_digest(digest),
                &key,
            )
            .unwrap();
        assert_eq!(tx.input[1].witness, scrolls_witness(&signature, &key));
        assert!(tx.input[0].witness.is_empty());
    }

    type Edit = fn(&mut InitArgs);

    fn init_args() -> InitArgs {
        InitArgs {
            ecdsa_key_name: "key_1".into(),
            litecoin_network: Network::Mainnet,
            ethereum_chain_id: 1,
            charms_proxy: "0x7f7ab9224782de7a20e89e6fc0de52ff6b48d8f0".into(),
            implementation: None,
            eth_verifier_pubkey: None,
            finality_litecoin: Principal::anonymous(),
            scrolls_ethereum: Principal::anonymous(),
            zkltc_identity: Some(IDENTITY.to_vec()),
            zkltc_vk: zkltc_vk().0.to_vec(),
            spell_vk: None,
            v16_falcon_pubkey: None,
        }
    }

    #[test]
    fn deployment_reads_the_canister_config() {
        assert_eq!(Deployment::from_config(&init_args()).unwrap(), deployment());
        let bare = InitArgs {
            charms_proxy: hex::encode(ETHEREUM_FINALITY.charms),
            ..init_args()
        };
        assert_eq!(Deployment::from_config(&bare).unwrap(), deployment());
        let cases: [(&str, Edit); 5] = [
            ("a proxy not in hex", |args| {
                args.charms_proxy = "0xzz".into()
            }),
            ("a short proxy", |args| args.charms_proxy = "0x7f7a".into()),
            ("no zkLTC identity", |args| args.zkltc_identity = None),
            ("a short identity", |args| {
                args.zkltc_identity = Some(vec![1; 31])
            }),
            ("a short vk", |args| args.zkltc_vk = vec![1; 33]),
        ];
        for (name, edit) in cases {
            let mut args = init_args();
            edit(&mut args);
            assert!(Deployment::from_config(&args).is_err(), "{name}");
        }
    }

    #[test]
    fn prover_needs_the_zkltc_binary_under_its_vk() {
        let spells = || TeeVmSpellProver::new(FakeTeeVm::new(&[]), pins());
        let other = build::app_vk(b"other");
        let cases = [
            BTreeMap::from([(zkltc_vk(), b"other".to_vec())]),
            BTreeMap::from([(other, b"other".to_vec())]),
            BTreeMap::new(),
        ];
        for binaries in cases {
            assert!(CharmsProver::new(spells(), deployment(), binaries).is_err());
        }
    }
}
