//! Each step of both order flows as the relayer drives it. Every step checks each signature the
//! bridge returns before it moves on.

use bitcoin::{
    OutPoint, Transaction,
    consensus::{deserialize, serialize},
};
use charms_client::utxo_id_hash;
use charms_data::{TxId, UtxoId};
use zkltc_bridge::{
    api::{DestinationArg, OrderView, RouteView},
    calls::CertifyProofs,
    eth::{self, EthAddress, EthSpell, EthUtxoRef, Head, Kind},
    ltc::{self, LockRules, UnlockRules, fixtures as ltc_fx},
    model::{
        DepositAddress, DepositId, LtcOutPoint, Order, OrderId, SpendSignature, Step, ToEthStep,
        ToLtcStep,
    },
    orders::{self as engine, Credited, Error, SignedEth},
};

use crate::{
    relay::{self, Bridge, head_slots, pay, payment},
    verify::{self, GasTx, alloy_address},
};

pub const CHAIN_ID: u64 = 1;

fn deposit_values(view: &OrderView) -> Vec<(LtcOutPoint, u64)> {
    view.deposits
        .iter()
        .map(|entry| match entry.id {
            DepositId::Ltc(outpoint) => (outpoint, entry.deposit.amount),
            DepositId::Eth(_) => panic!("an Ethereum deposit in a lock"),
        })
        .collect()
}

fn signed_tx(raw: Result<Vec<u8>, Error>) -> Result<Transaction, Error> {
    raw.map(|raw| deserialize(&raw).expect("a signed transaction decodes"))
}

/// The gas wallet call to the proxy the bridge signs at `nonce` with the posted fee inputs.
fn gas_call(b: &Bridge, nonce: u64, gas_limit: u64, input: Vec<u8>) -> GasTx {
    let inputs = b.posted_inputs();
    GasTx {
        nonce,
        max_fee_per_gas: inputs.eth_max_fee_per_gas,
        max_priority_fee_per_gas: inputs.eth_priority_fee_per_gas,
        gas_limit,
        to: alloy_address(b.proxy),
        input,
    }
}

pub fn sign_eth(b: &Bridge, id: OrderId, proof: Option<Vec<u8>>) -> Result<SignedEth, Error> {
    b.call("sign_eth", (id, proof))
}

/// An order from Litecoin deposits to zkLTC at [`relay::user`].
pub struct ToEth {
    pub route: RouteView,
    pub deposit: Transaction,
    pub id: OrderId,
}

impl ToEth {
    /// Opens a route to the user, pays its deposit address `amounts` in one transaction, and
    /// credits it once the mock calls it final.
    pub fn open(b: &Bridge, seed: u8, amounts: &[u64]) -> Self {
        let route = b.open_route(DestinationArg::Ethereum(relay::user().to_string()));
        let DepositAddress::Litecoin(script) = &route.route.deposit else {
            panic!("an Ethereum route takes Litecoin deposits");
        };
        assert_eq!(
            *script,
            verify::p2wpkh(&route.route.deposit_key).to_bytes(),
            "the deposit address is the route key's P2WPKH"
        );
        let deposit = payment(seed, &verify::p2wpkh(&route.route.deposit_key), amounts);
        let credited = b.credit_final_ltc(&deposit);
        Self {
            route,
            deposit,
            id: credited.orders[0],
        }
    }

    pub fn order(&self, b: &Bridge) -> Order {
        b.order(self.id).order
    }

    pub fn placeholder_call(&self, b: &Bridge) -> Vec<u8> {
        eth::transact_calldata(
            &eth::placeholder_spell(b.gas_wallet),
            engine::salt(self.id),
            &[],
            &[],
        )
    }

    /// Signs the placeholder and checks the transaction.
    pub fn sign_placeholder(&self, b: &Bridge) -> SignedEth {
        let signed = sign_eth(b, self.id, None).expect("the placeholder signs");
        let gas = relay::bounds().gas.placeholder;
        verify::gas_tx(
            &signed.raw,
            CHAIN_ID,
            alloy_address(b.gas_wallet),
            &gas_call(b, signed.nonce, gas, self.placeholder_call(b)),
        );
        signed
    }

    pub fn placeholder(&self, b: &Bridge) -> (EthUtxoRef, u64) {
        match self.order(b).step {
            Step::ToEth(ToEthStep::Lock {
                placeholder,
                nonce: Some(nonce),
                proven_at: None,
                ..
            }) => (placeholder, nonce),
            step => panic!("the order is at {}", step.name()),
        }
    }

    pub fn prove(&self, b: &Bridge, utxo: &EthUtxoRef) -> Result<Order, Error> {
        b.call("prove_eth", (self.id, b.chain.proofs(&head_slots(utxo))))
    }

    /// Lands the signed placeholder in the next block and proves it.
    pub fn land_placeholder(&self, b: &mut Bridge) -> Order {
        let (utxo, nonce) = self.placeholder(b);
        let head = Head {
            owner: b.gas_wallet,
            kind: Kind::Empty,
            index: 0,
            amount: 0,
            tx_id: utxo.tx_id,
            link: [0; 32],
        };
        b.chain.set_head(&utxo, Some(head));
        b.chain.set_gas_nonce(nonce + 1);
        b.finalize();
        self.prove(b, &utxo).expect("the placeholder proves")
    }

    /// The lock rules a relayer rebuilds from the bridge's queries.
    pub fn lock_rules(&self, b: &Bridge) -> LockRules {
        let view = b.order(self.id);
        engine::lock_rules(
            &view.order,
            &self.route.route,
            &deposit_values(&view),
            &b.treasury_key,
            b.posted_inputs().ltc_feerate_kvb,
            engine::lock_eth_reserve(
                &view.order,
                relay::bounds().gas.placeholder,
                relay::bounds().gas.claim,
            ),
            ltc_fx::apps(),
        )
        .expect("the order is at Lock")
    }

    pub fn sign_lock(
        &self,
        b: &Bridge,
        tx: &Transaction,
        spell: &[u8],
    ) -> Result<Transaction, Error> {
        signed_tx(b.call("sign_lock", (self.id, serialize(tx), spell.to_vec())))
    }

    /// Proves the implementation, builds the lock paying `miner_fee`, signs it, and checks that
    /// each input is the deposit it spends, signed by the route's key.
    pub fn lock(&self, b: &mut Bridge, miner_fee: u64) -> Transaction {
        b.prove_implementation();
        let rules = self.lock_rules(b);
        let (tx, spell) = ltc_fx::lock_tx(&rules, miner_fee);
        let lock = self.sign_lock(b, &tx, &spell).expect("the lock signs");
        assert_eq!(lock.compute_txid(), tx.compute_txid());
        for (index, (outpoint, value, _)) in rules.deposits.iter().enumerate() {
            assert_eq!(lock.input[index].previous_output, *outpoint);
            verify::p2wpkh_input(&lock, index, *value, &self.route.route.deposit_key);
        }
        lock
    }

    pub fn finalize_lock(&self, b: &Bridge, lock: &Transaction) -> Result<Order, Error> {
        b.env
            .mark_ltc_final(lock.compute_txid(), relay::LTC_FINAL_HEIGHT);
        b.call("prove_ltc_final", (self.id, relay::finality_proof(lock)))
    }

    pub fn claim_spell(&self, b: &Bridge) -> (EthUtxoRef, EthSpell) {
        let order = self.order(b);
        match order.step {
            Step::ToEth(ToEthStep::Claim { placeholder, .. }) => (
                placeholder,
                eth::claim_spell(&relay::token(), placeholder, relay::user(), order.net),
            ),
            step => panic!("the order is at {}", step.name()),
        }
    }

    pub fn claim_proof(&self, b: &Bridge) -> Vec<u8> {
        eth::fixtures::claim_proof(
            &self.claim_spell(b).1,
            &ltc_fx::SPELL_VK,
            &ltc_fx::falcon_keypair().0,
            CHAIN_ID,
            b.proxy,
        )
    }

    /// Signs the claim with a valid proof and checks the transaction.
    pub fn sign_claim(&self, b: &Bridge) -> SignedEth {
        let (_, spell) = self.claim_spell(b);
        let proof = self.claim_proof(b);
        let signed = sign_eth(b, self.id, Some(proof.clone())).expect("the claim signs");
        verify::gas_tx(
            &signed.raw,
            CHAIN_ID,
            alloy_address(b.gas_wallet),
            &gas_call(
                b,
                signed.nonce,
                relay::bounds().gas.claim,
                eth::transact_calldata(&spell, [0; 32], &proof, &[]),
            ),
        );
        signed
    }

    /// Reports the claim included, lands it, and settles delivery at a later finalized block.
    pub fn deliver(&self, b: &mut Bridge, claim: &SignedEth) -> Order {
        let hash = eth::tx_hash(&claim.raw);
        let (placeholder, _) = self.claim_spell(b);
        let _: Order = b
            .call::<Result<Order, Error>>("report_delivered", (self.id, hash.to_vec()))
            .expect("the claim reports delivered");
        b.chain.set_head(&placeholder, None);
        b.chain.set_gas_nonce(claim.nonce + 1);
        b.finalize();
        self.prove(b, &placeholder).expect("the claim settles")
    }
}

/// The Charms destination hash of a beam-out to `anchor`.
pub fn beam_dest_hash(anchor: &LtcOutPoint) -> [u8; 32] {
    utxo_id_hash(&UtxoId(TxId(anchor.txid), anchor.vout)).0
}

/// An order from Plain zkLTC to Litecoin at [`relay::payout_script`].
pub struct ToLtc {
    pub route: RouteView,
    pub owner: EthAddress,
    pub anchor: LtcOutPoint,
    pub deposit: EthUtxoRef,
    pub gross: u64,
    pub id: OrderId,
}

impl ToLtc {
    /// Opens a route to the payout script, funds the treasury with an anchor of `anchor_value`,
    /// and credits a Plain zkLTC deposit of `gross` that the route's deposit address owns.
    pub fn open(b: &mut Bridge, seed: u8, gross: u64, anchor_value: u64) -> Self {
        let route = b.open_route(DestinationArg::Litecoin(
            ltc::address_of(&relay::payout_script(), ltc::Network::Regtest)
                .expect("the payout script has an address"),
        ));
        let DepositAddress::Ethereum(owner) = route.route.deposit else {
            panic!("a Litecoin route takes Ethereum deposits");
        };
        assert_eq!(
            alloy_address(owner),
            verify::eth_address(&route.route.deposit_key),
            "the deposit address is the route key's Ethereum address"
        );
        let funding = payment(seed, &b.treasury_script(), &[anchor_value]);
        b.credit_final_ltc(&funding);
        let anchor = LtcOutPoint::from(OutPoint::new(funding.compute_txid(), 0));
        let deposit = EthUtxoRef {
            tx_id: [seed; 32],
            index: 0,
        };
        let credited = Self::credit(b, owner, &deposit, gross).expect("the deposit credits");
        Self {
            route,
            owner,
            anchor,
            deposit,
            gross,
            id: credited.orders[0],
        }
    }

    /// Finalizes a Plain zkLTC head of `amount` owned by `owner` at `utxo` and credits it.
    pub fn credit(
        b: &mut Bridge,
        owner: EthAddress,
        utxo: &EthUtxoRef,
        amount: u64,
    ) -> Result<Credited, Error> {
        let head = Head {
            owner,
            kind: Kind::Plain,
            index: utxo.index as u8,
            amount,
            tx_id: utxo.tx_id,
            link: relay::token().app_key(),
        };
        b.chain.set_head(utxo, Some(head));
        b.finalize();
        b.credit_eth(utxo, owner, b.chain.proofs(&head_slots(utxo)))
    }

    pub fn order(&self, b: &Bridge) -> Order {
        b.order(self.id).order
    }

    pub fn spell(&self) -> EthSpell {
        eth::beam_out_spell(
            &relay::token(),
            &[(self.deposit, self.gross)],
            beam_dest_hash(&self.anchor),
        )
        .expect("the beam-out spell builds")
    }

    pub fn beam_out(&self, b: &Bridge) -> ([u8; 32], Option<SpendSignature>) {
        match self.order(b).step {
            Step::ToLtc(ToLtcStep::BeamOut {
                tx_id, spend_sig, ..
            }) => (tx_id, spend_sig),
            step => panic!("the order is at {}", step.name()),
        }
    }

    /// Proves the implementation, signs the beam-out, and checks its Spend signature and
    /// transaction.
    pub fn sign_beam_out(&self, b: &mut Bridge) -> SignedEth {
        b.prove_implementation();
        let signed = sign_eth(b, self.id, None).expect("the beam-out signs");
        let (tx_id, spend) = self.beam_out(b);
        let SpendSignature(spend) = spend.expect("the Spend signature is stored");
        assert_eq!(tx_id, self.spell().tx_id(CHAIN_ID, b.proxy, None));
        verify::spend(
            &spend,
            CHAIN_ID,
            alloy_address(b.proxy),
            tx_id,
            alloy_address(self.owner),
        );
        let gas = relay::bounds().gas;
        verify::gas_tx(
            &signed.raw,
            CHAIN_ID,
            alloy_address(b.gas_wallet),
            &gas_call(
                b,
                signed.nonce,
                gas.beam_out_base + gas.beam_out_per_input,
                eth::transact_calldata(&self.spell(), [0; 32], &[], &[spend]),
            ),
        );
        signed
    }

    /// Marks the beam-out final in the mock and certifies it.
    /// Lands the signed beam-out in the next block, which sets its source and passes its nonce,
    /// and proves it.
    pub fn land_beam_out(&self, b: &mut Bridge) -> Order {
        let Step::ToLtc(ToLtcStep::BeamOut {
            tx_id,
            nonce: Some(nonce),
            ..
        }) = self.order(b).step
        else {
            panic!("the beam-out is not signed");
        };
        let source = eth::beam_source_slot(&tx_id);
        b.chain.set_word(source, [0x5c; 32]);
        b.chain.set_gas_nonce(nonce + 1);
        b.finalize();
        b.call::<Result<Order, Error>>("prove_eth", (self.id, b.chain.proofs(&[source])))
            .expect("the beam-out proves")
    }

    pub fn certify(&self, b: &Bridge) -> Result<Order, Error> {
        let (tx_id, _) = self.beam_out(b);
        b.env.mark_eth_final(tx_id);
        b.call("certify_beam_out", (self.id, None::<CertifyProofs>))
    }

    pub fn anchor_value(&self, b: &Bridge) -> u64 {
        b.treasury()
            .utxos
            .into_iter()
            .find(|entry| entry.outpoint == self.anchor)
            .expect("the anchor is a treasury UTXO")
            .utxo
            .value
    }

    pub fn unlock_rules(&self, b: &Bridge) -> UnlockRules {
        engine::unlock_rules(
            &self.order(b),
            &self.route.route,
            self.anchor_value(b),
            &b.treasury_key,
            b.posted_inputs().ltc_feerate_kvb,
            ltc_fx::apps(),
        )
        .expect("the order is at Unlock")
    }

    pub fn sign_unlock(
        &self,
        b: &Bridge,
        tx: &Transaction,
        spell: &[u8],
        scroll_txs: &[Vec<u8>],
    ) -> Result<Transaction, Error> {
        signed_tx(b.call(
            "sign_unlock",
            (self.id, serialize(tx), spell.to_vec(), scroll_txs.to_vec()),
        ))
    }

    /// Builds the unlock spending scrolls of `values`, signs it, and checks that its anchor
    /// input is signed by the treasury key.
    pub fn unlock(&self, b: &Bridge, values: &[u64]) -> Transaction {
        let rules = self.unlock_rules(b);
        assert_eq!(rules.dest, relay::payout_script());
        let (scroll_txs, scrolls) = scrolls(0xa1, values);
        let (tx, spell) = ltc_fx::unlock_tx(&rules, &scrolls, ltc_fx::UNLOCK_MINER_FEE);
        let unlock = self
            .sign_unlock(b, &tx, &spell, &scroll_txs)
            .expect("the unlock signs");
        assert_eq!(unlock.compute_txid(), tx.compute_txid());
        assert_eq!(unlock.input[0].previous_output, OutPoint::from(self.anchor));
        verify::p2wpkh_input(&unlock, 0, self.anchor_value(b), &b.treasury_key);
        unlock
    }

    pub fn finalize_unlock(&self, b: &Bridge, unlock: &Transaction) -> Result<Order, Error> {
        b.env
            .mark_ltc_final(unlock.compute_txid(), relay::LTC_FINAL_HEIGHT);
        b.call("prove_ltc_final", (self.id, relay::finality_proof(unlock)))
    }
}

/// Scroll-creating transactions and the scroll outpoints they create, holding `values`.
pub fn scrolls(seed: u8, values: &[u64]) -> (Vec<Vec<u8>>, Vec<(OutPoint, u64)>) {
    values
        .iter()
        .enumerate()
        .map(|(i, value)| {
            let tx = ltc_fx::payment(
                seed + i as u8,
                vec![pay(*value, &ltc_fx::scroll_script(i as u8 + 1))],
            );
            (
                serialize(&tx),
                (OutPoint::new(tx.compute_txid(), 0), *value),
            )
        })
        .unzip()
}
