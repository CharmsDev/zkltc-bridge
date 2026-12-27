//! Off-chain v16 spells, which a Litecoin transaction commits to by hash and `charms_blobs`
//! stores.

use std::future::Future;

use anyhow::{Context as _, anyhow, ensure};
use candid::{CandidType, Principal, utils::ArgumentEncoder};
use serde::{Deserialize, de::DeserializeOwned};
use serde_bytes::{ByteArray, ByteBuf};

use crate::ic::Canister;

pub trait SpellStore {
    /// The spell whose commitment is `hash`, if stored.
    fn get(&self, hash: &[u8; 32]) -> impl Future<Output = anyhow::Result<Option<Vec<u8>>>>;

    /// Stores `spell` unless it is already stored.
    fn publish(&self, spell: &[u8]) -> impl Future<Output = anyhow::Result<()>>;
}

/// The hash a v16 spell commitment carries, which `charms_blobs` stores the spell under.
pub fn spell_hash(spell: &[u8]) -> [u8; 32] {
    *blake3::hash(spell).as_bytes()
}

/// A cycles wallet the relayer identity controls. `charms_blobs.put` needs attached cycles, which
/// an ingress call cannot carry, so `put` goes through the wallet's `wallet_call128`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CyclesWallet {
    pub canister: Principal,
    /// The most cycles one `put` may attach.
    pub max_cycles: u128,
}

/// [`SpellStore`] over the `charms_blobs` canister.
pub struct CharmsBlobs<C> {
    ic: C,
    canister: Principal,
    wallet: Option<CyclesWallet>,
}

/// `charms_blobs.get_config`.
#[derive(CandidType, Deserialize)]
struct BlobConfig {
    max_blob_bytes: u32,
    base_fee_cycles: u128,
    cycles_per_byte: u128,
}

/// `charms_blobs.put`'s error.
#[derive(CandidType, Deserialize, Debug)]
enum PutError {
    FeeOverflow,
    InsufficientCycles { available: u128, required: u128 },
    EmptyBlob,
    BlobTooLarge { size: u64, max_bytes: u64 },
}

#[derive(CandidType, Deserialize)]
struct WalletCall128 {
    canister: Principal,
    method_name: String,
    args: ByteBuf,
    cycles: u128,
}

#[derive(CandidType, Deserialize)]
struct WalletReturn {
    #[serde(rename = "return")]
    reply: ByteBuf,
}

impl<C: Canister> CharmsBlobs<C> {
    /// Without a `wallet`, `publish` fails for any spell `charms_blobs` does not hold yet.
    pub fn new(ic: C, canister: Principal, wallet: Option<CyclesWallet>) -> Self {
        Self {
            ic,
            canister,
            wallet,
        }
    }

    async fn call<R: CandidType + DeserializeOwned>(
        &self,
        canister: Principal,
        method: &str,
        args: impl ArgumentEncoder,
    ) -> anyhow::Result<R> {
        let arg = candid::encode_args(args)?;
        let reply = self
            .ic
            .call(canister, method, arg)
            .await
            .with_context(|| format!("{method} on {canister}"))?;
        candid::decode_one(&reply).with_context(|| format!("{method} reply"))
    }
}

impl<C: Canister> SpellStore for CharmsBlobs<C> {
    async fn get(&self, hash: &[u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
        let spell: Option<ByteBuf> = self
            .call(self.canister, "get", (ByteArray::new(*hash),))
            .await?;
        spell
            .map(|spell| {
                ensure!(
                    spell_hash(&spell) == *hash,
                    "charms_blobs answered {} with a blob of another hash",
                    hex::encode(hash)
                );
                Ok(spell.into_vec())
            })
            .transpose()
    }

    async fn publish(&self, spell: &[u8]) -> anyhow::Result<()> {
        let hash = spell_hash(spell);
        if self
            .call(self.canister, "has", (ByteArray::new(hash),))
            .await?
        {
            return Ok(());
        }
        let wallet = self.wallet.context(
            "charms_blobs.put needs attached cycles, and the relayer has no cycles wallet",
        )?;
        let config: BlobConfig = self.call(self.canister, "get_config", ()).await?;
        ensure!(
            spell.len() <= config.max_blob_bytes as usize,
            "the spell is {} bytes, above charms_blobs' {}",
            spell.len(),
            config.max_blob_bytes
        );
        let cycles = (spell.len() as u128)
            .checked_mul(config.cycles_per_byte)
            .and_then(|fee| fee.checked_add(config.base_fee_cycles))
            .context("charms_blobs' fee overflows")?;
        ensure!(
            cycles <= wallet.max_cycles,
            "charms_blobs.put costs {cycles} cycles, above the cap of {}",
            wallet.max_cycles
        );
        let forward = WalletCall128 {
            canister: self.canister,
            method_name: "put".to_string(),
            args: ByteBuf::from(candid::encode_one(ByteBuf::from(spell))?),
            cycles,
        };
        let forwarded: Result<WalletReturn, String> = self
            .call(wallet.canister, "wallet_call128", (forward,))
            .await?;
        let reply = forwarded
            .map_err(|err| anyhow!("the cycles wallet did not forward put: {err}"))?
            .reply;
        let stored: Result<ByteArray<32>, PutError> =
            candid::decode_one(&reply).context("put reply")?;
        let stored = stored.map_err(|err| anyhow!("charms_blobs.put: {err:?}"))?;
        ensure!(
            stored.into_array() == hash,
            "charms_blobs stored the spell under another hash"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, collections::BTreeMap};

    use bitcoin::{Amount, Transaction, TxOut, absolute::LockTime, transaction::Version};
    use charms_client::utxo_tx::{spell_commitment_hash, spell_commitment_op_return};
    use futures::executor::block_on;

    use super::*;
    use crate::ic::IcError;

    const BASE_FEE: u128 = 50_000_000;
    const PER_BYTE: u128 = 50_000;

    fn blobs_id() -> Principal {
        Principal::from_slice(&[0x31; 10])
    }

    fn wallet_id() -> Principal {
        Principal::from_slice(&[0x32; 10])
    }

    /// `charms_blobs` and a cycles wallet. `put` charges like `charms_blobs` does and refuses a
    /// call with too few cycles.
    #[derive(Default)]
    struct Fake {
        blobs: RefCell<BTreeMap<[u8; 32], Vec<u8>>>,
        calls: RefCell<Vec<(Principal, String)>>,
        attached: RefCell<Vec<u128>>,
        /// Answers `get` with these bytes instead of the stored blob.
        corrupt: Option<Vec<u8>>,
    }

    impl Fake {
        fn put(&self, blob: Vec<u8>, cycles: u128) -> Result<ByteArray<32>, PutError> {
            let required = BASE_FEE + PER_BYTE * blob.len() as u128;
            if cycles < required {
                return Err(PutError::InsufficientCycles {
                    available: cycles,
                    required,
                });
            }
            let hash = spell_hash(&blob);
            self.blobs.borrow_mut().insert(hash, blob);
            Ok(ByteArray::new(hash))
        }

        fn methods(&self) -> Vec<String> {
            self.calls
                .borrow()
                .iter()
                .map(|(_, method)| method.clone())
                .collect()
        }
    }

    impl Canister for Fake {
        fn caller(&self) -> Principal {
            Principal::from_slice(&[0x33; 10])
        }

        async fn call(
            &self,
            canister: Principal,
            method: &str,
            arg: Vec<u8>,
        ) -> Result<Vec<u8>, IcError> {
            self.calls.borrow_mut().push((canister, method.to_string()));
            let reply = match (canister == wallet_id(), method) {
                (false, "has") => {
                    let hash: ByteArray<32> = candid::decode_one(&arg).unwrap();
                    candid::encode_one(self.blobs.borrow().contains_key(&hash.into_array()))
                }
                (false, "get") => {
                    let hash: ByteArray<32> = candid::decode_one(&arg).unwrap();
                    let blob = self.blobs.borrow().get(&hash.into_array()).cloned();
                    candid::encode_one(
                        blob.map(|blob| ByteBuf::from(self.corrupt.clone().unwrap_or(blob))),
                    )
                }
                (false, "get_config") => candid::encode_one(BlobConfig {
                    max_blob_bytes: 2_000_000,
                    base_fee_cycles: BASE_FEE,
                    cycles_per_byte: PER_BYTE,
                }),
                (true, "wallet_call128") => {
                    let forward: WalletCall128 = candid::decode_one(&arg).unwrap();
                    assert_eq!(
                        (forward.canister, forward.method_name.as_str()),
                        (blobs_id(), "put")
                    );
                    self.attached.borrow_mut().push(forward.cycles);
                    let blob: ByteBuf = candid::decode_one(&forward.args).unwrap();
                    let put =
                        candid::encode_one(self.put(blob.into_vec(), forward.cycles)).unwrap();
                    candid::encode_one(Ok::<_, String>(WalletReturn {
                        reply: ByteBuf::from(put),
                    }))
                }
                _ => panic!("unexpected {method} on {canister}"),
            };
            Ok(reply.unwrap())
        }
    }

    fn store(max_cycles: Option<u128>) -> CharmsBlobs<Fake> {
        let wallet = max_cycles.map(|max_cycles| CyclesWallet {
            canister: wallet_id(),
            max_cycles,
        });
        CharmsBlobs::new(Fake::default(), blobs_id(), wallet)
    }

    const SPELL: &[u8] = b"v16 spell cbor";

    fn cost() -> u128 {
        BASE_FEE + PER_BYTE * SPELL.len() as u128
    }

    fn holding_spell(max_cycles: Option<u128>) -> CharmsBlobs<Fake> {
        let store = store(max_cycles);
        store
            .ic
            .blobs
            .borrow_mut()
            .insert(spell_hash(SPELL), SPELL.to_vec());
        store
    }

    #[test]
    fn get_returns_the_stored_spell() {
        let store = holding_spell(None);

        assert_eq!(
            block_on(store.get(&spell_hash(SPELL))).unwrap(),
            Some(SPELL.to_vec())
        );
        assert_eq!(block_on(store.get(&[9; 32])).unwrap(), None);
    }

    #[test]
    fn get_refuses_a_blob_of_another_hash() {
        let mut store = holding_spell(None);
        store.ic.corrupt = Some(b"another spell".to_vec());

        assert!(block_on(store.get(&spell_hash(SPELL))).is_err());
    }

    #[test]
    fn publish_skips_a_stored_spell() {
        let store = holding_spell(None);

        block_on(store.publish(SPELL)).unwrap();
        assert_eq!(store.ic.methods(), ["has"]);
    }

    #[test]
    fn publish_puts_through_the_wallet_with_the_exact_fee() {
        let store = store(Some(cost()));

        block_on(store.publish(SPELL)).unwrap();
        assert_eq!(store.ic.methods(), ["has", "get_config", "wallet_call128"]);
        assert_eq!(store.ic.calls.borrow()[2].0, wallet_id());
        assert_eq!(*store.ic.attached.borrow(), [cost()]);
        assert_eq!(
            block_on(store.get(&spell_hash(SPELL))).unwrap(),
            Some(SPELL.to_vec())
        );
    }

    #[test]
    fn publish_refuses_a_fee_above_the_cap() {
        let store = store(Some(cost() - 1));

        assert!(block_on(store.publish(SPELL)).is_err());
        assert_eq!(store.ic.methods(), ["has", "get_config"]);
        assert!(store.ic.blobs.borrow().is_empty());
    }

    #[test]
    fn publish_without_a_wallet_stores_nothing() {
        let store = store(None);

        assert!(block_on(store.publish(SPELL)).is_err());
        assert_eq!(store.ic.methods(), ["has"]);
    }

    #[test]
    fn spells_are_stored_under_the_hash_their_commitment_carries() {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: Vec::new(),
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: spell_commitment_op_return(SPELL),
            }],
        };
        let store = store(Some(cost()));
        block_on(store.publish(SPELL)).unwrap();

        let stored: Vec<[u8; 32]> = store.ic.blobs.borrow().keys().copied().collect();
        assert_eq!(stored.len(), 1);
        assert_eq!(Some(stored[0]), spell_commitment_hash(&tx));
    }
}
