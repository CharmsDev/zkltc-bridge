//! Keys and records of the frozen Charms v1 storage layout (`ethereum/storage-layout.json`).

use alloy_primitives::{U256, hex, keccak256};

use super::{EthAddress, EthError};

pub const TAG_T: u32 = 't' as u32;
const HEAD_SLOT: u64 = 4;
const BEAM_SOURCES_SLOT: u64 = 7;

/// `keccak256("eip1967.proxy.implementation") - 1`.
pub const IMPLEMENTATION_SLOT: [u8; 32] =
    hex!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc");

/// The zkLTC token app `t/<identity>/<vk>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZkltcToken {
    pub identity: [u8; 32],
    pub vk: [u8; 32],
}

impl ZkltcToken {
    /// The `link` of a Plain zkLTC UTXO.
    pub fn app_key(&self) -> [u8; 32] {
        app_key(TAG_T, &self.identity, &self.vk)
    }
}

/// `keccak256(abi.encode(uint32 tag, bytes32 identity, bytes32 vk))`.
pub fn app_key(tag: u32, identity: &[u8; 32], vk: &[u8; 32]) -> [u8; 32] {
    keccak256([word(tag.into()), *identity, *vk].concat()).0
}

/// `keccak256(abi.encodePacked(txId, uint32 index))`.
pub fn utxo_key(tx_id: &[u8; 32], index: u32) -> [u8; 32] {
    keccak256([tx_id.as_slice(), &index.to_be_bytes()].concat()).0
}

/// The three words of `head[utxo_key]`.
pub fn head_slots(utxo_key: &[u8; 32]) -> [[u8; 32]; 3] {
    let base = U256::from_be_bytes(mapping_slot(utxo_key, HEAD_SLOT));
    [0u8, 1, 2].map(|i| base.wrapping_add(U256::from(i)).to_be_bytes())
}

/// `beamSources[tx_id]`.
pub fn beam_source_slot(tx_id: &[u8; 32]) -> [u8; 32] {
    mapping_slot(tx_id, BEAM_SOURCES_SLOT)
}

fn mapping_slot(key: &[u8; 32], slot: u64) -> [u8; 32] {
    keccak256([*key, word(slot)].concat()).0
}

fn word(value: u64) -> [u8; 32] {
    U256::from(value).to_be_bytes()
}

/// `CharmsStorage.Head`. `amount` is the Plain amount and zero for the other kinds. `link` is the
/// app key of a Plain UTXO and the hash of its body for a Bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub owner: EthAddress,
    pub kind: Kind,
    pub index: u8,
    pub amount: u64,
    pub tx_id: [u8; 32],
    pub link: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Empty,
    Plain,
    Bundle,
}

// Word 0 packs, from the low-order end: owner (20 bytes), kind, index, amount (8 bytes), and two
// unused bytes. In big-endian byte order that is the reverse.
const AMOUNT: std::ops::Range<usize> = 2..10;
const INDEX: usize = 10;
const KIND: usize = 11;
const OWNER: std::ops::Range<usize> = 12..32;

/// `None` for a missing or spent UTXO, whose head is all zero.
pub fn decode_head(words: &[[u8; 32]; 3]) -> Result<Option<Head>, EthError> {
    let [packed, tx_id, link] = *words;
    if packed == [0; 32] {
        return Ok(None);
    }
    if packed[..AMOUNT.start] != [0, 0] {
        return Err(EthError::MalformedHead);
    }
    let kind = match packed[KIND] {
        0 => Kind::Empty,
        1 => Kind::Plain,
        2 => Kind::Bundle,
        _ => return Err(EthError::MalformedHead),
    };
    let mut owner = [0; 20];
    owner.copy_from_slice(&packed[OWNER]);
    let mut amount = [0; 8];
    amount.copy_from_slice(&packed[AMOUNT]);
    Ok(Some(Head {
        owner: EthAddress::new(owner).map_err(|_| EthError::MalformedHead)?,
        kind,
        index: packed[INDEX],
        amount: u64::from_be_bytes(amount),
        tx_id,
        link,
    }))
}

pub fn encode_head(head: &Head) -> [[u8; 32]; 3] {
    let mut packed = [0; 32];
    packed[AMOUNT].copy_from_slice(&head.amount.to_be_bytes());
    packed[INDEX] = head.index;
    packed[KIND] = head.kind as u8;
    packed[OWNER].copy_from_slice(&head.owner.bytes());
    [packed, head.tx_id, head.link]
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{B256, FixedBytes};
    use alloy_sol_types::SolValue;

    use super::*;
    use crate::eth::vectors::{Json, SPELLS_JSON};

    fn plain() -> Head {
        Head {
            owner: EthAddress::new([0x11; 20]).unwrap(),
            kind: Kind::Plain,
            index: 3,
            amount: 0x0102_0304_0506_0708,
            tx_id: [0xaa; 32],
            link: [0xbb; 32],
        }
    }

    #[test]
    fn implementation_slot_is_erc1967() {
        let hash = U256::from_be_bytes(keccak256("eip1967.proxy.implementation").0);
        assert_eq!(IMPLEMENTATION_SLOT, (hash - U256::from(1)).to_be_bytes());
    }

    #[test]
    fn utxo_key_is_the_packed_txid_and_index() {
        let tx_id = B256::repeat_byte(0x42);
        let packed = (tx_id, 0x0102_0304u32).abi_encode_packed();
        assert_eq!(packed.len(), 36);
        assert_eq!(utxo_key(&tx_id.0, 0x0102_0304), keccak256(packed).0);
    }

    #[test]
    fn head_words_are_consecutive_from_the_mapping_slot() {
        let key = [0x5a; 32];
        let base = keccak256((FixedBytes(key), U256::from(4)).abi_encode());
        let slots = head_slots(&key);
        assert_eq!(slots[0], base.0);
        assert_eq!(
            U256::from_be_bytes(slots[2]) - U256::from_be_bytes(base.0),
            U256::from(2)
        );
        assert_eq!(
            U256::from_be_bytes(slots[1]) - U256::from_be_bytes(base.0),
            U256::from(1)
        );
    }

    #[test]
    fn beam_source_slot_is_mapping_slot_7() {
        let tx_id = [0x77; 32];
        let expected = keccak256((FixedBytes(tx_id), U256::from(7)).abi_encode());
        assert_eq!(beam_source_slot(&tx_id), expected.0);
    }

    #[test]
    fn token_app_key_uses_tag_t() {
        let token = ZkltcToken {
            identity: [1; 32],
            vk: [2; 32],
        };
        let expected =
            keccak256((0x74u32, FixedBytes([1u8; 32]), FixedBytes([2u8; 32])).abi_encode());
        assert_eq!(token.app_key(), expected.0);
    }

    #[test]
    fn golden_app_keys() {
        let json = Json::parse(SPELLS_JSON);
        for token in json.get("tokens").items() {
            let app = token.get("app");
            let tag = app.get("tag").num().try_into().unwrap();
            let key = app_key(tag, &app.get("identity").array(), &app.get("vk").array());
            assert_eq!(key, token.get("appKey").array::<32>());
        }
        let vault_vk = json.get("vaultVk").array();
        for vault in json.get("vaults").items() {
            let key = app_key(TAG_T, &vault.get("identity").array(), &vault_vk);
            assert_eq!(key, vault.get("appKey").array::<32>());
        }
    }

    // Offsets from `storage-layout.json`: owner 0, kind 20, index 21, amount 22, all in slot 0.
    #[test]
    fn head_word_zero_follows_the_storage_layout() {
        let expected = hex!("0000 0102030405060708 03 01 1111111111111111111111111111111111111111");
        assert_eq!(encode_head(&plain())[0], expected);
        assert_eq!(encode_head(&plain())[1..], [[0xaa; 32], [0xbb; 32]]);
    }

    #[test]
    fn head_round_trips_every_kind() {
        for kind in [Kind::Empty, Kind::Plain, Kind::Bundle] {
            let head = Head { kind, ..plain() };
            assert_eq!(decode_head(&encode_head(&head)), Ok(Some(head)));
        }
    }

    #[test]
    fn a_zero_first_word_is_no_utxo() {
        assert_eq!(decode_head(&[[0; 32]; 3]), Ok(None));
    }

    #[test]
    fn rejects_an_unknown_kind() {
        let mut words = encode_head(&plain());
        words[0][KIND] = 3;
        assert_eq!(decode_head(&words), Err(EthError::MalformedHead));
    }

    #[test]
    fn rejects_set_unused_bits() {
        let mut words = encode_head(&plain());
        words[0][0] = 1;
        assert_eq!(decode_head(&words), Err(EthError::MalformedHead));
    }

    #[test]
    fn rejects_a_live_head_without_an_owner() {
        let mut words = encode_head(&plain());
        words[0][OWNER].fill(0);
        assert_eq!(decode_head(&words), Err(EthError::MalformedHead));
    }
}
