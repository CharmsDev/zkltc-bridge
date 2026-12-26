//! Golden vectors from Charms `78edd763` `ethereum/test/vectors` and `test-vectors`, copied byte
//! for byte into `vectors/`. The JSON files have only objects, arrays, strings without escapes,
//! booleans, and integers that fit in a `u64`, which is all this reader accepts.

use alloy_primitives::{Address, Bytes, FixedBytes};

use super::spell::ICharms::{App, BeamedOut, Charm, Input, Output, Pin, Spell, UtxoRef};

pub const SPELLS_JSON: &str = include_str!("vectors/spells.json");
pub const BIP340_JSON: &str = include_str!("vectors/bip340-vectors.json");
pub const PROVED_CLAIM_CBOR: &str = include_str!("vectors/proved-claim-cbor.hex");
pub const PROVED_CLAIM_CALL: &str = include_str!("vectors/proved-claim-call.hex");
pub const V16_CLAIM_CBOR: &str = include_str!("vectors/v16-claim-cbor.hex");

pub fn hex_file(text: &str) -> Vec<u8> {
    hex::decode(text.trim().trim_start_matches("0x")).unwrap()
}

pub enum Json {
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn parse(text: &str) -> Json {
        let mut rest = text.as_bytes();
        let value = Self::value(&mut rest);
        assert!(rest.iter().all(u8::is_ascii_whitespace), "trailing JSON");
        value
    }

    fn value(rest: &mut &[u8]) -> Json {
        skip_space(rest);
        match rest[0] {
            b'{' => {
                *rest = &rest[1..];
                let mut fields = Vec::new();
                while !close(rest, b'}') {
                    let Json::Str(key) = Self::value(rest) else {
                        panic!("object key")
                    };
                    skip_space(rest);
                    assert_eq!(rest[0], b':');
                    *rest = &rest[1..];
                    fields.push((key, Self::value(rest)));
                }
                Json::Obj(fields)
            }
            b'[' => {
                *rest = &rest[1..];
                let mut items = Vec::new();
                while !close(rest, b']') {
                    items.push(Self::value(rest));
                }
                Json::Arr(items)
            }
            b'"' => {
                let end = rest[1..].iter().position(|b| *b == b'"').unwrap() + 1;
                let text = std::str::from_utf8(&rest[1..end]).unwrap();
                assert!(!text.contains('\\'), "escapes are unsupported");
                *rest = &rest[end + 1..];
                Json::Str(text.to_string())
            }
            b't' | b'f' => {
                let value = rest.starts_with(b"true");
                let word: &[u8] = if value { b"true" } else { b"false" };
                assert!(rest.starts_with(word), "a JSON literal");
                *rest = &rest[word.len()..];
                Json::Bool(value)
            }
            _ => {
                let end = rest.iter().position(|b| !b.is_ascii_digit()).unwrap();
                let number = std::str::from_utf8(&rest[..end]).unwrap().parse().unwrap();
                *rest = &rest[end..];
                Json::Num(number)
            }
        }
    }

    pub fn get(&self, key: &str) -> &Json {
        let Json::Obj(fields) = self else {
            panic!("{key} of a non-object")
        };
        &fields.iter().find(|(k, _)| k == key).unwrap().1
    }

    pub fn items(&self) -> &[Json] {
        let Json::Arr(items) = self else {
            panic!("not an array")
        };
        items
    }

    pub fn bool(&self) -> bool {
        let Json::Bool(b) = self else {
            panic!("not a boolean")
        };
        *b
    }

    pub fn num(&self) -> u64 {
        let Json::Num(n) = self else {
            panic!("not a number")
        };
        *n
    }

    pub fn str(&self) -> &str {
        let Json::Str(s) = self else {
            panic!("not a string")
        };
        s
    }

    pub fn bytes(&self) -> Vec<u8> {
        hex::decode(self.str().strip_prefix("0x").unwrap()).unwrap()
    }

    pub fn array<const N: usize>(&self) -> [u8; N] {
        self.bytes().try_into().unwrap()
    }

    fn u32(&self) -> u32 {
        self.num().try_into().unwrap()
    }
}

fn skip_space(rest: &mut &[u8]) {
    while rest[0].is_ascii_whitespace() {
        *rest = &rest[1..];
    }
}

/// Consumes a separating comma, or the closing bracket and returns true.
fn close(rest: &mut &[u8], bracket: u8) -> bool {
    skip_space(rest);
    if rest[0] == b',' {
        *rest = &rest[1..];
        skip_space(rest);
    }
    let closed = rest[0] == bracket;
    if closed {
        *rest = &rest[1..];
    }
    closed
}

pub fn spell(json: &Json) -> Spell {
    let list = |key: &str| json.get(key).items();
    Spell {
        version: json.get("version").u32(),
        apps: list("apps")
            .iter()
            .map(|app| App {
                tag: app.get("tag").u32(),
                identity: FixedBytes(app.get("identity").array()),
                vk: FixedBytes(app.get("vk").array()),
            })
            .collect(),
        publicInputs: list("publicInputs")
            .iter()
            .map(|input| Bytes::from(input.bytes()))
            .collect(),
        versionedApps: pins(json.get("versionedApps")),
        ins: list("ins")
            .iter()
            .map(|input| Input {
                utxo: utxo_ref(input.get("utxo")),
                charms: charms(input.get("charms")),
                pins: pins(input.get("pins")),
            })
            .collect(),
        refs: list("refs").iter().map(utxo_ref).collect(),
        outs: list("outs")
            .iter()
            .map(|output| Output {
                owner: Address::from(output.get("owner").array::<20>()),
                charms: charms(output.get("charms")),
            })
            .collect(),
        beamedOuts: list("beamedOuts")
            .iter()
            .map(|beamed| BeamedOut {
                index: beamed.get("index").u32(),
                destHash: FixedBytes(beamed.get("destHash").array()),
            })
            .collect(),
        scrolls: list("scrolls").iter().map(Json::u32).collect(),
    }
}

fn utxo_ref(json: &Json) -> UtxoRef {
    UtxoRef {
        txId: FixedBytes(json.get("txId").array()),
        index: json.get("index").u32(),
    }
}

fn charms(json: &Json) -> Vec<Charm> {
    json.items()
        .iter()
        .map(|charm| Charm {
            app: charm.get("app").u32(),
            amount: charm.get("amount").num(),
            data: Bytes::from(charm.get("data").bytes()),
        })
        .collect()
}

fn pins(json: &Json) -> Vec<Pin> {
    json.items()
        .iter()
        .map(|pin| Pin {
            vk: FixedBytes(pin.get("vk").array()),
            version: pin.get("version").u32(),
            wasmHash: FixedBytes(pin.get("wasmHash").array()),
        })
        .collect()
}
