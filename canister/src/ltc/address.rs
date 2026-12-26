use bitcoin::{
    PubkeyHash, Script, ScriptBuf, ScriptHash, WPubkeyHash, WitnessProgram, WitnessVersion,
    XOnlyPublicKey, base58,
    bech32::{Fe32, Hrp, segwit},
    hashes::Hash,
};

use super::{LtcError, Network};

/// Litecoin Core's MWEB HRPs. Regtest reuses the testnet one.
const MWEB_PREFIXES: [&str; 2] = ["ltcmweb1", "tmweb1"];

struct Params {
    hrp: Hrp,
    p2pkh: u8,
    /// The first is the version Litecoin Core encodes. The second is the Bitcoin-style legacy
    /// version it still decodes.
    p2sh: [u8; 2],
}

impl Network {
    fn params(self) -> Params {
        match self {
            Self::Mainnet => Params {
                hrp: Hrp::parse_unchecked("ltc"),
                p2pkh: 0x30,
                p2sh: [0x32, 0x05],
            },
            Self::Testnet => Params {
                hrp: Hrp::parse_unchecked("tltc"),
                p2pkh: 0x6f,
                p2sh: [0x3a, 0xc4],
            },
            Self::Regtest => Params {
                hrp: Hrp::parse_unchecked("rltc"),
                p2pkh: 0x6f,
                p2sh: [0x3a, 0xc4],
            },
        }
    }
}

/// The `scriptPubKey` an address pays. Every encoding of one address gives the same script.
pub fn parse_address(text: &str, network: Network) -> Result<ScriptBuf, LtcError> {
    let params = network.params();
    let lower = text.to_ascii_lowercase();
    if MWEB_PREFIXES.iter().any(|prefix| lower.starts_with(prefix)) {
        return Err(LtcError::MwebAddress);
    }
    if let Ok((hrp, version, program)) = segwit::decode(text) {
        if hrp != params.hrp {
            return Err(LtcError::AddressNetwork);
        }
        return witness_script(version, &program);
    }
    let payload = base58::decode_check(text).map_err(|_| LtcError::AddressSyntax)?;
    let Some((version, hash)) = payload.split_first() else {
        return Err(LtcError::AddressSyntax);
    };
    let hash: [u8; 20] = hash.try_into().map_err(|_| LtcError::AddressSyntax)?;
    if *version == params.p2pkh {
        Ok(ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(hash)))
    } else if params.p2sh.contains(version) {
        Ok(ScriptBuf::new_p2sh(&ScriptHash::from_byte_array(hash)))
    } else {
        Err(LtcError::AddressNetwork)
    }
}

/// A Taproot output whose key is not on the curve cannot be spent, so it is rejected with the
/// unknown witness versions.
fn witness_script(version: Fe32, program: &[u8]) -> Result<ScriptBuf, LtcError> {
    let program = WitnessVersion::try_from(version.to_u8())
        .ok()
        .and_then(|version| WitnessProgram::new(version, program).ok())
        .ok_or(LtcError::UnsupportedAddress)?;
    let spendable_taproot =
        program.is_p2tr() && XOnlyPublicKey::from_slice(program.program().as_bytes()).is_ok();
    if program.is_p2wpkh() || program.is_p2wsh() || spendable_taproot {
        Ok(ScriptBuf::new_witness_program(&program))
    } else {
        Err(LtcError::UnsupportedAddress)
    }
}

/// The address Litecoin Core shows for `script`, or `None` for a script with no address.
pub fn address_of(script: &Script, network: Network) -> Option<String> {
    let params = network.params();
    let bytes = script.as_bytes();
    if script.is_p2pkh() {
        return Some(base58_address(params.p2pkh, &bytes[3..23]));
    }
    if script.is_p2sh() {
        return Some(base58_address(params.p2sh[0], &bytes[2..22]));
    }
    if script.is_p2wpkh() || script.is_p2wsh() || script.is_p2tr() {
        let version = Fe32::from(script.witness_version()?);
        return segwit::encode(params.hrp, version, &bytes[2..]).ok();
    }
    None
}

fn base58_address(version: u8, hash: &[u8]) -> String {
    base58::encode_check(&[&[version], hash].concat())
}

/// The P2WPKH `scriptPubKey` of a compressed public key.
pub fn p2wpkh_script(pubkey: &[u8; 33]) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&WPubkeyHash::hash(pubkey))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAINNET: Network = Network::Mainnet;
    const TESTNET: Network = Network::Testnet;
    const REGTEST: Network = Network::Regtest;

    /// Litecoin Core `src/test/data/key_io_valid.json`: every address type the bridge accepts.
    const LITECOIN_CORE_VALID: &[(Network, &str, &str)] = &[
        (
            MAINNET,
            "La6PynTgzichVkcTCQuq8YB7CAv9wZrz5W",
            "76a914a31c06bd463e3923bc1aadbde48b16976c08071788ac",
        ),
        (
            MAINNET,
            "MCwCgYjt3HcMNerfqPqg5jcJm7aCy89KeQ",
            "a914373b819a068f32b7a6b38b6b38729647cfde01c287",
        ),
        (
            TESTNET,
            "mzK2FFDEhxqHcmrJw1ysqFkVyhUULo45hZ",
            "76a914ce28b26c57472737f5c3561a1761185bd8589a4388ac",
        ),
        (
            TESTNET,
            "QfPTMiWG9aPQJVWYhTma8SKtVh5kRQ1Ca9",
            "a914ce0bba75891ff9ec60148d4bd4a09ee2dc5c933187",
        ),
        (
            REGTEST,
            "n4fajahJrAuKbN7uNsKjLjQkz9Qn5ewJXQ",
            "76a914fdeca3b08e38af53d7c4c60e3ad208ce5066441088ac",
        ),
        (
            REGTEST,
            "QRcLrM34YvbqCgZfoYbTxpJNHMWgobqN79",
            "a91436e9f191e0b75036a77f65e2eaa4752443233fbe87",
        ),
        (
            MAINNET,
            "ltc1qvyq0cc6rahyvsazfdje0twl7ez82ndmueysm0u",
            "00146100fc6343edc8c874496cb2f5bbfec88ea9b77c",
        ),
        (
            MAINNET,
            "ltc1qyucykdlhp62tezs0hagqury402qwhk589q80tqs5myh3rxq34nwq5jr8km",
            "002027304b37f70e94bc8a0fbf500e0c957a80ebda87280ef58214d92f119811acdc",
        ),
        (
            MAINNET,
            "ltc1p83n3au0rjylefxq2nc2xh2y4jzz4pm6zxj4mw5pagdjjr2a9f36sekurfe",
            "51203c671ef1e3913f94980a9e146ba895908550ef4234abb7503d436521aba54c75",
        ),
        (
            TESTNET,
            "tltc1qcrh3yqn4nlleplcez2yndq2ry8h9ncg3eludyu",
            "0014c0ef1202759fff90ff19128936814321ee59e111",
        ),
        (
            TESTNET,
            "tltc1quyl9ujpgwr2chdzdnnalen48sup245vdfnh2jxhsuq3yx80rrwlqt5ugx2",
            "0020e13e5e482870d58bb44d9cfbfccea78702aad18d4ceea91af0e022431de31bbe",
        ),
        (
            TESTNET,
            "tltc1p35n52jy6xkm4wd905tdy8qtagrn73kqdz73xe4zxpvq9t3fp50aqfjvmha",
            "51208d2745489a35b75734afa2da43817d40e7e8d80d17a26cd4460b0055c521a3fa",
        ),
        (
            REGTEST,
            "rltc1qdavt4j2sd7dlhqsavtnfxvzppw6k7qy9qxp6tm",
            "00146f58bac9506f9bfb821d62e69330410bb56f0085",
        ),
        (
            REGTEST,
            "rltc1qan8gntac7z7me2ejt4hpru42ad2f759fmy0m3ejvs98656znv7eqq7lrcp",
            "0020ecce89afb8f0bdbcab325d6e11f2aaeb549f50a9d91fb8e64c814faa685367b2",
        ),
        (
            TESTNET,
            "tltc1pdswckwd9ym5yf5eyzg8j4jjwnzla8y0tf9cp7aasfkek0u29sz9qkqnwmk",
            "51206c1d8b39a526e844d324120f2aca4e98bfd391eb49701f77b04db367f145808a",
        ),
    ];

    fn script(hex: &str) -> ScriptBuf {
        ScriptBuf::from_hex(hex).unwrap()
    }

    #[test]
    fn parses_litecoin_core_vectors() {
        for &(network, address, expected) in LITECOIN_CORE_VALID {
            assert_eq!(
                parse_address(address, network),
                Ok(script(expected)),
                "{address}"
            );
        }
    }

    #[test]
    fn address_of_reproduces_litecoin_core_vectors() {
        for &(network, address, expected) in LITECOIN_CORE_VALID {
            assert_eq!(
                address_of(&script(expected), network).as_deref(),
                Some(address)
            );
        }
    }

    #[test]
    fn every_encoding_of_one_address_gives_one_script() {
        let hash = "373b819a068f32b7a6b38b6b38729647cfde01c2";
        let legacy_p2sh = base58_address(0x05, &hex::decode(hash).unwrap());
        assert!(legacy_p2sh.starts_with('3'));
        assert_eq!(
            parse_address(&legacy_p2sh, MAINNET),
            parse_address("MCwCgYjt3HcMNerfqPqg5jcJm7aCy89KeQ", MAINNET)
        );

        let testnet_legacy = base58_address(0xc4, &[7; 20]);
        assert!(testnet_legacy.starts_with('2'));
        assert_eq!(
            parse_address(&testnet_legacy, TESTNET),
            Ok(ScriptBuf::new_p2sh(&ScriptHash::from_byte_array([7; 20])))
        );

        let lower = "ltc1qvyq0cc6rahyvsazfdje0twl7ez82ndmueysm0u";
        assert_eq!(
            parse_address(&lower.to_ascii_uppercase(), MAINNET),
            parse_address(lower, MAINNET)
        );
    }

    #[test]
    fn rejects_mweb_addresses() {
        for address in [
            "ltcmweb1qq0yq03ewm830ugmkkvrvjmyyeslcpwk8ayd7k27qx63sryy6kx3ksqm3k6jd24ld3r5dp5lzx7rm7uyxfujf8sn7v4nlxeqwrcq6k6xxwqdc6tl3",
            "tmweb1qq0yq03ewm830ugmkkvrvjmyyeslcpwk8ayd7k27qx63sryy6kx3ksqm3k6jd24ld3r5dp5lzx7rm7uyxfujf8sn7v4nlxeqwrcq6k6xxwqdc6tl3",
            "LTCMWEB1QQ0YQ03EWM830UGMKKVRVJMYYESLCPWK8AYD7K27QX63SRYY6KX3KSQ",
        ] {
            for network in [MAINNET, TESTNET, REGTEST] {
                assert_eq!(parse_address(address, network), Err(LtcError::MwebAddress));
            }
        }
    }

    #[test]
    fn rejects_other_networks() {
        for &(network, address, _) in LITECOIN_CORE_VALID {
            for other in [MAINNET, TESTNET, REGTEST] {
                let shares_base58_versions =
                    network != MAINNET && other != MAINNET && !address.contains("ltc1");
                if other == network || shares_base58_versions {
                    continue;
                }
                assert_eq!(
                    parse_address(address, other),
                    Err(LtcError::AddressNetwork),
                    "{address} on {other:?}"
                );
            }
        }
        for bitcoin in [
            "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        ] {
            assert_eq!(
                parse_address(bitcoin, MAINNET),
                Err(LtcError::AddressNetwork)
            );
        }
    }

    #[test]
    fn rejects_bad_checksums_and_syntax() {
        for address in [
            "La6PynTgzichVkcTCQuq8YB7CAv9wZrz5X",
            "ltc1qvyq0cc6rahyvsazfdje0twl7ez82ndmueysm0v",
            "ltc1qvyq0cc6rahyvsazfdje0twl7ez82ndmueysm0U",
            "",
            " La6PynTgzichVkcTCQuq8YB7CAv9wZrz5W",
            "0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0",
            base58::encode_check(&[0x30; 22]).as_str(),
        ] {
            assert_eq!(
                parse_address(address, MAINNET),
                Err(LtcError::AddressSyntax),
                "{address}"
            );
        }
    }

    #[test]
    fn rejects_unknown_witness_versions_and_unspendable_taproot() {
        for (network, address) in [
            (MAINNET, "ltc1z2rksr0qemr"),
            (TESTNET, "tltc1rgv5m6uvdk3kc7qsuz0c79v88ycs6qmx9"),
            (
                REGTEST,
                "rltc1sx6p8njlx7h9mc2agz4yg82dzne23050ncq72cneeecez2pst8mahn8xecsf8g6hzelu9x6",
            ),
            (
                REGTEST,
                "rltc1pfwxjqvtt4tcxrtdluukfmy2dv7xd2qzdfy6kajv5nwn4yam3wxkqeh7wn6",
            ),
            (
                MAINNET,
                "ltc1pve739yap4uxjvfk0jrey69078u0gasm2nwvv483ec6zkzulgw9xql3q4ng",
            ),
        ] {
            assert_eq!(
                parse_address(address, network),
                Err(LtcError::UnsupportedAddress),
                "{address}"
            );
        }
    }

    #[test]
    fn address_of_has_no_address_for_other_scripts() {
        for script in [
            ScriptBuf::new_op_return([1, 2, 3]),
            script("2103c9f4836b9a4f77fc0d81f7bcb01b7f1b35916864b9476c241ce9fc198bd25432ac"),
            script("520250ed"),
        ] {
            assert_eq!(address_of(&script, MAINNET), None);
        }
    }

    #[test]
    fn p2wpkh_script_hashes_the_key() {
        let pubkey =
            hex::decode("025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357")
                .unwrap();
        assert_eq!(
            p2wpkh_script(&pubkey.try_into().unwrap()),
            script("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1")
        );
    }
}
