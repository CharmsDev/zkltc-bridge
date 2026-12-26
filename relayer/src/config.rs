//! Environment configuration for the zkLTC bridge relayer.

use candid::{Principal, types::principal::PrincipalError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Bridge canister to drive. `None` disables the relayer.
    pub bridge_canister_id: Option<Principal>,
}

impl Config {
    /// Parses the relayer configuration from Worker vars looked up by name.
    pub fn parse(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, PrincipalError> {
        let bridge_canister_id = match lookup("BRIDGE_CANISTER_ID") {
            Some(text) if !text.trim().is_empty() => Some(Principal::from_text(text.trim())?),
            _ => None,
        };
        Ok(Self { bridge_canister_id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_id(id: &str) -> Result<Config, PrincipalError> {
        Config::parse(|key| (key == "BRIDGE_CANISTER_ID").then(|| id.to_string()))
    }

    #[test]
    fn empty_or_unset_canister_id_disables() {
        assert_eq!(parse_id("").unwrap().bridge_canister_id, None);
        assert_eq!(parse_id("  ").unwrap().bridge_canister_id, None);
        assert_eq!(Config::parse(|_| None).unwrap().bridge_canister_id, None);
    }

    #[test]
    fn rejects_invalid_canister_id() {
        assert!(parse_id("not-a-principal").is_err());
    }

    #[test]
    fn accepts_valid_canister_id() {
        assert_eq!(
            parse_id("jgsgy-rqaaa-aaaay-aagka-cai")
                .unwrap()
                .bridge_canister_id,
            Some(Principal::from_text("jgsgy-rqaaa-aaaay-aagka-cai").unwrap())
        );
    }
}
