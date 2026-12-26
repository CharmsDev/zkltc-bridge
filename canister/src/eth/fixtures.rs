//! Builders for tests and `pocket-tests`. Never in the canister build.

use charms_client::attestation::test_support::sign_falcon_1024;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

use super::{EthSpell, spell::public_values};

/// A claim proof that passes [`super::check_claim_proof`] for `spell` when the canister pins
/// `spell_vk` and the public key of `falcon_secret_key`. The BIP-340 part is zero, since only the
/// Charms implementation checks it.
pub fn claim_proof(spell: &EthSpell, spell_vk: &[u8; 32], falcon_secret_key: &[u8]) -> Vec<u8> {
    let message = public_values(spell_vk, &spell.cbor());
    let falcon = sign_falcon_1024(
        falcon_secret_key,
        &message,
        &mut ChaCha20Rng::seed_from_u64(0),
    )
    .expect("a Falcon-1024 secret key signs");
    [spell_vk.as_slice(), &[0; 64], &falcon].concat()
}
