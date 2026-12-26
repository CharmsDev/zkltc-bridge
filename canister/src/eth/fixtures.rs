//! Builders for tests and `pocket-tests`. Never in the canister build.

use charms_client::{
    attestation::test_support::sign_falcon_1024, ethereum_tx::eth_verifier_digest,
};
use k256::schnorr::SigningKey;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

use super::{
    EthAddress, EthSpell,
    spell::{FALCON_OFFSET, public_values},
};

/// The secret key of the fixture `ETH_VERIFIER_PUBKEY`, which [`claim_proof`] signs with.
pub const VERIFIER_SECRET: [u8; 32] = [0x3e; 32];

/// The BIP-340 x-only public key of `secret`.
pub fn verifier_pubkey(secret: &[u8; 32]) -> [u8; 32] {
    signing_key(secret).verifying_key().to_bytes().into()
}

fn signing_key(secret: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(secret).expect("a BIP-340 secret key")
}

/// A claim proof that passes [`super::check_claim_proof`] for `spell` when the canister pins
/// `spell_vk`, the public key of `falcon_secret_key`, and the [`verifier_pubkey`] of
/// [`VERIFIER_SECRET`], on `chain_id` at `proxy`.
pub fn claim_proof(
    spell: &EthSpell,
    spell_vk: &[u8; 32],
    falcon_secret_key: &[u8],
    chain_id: u64,
    proxy: EthAddress,
) -> Vec<u8> {
    let message = public_values(spell_vk, &spell.cbor());
    let falcon = sign_falcon_1024(
        falcon_secret_key,
        &message,
        &mut ChaCha20Rng::seed_from_u64(0),
    )
    .expect("a Falcon-1024 secret key signs");
    let unsigned = [spell_vk.as_slice(), &[0; 64], &falcon].concat();
    sign_claim_proof(
        &unsigned,
        spell,
        &VERIFIER_SECRET,
        &[0; 32],
        chain_id,
        proxy,
    )
}

/// `proof` with its BIP-340 part signed by `secret` with `aux_rand`, as the Charms prover's
/// `ETH_VERIFIER_VK` signs it.
pub fn sign_claim_proof(
    proof: &[u8],
    spell: &EthSpell,
    secret: &[u8; 32],
    aux_rand: &[u8; 32],
    chain_id: u64,
    proxy: EthAddress,
) -> Vec<u8> {
    let spell_vk: [u8; 32] = proof[..32].try_into().expect("a claim proof");
    let digest = eth_verifier_digest(
        chain_id,
        &proxy.bytes(),
        &public_values(&spell_vk, &spell.cbor()),
        &proof[FALCON_OFFSET..],
    );
    let signature = signing_key(secret)
        .sign_raw(&digest, aux_rand)
        .expect("BIP-340 signs");
    [
        &proof[..32],
        signature.to_bytes().as_slice(),
        &proof[FALCON_OFFSET..],
    ]
    .concat()
}
