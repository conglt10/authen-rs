use base64::prelude::*;
use ring::agreement;
use ring::error::Unspecified;
use ring::rand::SystemRandom;

pub fn gen_ecdh_keys() -> Result<String, Unspecified> {
    let rng = SystemRandom::new();

    let private_key = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)?;

    let public_key = private_key.compute_public_key()?;
    let public_key_base64 = BASE64_STANDARD.encode(public_key);

    Ok(public_key_base64)
}
