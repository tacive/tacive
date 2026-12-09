//! AES-256-GCM envelope sealing for credentials stored at rest in the Vault.

use anyhow::{Context as _, anyhow, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

/// Serialized encrypted envelope stored by a [`VaultStore`](super::VaultStore).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedBlob {
    pub v: u8,
    pub kid: String,
    pub nonce: String,
    pub ct: String,
}

/// Encrypts and authenticates secrets using AES-256-GCM bound to per-item AAD.
#[derive(Clone)]
pub struct SecretSealer {
    key: LessSafeKey,
    key_id: String,
    rng: SystemRandom,
}

impl SecretSealer {
    /// Construct a sealer from a raw 32-byte AES-256 key.
    pub fn from_raw_key(raw: [u8; KEY_LEN]) -> anyhow::Result<Self> {
        let unbound = UnboundKey::new(&AES_256_GCM, &raw)
            .map_err(|_| anyhow!("failed to initialize AES-256-GCM key"))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            key_id: "v1".to_owned(),
            rng: SystemRandom::new(),
        })
    }

    /// Construct a sealer from base64 (standard or URL-safe, padded or unpadded)
    /// decoding to exactly 32 bytes.
    pub fn from_base64(encoded: &str) -> anyhow::Result<Self> {
        let trimmed = encoded.trim();
        let bytes = STANDARD
            .decode(trimmed)
            .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
            .or_else(|_| URL_SAFE.decode(trimmed))
            .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
            .context("decoding base64 AES-256-GCM key")?;
        ensure!(
            bytes.len() == KEY_LEN,
            "credentials key must decode to 32 bytes (got {})",
            bytes.len()
        );
        let raw: [u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| anyhow!("invalid credentials key length"))?;
        Self::from_raw_key(raw)
    }

    /// Generate a fresh random 32-byte key in memory for local/ephemeral runs.
    pub fn ephemeral() -> anyhow::Result<Self> {
        let rng = SystemRandom::new();
        let mut raw = [0u8; KEY_LEN];
        rng.fill(&mut raw)
            .map_err(|_| anyhow!("generating ephemeral credentials key"))?;
        Self::from_raw_key(raw)
    }

    /// Encrypt `plaintext` with AES-256-GCM bound to `aad` (e.g. Vault key name).
    pub fn seal(&self, aad: &str, plaintext: &[u8]) -> anyhow::Result<SealedBlob> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| anyhow!("generating AES-GCM nonce"))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut buf = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(aad.as_bytes()), &mut buf)
            .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;

        Ok(SealedBlob {
            v: 1,
            kid: self.key_id.clone(),
            nonce: URL_SAFE_NO_PAD.encode(nonce_bytes),
            ct: URL_SAFE_NO_PAD.encode(buf),
        })
    }

    /// Decrypt and authenticate a [`SealedBlob`] using the exact same `aad`.
    pub fn unseal(&self, aad: &str, blob: &SealedBlob) -> anyhow::Result<Vec<u8>> {
        ensure!(blob.v == 1, "unsupported sealed blob version {}", blob.v);

        let nonce_bytes = decode_flexible(&blob.nonce).context("decoding sealed blob nonce")?;
        ensure!(
            nonce_bytes.len() == NONCE_LEN,
            "invalid AES-GCM nonce length {}",
            nonce_bytes.len()
        );
        let nonce_arr: [u8; NONCE_LEN] = nonce_bytes
            .try_into()
            .map_err(|_| anyhow!("invalid nonce length"))?;

        let mut buf = decode_flexible(&blob.ct).context("decoding sealed ciphertext")?;
        let plaintext = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_arr),
                Aad::from(aad.as_bytes()),
                &mut buf,
            )
            .map_err(|_| anyhow!("failed to decrypt or authenticate sealed secret"))?;

        Ok(plaintext.to_vec())
    }

    pub fn seal_json<T: Serialize>(&self, aad: &str, value: &T) -> anyhow::Result<SealedBlob> {
        let bytes = serde_json::to_vec(value)?;
        self.seal(aad, &bytes)
    }

    pub fn unseal_json<T: DeserializeOwned>(
        &self,
        aad: &str,
        blob: &SealedBlob,
    ) -> anyhow::Result<T> {
        let bytes = self.unseal(aad, blob)?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

fn decode_flexible(encoded: &str) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .or_else(|_| URL_SAFE.decode(encoded))
        .or_else(|_| STANDARD.decode(encoded))
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper_resistance() {
        let key_b64 = STANDARD.encode([7u8; 32]);
        let sealer = SecretSealer::from_base64(&key_b64).unwrap();
        let payload = serde_json::json!({ "token": "sk_live_secret_123" });

        let sealed = sealer.seal_json("secret:stripe-prod", &payload).unwrap();
        let decoded: serde_json::Value = sealer.unseal_json("secret:stripe-prod", &sealed).unwrap();
        assert_eq!(decoded, payload);

        // Wrong AAD must be rejected (prevents cross-source blob transplantation)
        assert!(sealer.unseal("secret:other-source", &sealed).is_err());

        // Tampered ciphertext must be rejected
        let mut tampered = sealed.clone();
        tampered.ct.pop();
        assert!(sealer.unseal("secret:stripe-prod", &tampered).is_err());

        // Different key must be rejected
        let other = SecretSealer::from_raw_key([9u8; 32]).unwrap();
        assert!(other.unseal("secret:stripe-prod", &sealed).is_err());
    }

    #[test]
    fn rejects_invalid_key_lengths() {
        let short = URL_SAFE_NO_PAD.encode([1u8; 16]);
        assert!(SecretSealer::from_base64(&short).is_err());
    }
}
