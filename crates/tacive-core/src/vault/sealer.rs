//! AES-256-GCM envelope sealing for credentials stored at rest in the Vault.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context as _, anyhow, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const MAX_KID_LEN: usize = 64;

/// Serialized encrypted envelope stored by a [`VaultStore`](super::VaultStore).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedBlob {
    pub v: u8,
    pub kid: String,
    pub nonce: String,
    pub ct: String,
}

/// Encrypts and authenticates secrets using AES-256-GCM bound to per-item AAD,
/// supporting an active encryption key (`kid`) plus optional previous keys for
/// zero-downtime key rotation.
#[derive(Clone)]
pub struct SecretSealer {
    active_kid: String,
    active_key: Arc<LessSafeKey>,
    previous_keys: Arc<HashMap<String, LessSafeKey>>,
    rng: SystemRandom,
}

impl SecretSealer {
    /// Construct a sealer from a raw 32-byte AES-256 key (`kid = "v1"`).
    pub fn from_raw_key(raw: [u8; KEY_LEN]) -> anyhow::Result<Self> {
        Self::from_raw_key_with_id("v1", raw)
    }

    /// Construct a sealer from a raw 32-byte AES-256 key tagged with `kid`.
    pub fn from_raw_key_with_id(
        kid: impl Into<String>,
        raw: [u8; KEY_LEN],
    ) -> anyhow::Result<Self> {
        let active_kid = normalize_kid(kid)?;
        let active_key = Arc::new(build_less_safe_key(&raw)?);
        Ok(Self {
            active_kid,
            active_key,
            previous_keys: Arc::new(HashMap::new()),
            rng: SystemRandom::new(),
        })
    }

    /// Construct a sealer from base64 (standard or URL-safe, padded or unpadded)
    /// decoding to exactly 32 bytes (`kid = "v1"`).
    pub fn from_base64(encoded: &str) -> anyhow::Result<Self> {
        Self::from_base64_with_id("v1", encoded)
    }

    /// Construct a sealer from base64 decoding to 32 bytes, tagged with `kid`.
    pub fn from_base64_with_id(kid: impl Into<String>, encoded: &str) -> anyhow::Result<Self> {
        let raw = decode_key_bytes(encoded)?;
        Self::from_raw_key_with_id(kid, raw)
    }

    /// Construct a key-ring sealer: `active_kid` encrypts all new/rewrapped
    /// blobs, while `previous` `(kid, base64_key)` entries decrypt older blobs.
    pub fn from_keyring_base64(
        active_kid: impl Into<String>,
        active_encoded: &str,
        previous: &[(String, String)],
    ) -> anyhow::Result<Self> {
        let active_kid = normalize_kid(active_kid)?;
        let active_key = Arc::new(build_less_safe_key(&decode_key_bytes(active_encoded)?)?);

        let mut prev_map = HashMap::with_capacity(previous.len());
        for (raw_kid, raw_b64) in previous {
            let kid = normalize_kid(raw_kid.as_str())?;
            ensure!(
                kid != active_kid,
                "previous key id `{kid}` collides with active key id"
            );
            ensure!(
                !prev_map.contains_key(&kid),
                "duplicate previous key id `{kid}`"
            );
            let key = build_less_safe_key(&decode_key_bytes(raw_b64)?)?;
            prev_map.insert(kid, key);
        }

        Ok(Self {
            active_kid,
            active_key,
            previous_keys: Arc::new(prev_map),
            rng: SystemRandom::new(),
        })
    }

    /// Parse comma-separated `kid=base64_key` pairs for previous keys.
    pub fn parse_previous_keys_spec(spec: &str) -> anyhow::Result<Vec<(String, String)>> {
        let mut parsed = Vec::new();
        for segment in spec.split(',') {
            let trimmed = segment.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (raw_kid, raw_key) = trimmed.split_once('=').ok_or_else(|| {
                anyhow!("previous key entry `{trimmed}` must use `kid=base64` format")
            })?;
            let kid = normalize_kid(raw_kid)?;
            let key = raw_key.trim();
            ensure!(!key.is_empty(), "previous key `{kid}` cannot be empty");
            parsed.push((kid, key.to_owned()));
        }
        Ok(parsed)
    }

    /// Generate a fresh random 32-byte key in memory for local/ephemeral runs.
    pub fn ephemeral() -> anyhow::Result<Self> {
        let rng = SystemRandom::new();
        let mut raw = [0u8; KEY_LEN];
        rng.fill(&mut raw)
            .map_err(|_| anyhow!("generating ephemeral credentials key"))?;
        Self::from_raw_key(raw)
    }

    pub fn active_kid(&self) -> &str {
        &self.active_kid
    }

    pub fn needs_rewrap(&self, blob: &SealedBlob) -> bool {
        blob.kid != self.active_kid
    }

    /// Re-encrypt an existing [`SealedBlob`] under the current active key and `kid`.
    pub fn rewrap(&self, aad: &str, blob: &SealedBlob) -> anyhow::Result<SealedBlob> {
        let plaintext = self.unseal(aad, blob)?;
        self.seal(aad, &plaintext)
    }

    /// Encrypt `plaintext` with AES-256-GCM bound to `aad` (e.g. Vault key name).
    pub fn seal(&self, aad: &str, plaintext: &[u8]) -> anyhow::Result<SealedBlob> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| anyhow!("generating AES-GCM nonce"))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut buf = plaintext.to_vec();
        self.active_key
            .seal_in_place_append_tag(nonce, Aad::from(aad.as_bytes()), &mut buf)
            .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;

        Ok(SealedBlob {
            v: 1,
            kid: self.active_kid.clone(),
            nonce: URL_SAFE_NO_PAD.encode(nonce_bytes),
            ct: URL_SAFE_NO_PAD.encode(buf),
        })
    }

    /// Decrypt and authenticate a [`SealedBlob`] using the exact key matching `blob.kid`
    /// and the exact same `aad`.
    pub fn unseal(&self, aad: &str, blob: &SealedBlob) -> anyhow::Result<Vec<u8>> {
        ensure!(blob.v == 1, "unsupported sealed blob version {}", blob.v);

        let key = if blob.kid == self.active_kid {
            self.active_key.as_ref()
        } else {
            self.previous_keys
                .get(&blob.kid)
                .ok_or_else(|| anyhow!("unknown credentials key id `{}`", blob.kid))?
        };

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
        let plaintext = key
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

fn normalize_kid(kid: impl Into<String>) -> anyhow::Result<String> {
    let trimmed = kid.into().trim().to_owned();
    ensure!(!trimmed.is_empty(), "credentials key id cannot be empty");
    ensure!(
        trimmed.len() <= MAX_KID_LEN,
        "credentials key id must be at most {MAX_KID_LEN} bytes"
    );
    Ok(trimmed)
}

fn decode_key_bytes(encoded: &str) -> anyhow::Result<[u8; KEY_LEN]> {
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
    bytes
        .try_into()
        .map_err(|_| anyhow!("invalid credentials key length"))
}

fn build_less_safe_key(raw: &[u8; KEY_LEN]) -> anyhow::Result<LessSafeKey> {
    let unbound = UnboundKey::new(&AES_256_GCM, raw)
        .map_err(|_| anyhow!("failed to initialize AES-256-GCM key"))?;
    Ok(LessSafeKey::new(unbound))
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

    #[test]
    fn rotates_keys_by_kid_and_rewraps_blobs() {
        let k1 = STANDARD.encode([1u8; 32]);
        let k2 = STANDARD.encode([2u8; 32]);

        let s1 = SecretSealer::from_base64_with_id("v1", &k1).unwrap();
        let payload = serde_json::json!({ "refresh_token": "rt_secret" });
        let blob_v1 = s1.seal_json("oauth2:s1:default", &payload).unwrap();
        assert_eq!(blob_v1.kid, "v1");

        let s2_ring = SecretSealer::from_keyring_base64("v2", &k2, &[("v1".into(), k1)]).unwrap();
        assert_eq!(s2_ring.active_kid(), "v2");
        assert!(s2_ring.needs_rewrap(&blob_v1));

        let decoded: serde_json::Value =
            s2_ring.unseal_json("oauth2:s1:default", &blob_v1).unwrap();
        assert_eq!(decoded, payload);

        let blob_v2 = s2_ring.rewrap("oauth2:s1:default", &blob_v1).unwrap();
        assert_eq!(blob_v2.kid, "v2");
        assert!(!s2_ring.needs_rewrap(&blob_v2));

        let s2_only = SecretSealer::from_base64_with_id("v2", &k2).unwrap();
        assert!(
            s2_only
                .unseal_json::<serde_json::Value>("oauth2:s1:default", &blob_v1)
                .is_err()
        );
        let decoded_v2: serde_json::Value =
            s2_only.unseal_json("oauth2:s1:default", &blob_v2).unwrap();
        assert_eq!(decoded_v2, payload);

        // Wrong kid with matching active key bytes must still fail cleanly
        let mut forged_kid = blob_v2.clone();
        forged_kid.kid = "v99".into();
        assert!(s2_ring.unseal("oauth2:s1:default", &forged_kid).is_err());
    }

    #[test]
    fn parses_previous_keys_spec_and_rejects_invalid_specs() {
        let k1 = STANDARD.encode([3u8; 32]);
        let k2 = URL_SAFE_NO_PAD.encode([4u8; 32]);
        let parsed =
            SecretSealer::parse_previous_keys_spec(&format!(" v1 = {k1} , , v2={k2}, ")).unwrap();
        assert_eq!(parsed, vec![("v1".into(), k1.clone()), ("v2".into(), k2)]);
        assert!(
            SecretSealer::parse_previous_keys_spec("")
                .unwrap()
                .is_empty()
        );
        assert!(SecretSealer::parse_previous_keys_spec("missing_equals").is_err());
        assert!(SecretSealer::parse_previous_keys_spec("=abc").is_err());
        assert!(SecretSealer::parse_previous_keys_spec("v1=").is_err());

        // Collision with active kid or duplicate previous kids rejected
        assert!(
            SecretSealer::from_keyring_base64("v1", &k1, &[("v1".into(), k1.clone())]).is_err()
        );
        assert!(
            SecretSealer::from_keyring_base64(
                "v3",
                &k1,
                &[("v1".into(), k1.clone()), ("v1".into(), k1.clone())],
            )
            .is_err()
        );
    }
}
