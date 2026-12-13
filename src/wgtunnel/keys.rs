//! Base64 WireGuard 32-byte key decoding without leaking key material in errors.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use gotatun::noise::PresharedKey;
use gotatun::x25519;
use thiserror::Error;

/// Error decoding a WireGuard key. Never contains the key string or raw bytes.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct KeyError(pub String);

/// Decodes a standard base64-encoded 32-byte WireGuard key.
pub fn decode_key_bytes(encoded: &str) -> Result<[u8; 32], KeyError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(KeyError("wgtunnel: empty key".into()));
    }
    let raw = STANDARD
        .decode(trimmed)
        .map_err(|_| KeyError("wgtunnel: key is not valid base64".into()))?;
    if raw.len() != 32 {
        return Err(KeyError(format!(
            "wgtunnel: expected 32-byte key, got {} bytes",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Decodes a base64 WireGuard private key into a `gotatun` [`x25519::StaticSecret`].
pub fn decode_static_secret(encoded: &str) -> Result<x25519::StaticSecret, KeyError> {
    Ok(x25519::StaticSecret::from(decode_key_bytes(encoded)?))
}

/// Decodes a base64 WireGuard public key into a `gotatun` [`x25519::PublicKey`].
pub fn decode_public_key(encoded: &str) -> Result<x25519::PublicKey, KeyError> {
    Ok(x25519::PublicKey::from(decode_key_bytes(encoded)?))
}

/// Decodes a base64 WireGuard preshared key into a `gotatun` [`PresharedKey`].
pub fn decode_preshared_key(encoded: &str) -> Result<PresharedKey, KeyError> {
    Ok(PresharedKey::new(decode_key_bytes(encoded)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_valid_32_byte_key_and_redacts_errors() {
        let valid = STANDARD.encode([7u8; 32]);
        assert_eq!(decode_key_bytes(&valid).unwrap(), [7u8; 32]);

        let secret = "super-secret-invalid-key";
        let err = decode_key_bytes(secret).unwrap_err();
        assert!(!err.to_string().contains(secret));
    }
}
