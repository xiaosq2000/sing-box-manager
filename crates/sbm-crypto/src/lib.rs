//! Pure-Rust cryptography for `sing-box-manager` (zero C/ASM):
//! Ed25519 manifest signing/verification, SHA-256 digests, HMAC-SHA256 subscription
//! tokens, and constant-time equality checks.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Number of HMAC-SHA256 bytes retained for a 22-char base64url subscription token.
const SUBSCRIPTION_TOKEN_BYTES: usize = 16;

/// Compute the raw 32-byte SHA-256 digest of `data`.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Compute the lowercase hex-encoded SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Compute a quoted HTTP `ETag` matching `sing_box_manager/subscription.py:encode_envelope`.
pub fn canonical_etag(body: &[u8]) -> String {
    let hex = sha256_hex(body);
    format!("\"{}\"", &hex[..32])
}

/// Derive the 22-char URL-safe HMAC-SHA256 subscription token for `(secret, username, counter)`.
pub fn subscription_token(secret: &str, username: &str, counter: u64) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(username.as_bytes());
    mac.update(b"\n");
    mac.update(counter.to_string().as_bytes());
    let digest = mac.finalize().into_bytes();
    URL_SAFE_NO_PAD.encode(&digest[..SUBSCRIPTION_TOKEN_BYTES])
}

/// Deterministically derive a node-scoped 32-char URL-safe proxy credential from an account's
/// master protocol seed so compromising one edge VPS never exposes master seeds or other nodes.
pub fn derive_node_credential(master_secret: &str, node_id: &str, protocol: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(master_secret.as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(b"sbm-cred-v1\n");
    mac.update(node_id.as_bytes());
    mac.update(b"\n");
    mac.update(protocol.as_bytes());
    let digest = mac.finalize().into_bytes();
    URL_SAFE_NO_PAD.encode(&digest[..24])
}

/// Constant-time byte-slice equality check (prevents timing leaks on token/secret checks).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Sign `message` with a 32-byte Ed25519 seed.
pub fn sign_ed25519(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let key = SigningKey::from_bytes(seed);
    key.sign(message).to_bytes()
}

/// Verify an Ed25519 signature against a 32-byte public key.
pub fn verify_ed25519(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    verifying_key.verify(message, &sig).is_ok()
}

/// Derive the 32-byte Ed25519 verifying key corresponding to `seed`.
pub fn public_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Decode a standard Base64 32-byte Ed25519 key (seed or public key).
pub fn decode_key_b64(encoded: &str) -> Result<[u8; 32], String> {
    let bytes = STANDARD
        .decode(encoded.trim())
        .map_err(|err| format!("invalid base64 key: {err}"))?;
    bytes
        .try_into()
        .map_err(|_| "Ed25519 key must decode to exactly 32 bytes".to_string())
}

/// Encode a 32-byte Ed25519 key as standard Base64.
pub fn encode_key_b64(key: &[u8; 32]) -> String {
    STANDARD.encode(key)
}

/// Sign raw manifest bytes using a Base64-encoded 32-byte seed, returning Base64 signature text.
pub fn sign_manifest_b64(seed_b64: &str, manifest_bytes: &[u8]) -> Result<String, String> {
    let seed = decode_key_b64(seed_b64)?;
    let sig = sign_ed25519(&seed, manifest_bytes);
    Ok(STANDARD.encode(sig))
}

/// Verify a Base64-encoded Ed25519 signature against any trusted Base64 public key.
pub fn verify_manifest_b64(
    trusted_pubkeys_b64: &[&str],
    manifest_bytes: &[u8],
    signature_b64: &str,
) -> bool {
    let Ok(sig_bytes) = STANDARD.decode(signature_b64.trim()) else {
        return false;
    };
    let Ok(signature): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    trusted_pubkeys_b64.iter().any(|pubkey_b64| {
        decode_key_b64(pubkey_b64)
            .map(|pk| verify_ed25519(&pk, manifest_bytes, &signature))
            .unwrap_or(false)
    })
}

/// Verify that `payload` matches an expected lowercase/uppercase hex SHA-256 digest.
pub fn verify_sha256_hex(payload: &[u8], expected_hex: &str) -> bool {
    let actual = sha256_hex(payload);
    let expected = expected_hex.trim().to_ascii_lowercase();
    constant_time_eq(actual.as_bytes(), expected.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbm_model::is_valid_subscription_token;

    #[test]
    fn sha256_matches_nist_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(verify_sha256_hex(
            b"abc",
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        ));
    }

    #[test]
    fn subscription_token_matches_python_baseline_vectors() {
        // Vectors verified directly against sing_box_manager.subscription.subscription_token.
        let cases = [
            ("test-secret", "alice", 0u64, "Gs7Ne0JyRFlItsrdAAky8w"),
            ("test-secret", "alice", 42u64, "ZY3JCODrsDneON5Luarfcg"),
            (
                "super-long-key-123",
                "bob_01",
                1_234_567_890_123u64,
                "VE04EfLaSqK76FY5daRSwg",
            ),
        ];
        for (secret, user, counter, expected) in cases {
            let actual = subscription_token(secret, user, counter);
            assert_eq!(actual, expected);
            assert!(is_valid_subscription_token(&actual));
        }
    }

    #[test]
    fn ed25519_manifest_signing_supports_key_rotation() {
        let seed_old = [0x42u8; 32];
        let seed_new = [0x99u8; 32];
        let pk_old = encode_key_b64(&public_key_from_seed(&seed_old));
        let pk_new = encode_key_b64(&public_key_from_seed(&seed_new));
        let seed_new_b64 = encode_key_b64(&seed_new);

        let payload = br#"{"version":1,"build_id":"abc"}"#;
        let sig_b64 = sign_manifest_b64(&seed_new_b64, payload).expect("sign");

        assert!(verify_manifest_b64(&[&pk_old, &pk_new], payload, &sig_b64));
        assert!(!verify_manifest_b64(&[&pk_old], payload, &sig_b64));
        assert!(!verify_manifest_b64(
            &[&pk_old, &pk_new],
            b"tampered",
            &sig_b64
        ));
    }

    #[test]
    fn constant_time_eq_handles_equal_unequal_and_different_lengths() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    #[test]
    fn derive_node_credential_isolates_nodes_and_protocols() {
        let a = derive_node_credential("master-seed-1", "hk-01", "trojan");
        let b = derive_node_credential("master-seed-1", "jp-01", "trojan");
        let c = derive_node_credential("master-seed-1", "hk-01", "snell");
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
        assert_eq!(
            a,
            derive_node_credential("master-seed-1", "hk-01", "trojan")
        );
    }
}
