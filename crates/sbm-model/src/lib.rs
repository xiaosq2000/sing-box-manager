//! Pure semantic domain types for Rust 2.0 (`EnvelopeV2`, `UsageV2`, `ClientManifestV2`).

use std::fmt;

use serde::{Deserialize, Serialize, Serializer};

/// Wire protocol version for `EnvelopeV2` and `UsageV2`.
pub const ENVELOPE_VERSION: u32 = 2;

/// Signed client download manifest schema version.
pub const MANIFEST_VERSION: u32 = 2;

/// Wrapper for sensitive credentials that redacts in `Debug`, `Display`, and `Serialize`.
///
/// Protocol boundaries must explicitly call [`Secret::expose_secret`] to serialize
/// or transmit the underlying value.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    /// Wrap a sensitive value.
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Explicitly access the underlying secret at a protocol boundary.
    pub fn expose_secret(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> Serialize for Secret<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_redacts_in_debug_display_and_serialize() {
        let secret = Secret::new("top-secret-token".to_string());
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(
            serde_json::to_string(&secret).expect("serialize secret"),
            "\"[REDACTED]\""
        );
        assert_eq!(secret.expose_secret(), "top-secret-token");
    }
}
