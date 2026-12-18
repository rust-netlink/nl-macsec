// SPDX-License-Identifier: MIT

use std::fmt;

use zeroize::Zeroize;

use crate::{NlMacSecError, NlMacSecErrorKind};

/// The secure association key (SAK) of a MACsec SA.
///
/// The key is redacted in `Debug` output and is not comparable to avoid
/// timing side channels. The bytes are zeroized when the value is dropped.
#[derive(Clone)]
pub struct NlMacSecSaKey {
    bytes: Vec<u8>,
}

impl NlMacSecSaKey {
    /// Create a key from its wire bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into(),
        }
    }

    /// Return the key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Return the key length in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Return whether the key is empty.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for NlMacSecSaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NlMacSecSaKey([REDACTED])")
    }
}

impl Drop for NlMacSecSaKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl From<Vec<u8>> for NlMacSecSaKey {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl From<&[u8]> for NlMacSecSaKey {
    fn from(bytes: &[u8]) -> Self {
        Self::new(bytes)
    }
}

/// A 128-bit MACsec key identifier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NlMacSecSaKeyId([u8; 16]);

impl NlMacSecSaKeyId {
    /// The length of a MACsec key identifier.
    pub const LEN: usize = 16;

    /// Create a key identifier from its wire representation.
    pub const fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Create a key identifier from bytes, zero padding values shorter than
    /// 16 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NlMacSecError> {
        if bytes.len() > Self::LEN {
            return Err(NlMacSecError::new(
                NlMacSecErrorKind::InvalidInput,
                format!(
                    "the secure association key ID must be at most {} bytes",
                    Self::LEN
                ),
            ));
        }
        let mut key_id = [0u8; Self::LEN];
        key_id[..bytes.len()].copy_from_slice(bytes);
        Ok(Self(key_id))
    }

    /// Return the key identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl From<[u8; NlMacSecSaKeyId::LEN]> for NlMacSecSaKeyId {
    fn from(bytes: [u8; NlMacSecSaKeyId::LEN]) -> Self {
        Self::new(bytes)
    }
}

impl TryFrom<&[u8]> for NlMacSecSaKeyId {
    type Error = NlMacSecError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_debug_output_is_redacted() {
        let key = NlMacSecSaKey::new(vec![0x81; 16]);
        assert_eq!(format!("{key:?}"), "NlMacSecSaKey([REDACTED])");
        assert!(!format!("{key:?}").contains("129"));
    }

    #[test]
    fn key_id_is_zero_padded() {
        let key_id = NlMacSecSaKeyId::from_bytes(&[0x01]).unwrap();
        assert_eq!(
            key_id.as_bytes(),
            &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn key_id_rejects_values_longer_than_16_bytes() {
        assert!(NlMacSecSaKeyId::from_bytes(&[0u8; 17]).is_err());
    }
}
