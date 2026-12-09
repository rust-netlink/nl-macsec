// SPDX-License-Identifier: MIT

use std::fmt;

use crate::{ErrorKind, MacsecError};

/// The secure association key (SAK) of a MACsec SA.
///
/// The key is redacted in `Debug` output. The bytes are zeroed when the
/// value is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct MacsecKey {
    bytes: Vec<u8>,
}

impl MacsecKey {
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

impl fmt::Debug for MacsecKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacsecKey([REDACTED])")
    }
}

impl Drop for MacsecKey {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}

impl From<Vec<u8>> for MacsecKey {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl From<&[u8]> for MacsecKey {
    fn from(bytes: &[u8]) -> Self {
        Self::new(bytes)
    }
}

/// A 128-bit MACsec key identifier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MacsecKeyId([u8; 16]);

impl MacsecKeyId {
    /// The length of a MACsec key identifier.
    pub const LEN: usize = 16;

    /// Create a key identifier from its wire representation.
    pub const fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Create a key identifier from bytes, zero padding values shorter than
    /// 16 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MacsecError> {
        if bytes.len() > Self::LEN {
            return Err(MacsecError::new(
                ErrorKind::InvalidInput,
                format!(
                    "the secure association key ID must be at most {} bytes",
                    Self::LEN
                ),
                None,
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

impl From<[u8; MacsecKeyId::LEN]> for MacsecKeyId {
    fn from(bytes: [u8; MacsecKeyId::LEN]) -> Self {
        Self::new(bytes)
    }
}

impl TryFrom<&[u8]> for MacsecKeyId {
    type Error = MacsecError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_debug_output_is_redacted() {
        let key = MacsecKey::new(vec![0x81; 16]);
        assert_eq!(format!("{key:?}"), "MacsecKey([REDACTED])");
        assert!(!format!("{key:?}").contains("129"));
    }

    #[test]
    fn key_id_is_zero_padded() {
        let key_id = MacsecKeyId::from_bytes(&[0x01]).unwrap();
        assert_eq!(
            key_id.as_bytes(),
            &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn key_id_rejects_values_longer_than_16_bytes() {
        assert!(MacsecKeyId::from_bytes(&[0u8; 17]).is_err());
    }
}
