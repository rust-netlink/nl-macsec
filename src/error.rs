// SPDX-License-Identifier: MIT

use netlink_packet_core::NetlinkMessage;
use netlink_packet_generic::GenlMessage;
use netlink_packet_macsec::MacSecMessage;

/// Kind of a [NlMacSecError].
///
/// This enum is `#[non_exhaustive]`, a `match` on it needs a wildcard arm.
/// Otherwise every new error kind would break the code of every user.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub enum NlMacSecErrorKind {
    Bug,
    NetlinkError,
    DecodeError,
    /// Invalid input from the caller, e.g. missing required property.
    InvalidInput,
    /// The kernel denied the request, e.g. a duplicate SA.
    KernelError,
    /// The requested object does not exist.
    NotFound,
}

impl std::fmt::Display for NlMacSecErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::Bug => "bug",
                Self::NetlinkError => "netlink_error",
                Self::DecodeError => "decode_error",
                Self::InvalidInput => "invalid_input",
                Self::KernelError => "kernel_error",
                Self::NotFound => "not_found",
            }
        )
    }
}

/// An error reported by the MACsec netlink layer.
///
/// The fields are private so the error can gain structured context without
/// breaking callers. Key material in the attached netlink request is
/// redacted before the error is constructed.
#[derive(Clone, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub struct NlMacSecError {
    kind: NlMacSecErrorKind,
    msg: String,
    errno: Option<i32>,
    netlink_msg: Option<NetlinkMessage<GenlMessage<MacSecMessage>>>,
}

impl std::fmt::Display for NlMacSecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.msg)
    }
}

impl std::error::Error for NlMacSecError {}

impl NlMacSecError {
    /// Create a new [NlMacSecError] without an attached netlink request.
    pub fn new(kind: NlMacSecErrorKind, msg: impl Into<String>) -> Self {
        Self {
            kind,
            msg: msg.into(),
            errno: None,
            netlink_msg: None,
        }
    }

    /// Create an error and attach a redacted copy of the netlink request.
    pub(crate) fn with_netlink_message(
        kind: NlMacSecErrorKind,
        msg: impl Into<String>,
        netlink_msg: Option<NetlinkMessage<GenlMessage<MacSecMessage>>>,
    ) -> Self {
        Self {
            kind,
            msg: msg.into(),
            errno: None,
            netlink_msg: netlink_msg.map(|mut netlink_msg| {
                crate::redact::redact_message(&mut netlink_msg);
                netlink_msg
            }),
        }
    }

    /// Create a kernel error with a positive errno.
    pub(crate) fn with_errno(
        kind: NlMacSecErrorKind,
        msg: impl Into<String>,
        errno: Option<i32>,
        netlink_msg: Option<NetlinkMessage<GenlMessage<MacSecMessage>>>,
    ) -> Self {
        Self {
            kind,
            msg: msg.into(),
            errno,
            netlink_msg: netlink_msg.map(|mut netlink_msg| {
                crate::redact::redact_message(&mut netlink_msg);
                netlink_msg
            }),
        }
    }

    /// Return the kind of this error.
    pub fn kind(&self) -> NlMacSecErrorKind {
        self.kind
    }

    /// Return the human-readable error message.
    pub fn message(&self) -> &str {
        &self.msg
    }

    /// Return the positive errno of a kernel error, when available.
    pub fn errno(&self) -> Option<i32> {
        self.errno
    }

    /// Return the redacted netlink request attached to this error.
    pub fn netlink_message(
        &self,
    ) -> Option<&NetlinkMessage<GenlMessage<MacSecMessage>>> {
        self.netlink_msg.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{NetlinkMessage, ParseableParametrized};
    use netlink_packet_generic::{GenlHeader, GenlMessage};
    use netlink_packet_macsec::{
        MacSecAttribute, MacSecMessage, MacSecSaAttribute,
    };

    use super::*;

    // nlmon capture on the `dev` VM of the request emitted by:
    // `ip macsec add macsec0 tx sa 0 xpn 1 salt ... ssci 7 on key ...`
    // The generic netlink header is kept at the start of the bytes.
    const NLMON_ADD_TXSA: &[u8] = &[
        0x04, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x09, 0x00, 0x00, 0x00,
        0x60, 0x00, 0x03, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x10, 0x00, 0x09, 0x00, 0x83, 0x83, 0x83, 0x83, 0x83, 0x83, 0x83, 0x83,
        0x83, 0x83, 0x83, 0x83, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x07,
        0x14, 0x00, 0x05, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x14, 0x00, 0x04, 0x00,
        0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
        0x10, 0x10, 0x10, 0x10, 0x05, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn nlmon_request_key_is_redacted_from_errors() {
        let header = GenlHeader::parse(NLMON_ADD_TXSA).unwrap();
        let message =
            MacSecMessage::parse_with_param(&NLMON_ADD_TXSA[4..], header)
                .unwrap();
        let nl_msg = NetlinkMessage::from(GenlMessage::from_payload(message));
        let error = NlMacSecError::with_netlink_message(
            NlMacSecErrorKind::KernelError,
            "permission denied",
            Some(nl_msg),
        );

        let report = format!("{error:?}");
        assert!(!report.contains(&format!("{:?}", vec![0x10u8; 16])));
        assert!(!format!("{error}").contains("10101010"));
        assert_eq!(error.kind(), NlMacSecErrorKind::KernelError);
        assert_eq!(error.message(), "permission denied");
        assert_eq!(error.errno(), None);

        let stored = error.netlink_message().expect("request was not stored");
        let netlink_packet_core::NetlinkPayload::InnerMessage(genl_msg) =
            &stored.payload
        else {
            panic!("unexpected payload");
        };
        let MacSecAttribute::SaConfig(attributes) =
            &genl_msg.payload.attributes[1]
        else {
            panic!("unexpected attribute");
        };
        assert!(attributes.iter().any(|attribute| {
            matches!(attribute, MacSecSaAttribute::Key(key) if key.as_bytes() == [0u8; 16])
        }));
        assert!(attributes.iter().any(|attribute| {
            matches!(
                attribute,
                MacSecSaAttribute::Salt(salt) if salt.as_bytes() == &[0u8; 12]
            )
        }));
    }

    #[test]
    fn structured_error_accessors_are_available() {
        let error = NlMacSecError::with_errno(
            NlMacSecErrorKind::KernelError,
            "invalid argument",
            Some(22),
            None,
        );
        assert_eq!(error.kind(), NlMacSecErrorKind::KernelError);
        assert_eq!(error.message(), "invalid argument");
        assert_eq!(error.errno(), Some(22));
        assert!(error.netlink_message().is_none());
    }
}
