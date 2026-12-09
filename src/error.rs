// SPDX-License-Identifier: MIT

use netlink_packet_core::NetlinkMessage;
use netlink_packet_generic::GenlMessage;
use netlink_packet_macsec::MacsecMessage;

/// Kind of a [MacsecError].
///
/// This enum is `#[non_exhaustive]`, a `match` on it needs a wildcard arm.
/// Otherwise every new error kind would break the code of every user.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub enum ErrorKind {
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

impl std::fmt::Display for ErrorKind {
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

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct MacsecError {
    pub kind: ErrorKind,
    pub msg: String,
    pub netlink_msg: Option<NetlinkMessage<GenlMessage<MacsecMessage>>>,
}

impl std::fmt::Display for MacsecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(nl_msg) = self.netlink_msg.as_ref() {
            write!(
                f,
                "{}: {}, netlink message: {:?}",
                self.kind, self.msg, nl_msg
            )
        } else {
            write!(f, "{}: {}", self.kind, self.msg)
        }
    }
}

impl std::error::Error for MacsecError {}

impl MacsecError {
    /// Create a new [MacsecError].
    pub fn new(
        kind: ErrorKind,
        msg: String,
        netlink_msg: Option<NetlinkMessage<GenlMessage<MacsecMessage>>>,
    ) -> Self {
        Self {
            kind,
            msg,
            netlink_msg: netlink_msg.map(|mut netlink_msg| {
                crate::redact::redact_message(&mut netlink_msg);
                netlink_msg
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{NetlinkMessage, ParseableParametrized};
    use netlink_packet_generic::{GenlHeader, GenlMessage};
    use netlink_packet_macsec::{
        MacsecAttribute, MacsecMessage, MacsecSaAttribute,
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
            MacsecMessage::parse_with_param(&NLMON_ADD_TXSA[4..], header)
                .unwrap();
        let nl_msg = NetlinkMessage::from(GenlMessage::from_payload(message));
        let error = MacsecError::new(
            ErrorKind::KernelError,
            "permission denied".to_string(),
            Some(nl_msg),
        );

        let report = format!("{error:?}");
        assert!(!report.contains(&format!("{:?}", vec![0x10u8; 16])));
        assert!(!format!("{error}").contains("10101010"));

        let stored =
            error.netlink_msg.as_ref().expect("request was not stored");
        let netlink_packet_core::NetlinkPayload::InnerMessage(genl_msg) =
            &stored.payload
        else {
            panic!("unexpected payload");
        };
        let MacsecAttribute::SaConfig(attributes) =
            &genl_msg.payload.attributes[1]
        else {
            panic!("unexpected attribute");
        };
        assert!(attributes.iter().any(|attribute| {
            matches!(attribute, MacsecSaAttribute::Key(key) if key == &vec![0u8; 16])
        }));
        assert!(attributes.iter().any(|attribute| {
            matches!(attribute, MacsecSaAttribute::Salt(salt) if salt == &vec![0u8; 12])
        }));
    }
}
