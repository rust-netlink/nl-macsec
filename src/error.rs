// SPDX-License-Identifier: MIT

use genetlink::GenetlinkError;
use netlink_packet_core::{ErrorMessage, NetlinkMessage};
use netlink_packet_generic::GenlMessage;
use netlink_packet_macsec::MacSecMessage;

use crate::plan::NlMacSecApplyReport;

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
    /// The netlink dump was incomplete because messages were lost or the
    /// dump was inconsistent; the operation can be retried.
    IncompleteDump,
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
                Self::IncompleteDump => "incomplete_dump",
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
/// breaking callers. Key material in the attached netlink request and in
/// embedded error messages is redacted before the error is constructed. Use
/// [`std::error::Error::source`] to inspect the underlying netlink failure
/// when one is available, and [apply_report](Self::apply_report) to inspect
/// partial apply progress.
#[derive(Debug)]
#[non_exhaustive]
pub struct NlMacSecError {
    kind: NlMacSecErrorKind,
    msg: String,
    errno: Option<i32>,
    netlink_msg: Option<Box<NetlinkMessage<GenlMessage<MacSecMessage>>>>,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
    apply_report: Option<Box<NlMacSecApplyReport>>,
}

impl std::fmt::Display for NlMacSecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.msg)
    }
}

impl std::error::Error for NlMacSecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

impl NlMacSecError {
    /// Create a new [NlMacSecError] without an attached netlink request.
    pub fn new(kind: NlMacSecErrorKind, msg: impl Into<String>) -> Self {
        Self {
            kind,
            msg: msg.into(),
            errno: None,
            netlink_msg: None,
            source: None,
            apply_report: None,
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
            netlink_msg: redact_netlink_message(netlink_msg),
            source: None,
            apply_report: None,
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
            netlink_msg: redact_netlink_message(netlink_msg),
            source: None,
            apply_report: None,
        }
    }

    /// Create an error retaining an underlying generic-netlink failure.
    pub(crate) fn with_genetlink_error(
        kind: NlMacSecErrorKind,
        msg: impl Into<String>,
        mut source: GenetlinkError,
        netlink_msg: Option<NetlinkMessage<GenlMessage<MacSecMessage>>>,
    ) -> Self {
        if let GenetlinkError::NetlinkError(err_msg) = &mut source {
            crate::redact::redact_error_message(err_msg);
        }
        Self {
            kind,
            msg: msg.into(),
            errno: None,
            netlink_msg: redact_netlink_message(netlink_msg),
            source: Some(Box::new(source)),
            apply_report: None,
        }
    }

    /// Create an error retaining the kernel `ErrorMessage` as its source.
    pub(crate) fn with_kernel_error(
        mut err: ErrorMessage,
        netlink_msg: Option<NetlinkMessage<GenlMessage<MacSecMessage>>>,
    ) -> Self {
        let errno = errno_from_code(err.code);
        let msg = format!("Netlink error: {err}");
        crate::redact::redact_error_message(&mut err);
        Self {
            kind: NlMacSecErrorKind::KernelError,
            msg,
            errno: Some(errno),
            netlink_msg: redact_netlink_message(netlink_msg),
            source: Some(Box::new(err)),
            apply_report: None,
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
        self.netlink_msg.as_deref()
    }

    /// Return the redacted apply report attached to a failed apply, if any.
    pub fn apply_report(&self) -> Option<&NlMacSecApplyReport> {
        self.apply_report.as_deref()
    }

    pub(crate) fn with_apply_report(
        mut self,
        report: NlMacSecApplyReport,
    ) -> Self {
        self.apply_report = Some(Box::new(report));
        self
    }
}

fn redact_netlink_message(
    mut netlink_msg: Option<NetlinkMessage<GenlMessage<MacSecMessage>>>,
) -> Option<Box<NetlinkMessage<GenlMessage<MacSecMessage>>>> {
    if let Some(msg) = &mut netlink_msg {
        crate::redact::redact_message(msg);
    }
    netlink_msg.map(Box::new)
}

/// Convert a kernel error code into a positive errno.
pub(crate) fn errno_from_code(code: i32) -> i32 {
    code.saturating_abs()
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{NetlinkMessage, ParseableParametrized};
    use netlink_packet_generic::{GenlHeader, GenlMessage};
    use netlink_packet_macsec::{
        MacSecAttribute, MacSecCmd, MacSecKey, MacSecMessage,
        MacSecSaAttribute, MacSecSalt,
    };

    use super::*;
    use crate::plan::NlMacSecPlan;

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
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn attached_apply_report_is_accessible_and_redacted() {
        let message = MacSecMessage::from_parts(
            MacSecCmd::AddTxSa,
            vec![
                MacSecAttribute::IfIndex(3),
                MacSecAttribute::SaConfig(vec![
                    MacSecSaAttribute::An(0),
                    MacSecSaAttribute::Key(MacSecKey::new(vec![0xAA; 16])),
                    MacSecSaAttribute::Salt(MacSecSalt::new([0xBB; 12])),
                ]),
            ],
        );
        let plan = NlMacSecPlan::from_messages(3, &[message]);
        let report = NlMacSecApplyReport::new(plan, 0);
        let error =
            NlMacSecError::new(NlMacSecErrorKind::KernelError, "apply failed")
                .with_apply_report(report);

        let attached = error.apply_report().expect("report was not attached");
        assert_eq!(attached.plan().ifindex(), 3);
        assert_eq!(attached.completed(), 0);
        assert!(!attached.is_complete());
        assert_eq!(attached.remaining().len(), 1);

        let debug = format!("{error:?}");
        assert!(!debug.contains(&format!("{:?}", vec![0xAAu8; 16])));
        assert!(!debug.contains(&format!("{:?}", [0xBBu8; 12])));
    }

    #[test]
    fn genetlink_error_source_is_redacted() {
        let mut err_msg = ErrorMessage::default();
        err_msg.code = -22;
        err_msg.original_request = vec![0xCC; 32];
        let error = NlMacSecError::with_genetlink_error(
            NlMacSecErrorKind::NetlinkError,
            "request failed",
            GenetlinkError::NetlinkError(err_msg),
            None,
        );

        let report = format!("{error:?}");
        assert!(!report.contains(&format!("{:?}", vec![0xCCu8; 32])));
        let source = std::error::Error::source(&error).expect("source");
        let source = source
            .downcast_ref::<GenetlinkError>()
            .expect("GenetlinkError source");
        if let GenetlinkError::NetlinkError(err_msg) = source {
            assert!(err_msg.original_request.is_empty());
        } else {
            panic!("unexpected source: {source:?}");
        }
    }
}
