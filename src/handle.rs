// SPDX-License-Identifier: MIT

use std::{io, sync::Arc};

use futures_util::{Stream, StreamExt, future::ready};
use genetlink::{GenetlinkError, GenetlinkHandle};
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_generic::GenlMessage;
use netlink_packet_macsec::{MacSecCmd, MacSecMessage, MacSecOffload};
use netlink_proto::NetlinkProtoError;

use crate::{
    NlMacSecConfig, NlMacSecError, NlMacSecErrorKind, NlMacSecState,
    config::offload_update_message, error::errno_from_code,
};

#[derive(Clone, Debug)]
pub struct NlMacSecHandle {
    handle: GenetlinkHandle,
}

impl NlMacSecHandle {
    pub(crate) fn new(handle: GenetlinkHandle) -> Self {
        Self { handle }
    }

    /// Clear the cached generic-netlink family ID.
    pub async fn clear_family_cache(&self) {
        self.handle.clear_family_cache().await;
    }

    /// Invalidate the cached generic-netlink family ID for `family_name`.
    pub async fn invalidate_family_cache(&self, family_name: &str) -> bool {
        self.handle.invalidate_family_cache(family_name).await
    }

    /// Dump all MACsec SecYs of the current network namespace.
    pub async fn get_all(&self) -> Result<Vec<NlMacSecState>, NlMacSecError> {
        let message = MacSecMessage::new(MacSecCmd::GetTxSc);
        let mut stream =
            self.request(NLM_F_REQUEST | NLM_F_DUMP, message).await?;

        let mut secys = Vec::new();
        while let Some(reply) = stream.next().await {
            secys.push(NlMacSecState::try_from(reply?)?);
        }
        Ok(secys)
    }

    /// Dump the MACsec SecY with `ifindex`, if present.
    pub async fn get(
        &self,
        ifindex: u32,
    ) -> Result<Option<NlMacSecState>, NlMacSecError> {
        Ok(self
            .get_all()
            .await?
            .into_iter()
            .find(|current| current.ifindex == ifindex))
    }

    /// Apply a desired MACsec configuration.
    ///
    /// The current SecY state is read first and the minimum set of add,
    /// update and delete requests is sent to make it match `config`.
    ///
    /// MACsec netdevice properties (`sci`, cipher suite, ICV length,
    /// encryption, ...) are configured through rtnetlink when the netdevice
    /// is created and are read-only here. The offload mode is changed
    /// separately with [NlMacSecHandle::set_offload].
    ///
    /// List fields ([NlMacSecConfig::tx_sa], [NlMacSecConfig::rx_sc] and
    /// [crate::NlMacSecRxScConfig::sa_list]) are complete desired sets when
    /// they are `Some`: entries present in the kernel but missing from the
    /// list are deleted, and `Some(Vec::new())` deletes all entries. `None`
    /// leaves the current entries untouched.
    ///
    /// Creating a new SA requires its key and key ID through
    /// [crate::NlMacSecSaConfig::install]. Because the kernel never reports
    /// keys, a matching key ID means the key material is already installed:
    /// `install` is then ignored, which makes reapplying the same
    /// configuration a no-op. Change the key ID when rotating key material.
    ///
    /// The initial packet number in [crate::NlMacSecSaInstall] is only used
    /// when an SA is created or replaced. `apply` never changes the PN of an
    /// existing SA.
    ///
    /// Applying a configuration for an ifindex which does not exist, or
    /// which is not a MACsec SecY, returns [NlMacSecErrorKind::NotFound].
    pub async fn apply(
        &self,
        config: &NlMacSecConfig,
    ) -> Result<(), NlMacSecError> {
        let current = self.get_required(config.ifindex).await?;
        let messages = config.to_messages(&current)?;
        for message in messages {
            self.do_request(message).await?;
        }

        Ok(())
    }

    /// Change the MACsec offload mode of the SecY with `ifindex`.
    ///
    /// The offload mode is not part of [NlMacSecConfig] and is never changed
    /// by [NlMacSecHandle::apply]. The kernel only permits changing it while
    /// the MACsec interface is down and has no configured TX SAs or RX SCs.
    /// Existing TX SAs or RX SCs are rejected with
    /// [NlMacSecErrorKind::InvalidInput]; link state is enforced by the kernel,
    /// which returns `EBUSY` when the interface is up.
    ///
    /// Setting the current offload mode is a no-op. An unsupported mode
    /// returns the kernel error (`EOPNOTSUPP`).
    ///
    /// Returns [NlMacSecErrorKind::NotFound] when `ifindex` is not a MACsec
    /// SecY.
    pub async fn set_offload(
        &self,
        ifindex: u32,
        offload: MacSecOffload,
    ) -> Result<(), NlMacSecError> {
        let current = self.get_required(ifindex).await?;
        let Some(message) = offload_update_message(&current, offload)? else {
            return Ok(());
        };
        self.do_request(message).await
    }

    async fn get_required(
        &self,
        ifindex: u32,
    ) -> Result<NlMacSecState, NlMacSecError> {
        self.get(ifindex).await?.ok_or_else(|| {
            NlMacSecError::new(
                NlMacSecErrorKind::NotFound,
                format!("MACsec SecY with ifindex {ifindex} does not exist"),
            )
        })
    }

    async fn request(
        &self,
        nl_header_flags: u16,
        message: MacSecMessage,
    ) -> Result<
        impl Stream<Item = Result<MacSecMessage, NlMacSecError>>,
        NlMacSecError,
    > {
        let mut nl_msg =
            NetlinkMessage::from(GenlMessage::from_payload(message));
        nl_msg.header.flags = nl_header_flags;

        match self.handle.request(nl_msg.clone()).await {
            Ok(stream) => Ok(parse_nl_msg_stream(nl_msg, stream)),
            Err(e) => {
                let kind = kind_from_genetlink_error(&e);
                let msg = format!("Netlink request failed: {e}");
                Err(NlMacSecError::with_genetlink_error(
                    kind,
                    msg,
                    e,
                    Some(nl_msg),
                ))
            }
        }
    }

    async fn do_request(
        &self,
        message: MacSecMessage,
    ) -> Result<(), NlMacSecError> {
        // A successful request is acknowledged with an `NLMSG_ERROR`
        // message without an error code, which ends the reply stream
        // without yielding an item, therefore an error is the only way a
        // request fails.
        let mut stream =
            self.request(NLM_F_REQUEST | NLM_F_ACK, message).await?;
        while let Some(reply) = stream.next().await {
            reply?;
        }
        Ok(())
    }
}

fn parse_nl_msg_stream(
    nl_msg: NetlinkMessage<GenlMessage<MacSecMessage>>,
    stream: impl Stream<
        Item = Result<
            NetlinkMessage<GenlMessage<MacSecMessage>>,
            GenetlinkError,
        >,
    >,
) -> impl Stream<Item = Result<MacSecMessage, NlMacSecError>> {
    let nl_msg = Arc::new(nl_msg);

    stream.filter_map(move |reply| {
        let nl_msg = Arc::clone(&nl_msg);
        ready(match reply {
            Ok(reply_msg) => {
                let (header, payload) = reply_msg.into_parts();
                match payload {
                    NetlinkPayload::InnerMessage(genl_msg) => {
                        let (_genl_hdr, macsec_msg, _family_id) =
                            genl_msg.into_parts();
                        Some(Ok(macsec_msg))
                    }
                    // An acknowledgement holds no error code and completes
                    // the request.
                    NetlinkPayload::Error(err) if err.is_ack() => None,
                    NetlinkPayload::Error(err) => {
                        Some(Err(NlMacSecError::with_kernel_error(
                            err,
                            Some((*nl_msg).clone()),
                        )))
                    }
                    // A dump reports its error code in the message which
                    // ends the dump. A zero-sized message without a code is
                    // a successful end of dump.
                    NetlinkPayload::Done(done) => {
                        let code = done.code.unwrap_or(0);
                        if code == 0 {
                            None
                        } else {
                            let errno = errno_from_code(code);
                            Some(Err(NlMacSecError::with_errno(
                                NlMacSecErrorKind::KernelError,
                                format!(
                                    "Netlink dump failed: {}",
                                    io::Error::from_raw_os_error(errno)
                                ),
                                Some(errno),
                                Some((*nl_msg).clone()),
                            )))
                        }
                    }
                    NetlinkPayload::Noop => None,
                    // An overrun message holds raw bytes of a message which
                    // could not be read, attach the request instead.
                    NetlinkPayload::Overrun(_) => {
                        Some(Err(NlMacSecError::with_netlink_message(
                            NlMacSecErrorKind::IncompleteDump,
                            "Netlink message overrun, messages were lost",
                            Some((*nl_msg).clone()),
                        )))
                    }
                    payload => Some(Err(NlMacSecError::with_netlink_message(
                        NlMacSecErrorKind::Bug,
                        format!(
                            "Unexpected NetlinkPayload type: {}",
                            payload_type(&payload)
                        ),
                        Some(NetlinkMessage::new(header, payload)),
                    ))),
                }
            }
            Err(e) => {
                let kind = kind_from_genetlink_error(&e);
                let msg = format!("Netlink stream error: {e}");
                Some(Err(NlMacSecError::with_genetlink_error(
                    kind,
                    msg,
                    e,
                    Some((*nl_msg).clone()),
                )))
            }
        })
    })
}

/// Classify an asynchronous generic-netlink stream failure.
fn kind_from_genetlink_error(err: &GenetlinkError) -> NlMacSecErrorKind {
    match err {
        GenetlinkError::DecodeError(_)
        | GenetlinkError::ProtocolError(NetlinkProtoError::Decode(_)) => {
            NlMacSecErrorKind::DecodeError
        }
        _ => NlMacSecErrorKind::NetlinkError,
    }
}

/// Name the type of `payload` without rendering its content.
fn payload_type<I>(payload: &NetlinkPayload<I>) -> &'static str {
    match payload {
        NetlinkPayload::Done(_) => "Done",
        NetlinkPayload::Error(_) => "Error",
        NetlinkPayload::Noop => "Noop",
        NetlinkPayload::Overrun(_) => "Overrun",
        NetlinkPayload::InnerMessage(_) => "InnerMessage",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use futures_util::stream;
    use netlink_packet_core::{DoneMessage, ErrorMessage, NetlinkHeader};
    use netlink_packet_macsec::MacSecAttribute;

    use super::*;

    type NetlinkMsg = NetlinkMessage<GenlMessage<MacSecMessage>>;

    fn inner_message() -> NetlinkMsg {
        NetlinkMessage::from(GenlMessage::from_payload(
            MacSecMessage::from_parts(
                MacSecCmd::GetTxSc,
                vec![MacSecAttribute::IfIndex(3)],
            ),
        ))
    }

    fn acknowledgement() -> NetlinkMsg {
        NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Error(ErrorMessage::default()),
        )
    }

    fn error(code: i32) -> NetlinkMsg {
        let mut error_message = ErrorMessage::default();
        error_message.code = code;
        NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Error(error_message),
        )
    }

    fn done(code: i32) -> NetlinkMsg {
        let mut done_message = DoneMessage::default();
        done_message.code = Some(code);
        NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Done(done_message),
        )
    }

    async fn parse_results(
        replies: Vec<Result<NetlinkMsg, GenetlinkError>>,
    ) -> Vec<Result<MacSecMessage, NlMacSecError>> {
        parse_nl_msg_stream(inner_message(), stream::iter(replies))
            .collect()
            .await
    }

    async fn parse_replies(
        replies: Vec<NetlinkMsg>,
    ) -> Vec<Result<MacSecMessage, NlMacSecError>> {
        parse_results(replies.into_iter().map(Ok).collect()).await
    }

    #[tokio::test]
    async fn acknowledgement_and_done_are_not_errors() {
        let empty_done = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Done(DoneMessage::empty()),
        );
        let replies = parse_replies(vec![
            inner_message(),
            done(0),
            empty_done,
            acknowledgement(),
        ])
        .await;

        assert_eq!(replies.len(), 1);
        assert!(replies[0].is_ok());
    }

    #[tokio::test]
    async fn kernel_error_is_reported() {
        let replies = parse_replies(vec![error(-22)]).await;

        assert_eq!(replies.len(), 1);
        let err = replies[0].as_ref().expect_err("expected an error");
        assert_eq!(err.kind(), NlMacSecErrorKind::KernelError);
        assert_eq!(err.errno(), Some(22));
        assert!(
            err.message().contains("Invalid argument"),
            "unexpected error message: {}",
            err.message()
        );
        let source = std::error::Error::source(err)
            .expect("kernel error should preserve its source");
        assert!(source.downcast_ref::<ErrorMessage>().is_some());
    }

    #[tokio::test]
    async fn kernel_error_source_is_redacted() {
        let mut error_message = ErrorMessage::default();
        error_message.code = -13;
        error_message.original_request = vec![0xAA; 32];
        let reply = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Error(error_message),
        );
        let replies = parse_replies(vec![reply]).await;

        let err = replies[0].as_ref().expect_err("expected an error");
        let report = format!("{err:?}");
        assert!(!report.contains(&format!("{:?}", vec![0xAAu8; 32])));
        let source = std::error::Error::source(err).expect("kernel source");
        let source = source
            .downcast_ref::<ErrorMessage>()
            .expect("ErrorMessage source");
        assert!(source.original_request.is_empty());
    }

    #[tokio::test]
    async fn dump_error_is_reported() {
        let replies = parse_replies(vec![done(-19)]).await;

        assert_eq!(replies.len(), 1);
        let err = replies[0].as_ref().expect_err("expected an error");
        assert_eq!(err.kind(), NlMacSecErrorKind::KernelError);
        assert_eq!(err.errno(), Some(19));
        assert!(
            err.message().contains("No such device"),
            "unexpected error message: {}",
            err.message()
        );
    }

    #[tokio::test]
    async fn overrun_is_reported_as_incomplete_dump() {
        let replies = parse_replies(vec![NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Overrun(Vec::new()),
        )])
        .await;

        assert_eq!(replies.len(), 1);
        let err = replies[0].as_ref().expect_err("expected an error");
        assert_eq!(err.kind(), NlMacSecErrorKind::IncompleteDump);
        assert!(std::error::Error::source(err).is_none());
    }

    #[tokio::test]
    async fn stream_decode_error_is_classified_and_exposed_as_source() {
        let decode_err = netlink_packet_core::DecodeError::new(
            netlink_packet_core::DecodeErrorKind::InvalidLength,
            "bad payload",
        );
        let replies =
            parse_results(vec![Err(GenetlinkError::DecodeError(decode_err))])
                .await;

        assert_eq!(replies.len(), 1);
        let err = replies[0].as_ref().expect_err("expected an error");
        assert_eq!(err.kind(), NlMacSecErrorKind::DecodeError);
        assert!(err.message().contains("bad payload"));
        let source = std::error::Error::source(err)
            .expect("stream error should preserve its source");
        assert!(source.downcast_ref::<GenetlinkError>().is_some());
    }

    #[tokio::test]
    async fn stream_transport_error_is_not_decode_error() {
        let replies = parse_results(vec![Err(GenetlinkError::ProtocolError(
            NetlinkProtoError::ConnectionClosed,
        ))])
        .await;

        assert_eq!(replies.len(), 1);
        let err = replies[0].as_ref().expect_err("expected an error");
        assert_eq!(err.kind(), NlMacSecErrorKind::NetlinkError);
        let source = std::error::Error::source(err)
            .expect("stream error should preserve its source");
        assert!(source.downcast_ref::<GenetlinkError>().is_some());
    }
}
