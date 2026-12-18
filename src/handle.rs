// SPDX-License-Identifier: MIT

use std::{io, sync::Arc};

use futures_util::{
    Stream, StreamExt,
    future::{Either, ready},
    stream,
};
use genetlink::{GenetlinkError, GenetlinkHandle};
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkMessage,
    NetlinkPayload,
};
use netlink_packet_generic::{GenlFamily, GenlMessage};
use netlink_packet_macsec::{MacSecCmd, MacSecMessage, MacSecOffload};
use netlink_proto::NetlinkProtoError;

use crate::{
    NlMacSecConfig, NlMacSecError, NlMacSecErrorKind, NlMacSecState,
    config::offload_update_message,
    error::errno_from_code,
    plan::{NlMacSecApplyReport, NlMacSecPlan},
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

    /// Invalidate the cached MACsec generic-netlink family ID.
    ///
    /// Returns `true` when the family ID was cached.
    pub async fn invalidate_family_cache(&self) -> bool {
        self.handle
            .invalidate_family_cache(MacSecMessage::family_name())
            .await
    }

    /// Create a request to dump every MACsec SecY in the current network
    /// namespace.
    pub fn dump(&self) -> NlMacSecDumpRequest {
        NlMacSecDumpRequest::new(self.clone())
    }

    /// Create a request to query MACsec SecYs.
    ///
    /// The MACsec generic-netlink family has no lookup command by ifindex;
    /// [NlMacSecGetRequest::match_ifindex] filters a complete dump in
    /// userspace.
    pub fn get(&self) -> NlMacSecGetRequest {
        NlMacSecGetRequest::new(self.clone())
    }

    /// Create a request to apply a desired MACsec configuration.
    ///
    /// Execution sends messages sequentially and is non-atomic and
    /// cancellation-unsafe; see [NlMacSecApplyRequest::execute].
    pub fn apply(&self, config: NlMacSecConfig) -> NlMacSecApplyRequest {
        NlMacSecApplyRequest::new(self.clone(), config)
    }

    /// Dump all MACsec SecYs of the current network namespace.
    ///
    /// This is an eager convenience wrapper around [NlMacSecHandle::dump].
    pub async fn get_all(&self) -> Result<Vec<NlMacSecState>, NlMacSecError> {
        let mut stream = self.dump().execute();
        let mut secys = Vec::new();
        while let Some(reply) = stream.next().await {
            secys.push(reply?);
        }
        Ok(secys)
    }

    /// Send a raw MACsec generic-netlink message and return the response
    /// stream.
    ///
    /// The generic-netlink family ID is resolved automatically when needed.
    /// The caller controls the netlink header flags (for example `NLM_F_DUMP`)
    /// and message attributes. Failures before the request is sent and errors
    /// yielded by the response stream are mapped to [NlMacSecError], with the
    /// request attached in redacted form.
    pub async fn request(
        &self,
        message: NetlinkMessage<GenlMessage<MacSecMessage>>,
    ) -> Result<
        impl Stream<
            Item = Result<
                NetlinkMessage<GenlMessage<MacSecMessage>>,
                NlMacSecError,
            >,
        > + Send
        + use<>,
        NlMacSecError,
    > {
        let request_for_error = message.clone();
        match self.handle.request(message).await {
            Ok(stream) => Ok(stream.map(move |reply| {
                reply.map_err(|err| {
                    map_genetlink_error(
                        err,
                        request_for_error.clone(),
                        "Netlink stream error",
                    )
                })
            })),
            Err(err) => Err(map_genetlink_error(
                err,
                request_for_error,
                "Netlink request failed",
            )),
        }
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
        self.get_all()
            .await?
            .into_iter()
            .find(|current| current.ifindex == ifindex)
            .ok_or_else(|| {
                NlMacSecError::new(
                    NlMacSecErrorKind::NotFound,
                    format!(
                        "MACsec SecY with ifindex {ifindex} does not exist"
                    ),
                )
            })
    }

    async fn request_parsed(
        &self,
        nl_header_flags: u16,
        message: MacSecMessage,
    ) -> Result<
        impl Stream<Item = Result<MacSecMessage, NlMacSecError>> + Send + use<>,
        NlMacSecError,
    > {
        let mut nl_msg =
            NetlinkMessage::from(GenlMessage::from_payload(message));
        nl_msg.header.flags = nl_header_flags;
        let stream = self.request(nl_msg.clone()).await?;
        Ok(parse_nl_msg_stream(nl_msg, stream))
    }

    async fn do_request(
        &self,
        message: MacSecMessage,
    ) -> Result<(), NlMacSecError> {
        // A successful request is acknowledged with an `NLMSG_ERROR`
        // message without an error code, which ends the reply stream
        // without yielding an item, therefore an error is the only way a
        // request fails.
        let mut stream = self
            .request_parsed(NLM_F_REQUEST | NLM_F_ACK, message)
            .await?;
        while let Some(reply) = stream.next().await {
            reply?;
        }
        Ok(())
    }
}

/// A request to dump every MACsec SecY in the current network namespace.
#[derive(Clone, Debug)]
#[must_use]
pub struct NlMacSecDumpRequest {
    handle: NlMacSecHandle,
}

impl NlMacSecDumpRequest {
    pub(crate) fn new(handle: NlMacSecHandle) -> Self {
        Self { handle }
    }

    /// Execute the dump and return a stream of decoded SecY states.
    pub fn execute(
        self,
    ) -> impl Stream<Item = Result<NlMacSecState, NlMacSecError>> + Send + Unpin
    {
        let Self { handle } = self;
        Box::pin(
            stream::once(async move {
                handle
                    .request_parsed(
                        NLM_F_REQUEST | NLM_F_DUMP,
                        MacSecMessage::new(MacSecCmd::GetTxSc),
                    )
                    .await
            })
            .flat_map(|result| match result {
                Ok(stream) => Either::Left(
                    stream.map(|reply| reply.and_then(NlMacSecState::try_from)),
                ),
                Err(err) => Either::Right(stream::once(async move {
                    Err::<NlMacSecState, NlMacSecError>(err)
                })),
            }),
        )
    }
}

/// A request to query MACsec SecYs.
///
/// The MACsec generic-netlink family has no lookup command by ifindex, so
/// this request always dumps all SecYs and filters them in userspace when
/// [match_ifindex](Self::match_ifindex) is set.
#[derive(Clone, Debug)]
#[must_use]
pub struct NlMacSecGetRequest {
    handle: NlMacSecHandle,
    ifindex: Option<u32>,
}

impl NlMacSecGetRequest {
    pub(crate) fn new(handle: NlMacSecHandle) -> Self {
        Self {
            handle,
            ifindex: None,
        }
    }

    /// Filter the result to the SecY with `ifindex`.
    ///
    /// This is a userspace filter over a complete dump, not a kernel lookup.
    /// Replaces any previously set filter.
    pub fn match_ifindex(mut self, ifindex: u32) -> Self {
        self.ifindex = Some(ifindex);
        self
    }

    /// Execute the query and return a stream of matching SecY states.
    ///
    /// Without [match_ifindex](Self::match_ifindex), every SecY in the
    /// network namespace is returned.
    pub fn execute(
        self,
    ) -> impl Stream<Item = Result<NlMacSecState, NlMacSecError>> + Send + Unpin
    {
        let Self { handle, ifindex } = self;
        Box::pin(handle.dump().execute().filter_map(move |item| {
            let keep = match &item {
                Ok(state) => ifindex.is_none_or(|index| state.ifindex == index),
                Err(_) => true,
            };
            ready(if keep { Some(item) } else { None })
        }))
    }
}

/// A request to apply a desired MACsec configuration.
#[derive(Debug)]
#[must_use]
pub struct NlMacSecApplyRequest {
    handle: NlMacSecHandle,
    config: NlMacSecConfig,
}

impl NlMacSecApplyRequest {
    pub(crate) fn new(handle: NlMacSecHandle, config: NlMacSecConfig) -> Self {
        Self { handle, config }
    }

    /// Apply the desired configuration.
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
    /// when an SA is created or replaced. Applying never changes the PN of an
    /// existing SA.
    ///
    /// Requests are sent sequentially and applying is neither atomic nor
    /// cancellation-safe. If a request fails or this future is dropped after
    /// some messages were sent, earlier changes remain applied; executing the
    /// same request again reconciles the remaining difference. When a request
    /// fails after the plan is computed, the returned error carries the
    /// redacted partial [NlMacSecApplyReport] accessible through
    /// [NlMacSecError::apply_report].
    ///
    /// Applying a configuration for an ifindex which does not exist, or
    /// which is not a MACsec SecY, returns [NlMacSecErrorKind::NotFound].
    pub async fn execute(self) -> Result<(), NlMacSecError> {
        self.execute_with_report().await.map(|_| ())
    }

    /// Compute a redacted preview of the netlink requests for the current
    /// state.
    ///
    /// This is a point-in-time preview: executing the request later recomputes
    /// the current state. Key material in the returned [NlMacSecPlan] is
    /// redacted.
    pub async fn plan(&self) -> Result<NlMacSecPlan, NlMacSecError> {
        let current = self.handle.get_required(self.config.ifindex).await?;
        let messages = self.config.to_messages(&current)?;
        Ok(NlMacSecPlan::from_messages(self.config.ifindex, &messages))
    }

    /// Apply the desired configuration and return a redacted report of the
    /// completed requests.
    ///
    /// See [execute](Self::execute) for the reconciliation, error, atomicity,
    /// and cancellation semantics. On failure after the plan is computed, the
    /// returned error carries the partial report through
    /// [NlMacSecError::apply_report].
    pub async fn execute_with_report(
        self,
    ) -> Result<NlMacSecApplyReport, NlMacSecError> {
        let Self { handle, config } = self;
        let current = handle.get_required(config.ifindex).await?;
        let messages = config.to_messages(&current)?;
        let plan = NlMacSecPlan::from_messages(config.ifindex, &messages);
        let mut completed = 0;
        for message in messages {
            if let Err(err) = handle.do_request(message).await {
                let report = NlMacSecApplyReport::new(plan, completed);
                return Err(err.with_apply_report(report));
            }
            completed += 1;
        }
        Ok(NlMacSecApplyReport::new(plan, completed))
    }
}

fn parse_nl_msg_stream(
    nl_msg: NetlinkMessage<GenlMessage<MacSecMessage>>,
    stream: impl Stream<
        Item = Result<
            NetlinkMessage<GenlMessage<MacSecMessage>>,
            NlMacSecError,
        >,
    > + Send,
) -> impl Stream<Item = Result<MacSecMessage, NlMacSecError>> + Send {
    let nl_msg = Arc::new(nl_msg);

    stream.filter_map(move |reply| {
        let nl_msg = Arc::clone(&nl_msg);
        ready(match reply {
            Ok(reply_msg) => {
                let (header, payload) = reply_msg.into_parts();
                if header.flags & NLM_F_DUMP_INTR != 0 {
                    return ready(Some(Err(
                        NlMacSecError::with_netlink_message(
                            NlMacSecErrorKind::IncompleteDump,
                            "Netlink dump was interrupted or inconsistent",
                            Some((*nl_msg).clone()),
                        ),
                    )));
                }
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
            Err(err) => Some(Err(err)),
        })
    })
}

/// Build a [`NlMacSecError`] from an asynchronous generic-netlink failure.
fn map_genetlink_error(
    err: GenetlinkError,
    request: NetlinkMessage<GenlMessage<MacSecMessage>>,
    context: &str,
) -> NlMacSecError {
    let kind = kind_from_genetlink_error(&err);
    let msg = format!("{context}: {err}");
    NlMacSecError::with_genetlink_error(kind, msg, err, Some(request))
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
        replies: Vec<Result<NetlinkMsg, NlMacSecError>>,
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
    async fn interrupted_dump_is_reported_as_incomplete_dump() {
        let mut reply = inner_message();
        reply.header.flags |= netlink_packet_core::NLM_F_DUMP_INTR;

        let replies = parse_replies(vec![reply]).await;

        assert_eq!(replies.len(), 1);
        let err = replies[0].as_ref().expect_err("expected an error");
        assert_eq!(err.kind(), NlMacSecErrorKind::IncompleteDump);
    }

    #[test]
    fn stream_decode_error_is_classified_and_exposed_as_source() {
        let decode_err = netlink_packet_core::DecodeError::new(
            netlink_packet_core::DecodeErrorKind::InvalidLength,
            "bad payload",
        );
        let err = map_genetlink_error(
            GenetlinkError::DecodeError(decode_err),
            inner_message(),
            "Netlink stream error",
        );

        assert_eq!(err.kind(), NlMacSecErrorKind::DecodeError);
        assert!(err.message().contains("bad payload"));
        let source = std::error::Error::source(&err)
            .expect("stream error should preserve its source");
        assert!(source.downcast_ref::<GenetlinkError>().is_some());

        let protocol_decode = map_genetlink_error(
            GenetlinkError::ProtocolError(NetlinkProtoError::Decode(
                netlink_packet_core::DecodeError::new(
                    netlink_packet_core::DecodeErrorKind::InvalidLength,
                    "bad netlink payload",
                ),
            )),
            inner_message(),
            "Netlink stream error",
        );
        assert_eq!(protocol_decode.kind(), NlMacSecErrorKind::DecodeError);
    }

    #[test]
    fn stream_transport_error_is_not_decode_error() {
        let err = map_genetlink_error(
            GenetlinkError::ProtocolError(NetlinkProtoError::ConnectionClosed),
            inner_message(),
            "Netlink stream error",
        );

        assert_eq!(err.kind(), NlMacSecErrorKind::NetlinkError);
        let source = std::error::Error::source(&err)
            .expect("stream error should preserve its source");
        assert!(source.downcast_ref::<GenetlinkError>().is_some());
    }

    #[tokio::test]
    async fn stream_error_is_forwarded() {
        let replies = parse_results(vec![Err(NlMacSecError::new(
            NlMacSecErrorKind::NetlinkError,
            "stream failed",
        ))])
        .await;

        assert_eq!(replies.len(), 1);
        let err = replies[0].as_ref().expect_err("expected an error");
        assert_eq!(err.kind(), NlMacSecErrorKind::NetlinkError);
        assert_eq!(err.message(), "stream failed");
    }
}
