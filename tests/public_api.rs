// SPDX-License-Identifier: MIT

use std::fmt::Debug;

use futures_util::stream::{FusedStream, Stream};
use nl_macsec::{
    NlMacSecApplyReport, NlMacSecApplyRequest, NlMacSecConfig,
    NlMacSecDumpRequest, NlMacSecGetRequest, NlMacSecHandle,
    NlMacSecMessageStream, NlMacSecPlan,
    genetlink::RawGenlMessage,
    packet_core::NetlinkMessage,
    packet_generic::GenlMessage,
    packet_macsec::{MacSecKey, MacSecKeyId, MacSecMessage, MacSecSaAttribute},
    proto::Connection,
    sys::SocketAddr,
};

type NlMacSecConnection = Connection<RawGenlMessage>;
type NlMacSecStreamItem =
    Result<(NetlinkMessage<RawGenlMessage>, SocketAddr), std::io::Error>;
type NlMacSecNetlinkMessage = NetlinkMessage<GenlMessage<MacSecMessage>>;

fn assert_stream_traits<S>()
where
    S: Stream<Item = NlMacSecStreamItem> + FusedStream + Debug + Send + Unpin,
{
}

#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
fn assert_new_connection_signature(
    _: fn() -> std::io::Result<(
        NlMacSecConnection,
        NlMacSecHandle,
        NlMacSecMessageStream,
    )>,
) {
}

fn assert_request_builders(
    _: fn(&NlMacSecHandle) -> NlMacSecDumpRequest,
    _: fn(&NlMacSecHandle) -> NlMacSecGetRequest,
    _: fn(&NlMacSecHandle, NlMacSecConfig) -> NlMacSecApplyRequest,
) {
}

#[test]
fn public_request_types_are_nameable() {
    assert_request_builders(
        NlMacSecHandle::dump,
        NlMacSecHandle::get,
        NlMacSecHandle::apply,
    );
    let _: fn(NlMacSecGetRequest, u32) -> NlMacSecGetRequest =
        NlMacSecGetRequest::match_ifindex;
}

#[test]
fn public_connection_types_are_nameable() {
    let _: Option<NlMacSecConnection> = None;
    let _: Option<NlMacSecHandle> = None;
    let _: Option<NlMacSecMessageStream> = None;
    let _: Option<NlMacSecPlan> = None;
    let _: Option<NlMacSecApplyReport> = None;
    let _: Option<NlMacSecNetlinkMessage> = None;
    let _: Option<MacSecSaAttribute> = None;
    let _: Option<MacSecKey> = None;
    let _: Option<MacSecKeyId> = None;
    assert_stream_traits::<NlMacSecMessageStream>();
}

#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[test]
fn new_connection_uses_opaque_stream_and_io_error() {
    assert_new_connection_signature(nl_macsec::new_connection);
}
