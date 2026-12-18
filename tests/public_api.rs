// SPDX-License-Identifier: MIT

use std::fmt::Debug;

use futures_util::stream::{FusedStream, Stream};
use nl_macsec::{
    Connection, NetlinkMessage, NlMacSecHandle, NlMacSecMessageStream,
    RawGenlMessage, SocketAddr,
};

type NlMacSecConnection = Connection<RawGenlMessage>;
type NlMacSecStreamItem =
    Result<(NetlinkMessage<RawGenlMessage>, SocketAddr), std::io::Error>;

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

#[test]
fn public_connection_types_are_nameable() {
    let _: Option<NlMacSecConnection> = None;
    let _: Option<NlMacSecHandle> = None;
    let _: Option<NlMacSecMessageStream> = None;
    assert_stream_traits::<NlMacSecMessageStream>();
}

#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[test]
fn new_connection_uses_opaque_stream_and_io_error() {
    assert_new_connection_signature(nl_macsec::new_connection);
}
