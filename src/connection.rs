// SPDX-License-Identifier: MIT

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use futures_util::stream::{FusedStream, Stream};
use genetlink::RawGenlMessage;
use netlink_packet_core::NetlinkMessage;
use netlink_proto::{Connection, NetlinkProtoError, NetlinkUnsolicitedStream};
use netlink_sys::{AsyncSocket, SocketAddr};

use crate::NlMacSecHandle;

/// A stream of unsolicited messages received from a MACsec netlink
/// connection.
///
/// Each item contains a message together with its source address, or a
/// terminal I/O error when the underlying connection fails. This type hides
/// the underlying stream implementation so that the crate can change it
/// without breaking the public API.
#[derive(Debug)]
pub struct NlMacSecMessageStream {
    inner: NetlinkUnsolicitedStream<RawGenlMessage>,
}

impl NlMacSecMessageStream {
    fn new(inner: NetlinkUnsolicitedStream<RawGenlMessage>) -> Self {
        Self { inner }
    }

    /// Close the receiving half of the stream.
    ///
    /// Messages that are already queued can still be read until the stream is
    /// drained; any message sent afterwards is dropped.
    pub fn close(&mut self) {
        self.inner.close();
    }
}

impl Stream for NlMacSecMessageStream {
    type Item = Result<(NetlinkMessage<RawGenlMessage>, SocketAddr), io::Error>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner)
            .poll_next(cx)
            .map(|item| item.map(|item| item.map_err(map_connection_error)))
    }
}

impl FusedStream for NlMacSecMessageStream {
    fn is_terminated(&self) -> bool {
        self.inner.is_terminated()
    }
}

fn map_connection_error(err: NetlinkProtoError) -> io::Error {
    match err {
        NetlinkProtoError::SocketIo(err) => err,
        err => io::Error::other(err),
    }
}

/// Create a MACsec generic netlink connection.
///
/// Returns the connection event loop, a handle for MACsec operations, and an
/// opaque stream of unsolicited messages. Setup failures are returned as
/// [`io::Error`], wrapping any underlying generic netlink error.
#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[allow(clippy::type_complexity)]
pub fn new_connection() -> io::Result<(
    Connection<RawGenlMessage>,
    NlMacSecHandle,
    NlMacSecMessageStream,
)> {
    new_connection_with_socket()
}

/// Create a MACsec generic netlink connection using a custom socket type.
#[allow(clippy::type_complexity)]
pub fn new_connection_with_socket<S>() -> io::Result<(
    Connection<RawGenlMessage, S>,
    NlMacSecHandle,
    NlMacSecMessageStream,
)>
where
    S: AsyncSocket,
{
    let (mut conn, handle, messages) =
        genetlink::new_connection_with_socket().map_err(io::Error::other)?;
    // The kernel reports the result of a dump in the message which ends the
    // dump, forward it so that a failed dump is not silently truncated.
    conn.set_forward_done(true);
    Ok((
        conn,
        NlMacSecHandle::new(handle),
        NlMacSecMessageStream::new(messages),
    ))
}

#[cfg(test)]
mod tests {
    use std::io;

    use netlink_proto::NetlinkProtoError;

    use super::map_connection_error;

    #[test]
    fn socket_io_error_is_preserved() {
        let mapped = map_connection_error(NetlinkProtoError::from(
            io::Error::from_raw_os_error(13),
        ));
        assert_eq!(mapped.raw_os_error(), Some(13));
    }

    #[test]
    fn other_connection_errors_are_forwarded() {
        let mapped = map_connection_error(NetlinkProtoError::ConnectionClosed);
        assert!(mapped.to_string().contains("closed"));
        let inner = mapped
            .get_ref()
            .expect("connection error should be preserved");
        assert!(inner.to_string().contains("closed"));
    }
}
