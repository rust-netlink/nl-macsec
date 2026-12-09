// SPDX-License-Identifier: MIT

use nl_macsec::{
    Connection, GenetlinkError, GenlMessage, MacsecMessage, NetlinkMessage,
    RawGenlMessage, SocketAddr, UnboundedReceiver,
};

type MacsecConnection = Connection<RawGenlMessage>;
type MacsecMessageReceiver =
    UnboundedReceiver<(NetlinkMessage<RawGenlMessage>, SocketAddr)>;
type MacsecGenlMessage = NetlinkMessage<GenlMessage<MacsecMessage>>;
type MacsecConnectionError = GenetlinkError;

#[test]
fn public_connection_types_are_nameable() {
    let _: Option<MacsecConnection> = None;
    let _: Option<MacsecMessageReceiver> = None;
    let _: Option<MacsecGenlMessage> = None;
    let _: Option<MacsecConnectionError> = None;
}
