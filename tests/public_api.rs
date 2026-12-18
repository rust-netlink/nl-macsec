// SPDX-License-Identifier: MIT

use nl_macsec::{
    Connection, GenetlinkError, GenlMessage, MacSecMessage, NetlinkMessage,
    NetlinkUnsolicitedStream, RawGenlMessage,
};

type MacsecConnection = Connection<RawGenlMessage>;
type MacsecMessageReceiver = NetlinkUnsolicitedStream<RawGenlMessage>;
type MacsecGenlMessage = NetlinkMessage<GenlMessage<MacSecMessage>>;
type MacsecConnectionError = GenetlinkError;

#[test]
fn public_connection_types_are_nameable() {
    let _: Option<MacsecConnection> = None;
    let _: Option<MacsecMessageReceiver> = None;
    let _: Option<MacsecGenlMessage> = None;
    let _: Option<MacsecConnectionError> = None;
}
