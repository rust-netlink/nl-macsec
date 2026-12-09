// SPDX-License-Identifier: MIT

//! Remove key material from messages attached to errors.

use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
use netlink_packet_generic::GenlMessage;
use netlink_packet_macsec::{
    MacsecAttribute, MacsecMessage, MacsecRxScAttribute, MacsecSaAttribute,
    MacsecSalt,
};

/// Replace key material in `msg` with zeros.
pub(crate) fn redact_message(
    msg: &mut NetlinkMessage<GenlMessage<MacsecMessage>>,
) {
    match &mut msg.payload {
        NetlinkPayload::InnerMessage(genl_msg) => {
            redact_attributes(&mut genl_msg.payload.attributes)
        }
        // Raw bytes of a request can not be redacted reliably.
        NetlinkPayload::Error(err_msg) => err_msg.header.clear(),
        NetlinkPayload::Overrun(bytes) => bytes.clear(),
        _ => (),
    }
}

fn redact_attributes(attributes: &mut [MacsecAttribute]) {
    for attribute in attributes {
        match attribute {
            MacsecAttribute::SaConfig(sa_attributes) => {
                redact_sa_attributes(sa_attributes)
            }
            MacsecAttribute::TxSaList(list) => {
                for sa in list {
                    redact_sa_attributes(&mut sa.attributes);
                }
            }
            MacsecAttribute::RxScList(list) => {
                for rxsc in list {
                    for attribute in &mut rxsc.attributes {
                        if let MacsecRxScAttribute::SaList(sa_list) = attribute
                        {
                            for sa in sa_list {
                                redact_sa_attributes(&mut sa.attributes);
                            }
                        }
                    }
                }
            }
            _ => (),
        }
    }
}

fn redact_sa_attributes(attributes: &mut [MacsecSaAttribute]) {
    for attribute in attributes {
        match attribute {
            MacsecSaAttribute::Key(key) => key.fill(0),
            MacsecSaAttribute::Salt(salt) => *salt = MacsecSalt::default(),
            _ => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{
        Emitable, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    };
    use netlink_packet_generic::GenlMessage;
    use netlink_packet_macsec::{
        MacsecAttribute, MacsecCmd, MacsecMessage, MacsecSaAttribute,
        MacsecSalt,
    };

    use super::*;

    fn request() -> NetlinkMessage<GenlMessage<MacsecMessage>> {
        NetlinkMessage::from(GenlMessage::from_payload(
            MacsecMessage::from_parts(
                MacsecCmd::AddTxSa,
                vec![
                    MacsecAttribute::IfIndex(3),
                    MacsecAttribute::SaConfig(vec![
                        MacsecSaAttribute::An(0),
                        MacsecSaAttribute::Key(vec![0x10; 16]),
                        MacsecSaAttribute::Salt(MacsecSalt::new([0x83; 12])),
                    ]),
                ],
            ),
        ))
    }

    #[test]
    fn key_material_is_zeroed() {
        let mut message = request();
        redact_message(&mut message);

        let NetlinkPayload::InnerMessage(genl_msg) = &message.payload else {
            panic!("unexpected payload {message:?}");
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
            matches!(
                attribute,
                MacsecSaAttribute::Salt(salt) if salt.as_bytes() == &[0u8; 12]
            )
        }));
    }

    #[test]
    fn echoed_request_is_dropped() {
        let mut error_message = netlink_packet_core::ErrorMessage::default();
        error_message.header = vec![0x10; 64];
        let mut message = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Error(error_message),
        );

        redact_message(&mut message);

        let NetlinkPayload::Error(error_message) = &message.payload else {
            panic!("unexpected payload {message:?}");
        };
        assert!(error_message.header.is_empty());
    }

    #[test]
    fn emitted_request_still_works() {
        let mut message = request();
        redact_message(&mut message);
        let mut bytes = Vec::new();
        message.emit(&mut bytes).unwrap();
        assert!(!bytes.is_empty());
    }
}
