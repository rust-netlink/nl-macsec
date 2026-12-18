// SPDX-License-Identifier: MIT

//! Remove key material from messages attached to errors.

use netlink_packet_core::{ErrorMessage, NetlinkMessage, NetlinkPayload};
use netlink_packet_generic::GenlMessage;
use netlink_packet_macsec::{
    MacSecAttribute, MacSecKey, MacSecMessage, MacSecRxScAttribute,
    MacSecSaAttribute, MacSecSalt,
};
use zeroize::Zeroize;

/// Replace key material in `msg` with zeros.
pub(crate) fn redact_message(
    msg: &mut NetlinkMessage<GenlMessage<MacSecMessage>>,
) {
    match &mut msg.payload {
        NetlinkPayload::InnerMessage(genl_msg) => {
            redact_attributes(&mut genl_msg.payload.attributes)
        }
        // Raw bytes of a request can not be redacted reliably.
        NetlinkPayload::Error(err_msg) => redact_error_message(err_msg),
        NetlinkPayload::Overrun(bytes) => bytes.zeroize(),
        _ => (),
    }
}

/// Remove echoed request bytes from an error message.
pub(crate) fn redact_error_message(err_msg: &mut ErrorMessage) {
    err_msg.original_request.zeroize();
}

/// Replace key material in a standalone MACsec message with zeros.
pub(crate) fn redact_macsec_message(message: &mut MacSecMessage) {
    redact_attributes(&mut message.attributes);
}

fn redact_attributes(attributes: &mut [MacSecAttribute]) {
    for attribute in attributes {
        match attribute {
            MacSecAttribute::SaConfig(sa_attributes) => {
                redact_sa_attributes(sa_attributes)
            }
            MacSecAttribute::TxSaList(list) => {
                for sa in list {
                    redact_sa_attributes(sa);
                }
            }
            MacSecAttribute::RxScList(list) => {
                for rxsc in list {
                    for attribute in rxsc {
                        if let MacSecRxScAttribute::SaList(sa_list) = attribute
                        {
                            for sa in sa_list {
                                redact_sa_attributes(sa);
                            }
                        }
                    }
                }
            }
            _ => (),
        }
    }
}

fn redact_sa_attributes(attributes: &mut [MacSecSaAttribute]) {
    for attribute in attributes {
        match attribute {
            MacSecSaAttribute::Key(key) => {
                let len = key.as_bytes().len();
                *key = MacSecKey::new(vec![0; len]);
            }
            MacSecSaAttribute::Salt(salt) => *salt = MacSecSalt::default(),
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
        MacSecAttribute, MacSecCmd, MacSecKey, MacSecMessage,
        MacSecRxScAttribute, MacSecSaAttribute, MacSecSalt, MacSecSci,
    };

    use super::*;

    fn request() -> NetlinkMessage<GenlMessage<MacSecMessage>> {
        let mut genl_msg =
            GenlMessage::from_payload(MacSecMessage::from_parts(
                MacSecCmd::AddTxSa,
                vec![
                    MacSecAttribute::IfIndex(3),
                    MacSecAttribute::SaConfig(vec![
                        MacSecSaAttribute::An(0),
                        MacSecSaAttribute::Key(MacSecKey::new(vec![0x10; 16])),
                        MacSecSaAttribute::Salt(MacSecSalt::new([0x83; 12])),
                    ]),
                ],
            ));
        genl_msg.set_resolved_family_id(1);
        NetlinkMessage::from(genl_msg)
    }

    #[test]
    fn key_material_is_zeroed() {
        let mut message = request();
        redact_message(&mut message);

        let NetlinkPayload::InnerMessage(genl_msg) = &message.payload else {
            panic!("unexpected payload {message:?}");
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
    fn nested_key_material_is_zeroed() {
        let mut genl_msg =
            GenlMessage::from_payload(MacSecMessage::from_parts(
                MacSecCmd::GetTxSc,
                vec![
                    MacSecAttribute::TxSaList(vec![vec![
                        MacSecSaAttribute::An(0),
                        MacSecSaAttribute::Key(MacSecKey::new(vec![0x11; 16])),
                        MacSecSaAttribute::Salt(MacSecSalt::new([0x83; 12])),
                    ]]),
                    MacSecAttribute::RxScList(vec![vec![
                        MacSecRxScAttribute::Sci(MacSecSci::from(9)),
                        MacSecRxScAttribute::SaList(vec![vec![
                            MacSecSaAttribute::An(0),
                            MacSecSaAttribute::Key(MacSecKey::new(vec![
                                0x22;
                                16
                            ])),
                            MacSecSaAttribute::Salt(MacSecSalt::new(
                                [0x84; 12],
                            )),
                        ]]),
                    ]]),
                ],
            ));
        genl_msg.set_resolved_family_id(1);
        let mut message = NetlinkMessage::from(genl_msg);

        redact_message(&mut message);

        let NetlinkPayload::InnerMessage(genl_msg) = &message.payload else {
            panic!("unexpected payload {message:?}");
        };
        let MacSecAttribute::TxSaList(tx_sa_list) =
            &genl_msg.payload.attributes[0]
        else {
            panic!("unexpected attribute");
        };
        assert!(tx_sa_list[0].iter().any(|attr| {
            matches!(attr, MacSecSaAttribute::Key(key) if key.as_bytes() == [0u8; 16])
        }));
        assert!(tx_sa_list[0].iter().any(|attr| {
            matches!(
                attr,
                MacSecSaAttribute::Salt(salt) if salt.as_bytes() == &[0u8; 12]
            )
        }));

        let MacSecAttribute::RxScList(rx_sc_list) =
            &genl_msg.payload.attributes[1]
        else {
            panic!("unexpected attribute");
        };
        let MacSecRxScAttribute::SaList(sa_list) = &rx_sc_list[0][1] else {
            panic!("unexpected attribute");
        };
        assert!(sa_list[0].iter().any(|attr| {
            matches!(attr, MacSecSaAttribute::Key(key) if key.as_bytes() == [0u8; 16])
        }));
        assert!(sa_list[0].iter().any(|attr| {
            matches!(
                attr,
                MacSecSaAttribute::Salt(salt) if salt.as_bytes() == &[0u8; 12]
            )
        }));
    }

    #[test]
    fn echoed_request_is_dropped() {
        let mut error_message = netlink_packet_core::ErrorMessage::default();
        error_message.original_request = vec![0x10; 64];
        let mut message = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Error(error_message),
        );

        redact_message(&mut message);

        let NetlinkPayload::Error(error_message) = &message.payload else {
            panic!("unexpected payload {message:?}");
        };
        assert!(error_message.original_request.is_empty());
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
