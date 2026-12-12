// SPDX-License-Identifier: MIT

//! This crate provides methods to manage MACsec secure channels and secure
//! associations via the generic netlink protocol, as the `ip macsec`
//! command of [iproute2](https://git.kernel.org/pub/scm/network/iproute2/iproute2.git)
//! does.
//!
//! The MACsec netdevice itself is created through rtnetlink, for example
//! with the `rtnetlink` crate. This crate only manages the SecY state
//! exposed by the `macsec` generic netlink family.
//!
//! [MacsecHandle::get_all] returns the parsed [MacsecState] of every SecY.
//! Filter the returned vector by [MacsecState::ifindex] when needed.
//!
//! A desired state is applied with a single [MacsecHandle::apply] call:
//!
//! ```no_run
//! use nl_macsec::{
//!     MacsecConfig, MacsecKey, MacsecKeyId, MacsecSaConfig, MacsecSaInstall,
//! };
//!
//! async fn apply_config() -> Result<(), Box<dyn std::error::Error>> {
//!     let (conn, handle, _) = nl_macsec::new_connection()?;
//!     tokio::spawn(conn);
//!
//!     let current = handle.get_all().await?;
//!     println!("{current:?}");
//!
//!     let mut config = MacsecConfig::new(3);
//!     let mut sa = MacsecSaConfig::new(0);
//!     sa.key_id = Some(MacsecKeyId::new([0x01; 16]));
//!     sa.install = Some(MacsecSaInstall::new(MacsecKey::new(vec![
//!         0x81; 16
//!     ])));
//!     sa.active = Some(true);
//!     config.tx_sa = Some(vec![sa]);
//!     handle.apply(&config).await?;
//!     Ok(())
//! }
//! ```
//!
//! Key material in [MacsecSaConfig::install] is only used when an SA is
//! absent or its key ID changes. Reapplying the same configuration therefore
//! emits no messages. Change the key ID when rotating key material.
//!
//! The list fields [MacsecConfig::tx_sa], [MacsecConfig::rx_sc] and
//! [MacsecRxScConfig::sa_list] are left untouched when they are `None` and
//! describe the complete desired set when they are `Some`.
//! `Some(Vec::new())` removes all entries of that list.

mod config;
mod connection;
mod error;
mod handle;
mod key;
mod redact;

#[doc(no_inline)]
pub use futures_channel::mpsc::UnboundedReceiver;
#[doc(no_inline)]
pub use genetlink::{GenetlinkError, RawGenlMessage};
#[doc(no_inline)]
pub use netlink_packet_core::NetlinkMessage;
#[doc(no_inline)]
pub use netlink_packet_generic::GenlMessage;
#[doc(no_inline)]
pub use netlink_packet_macsec::{
    MacSecCipherId, MacSecOffload, MacSecValidate, MacsecAttribute, MacsecCmd,
    MacsecMessage, MacsecOffloadAttribute, MacsecRxScAttribute,
    MacsecRxScEntry, MacsecRxScStatsAttribute, MacsecSaAttribute,
    MacsecSaEntry, MacsecSaStatsAttribute, MacsecSalt, MacsecSecyAttribute,
    MacsecSecyStatsAttribute, MacsecTxScStatsAttribute,
};
#[doc(no_inline)]
pub use netlink_proto::Connection;
#[doc(no_inline)]
pub use netlink_sys::SocketAddr;

#[cfg(feature = "tokio_socket")]
pub use self::connection::new_connection;
pub use self::{
    config::{
        MACSEC_SALT_LEN, MacsecConfig, MacsecRxScConfig, MacsecRxScState,
        MacsecRxScStats, MacsecSaConfig, MacsecSaInstall, MacsecSaState,
        MacsecSaStats, MacsecSecyState, MacsecSecyStats, MacsecState,
        MacsecTxScStats,
    },
    connection::new_connection_with_socket,
    error::{ErrorKind, MacsecError},
    handle::MacsecHandle,
    key::{MacsecKey, MacsecKeyId},
};

// Compile the examples of the README as doc tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
