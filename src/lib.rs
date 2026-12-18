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
//! [NlMacSecHandle::get_all] returns the parsed [NlMacSecState] of every SecY.
//! Filter the returned vector by [NlMacSecState::ifindex] when needed.
//!
//! A desired state is applied with a single [NlMacSecHandle::apply] request:
//!
//! ```no_run
//! # #[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
//! # mod example {
//! use nl_macsec::{
//!     NlMacSecConfig, NlMacSecSaConfig, NlMacSecSaInstall, NlMacSecSaKey,
//!     NlMacSecSaKeyId,
//! };
//!
//! async fn apply_config() -> Result<(), Box<dyn std::error::Error>> {
//!     let (conn, handle, _) = nl_macsec::new_connection()?;
//!     tokio::spawn(conn);
//!
//!     let current = handle.get_all().await?;
//!     println!("{current:?}");
//!
//!     let mut config = NlMacSecConfig::new(3);
//!     let mut sa = NlMacSecSaConfig::new(0);
//!     sa.key_id = Some(NlMacSecSaKeyId::new([0x01; 16]));
//!     sa.install = Some(NlMacSecSaInstall::new(NlMacSecSaKey::new(vec![
//!         0x81; 16
//!     ])));
//!     sa.active = Some(true);
//!     config.tx_sa = Some(vec![sa]);
//!     handle.apply(config).execute().await?;
//!     Ok(())
//! }
//! # }
//! ```
//!
//! Key material in [NlMacSecSaConfig::install] is only used when an SA is
//! absent or its key ID changes. Reapplying the same configuration therefore
//! emits no messages. Change the key ID when rotating key material.
//!
//! The list fields [NlMacSecConfig::tx_sa], [NlMacSecConfig::rx_sc] and
//! [NlMacSecRxScConfig::sa_list] are left untouched when they are `None` and
//! describe the complete desired set when they are `Some`.
//! `Some(Vec::new())` removes all entries of that list.
//!
//! The offload mode is not part of [NlMacSecConfig] and is not reconciled by
//! [NlMacSecHandle::apply]. Change it separately with
//! [NlMacSecHandle::set_offload].
//!
//! Applying sends requests sequentially and is neither atomic nor
//! cancellation-safe. If execution stops early, earlier changes remain
//! applied; re-running the same configuration reconciles the remaining
//! difference.

mod config;
mod connection;
mod error;
mod handle;
mod key;
mod plan;
mod redact;

pub use genetlink;
pub use netlink_packet_core as packet_core;
pub use netlink_packet_generic as packet_generic;
pub use netlink_packet_macsec as packet_macsec;
pub use netlink_proto as proto;
pub use netlink_proto::sys;

#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
pub use self::connection::new_connection;
pub use self::{
    config::{
        MACSEC_SALT_LEN, NlMacSecConfig, NlMacSecRxScConfig, NlMacSecRxScState,
        NlMacSecRxScStats, NlMacSecSaConfig, NlMacSecSaInstall,
        NlMacSecSaState, NlMacSecSaStats, NlMacSecSecyState, NlMacSecSecyStats,
        NlMacSecState, NlMacSecTxScStats,
    },
    connection::{NlMacSecMessageStream, new_connection_with_socket},
    error::{NlMacSecError, NlMacSecErrorKind},
    handle::{
        NlMacSecApplyRequest, NlMacSecDumpRequest, NlMacSecGetRequest,
        NlMacSecHandle,
    },
    key::{NlMacSecSaKey, NlMacSecSaKeyId},
    plan::{NlMacSecApplyReport, NlMacSecPlan},
};

// Compile the examples of the README as doc tests.
#[cfg(all(
    doctest,
    any(feature = "tokio_socket", feature = "async_io_socket")
))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
