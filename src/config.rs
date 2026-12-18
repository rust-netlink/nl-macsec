// SPDX-License-Identifier: MIT

use std::collections::HashSet;

use netlink_packet_macsec::{
    MacSecAttribute, MacSecCipherId, MacSecCmd, MacSecKey, MacSecKeyId,
    MacSecMessage, MacSecOffload, MacSecOffloadAttribute, MacSecRxScAttribute,
    MacSecRxScStatsAttribute, MacSecSaAttribute, MacSecSaStatsAttribute,
    MacSecSalt, MacSecSci, MacSecSecyAttribute, MacSecSecyStatsAttribute,
    MacSecTxScStatsAttribute, MacSecValidate,
};

use crate::{
    NlMacSecError, NlMacSecErrorKind,
    key::{NlMacSecSaKey, NlMacSecSaKeyId},
};

const MACSEC_NUM_AN: u8 = 4;
const MACSEC_KEYID_LEN: usize = 16;
pub const MACSEC_SALT_LEN: usize = 12;
const MACSEC_MAX_KEY_LEN: usize = 128;
const MACSEC_DEFAULT_CIPHER_ID: u64 = 0x0080_0200_0100_0001;

fn canonical_cipher_suite(cipher_suite: MacSecCipherId) -> MacSecCipherId {
    match cipher_suite {
        MacSecCipherId::Other(MACSEC_DEFAULT_CIPHER_ID) => {
            MacSecCipherId::GcmAes128
        }
        cipher_suite => cipher_suite,
    }
}

/// The configuration of a transmit secure association (TX SA), as accepted
/// by `ip macsec add|set|del DEV tx sa AN`.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub(crate) struct NlMacSecTxSa {
    /// The ifindex of the MACsec netdevice.
    pub ifindex: u32,
    /// The association number, 0..3.
    pub an: u8,
    /// The initial or next packet number.
    pub pn: Option<u64>,
    /// Use the 64-bit extended packet number (XPN) format.
    pub xpn: bool,
    /// The secure association key.
    pub key: Option<NlMacSecSaKey>,
    /// The key identifier, up to 16 bytes. The kernel stores exactly 16
    /// bytes, so the value is zero padded.
    pub key_id: Option<Vec<u8>>,
    /// The XPN salt, required for XPN cipher suites.
    pub salt: Option<MacSecSalt>,
    /// The XPN short secure channel identifier, required for XPN cipher
    /// suites.
    pub ssci: Option<u32>,
    /// Whether the association is active.
    pub active: Option<bool>,
}

impl NlMacSecTxSa {
    /// Create a TX SA configuration for `ifindex` and `an`.
    pub(crate) fn new(ifindex: u32, an: u8) -> Self {
        Self {
            ifindex,
            an,
            ..Default::default()
        }
    }

    /// Build the [MacSecMessage] of the `cmd` request for this TX SA.
    ///
    /// [MacSecCmd::AddTxSa] requires a key, a key ID and a non-zero PN.
    /// [MacSecCmd::UpdateTxSa] accepts only PN and active state; changing the
    /// key requires adding a new SA. [MacSecCmd::DeleteTxSa] sends only the AN.
    pub(crate) fn build(
        &self,
        cmd: MacSecCmd,
    ) -> Result<MacSecMessage, NlMacSecError> {
        match cmd {
            MacSecCmd::AddTxSa => {
                if self.pn.is_none() {
                    return Err(invalid_input(
                        "a non-zero packet number is required to add a TX SA",
                    ));
                }
            }
            MacSecCmd::UpdateTxSa | MacSecCmd::DeleteTxSa => (),
            _ => {
                return Err(invalid_input(
                    "the TX SA configuration only supports add, update and \
                     delete commands",
                ));
            }
        }

        let sa_config = build_sa_config(
            cmd,
            SaFields {
                an: self.an,
                pn: self.pn,
                xpn: self.xpn,
                key: self.key.as_ref().map(NlMacSecSaKey::as_bytes),
                key_id: self.key_id.as_deref(),
                salt: self.salt.as_ref().map(MacSecSalt::as_bytes),
                ssci: self.ssci,
                active: self.active,
            },
        )?;

        Ok(MacSecMessage::from_parts(
            cmd,
            vec![
                MacSecAttribute::IfIndex(self.ifindex),
                MacSecAttribute::SaConfig(sa_config),
            ],
        ))
    }
}

/// The configuration of a receive secure channel (RX SC), as accepted by
/// `ip macsec add|set|del DEV rx SCI`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub(crate) struct NlMacSecRxSc {
    /// The ifindex of the MACsec netdevice.
    pub ifindex: u32,
    /// The secure channel identifier of the peer.
    pub sci: u64,
    /// Whether the secure channel is active. The kernel defaults to active
    /// when the attribute is omitted on add.
    pub active: Option<bool>,
}

impl NlMacSecRxSc {
    /// Create an RX SC configuration for `ifindex` and `sci`.
    pub(crate) fn new(ifindex: u32, sci: u64) -> Self {
        Self {
            ifindex,
            sci,
            ..Default::default()
        }
    }

    /// Build the [MacSecMessage] of the `cmd` request for this RX SC.
    pub(crate) fn build(
        &self,
        cmd: MacSecCmd,
    ) -> Result<MacSecMessage, NlMacSecError> {
        match cmd {
            MacSecCmd::AddRxSc
            | MacSecCmd::UpdateRxSc
            | MacSecCmd::DeleteRxSc => (),
            _ => {
                return Err(invalid_input(
                    "the RX SC configuration only supports add, update and \
                     delete commands",
                ));
            }
        }

        let mut rxsc_attrs =
            vec![MacSecRxScAttribute::Sci(MacSecSci::from(self.sci))];
        if cmd != MacSecCmd::DeleteRxSc
            && let Some(active) = self.active
        {
            rxsc_attrs.push(MacSecRxScAttribute::Active(active));
        }

        Ok(MacSecMessage::from_parts(
            cmd,
            vec![
                MacSecAttribute::IfIndex(self.ifindex),
                MacSecAttribute::RxScConfig(rxsc_attrs),
            ],
        ))
    }
}

/// The configuration of a receive secure association (RX SA), as accepted
/// by `ip macsec add|set|del DEV rx SCI sa AN`.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub(crate) struct NlMacSecRxSa {
    /// The ifindex of the MACsec netdevice.
    pub ifindex: u32,
    /// The secure channel identifier of the peer.
    pub sci: u64,
    /// The association number, 0..3.
    pub an: u8,
    /// The initial or next packet number.
    pub pn: Option<u64>,
    /// Use the 64-bit extended packet number (XPN) format.
    pub xpn: bool,
    /// The secure association key.
    pub key: Option<NlMacSecSaKey>,
    /// The key identifier, up to 16 bytes. The kernel stores exactly 16
    /// bytes, so the value is zero padded.
    pub key_id: Option<Vec<u8>>,
    /// The XPN salt, required for XPN cipher suites.
    pub salt: Option<MacSecSalt>,
    /// The XPN short secure channel identifier, required for XPN cipher
    /// suites.
    pub ssci: Option<u32>,
    /// Whether the association is active.
    pub active: Option<bool>,
}

impl NlMacSecRxSa {
    /// Create an RX SA configuration for `ifindex`, `sci` and `an`.
    pub(crate) fn new(ifindex: u32, sci: u64, an: u8) -> Self {
        Self {
            ifindex,
            sci,
            an,
            ..Default::default()
        }
    }

    /// Build the [MacSecMessage] of the `cmd` request for this RX SA.
    ///
    /// [MacSecCmd::AddRxSa] requires a key and a key ID. The PN and active
    /// state are optional. [MacSecCmd::UpdateRxSa] accepts only PN and active
    /// state; changing the key requires adding a new SA.
    pub(crate) fn build(
        &self,
        cmd: MacSecCmd,
    ) -> Result<MacSecMessage, NlMacSecError> {
        match cmd {
            MacSecCmd::AddRxSa
            | MacSecCmd::UpdateRxSa
            | MacSecCmd::DeleteRxSa => (),
            _ => {
                return Err(invalid_input(
                    "the RX SA configuration only supports add, update and \
                     delete commands",
                ));
            }
        }

        let sa_config = build_sa_config(
            cmd,
            SaFields {
                an: self.an,
                pn: self.pn,
                xpn: self.xpn,
                key: self.key.as_ref().map(NlMacSecSaKey::as_bytes),
                key_id: self.key_id.as_deref(),
                salt: self.salt.as_ref().map(MacSecSalt::as_bytes),
                ssci: self.ssci,
                active: self.active,
            },
        )?;

        Ok(MacSecMessage::from_parts(
            cmd,
            vec![
                MacSecAttribute::IfIndex(self.ifindex),
                MacSecAttribute::RxScConfig(vec![MacSecRxScAttribute::Sci(
                    MacSecSci::from(self.sci),
                )]),
                MacSecAttribute::SaConfig(sa_config),
            ],
        ))
    }
}

/// The configuration of the MACsec offload mode, as accepted by
/// `ip macsec offload DEV off|phy|mac`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) struct NlMacSecOffloadUpdate {
    /// The ifindex of the MACsec netdevice.
    pub ifindex: u32,
    /// The offload mode.
    pub offload: MacSecOffload,
}

impl NlMacSecOffloadUpdate {
    /// Create an offload configuration for `ifindex`.
    pub(crate) fn new(ifindex: u32, offload: MacSecOffload) -> Self {
        Self { ifindex, offload }
    }

    /// Build the [MacSecMessage] of the offload update request.
    pub(crate) fn build(&self) -> MacSecMessage {
        MacSecMessage::from_parts(
            MacSecCmd::UpdateOffload,
            vec![
                MacSecAttribute::IfIndex(self.ifindex),
                MacSecAttribute::Offload(vec![MacSecOffloadAttribute::Type(
                    self.offload,
                )]),
            ],
        )
    }
}

/// Build the offload update request for `current` when the mode must change.
///
/// The kernel only permits changing the offload mode while the MACsec
/// interface is down and has no configured TX SAs or RX SCs. Existing rules
/// are checked here; link state is enforced by the kernel.
pub(crate) fn offload_update_message(
    current: &NlMacSecState,
    offload: MacSecOffload,
) -> Result<Option<MacSecMessage>, NlMacSecError> {
    if current.secy.offload == Some(offload) {
        return Ok(None);
    }
    if !current.tx_sa.is_empty() || !current.rx_sc.is_empty() {
        return Err(invalid_input(
            "changing the MACsec offload mode requires a down interface with \
             no TX SAs or RX SCs",
        ));
    }
    Ok(Some(
        NlMacSecOffloadUpdate::new(current.ifindex, offload).build(),
    ))
}

struct SaFields<'a> {
    an: u8,
    pn: Option<u64>,
    xpn: bool,
    key: Option<&'a [u8]>,
    key_id: Option<&'a [u8]>,
    salt: Option<&'a [u8; MACSEC_SALT_LEN]>,
    ssci: Option<u32>,
    active: Option<bool>,
}

fn build_sa_config(
    cmd: MacSecCmd,
    fields: SaFields<'_>,
) -> Result<Vec<MacSecSaAttribute>, NlMacSecError> {
    if fields.an >= MACSEC_NUM_AN {
        return Err(invalid_input("the association number must be 0..3"));
    }

    let mut attrs = vec![MacSecSaAttribute::An(fields.an)];

    if cmd == MacSecCmd::DeleteTxSa || cmd == MacSecCmd::DeleteRxSa {
        return Ok(attrs);
    }

    let update = cmd == MacSecCmd::UpdateTxSa || cmd == MacSecCmd::UpdateRxSa;
    if update
        && (fields.key.is_some()
            || fields.key_id.is_some()
            || fields.salt.is_some()
            || fields.ssci.is_some())
    {
        return Err(invalid_input(
            "a key, key ID, SSCI and salt can not be changed on an existing \
             SA, add a new SA instead",
        ));
    }

    if let Some(pn) = fields.pn {
        if pn == 0 {
            return Err(invalid_input("the packet number must not be zero"));
        }
        if fields.xpn {
            attrs.push(MacSecSaAttribute::Pn64(pn));
        } else if let Ok(pn) = u32::try_from(pn) {
            attrs.push(MacSecSaAttribute::Pn32(pn));
        } else {
            return Err(invalid_input(
                "the packet number does not fit into 32 bits, use XPN",
            ));
        }
    } else if cmd == MacSecCmd::AddTxSa {
        return Err(invalid_input(
            "a non-zero packet number is required to add a TX SA",
        ));
    }

    if !update {
        let key =
            fields.key.filter(|key| !key.is_empty()).ok_or_else(|| {
                invalid_input("the secure association key is required")
            })?;
        if key.len() > MACSEC_MAX_KEY_LEN {
            return Err(invalid_input(
                "the secure association key is too long",
            ));
        }

        let key_id = fields.key_id.ok_or_else(|| {
            invalid_input("the secure association key ID is required")
        })?;
        if key_id.len() > MACSEC_KEYID_LEN {
            return Err(invalid_input(
                "the secure association key ID is too long",
            ));
        }

        if fields.xpn {
            let salt = fields.salt.ok_or_else(|| {
                invalid_input("the XPN salt is required for an XPN SA")
            })?;
            let ssci = fields.ssci.ok_or_else(|| {
                invalid_input("the SSCI is required for an XPN SA")
            })?;
            attrs.push(MacSecSaAttribute::Salt(MacSecSalt::new(*salt)));
            attrs.push(MacSecSaAttribute::Ssci(ssci));
        } else if fields.salt.is_some() || fields.ssci.is_some() {
            return Err(invalid_input(
                "the salt and SSCI are only valid for an XPN SA",
            ));
        }

        attrs.push(MacSecSaAttribute::KeyId(pad_key_id(key_id)));
        attrs.push(MacSecSaAttribute::Key(MacSecKey::new(key.to_vec())));
    }

    if let Some(active) = fields.active {
        attrs.push(MacSecSaAttribute::Active(active));
    }

    Ok(attrs)
}

fn pad_key_id(key_id: &[u8]) -> MacSecKeyId {
    let mut padded = [0; MACSEC_KEYID_LEN];
    padded[..key_id.len()].copy_from_slice(key_id);
    MacSecKeyId::new(padded)
}

fn invalid_input(msg: &str) -> NlMacSecError {
    NlMacSecError::new(NlMacSecErrorKind::InvalidInput, msg)
}

/// A desired MACsec configuration.
///
/// The MACsec netdevice itself and its read-only SecY properties are
/// configured through rtnetlink. This type only expresses the writable
/// state managed by the `macsec` generic netlink family.
///
/// The list fields [NlMacSecConfig::tx_sa], [NlMacSecConfig::rx_sc] and
/// [NlMacSecRxScConfig::sa_list] are complete desired sets when they are
/// `Some`, and are left untouched when they are `None`.
/// `Some(Vec::new())` therefore removes all entries of that list.
///
/// The offload mode is not part of this aggregate configuration. Change it
/// separately with [crate::NlMacSecHandle::set_offload].
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct NlMacSecConfig {
    /// The ifindex of the MACsec netdevice.
    pub ifindex: u32,
    /// The TX SAs of the transmit secure channel.
    ///
    /// `None` leaves the current TX SAs untouched. `Some(list)` describes
    /// the complete desired set: TX SAs missing from `list` are deleted,
    /// listed SAs are added or updated, and `Some(Vec::new())` deletes all
    /// TX SAs.
    pub tx_sa: Option<Vec<NlMacSecSaConfig>>,
    /// The receive secure channels and their associations.
    ///
    /// `None` leaves the current RX SCs untouched. `Some(list)` describes
    /// the complete desired set: RX SCs missing from `list` are deleted,
    /// listed SCs are added or updated, and `Some(Vec::new())` deletes all
    /// RX SCs.
    pub rx_sc: Option<Vec<NlMacSecRxScConfig>>,
}

impl NlMacSecConfig {
    /// Create a configuration for the MACsec netdevice with `ifindex`.
    ///
    /// List fields are `None`, so applying this configuration leaves the
    /// current state unchanged.
    pub fn new(ifindex: u32) -> Self {
        Self {
            ifindex,
            ..Default::default()
        }
    }

    /// Create a configuration representing the observable state in `state`.
    ///
    /// The returned configuration contains no key material and no initial
    /// packet number. It does not include the offload mode, which is not
    /// reconciled by [crate::NlMacSecHandle::apply]. Applying it against
    /// `state` generates no messages.
    pub fn from_state(state: &NlMacSecState) -> Self {
        Self {
            ifindex: state.ifindex,
            tx_sa: Some(
                state
                    .tx_sa
                    .iter()
                    .map(|sa| NlMacSecSaConfig {
                        an: sa.an,
                        active: sa.active,
                        key_id: Some(sa.key_id),
                        ssci: sa.ssci,
                        install: None,
                    })
                    .collect(),
            ),
            rx_sc: Some(
                state
                    .rx_sc
                    .iter()
                    .map(|sc| NlMacSecRxScConfig {
                        sci: sc.sci,
                        active: sc.active,
                        sa_list: Some(
                            sc.sa_list
                                .iter()
                                .map(|sa| NlMacSecSaConfig {
                                    an: sa.an,
                                    active: sa.active,
                                    key_id: Some(sa.key_id),
                                    ssci: sa.ssci,
                                    install: None,
                                })
                                .collect(),
                        ),
                    })
                    .collect(),
            ),
        }
    }
}

/// A MACsec SecY state reported by the kernel.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct NlMacSecState {
    /// The ifindex of the MACsec netdevice.
    pub ifindex: u32,
    /// The SecY properties.
    pub secy: NlMacSecSecyState,
    /// The TX SAs of the transmit secure channel.
    pub tx_sa: Vec<NlMacSecSaState>,
    /// The receive secure channels and their associations.
    pub rx_sc: Vec<NlMacSecRxScState>,
    /// SecY statistics.
    pub secy_stats: NlMacSecSecyStats,
    /// Transmit secure channel statistics.
    pub tx_sc_stats: NlMacSecTxScStats,
}

impl NlMacSecState {
    /// The key length required by the cipher suite, when known.
    pub fn key_len(&self) -> Option<usize> {
        self.secy.key_len()
    }

    /// Whether the SecY uses an XPN cipher suite.
    pub fn is_xpn(&self) -> bool {
        self.secy.is_xpn()
    }
}

/// The SecY level properties reported by the `macsec` generic netlink
/// family.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NlMacSecSecyState {
    /// The transmit secure channel identifier.
    pub sci: u64,
    /// The transmit association currently selected for encoding.
    pub encoding_sa: u8,
    /// The replay window, when replay protection is enabled.
    pub window: Option<u32>,
    /// The cipher suite.
    pub cipher_suite: MacSecCipherId,
    /// The ICV length.
    pub icv_len: u8,
    /// Whether frames are protected.
    pub protect: bool,
    /// Whether replay protection is enabled.
    pub replay: bool,
    /// The validation mode.
    pub validate: MacSecValidate,
    /// Whether transmitted frames are encrypted.
    pub encrypt: bool,
    /// Whether the SCI is included in the SecTAG.
    pub send_sci: bool,
    /// Whether the end-station bit is set.
    pub end_station: bool,
    /// Whether the single-copy-broadcast bit is set.
    pub scb: bool,
    /// Whether the SecY is operational.
    pub operational: bool,
    /// The offload mode.
    pub offload: Option<MacSecOffload>,
}

impl NlMacSecSecyState {
    /// The key length required by the cipher suite, when known.
    pub fn key_len(&self) -> Option<usize> {
        match canonical_cipher_suite(self.cipher_suite) {
            MacSecCipherId::GcmAes128 | MacSecCipherId::GcmAesXpn128 => {
                Some(16)
            }
            MacSecCipherId::GcmAes256 | MacSecCipherId::GcmAesXpn256 => {
                Some(32)
            }
            _ => None,
        }
    }

    /// Whether the SecY uses an XPN cipher suite.
    pub fn is_xpn(&self) -> bool {
        matches!(
            self.cipher_suite,
            MacSecCipherId::GcmAesXpn128 | MacSecCipherId::GcmAesXpn256
        )
    }
}

impl Default for NlMacSecSecyState {
    fn default() -> Self {
        Self {
            sci: 0,
            encoding_sa: 0,
            window: None,
            cipher_suite: MacSecCipherId::GcmAes128,
            icv_len: 0,
            protect: false,
            replay: false,
            validate: MacSecValidate::Disabled,
            encrypt: false,
            send_sci: false,
            end_station: false,
            scb: false,
            operational: false,
            offload: None,
        }
    }
}

/// A desired transmit or receive secure association.
///
/// Only observable properties are reconciled. The packet number and key
/// material are install-time inputs and are never changed by
/// [crate::NlMacSecHandle::apply].
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct NlMacSecSaConfig {
    /// The association number, 0..3.
    pub an: u8,
    /// Whether the association is active.
    pub active: Option<bool>,
    /// The key identifier.
    ///
    /// The key ID identifies the installed key material. When it differs
    /// from the current state, `install` must be present and the SA is
    /// replaced. When it matches, `install` is ignored.
    pub key_id: Option<NlMacSecSaKeyId>,
    /// The XPN short secure channel identifier.
    ///
    /// The SSCI is observable and cannot be changed on an existing SA
    /// without replacing it.
    pub ssci: Option<u32>,
    /// Key material used when the SA is created or replaced.
    ///
    /// This is not part of the reconciled state. It is ignored when an SA
    /// with the same key ID already exists.
    pub install: Option<NlMacSecSaInstall>,
}

impl NlMacSecSaConfig {
    /// Create an empty SA configuration for `an`.
    pub fn new(an: u8) -> Self {
        Self {
            an,
            ..Default::default()
        }
    }
}

/// Key material used to install a secure association.
///
/// The kernel never reports keys or salts, so this type is only consulted
/// when an SA is absent or its key ID differs from the current state.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct NlMacSecSaInstall {
    /// The secure association key.
    pub key: NlMacSecSaKey,
    /// The XPN salt, required for XPN cipher suites.
    pub salt: Option<MacSecSalt>,
    /// The initial packet number.
    ///
    /// Defaults to 1 when omitted. It is only used when the SA is added
    /// or replaced.
    pub initial_pn: Option<u64>,
}

impl NlMacSecSaInstall {
    /// Create install material from `key`.
    pub fn new(key: NlMacSecSaKey) -> Self {
        Self {
            key,
            salt: None,
            initial_pn: None,
        }
    }

    /// Set the XPN salt.
    pub fn salt(mut self, salt: MacSecSalt) -> Self {
        self.salt = Some(salt);
        self
    }

    /// Set the initial packet number.
    pub fn initial_pn(mut self, pn: u64) -> Self {
        self.initial_pn = Some(pn);
        self
    }
}

/// A desired receive secure channel.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct NlMacSecRxScConfig {
    /// The secure channel identifier of the peer.
    pub sci: u64,
    /// Whether the secure channel is active.
    pub active: Option<bool>,
    /// The receive secure associations.
    ///
    /// `None` leaves the current SAs untouched. `Some(list)` describes the
    /// complete desired set: SAs missing from `list` are deleted, listed
    /// SAs are added or updated, and `Some(Vec::new())` deletes all SAs
    /// while keeping the secure channel.
    pub sa_list: Option<Vec<NlMacSecSaConfig>>,
}

impl NlMacSecRxScConfig {
    /// Create an empty RX SC configuration for `sci`.
    pub fn new(sci: u64) -> Self {
        Self {
            sci,
            ..Default::default()
        }
    }
}

/// A transmit or receive secure association reported by the kernel.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct NlMacSecSaState {
    /// The association number, 0..3.
    pub an: u8,
    /// The next packet number.
    pub pn: Option<u64>,
    /// The XPN short secure channel identifier.
    pub ssci: Option<u32>,
    /// Whether the association is active.
    pub active: Option<bool>,
    /// The key identifier.
    pub key_id: NlMacSecSaKeyId,
    /// Per-SA statistics.
    pub stats: NlMacSecSaStats,
}

/// A receive secure channel reported by the kernel.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct NlMacSecRxScState {
    /// The secure channel identifier of the peer.
    pub sci: u64,
    /// Whether the secure channel is active.
    pub active: Option<bool>,
    /// The receive secure associations.
    pub sa_list: Vec<NlMacSecSaState>,
    /// Per-RX-SC statistics.
    pub stats: NlMacSecRxScStats,
}

/// Per-SecY statistics.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct NlMacSecSecyStats {
    pub out_pkts_untagged: u64,
    pub in_pkts_untagged: u64,
    pub out_pkts_too_long: u64,
    pub in_pkts_no_tag: u64,
    pub in_pkts_bad_tag: u64,
    pub in_pkts_unknown_sci: u64,
    pub in_pkts_no_sci: u64,
    pub in_pkts_overrun: u64,
}

/// Per-TX-SC statistics.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct NlMacSecTxScStats {
    pub out_pkts_protected: u64,
    pub out_pkts_encrypted: u64,
    pub out_octets_protected: u64,
    pub out_octets_encrypted: u64,
}

/// Per-RX-SC statistics.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct NlMacSecRxScStats {
    pub in_octets_validated: u64,
    pub in_octets_decrypted: u64,
    pub in_pkts_unchecked: u64,
    pub in_pkts_delayed: u64,
    pub in_pkts_ok: u64,
    pub in_pkts_invalid: u64,
    pub in_pkts_late: u64,
    pub in_pkts_not_valid: u64,
    pub in_pkts_not_using_sa: u64,
    pub in_pkts_unused_sa: u64,
}

/// Per-SA statistics.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct NlMacSecSaStats {
    pub in_pkts_ok: u64,
    pub in_pkts_invalid: u64,
    pub in_pkts_not_valid: u64,
    pub in_pkts_not_using_sa: u64,
    pub in_pkts_unused_sa: u64,
    pub out_pkts_protected: u64,
    pub out_pkts_encrypted: u64,
}

impl NlMacSecConfig {
    /// Convert the difference between `self` and `current` into the MACsec
    /// generic-netlink messages which make the kernel state match `self`.
    ///
    /// A complete SecY configuration requires multiple messages: the kernel
    /// has no bulk-replace command.
    ///
    /// TX SAs, RX SCs and RX SAs are only touched when their `Option` is
    /// `Some`: `None` leaves the current state untouched, while a `Some`
    /// list is the complete desired set and therefore deletes entries which
    /// are not listed. `Some(Vec::new())` deletes all entries of that list.
    ///
    /// Existing SAs are matched by AN (within the SC for RX SAs). The
    /// current state determines the XPN encoding and key length. Read-only
    /// SecY properties, including the offload mode, are not applied; use
    /// [crate::NlMacSecHandle::set_offload] for the latter.
    ///
    /// [NlMacSecSaConfig::install] is only used when the SA is absent or its
    /// key ID differs from the current state. When the key ID matches,
    /// `install` is ignored, so reapplying a configuration does not replace
    /// the SA. Change the key ID when rotating key material. The packet
    /// number is only used when the SA is added or replaced; the PN of an
    /// existing SA is never changed.
    pub(crate) fn to_messages(
        &self,
        current: &NlMacSecState,
    ) -> Result<Vec<MacSecMessage>, NlMacSecError> {
        let desired = self;
        if desired.ifindex != current.ifindex {
            return Err(invalid_input(
                "the desired and current configurations have different \
                 ifindex values",
            ));
        }

        validate_lists(desired)?;

        let mut messages = Vec::new();

        let xpn = current.is_xpn();
        let key_len = current.secy.key_len();

        if let Some(tx_sa) = &desired.tx_sa {
            messages.extend(tx_sa_messages(
                desired.ifindex,
                key_len,
                tx_sa,
                &current.tx_sa,
                xpn,
            )?);
        }

        if let Some(rx_sc) = &desired.rx_sc {
            messages.extend(rx_sc_messages(
                desired.ifindex,
                key_len,
                rx_sc,
                &current.rx_sc,
                xpn,
            )?);
        }

        Ok(messages)
    }
}

fn validate_lists(config: &NlMacSecConfig) -> Result<(), NlMacSecError> {
    if let Some(tx_sa) = &config.tx_sa {
        validate_unique_ans("TX SA", tx_sa)?;
    }
    if let Some(rx_sc) = &config.rx_sc {
        let mut scis = HashSet::new();
        for sc in rx_sc {
            if !scis.insert(sc.sci) {
                return Err(invalid_input(
                    "the desired RX SC list contains duplicate SCI values",
                ));
            }
            if let Some(sa_list) = &sc.sa_list {
                validate_unique_ans("RX SA", sa_list)?;
            }
        }
    }
    Ok(())
}

fn validate_unique_ans(
    kind: &str,
    sa_list: &[NlMacSecSaConfig],
) -> Result<(), NlMacSecError> {
    let mut ans = HashSet::new();
    for sa in sa_list {
        if !ans.insert(sa.an) {
            return Err(invalid_input(&format!(
                "the desired {kind} list contains duplicate AN {}",
                sa.an
            )));
        }
    }
    Ok(())
}

fn validate_key(
    key_len: Option<usize>,
    sa: &NlMacSecSaConfig,
) -> Result<(), NlMacSecError> {
    let Some(install) = &sa.install else {
        return Ok(());
    };
    if let Some(expected) = key_len
        && install.key.len() != expected
    {
        return Err(invalid_input(&format!(
            "the secure association key must be {expected} bytes for the \
             current cipher suite, got {}",
            install.key.len()
        )));
    }
    Ok(())
}

fn sa_needs_replacement(
    wanted: &NlMacSecSaConfig,
    current: &NlMacSecSaState,
    xpn: bool,
) -> Result<bool, NlMacSecError> {
    if wanted.install.is_some() && wanted.key_id.is_none() {
        return Err(invalid_input(
            "installing or replacing an SA requires its key ID",
        ));
    }

    let key_id_changed =
        wanted.key_id.is_some_and(|key_id| key_id != current.key_id);

    if !key_id_changed {
        if wanted.ssci.is_some_and(|ssci| Some(ssci) != current.ssci) {
            return Err(invalid_input(
                "changing the SSCI of an existing SA requires replacing it",
            ));
        }
        return Ok(false);
    }

    let Some(install) = &wanted.install else {
        return Err(invalid_input(
            "changing the key ID of an existing SA requires its key",
        ));
    };

    if xpn && (install.salt.is_none() || wanted.ssci.or(current.ssci).is_none())
    {
        return Err(invalid_input(
            "replacing an XPN SA requires its salt and SSCI",
        ));
    }

    Ok(true)
}

fn tx_sa_replacement(
    ifindex: u32,
    wanted: &NlMacSecSaConfig,
    current: &NlMacSecSaState,
    xpn: bool,
) -> Result<NlMacSecTxSa, NlMacSecError> {
    let install = wanted
        .install
        .as_ref()
        .ok_or_else(|| invalid_input("replacing a TX SA requires its key"))?;
    let key_id = wanted.key_id.ok_or_else(|| {
        invalid_input("replacing a TX SA requires its key ID")
    })?;
    Ok(NlMacSecTxSa {
        ifindex,
        an: wanted.an,
        pn: install.initial_pn.or(Some(1)),
        xpn,
        key: Some(install.key.clone()),
        key_id: Some(key_id.as_bytes().to_vec()),
        salt: install.salt.clone(),
        ssci: wanted.ssci.or(current.ssci),
        active: wanted.active.or(current.active),
    })
}

fn rx_sa_replacement(
    ifindex: u32,
    sci: u64,
    wanted: &NlMacSecSaConfig,
    current: &NlMacSecSaState,
    xpn: bool,
) -> Result<NlMacSecRxSa, NlMacSecError> {
    let install = wanted
        .install
        .as_ref()
        .ok_or_else(|| invalid_input("replacing an RX SA requires its key"))?;
    let key_id = wanted.key_id.ok_or_else(|| {
        invalid_input("replacing an RX SA requires its key ID")
    })?;
    Ok(NlMacSecRxSa {
        ifindex,
        sci,
        an: wanted.an,
        pn: install.initial_pn.or(Some(1)),
        xpn,
        key: Some(install.key.clone()),
        key_id: Some(key_id.as_bytes().to_vec()),
        salt: install.salt.clone(),
        ssci: wanted.ssci.or(current.ssci),
        active: wanted.active.or(current.active),
    })
}

fn tx_sa_messages(
    ifindex: u32,
    key_len: Option<usize>,
    desired: &[NlMacSecSaConfig],
    current: &[NlMacSecSaState],
    xpn: bool,
) -> Result<Vec<MacSecMessage>, NlMacSecError> {
    let mut messages = Vec::new();

    for current_sa in current {
        if desired.iter().any(|sa| sa.an == current_sa.an) {
            continue;
        }
        if current_sa.active == Some(true) {
            let mut deactivate = NlMacSecTxSa::new(ifindex, current_sa.an);
            deactivate.active = Some(false);
            messages.push(deactivate.build(MacSecCmd::UpdateTxSa)?);
        }
        messages.push(
            NlMacSecTxSa::new(ifindex, current_sa.an)
                .build(MacSecCmd::DeleteTxSa)?,
        );
    }

    for wanted in desired {
        match current.iter().find(|sa| sa.an == wanted.an) {
            None => {
                validate_key(key_len, wanted)?;
                messages.push(
                    tx_sa_from_config(ifindex, wanted, xpn)?
                        .build(MacSecCmd::AddTxSa)?,
                );
            }
            Some(current_sa) => {
                if sa_needs_replacement(wanted, current_sa, xpn)? {
                    validate_key(key_len, wanted)?;
                    if current_sa.active == Some(true) {
                        let mut deactivate =
                            NlMacSecTxSa::new(ifindex, wanted.an);
                        deactivate.active = Some(false);
                        messages.push(deactivate.build(MacSecCmd::UpdateTxSa)?);
                    }
                    messages.push(
                        NlMacSecTxSa::new(ifindex, wanted.an)
                            .build(MacSecCmd::DeleteTxSa)?,
                    );
                    messages.push(
                        tx_sa_replacement(ifindex, wanted, current_sa, xpn)?
                            .build(MacSecCmd::AddTxSa)?,
                    );
                } else if wanted.active.is_some()
                    && wanted.active != current_sa.active
                {
                    let mut update = NlMacSecTxSa::new(ifindex, wanted.an);
                    update.xpn = xpn;
                    update.active = wanted.active;
                    messages.push(update.build(MacSecCmd::UpdateTxSa)?);
                }
            }
        }
    }

    Ok(messages)
}

fn rx_sc_messages(
    ifindex: u32,
    key_len: Option<usize>,
    desired: &[NlMacSecRxScConfig],
    current: &[NlMacSecRxScState],
    xpn: bool,
) -> Result<Vec<MacSecMessage>, NlMacSecError> {
    let mut messages = Vec::new();

    for current_sc in current {
        if desired.iter().any(|sc| sc.sci == current_sc.sci) {
            continue;
        }
        messages.push(
            NlMacSecRxSc::new(ifindex, current_sc.sci)
                .build(MacSecCmd::DeleteRxSc)?,
        );
    }

    for wanted_sc in desired {
        let current_sc = current.iter().find(|sc| sc.sci == wanted_sc.sci);

        match current_sc {
            None => {
                let mut new_sc = NlMacSecRxSc::new(ifindex, wanted_sc.sci);
                new_sc.active = wanted_sc.active;
                messages.push(new_sc.build(MacSecCmd::AddRxSc)?);
            }
            Some(current_sc) => {
                if wanted_sc.active.is_some()
                    && wanted_sc.active != current_sc.active
                {
                    let mut update = NlMacSecRxSc::new(ifindex, wanted_sc.sci);
                    update.active = wanted_sc.active;
                    messages.push(update.build(MacSecCmd::UpdateRxSc)?);
                }
            }
        }

        if let Some(wanted_sas) = &wanted_sc.sa_list {
            let current_sas =
                current_sc.map(|sc| sc.sa_list.as_slice()).unwrap_or(&[]);
            messages.extend(rx_sa_messages(
                ifindex,
                key_len,
                wanted_sc.sci,
                wanted_sas,
                current_sas,
                xpn,
            )?);
        }
    }

    Ok(messages)
}

fn rx_sa_messages(
    ifindex: u32,
    key_len: Option<usize>,
    sci: u64,
    desired: &[NlMacSecSaConfig],
    current: &[NlMacSecSaState],
    xpn: bool,
) -> Result<Vec<MacSecMessage>, NlMacSecError> {
    let mut messages = Vec::new();

    for current_sa in current {
        if desired.iter().any(|sa| sa.an == current_sa.an) {
            continue;
        }
        if current_sa.active == Some(true) {
            let mut deactivate = NlMacSecRxSa::new(ifindex, sci, current_sa.an);
            deactivate.active = Some(false);
            messages.push(deactivate.build(MacSecCmd::UpdateRxSa)?);
        }
        messages.push(
            NlMacSecRxSa::new(ifindex, sci, current_sa.an)
                .build(MacSecCmd::DeleteRxSa)?,
        );
    }

    for wanted in desired {
        match current.iter().find(|sa| sa.an == wanted.an) {
            None => {
                validate_key(key_len, wanted)?;
                messages.push(
                    rx_sa_from_config(ifindex, sci, wanted, xpn)?
                        .build(MacSecCmd::AddRxSa)?,
                );
            }
            Some(current_sa) => {
                if sa_needs_replacement(wanted, current_sa, xpn)? {
                    validate_key(key_len, wanted)?;
                    if current_sa.active == Some(true) {
                        let mut deactivate =
                            NlMacSecRxSa::new(ifindex, sci, wanted.an);
                        deactivate.active = Some(false);
                        messages.push(deactivate.build(MacSecCmd::UpdateRxSa)?);
                    }
                    messages.push(
                        NlMacSecRxSa::new(ifindex, sci, wanted.an)
                            .build(MacSecCmd::DeleteRxSa)?,
                    );
                    messages.push(
                        rx_sa_replacement(
                            ifindex, sci, wanted, current_sa, xpn,
                        )?
                        .build(MacSecCmd::AddRxSa)?,
                    );
                } else if wanted.active.is_some()
                    && wanted.active != current_sa.active
                {
                    let mut update = NlMacSecRxSa::new(ifindex, sci, wanted.an);
                    update.xpn = xpn;
                    update.active = wanted.active;
                    messages.push(update.build(MacSecCmd::UpdateRxSa)?);
                }
            }
        }
    }

    Ok(messages)
}

fn tx_sa_from_config(
    ifindex: u32,
    config: &NlMacSecSaConfig,
    xpn: bool,
) -> Result<NlMacSecTxSa, NlMacSecError> {
    let install = config.install.as_ref().ok_or_else(|| {
        invalid_input("installing a new TX SA requires its key")
    })?;
    let key_id = config.key_id.ok_or_else(|| {
        invalid_input("installing a new TX SA requires its key ID")
    })?;
    Ok(NlMacSecTxSa {
        ifindex,
        an: config.an,
        pn: install.initial_pn.or(Some(1)),
        xpn,
        key: Some(install.key.clone()),
        key_id: Some(key_id.as_bytes().to_vec()),
        salt: install.salt.clone(),
        ssci: config.ssci,
        active: config.active,
    })
}

fn rx_sa_from_config(
    ifindex: u32,
    sci: u64,
    config: &NlMacSecSaConfig,
    xpn: bool,
) -> Result<NlMacSecRxSa, NlMacSecError> {
    let install = config.install.as_ref().ok_or_else(|| {
        invalid_input("installing a new RX SA requires its key")
    })?;
    let key_id = config.key_id.ok_or_else(|| {
        invalid_input("installing a new RX SA requires its key ID")
    })?;
    Ok(NlMacSecRxSa {
        ifindex,
        sci,
        an: config.an,
        pn: install.initial_pn.or(Some(1)),
        xpn,
        key: Some(install.key.clone()),
        key_id: Some(key_id.as_bytes().to_vec()),
        salt: install.salt.clone(),
        ssci: config.ssci,
        active: config.active,
    })
}

impl TryFrom<MacSecMessage> for NlMacSecState {
    type Error = NlMacSecError;

    fn try_from(message: MacSecMessage) -> Result<Self, Self::Error> {
        let mut ifindex = None;
        let mut secy = NlMacSecSecyState::default();
        let mut secy_seen = false;
        let mut tx_sa = Vec::new();
        let mut rx_sc = Vec::new();
        let mut secy_stats = NlMacSecSecyStats::default();
        let mut tx_sc_stats = NlMacSecTxScStats::default();

        for attr in message.attributes {
            match attr {
                MacSecAttribute::IfIndex(value) => ifindex = Some(value),
                MacSecAttribute::Secy(attrs) => {
                    secy_seen = true;
                    for attr in attrs {
                        match attr {
                            MacSecSecyAttribute::Sci(value) => {
                                secy.sci = u64::from(value)
                            }
                            MacSecSecyAttribute::EncodingSa(value) => {
                                secy.encoding_sa = value
                            }
                            MacSecSecyAttribute::Window(value) => {
                                secy.window = Some(value)
                            }
                            MacSecSecyAttribute::CipherSuite(value) => {
                                secy.cipher_suite =
                                    canonical_cipher_suite(value)
                            }
                            MacSecSecyAttribute::IcvLen(value) => {
                                secy.icv_len = value
                            }
                            MacSecSecyAttribute::Protect(value) => {
                                secy.protect = value
                            }
                            MacSecSecyAttribute::ReplayProtect(value) => {
                                secy.replay = value
                            }
                            MacSecSecyAttribute::Oper(value) => {
                                secy.operational = value
                            }
                            MacSecSecyAttribute::Validate(value) => {
                                secy.validate = value
                            }
                            MacSecSecyAttribute::Encrypt(value) => {
                                secy.encrypt = value
                            }
                            MacSecSecyAttribute::IncSci(value) => {
                                secy.send_sci = value
                            }
                            MacSecSecyAttribute::Es(value) => {
                                secy.end_station = value
                            }
                            MacSecSecyAttribute::Scb(value) => secy.scb = value,
                            MacSecSecyAttribute::Other(_) => (),
                            _ => (),
                        }
                    }
                }
                MacSecAttribute::TxSaList(list) => {
                    tx_sa = list
                        .iter()
                        .map(|attrs| parse_sa(attrs))
                        .collect::<Result<Vec<_>, _>>()?;
                }
                MacSecAttribute::RxScList(list) => {
                    rx_sc = list
                        .iter()
                        .map(|attrs| parse_rx_sc(attrs))
                        .collect::<Result<Vec<_>, _>>()?;
                }
                MacSecAttribute::TxScStats(attrs) => {
                    tx_sc_stats = parse_tx_sc_stats(&attrs);
                }
                MacSecAttribute::SecyStats(attrs) => {
                    secy_stats = parse_secy_stats(&attrs);
                }
                MacSecAttribute::Offload(attrs) => {
                    for attr in attrs {
                        if let MacSecOffloadAttribute::Type(value) = attr {
                            secy.offload = Some(value);
                        }
                    }
                }
                MacSecAttribute::RxScConfig(_)
                | MacSecAttribute::SaConfig(_) => {}
                MacSecAttribute::Other(_) => (),
                _ => (),
            }
        }

        let ifindex = ifindex.ok_or_else(|| {
            NlMacSecError::new(
                NlMacSecErrorKind::DecodeError,
                "the MACsec dump message has no ifindex",
            )
        })?;
        if !secy_seen {
            return Err(NlMacSecError::new(
                NlMacSecErrorKind::DecodeError,
                "the MACsec dump message has no SecY attributes",
            ));
        }

        Ok(Self {
            ifindex,
            secy,
            tx_sa,
            rx_sc,
            secy_stats,
            tx_sc_stats,
        })
    }
}

fn parse_sa(
    attributes: &[MacSecSaAttribute],
) -> Result<NlMacSecSaState, NlMacSecError> {
    let mut sa = NlMacSecSaState::default();
    for attr in attributes {
        match attr {
            MacSecSaAttribute::An(value) => sa.an = *value,
            MacSecSaAttribute::Active(value) => sa.active = Some(*value),
            MacSecSaAttribute::Pn32(value) => sa.pn = Some(u64::from(*value)),
            MacSecSaAttribute::Pn64(value) => sa.pn = Some(*value),
            MacSecSaAttribute::KeyId(value) => {
                sa.key_id = NlMacSecSaKeyId::from_bytes(value.as_bytes())?;
            }
            MacSecSaAttribute::Ssci(value) => sa.ssci = Some(*value),
            MacSecSaAttribute::Stats(attrs) => sa.stats = parse_sa_stats(attrs),
            MacSecSaAttribute::Key(_)
            | MacSecSaAttribute::Salt(_)
            | MacSecSaAttribute::Other(_) => (),
            _ => (),
        }
    }
    Ok(sa)
}

fn parse_rx_sc(
    attributes: &[MacSecRxScAttribute],
) -> Result<NlMacSecRxScState, NlMacSecError> {
    let mut rx_sc = NlMacSecRxScState::default();
    for attr in attributes {
        match attr {
            MacSecRxScAttribute::Sci(value) => rx_sc.sci = u64::from(*value),
            MacSecRxScAttribute::Active(value) => rx_sc.active = Some(*value),
            MacSecRxScAttribute::SaList(list) => {
                rx_sc.sa_list = list
                    .iter()
                    .map(|attrs| parse_sa(attrs))
                    .collect::<Result<Vec<_>, _>>()?;
            }
            MacSecRxScAttribute::Stats(attrs) => {
                rx_sc.stats = parse_rx_sc_stats(attrs)
            }
            MacSecRxScAttribute::Other(_) => (),
            _ => (),
        }
    }
    Ok(rx_sc)
}

fn parse_secy_stats(attrs: &[MacSecSecyStatsAttribute]) -> NlMacSecSecyStats {
    let mut stats = NlMacSecSecyStats::default();
    for attr in attrs {
        match attr {
            MacSecSecyStatsAttribute::OutPktsUntagged(v) => {
                stats.out_pkts_untagged = *v
            }
            MacSecSecyStatsAttribute::InPktsUntagged(v) => {
                stats.in_pkts_untagged = *v
            }
            MacSecSecyStatsAttribute::OutPktsTooLong(v) => {
                stats.out_pkts_too_long = *v
            }
            MacSecSecyStatsAttribute::InPktsNoTag(v) => {
                stats.in_pkts_no_tag = *v
            }
            MacSecSecyStatsAttribute::InPktsBadTag(v) => {
                stats.in_pkts_bad_tag = *v
            }
            MacSecSecyStatsAttribute::InPktsUnknownSci(v) => {
                stats.in_pkts_unknown_sci = *v
            }
            MacSecSecyStatsAttribute::InPktsNoSci(v) => {
                stats.in_pkts_no_sci = *v
            }
            MacSecSecyStatsAttribute::InPktsOverrun(v) => {
                stats.in_pkts_overrun = *v
            }
            MacSecSecyStatsAttribute::Other(_) => (),
            _ => (),
        }
    }
    stats
}

fn parse_tx_sc_stats(attrs: &[MacSecTxScStatsAttribute]) -> NlMacSecTxScStats {
    let mut stats = NlMacSecTxScStats::default();
    for attr in attrs {
        match attr {
            MacSecTxScStatsAttribute::OutPktsProtected(v) => {
                stats.out_pkts_protected = *v
            }
            MacSecTxScStatsAttribute::OutPktsEncrypted(v) => {
                stats.out_pkts_encrypted = *v
            }
            MacSecTxScStatsAttribute::OutOctetsProtected(v) => {
                stats.out_octets_protected = *v
            }
            MacSecTxScStatsAttribute::OutOctetsEncrypted(v) => {
                stats.out_octets_encrypted = *v
            }
            MacSecTxScStatsAttribute::Other(_) => (),
            _ => (),
        }
    }
    stats
}

fn parse_rx_sc_stats(attrs: &[MacSecRxScStatsAttribute]) -> NlMacSecRxScStats {
    let mut stats = NlMacSecRxScStats::default();
    for attr in attrs {
        match attr {
            MacSecRxScStatsAttribute::InOctetsValidated(v) => {
                stats.in_octets_validated = *v
            }
            MacSecRxScStatsAttribute::InOctetsDecrypted(v) => {
                stats.in_octets_decrypted = *v
            }
            MacSecRxScStatsAttribute::InPktsUnchecked(v) => {
                stats.in_pkts_unchecked = *v
            }
            MacSecRxScStatsAttribute::InPktsDelayed(v) => {
                stats.in_pkts_delayed = *v
            }
            MacSecRxScStatsAttribute::InPktsOk(v) => stats.in_pkts_ok = *v,
            MacSecRxScStatsAttribute::InPktsInvalid(v) => {
                stats.in_pkts_invalid = *v
            }
            MacSecRxScStatsAttribute::InPktsLate(v) => stats.in_pkts_late = *v,
            MacSecRxScStatsAttribute::InPktsNotValid(v) => {
                stats.in_pkts_not_valid = *v
            }
            MacSecRxScStatsAttribute::InPktsNotUsingSa(v) => {
                stats.in_pkts_not_using_sa = *v
            }
            MacSecRxScStatsAttribute::InPktsUnusedSa(v) => {
                stats.in_pkts_unused_sa = *v
            }
            MacSecRxScStatsAttribute::Other(_) => (),
            _ => (),
        }
    }
    stats
}

fn parse_sa_stats(attrs: &[MacSecSaStatsAttribute]) -> NlMacSecSaStats {
    let mut stats = NlMacSecSaStats::default();
    for attr in attrs {
        match attr {
            MacSecSaStatsAttribute::InPktsOk(v) => {
                stats.in_pkts_ok = u64::from(*v)
            }
            MacSecSaStatsAttribute::InPktsInvalid(v) => {
                stats.in_pkts_invalid = u64::from(*v)
            }
            MacSecSaStatsAttribute::InPktsNotValid(v) => {
                stats.in_pkts_not_valid = u64::from(*v)
            }
            MacSecSaStatsAttribute::InPktsNotUsingSa(v) => {
                stats.in_pkts_not_using_sa = u64::from(*v)
            }
            MacSecSaStatsAttribute::InPktsUnusedSa(v) => {
                stats.in_pkts_unused_sa = u64::from(*v)
            }
            MacSecSaStatsAttribute::OutPktsProtected(v) => {
                stats.out_pkts_protected = u64::from(*v)
            }
            MacSecSaStatsAttribute::OutPktsEncrypted(v) => {
                stats.out_pkts_encrypted = u64::from(*v)
            }
            MacSecSaStatsAttribute::Other(_) => (),
            _ => (),
        }
    }
    stats
}
#[cfg(test)]
mod tests {
    use netlink_packet_core::ParseableParametrized;
    use netlink_packet_generic::GenlHeader;
    use pretty_assertions::assert_eq;

    use super::*;

    #[test]
    fn build_add_tx_sa() {
        let config = NlMacSecTxSa {
            pn: Some(1),
            key: Some(NlMacSecSaKey::new(vec![0x81; 16])),
            key_id: Some(vec![0x01]),
            active: Some(true),
            ..NlMacSecTxSa::new(3, 0)
        };

        assert_eq!(
            config.build(MacSecCmd::AddTxSa).unwrap(),
            MacSecMessage::from_parts(
                MacSecCmd::AddTxSa,
                vec![
                    MacSecAttribute::IfIndex(3),
                    MacSecAttribute::SaConfig(vec![
                        MacSecSaAttribute::An(0),
                        MacSecSaAttribute::Pn32(1),
                        MacSecSaAttribute::KeyId(MacSecKeyId::new([
                            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        ])),
                        MacSecSaAttribute::Key(MacSecKey::new(vec![0x81; 16])),
                        MacSecSaAttribute::Active(true),
                    ]),
                ],
            )
        );
    }

    #[test]
    fn build_add_xpn_tx_sa() {
        let config = NlMacSecTxSa {
            pn: Some(0x1_0000_0001),
            xpn: true,
            key: Some(NlMacSecSaKey::new(vec![0x81; 16])),
            key_id: Some(vec![0x01]),
            salt: Some(MacSecSalt::new([0x83; MACSEC_SALT_LEN])),
            ssci: Some(123),
            active: Some(true),
            ..NlMacSecTxSa::new(3, 0)
        };

        assert_eq!(
            config.build(MacSecCmd::AddTxSa).unwrap(),
            MacSecMessage::from_parts(
                MacSecCmd::AddTxSa,
                vec![
                    MacSecAttribute::IfIndex(3),
                    MacSecAttribute::SaConfig(vec![
                        MacSecSaAttribute::An(0),
                        MacSecSaAttribute::Pn64(0x1_0000_0001),
                        MacSecSaAttribute::Salt(MacSecSalt::new(
                            [0x83; MACSEC_SALT_LEN]
                        )),
                        MacSecSaAttribute::Ssci(123),
                        MacSecSaAttribute::KeyId(MacSecKeyId::new([
                            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        ])),
                        MacSecSaAttribute::Key(MacSecKey::new(vec![0x81; 16])),
                        MacSecSaAttribute::Active(true),
                    ]),
                ],
            )
        );
    }

    #[test]
    fn build_delete_tx_sa_sends_only_an() {
        let config = NlMacSecTxSa {
            key: Some(NlMacSecSaKey::new(vec![0x81; 16])),
            key_id: Some(vec![0x01]),
            ..NlMacSecTxSa::new(3, 2)
        };

        assert_eq!(
            config.build(MacSecCmd::DeleteTxSa).unwrap(),
            MacSecMessage::from_parts(
                MacSecCmd::DeleteTxSa,
                vec![
                    MacSecAttribute::IfIndex(3),
                    MacSecAttribute::SaConfig(vec![MacSecSaAttribute::An(2)]),
                ],
            )
        );
    }

    #[test]
    fn build_update_tx_sa_rejects_key() {
        let config = NlMacSecTxSa {
            key: Some(NlMacSecSaKey::new(vec![0x81; 16])),
            ..NlMacSecTxSa::new(3, 0)
        };
        assert!(config.build(MacSecCmd::UpdateTxSa).is_err());
    }

    #[test]
    fn build_rx_sc() {
        let config = NlMacSecRxSc {
            active: Some(false),
            ..NlMacSecRxSc::new(3, 0x0ed1490827840009)
        };

        assert_eq!(
            config.build(MacSecCmd::AddRxSc).unwrap(),
            MacSecMessage::from_parts(
                MacSecCmd::AddRxSc,
                vec![
                    MacSecAttribute::IfIndex(3),
                    MacSecAttribute::RxScConfig(vec![
                        MacSecRxScAttribute::Sci(MacSecSci::from(
                            0x0ed1490827840009
                        )),
                        MacSecRxScAttribute::Active(false),
                    ]),
                ],
            )
        );
    }

    #[test]
    fn build_add_rx_sa() {
        let config = NlMacSecRxSa {
            pn: Some(2),
            key: Some(NlMacSecSaKey::new(vec![0x82; 16])),
            key_id: Some(vec![0x00]),
            active: Some(true),
            ..NlMacSecRxSa::new(3, 0x0ed1490827840009, 0)
        };

        assert_eq!(
            config.build(MacSecCmd::AddRxSa).unwrap(),
            MacSecMessage::from_parts(
                MacSecCmd::AddRxSa,
                vec![
                    MacSecAttribute::IfIndex(3),
                    MacSecAttribute::RxScConfig(vec![
                        MacSecRxScAttribute::Sci(MacSecSci::from(
                            0x0ed1490827840009
                        ))
                    ]),
                    MacSecAttribute::SaConfig(vec![
                        MacSecSaAttribute::An(0),
                        MacSecSaAttribute::Pn32(2),
                        MacSecSaAttribute::KeyId(MacSecKeyId::new([0; 16])),
                        MacSecSaAttribute::Key(MacSecKey::new(vec![0x82; 16])),
                        MacSecSaAttribute::Active(true),
                    ]),
                ],
            )
        );
    }

    #[test]
    fn build_offload() {
        let config = NlMacSecOffloadUpdate::new(3, MacSecOffload::Phy);
        assert_eq!(
            config.build(),
            MacSecMessage::from_parts(
                MacSecCmd::UpdateOffload,
                vec![
                    MacSecAttribute::IfIndex(3),
                    MacSecAttribute::Offload(vec![
                        MacSecOffloadAttribute::Type(MacSecOffload::Phy)
                    ]),
                ],
            )
        );
    }

    #[test]
    fn offload_update_is_noop_when_mode_matches() {
        let current = NlMacSecState {
            ifindex: 3,
            secy: NlMacSecSecyState {
                offload: Some(MacSecOffload::Phy),
                ..Default::default()
            },
            tx_sa: vec![NlMacSecSaState::default()],
            rx_sc: vec![NlMacSecRxScState::default()],
            ..Default::default()
        };

        assert!(
            offload_update_message(&current, MacSecOffload::Phy)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn offload_update_builds_message_when_rules_are_absent() {
        let current = NlMacSecState {
            ifindex: 3,
            secy: NlMacSecSecyState {
                offload: Some(MacSecOffload::Off),
                ..Default::default()
            },
            ..Default::default()
        };

        let message = offload_update_message(&current, MacSecOffload::Phy)
            .unwrap()
            .expect("expected an offload update message");
        assert_eq!(
            message,
            NlMacSecOffloadUpdate::new(3, MacSecOffload::Phy).build()
        );
    }

    #[test]
    fn offload_update_rejects_configured_rules() {
        let mut with_tx_sa = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        with_tx_sa.tx_sa = vec![NlMacSecSaState::default()];
        let error = offload_update_message(&with_tx_sa, MacSecOffload::Phy)
            .unwrap_err();
        assert_eq!(error.kind(), NlMacSecErrorKind::InvalidInput);
        assert!(error.message().contains("TX SAs or RX SCs"));

        let mut with_rx_sc = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        with_rx_sc.rx_sc = vec![NlMacSecRxScState::default()];
        let error = offload_update_message(&with_rx_sc, MacSecOffload::Off)
            .unwrap_err();
        assert_eq!(error.kind(), NlMacSecErrorKind::InvalidInput);
        assert!(error.message().contains("TX SAs or RX SCs"));
    }

    #[test]
    fn config_debug_output_redacts_key_and_salt() {
        let mut config = NlMacSecConfig::new(3);
        let mut tx_sa = NlMacSecSaConfig::new(0);
        tx_sa.key_id = Some(NlMacSecSaKeyId::new([0x01; 16]));
        tx_sa.install = Some(
            NlMacSecSaInstall::new(NlMacSecSaKey::new(vec![0xAA; 16]))
                .salt(MacSecSalt::new([0xBB; MACSEC_SALT_LEN])),
        );
        config.tx_sa = Some(vec![tx_sa]);

        let mut rx_sc = NlMacSecRxScConfig::new(0x0ed1490827840009);
        let mut rx_sa = NlMacSecSaConfig::new(1);
        rx_sa.key_id = Some(NlMacSecSaKeyId::new([0x02; 16]));
        rx_sa.install = Some(
            NlMacSecSaInstall::new(NlMacSecSaKey::new(vec![0xCC; 16]))
                .salt(MacSecSalt::new([0xDD; MACSEC_SALT_LEN])),
        );
        rx_sc.sa_list = Some(vec![rx_sa]);
        config.rx_sc = Some(vec![rx_sc]);

        let output = format!("{config:?}");
        assert_eq!(output.matches("NlMacSecSaKey([REDACTED])").count(), 2);
        assert_eq!(output.matches("MacSecSalt([REDACTED])").count(), 2);
        assert!(!output.contains(&format!("{:?}", [0xAAu8; 16])));
        assert!(!output.contains(&format!("{:?}", [0xBBu8; MACSEC_SALT_LEN])));
        assert!(!output.contains(&format!("{:?}", [0xCCu8; 16])));
        assert!(!output.contains(&format!("{:?}", [0xDDu8; MACSEC_SALT_LEN])));
    }

    #[test]
    fn internal_sa_debug_output_redacts_key_and_salt() {
        let tx_sa = NlMacSecTxSa {
            key: Some(NlMacSecSaKey::new(vec![0xAA; 16])),
            salt: Some(MacSecSalt::new([0xBB; MACSEC_SALT_LEN])),
            ..NlMacSecTxSa::new(3, 0)
        };
        let rx_sa = NlMacSecRxSa {
            key: Some(NlMacSecSaKey::new(vec![0xCC; 16])),
            salt: Some(MacSecSalt::new([0xDD; MACSEC_SALT_LEN])),
            ..NlMacSecRxSa::new(3, 9, 0)
        };

        for output in [format!("{tx_sa:?}"), format!("{rx_sa:?}")] {
            assert!(!output.contains(&format!("{:?}", vec![0xAAu8; 16])));
            assert!(!output.contains(&format!("{:?}", vec![0xCCu8; 16])));
            assert!(
                !output.contains(&format!("{:?}", [0xBBu8; MACSEC_SALT_LEN]))
            );
            assert!(
                !output.contains(&format!("{:?}", [0xDDu8; MACSEC_SALT_LEN]))
            );
        }
    }

    #[test]
    fn to_messages_does_not_emit_offload() {
        let current = NlMacSecState {
            ifindex: 3,
            secy: NlMacSecSecyState {
                offload: Some(MacSecOffload::Off),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut desired = NlMacSecConfig::new(3);
        let mut sa = NlMacSecSaConfig::new(0);
        sa.key_id = Some(NlMacSecSaKeyId::new([0x01; 16]));
        sa.install =
            Some(NlMacSecSaInstall::new(NlMacSecSaKey::new(vec![0x81; 16])));
        sa.active = Some(true);
        desired.tx_sa = Some(vec![sa]);

        let messages = desired.to_messages(&current).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].cmd, MacSecCmd::AddTxSa);
        assert!(
            messages
                .iter()
                .all(|message| message.cmd != MacSecCmd::UpdateOffload)
        );
    }

    #[test]
    fn to_messages_adds_tx_sa() {
        let current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        let mut desired = NlMacSecConfig::new(3);
        let mut sa = NlMacSecSaConfig::new(0);
        sa.key_id = Some(NlMacSecSaKeyId::new([0x01; 16]));
        sa.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x81; 16]),
            salt: None,
            initial_pn: Some(1),
        });
        sa.active = Some(true);
        desired.tx_sa = Some(vec![sa]);

        let messages = desired.to_messages(&current).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].cmd, MacSecCmd::AddTxSa);
        assert_eq!(
            messages[0].attributes,
            vec![
                MacSecAttribute::IfIndex(3),
                MacSecAttribute::SaConfig(vec![
                    MacSecSaAttribute::An(0),
                    MacSecSaAttribute::Pn32(1),
                    MacSecSaAttribute::KeyId(MacSecKeyId::new([1; 16])),
                    MacSecSaAttribute::Key(MacSecKey::new(vec![0x81; 16])),
                    MacSecSaAttribute::Active(true),
                ]),
            ]
        );
    }

    #[test]
    fn to_messages_uses_current_xpn_state() {
        let current = NlMacSecState {
            ifindex: 3,
            secy: NlMacSecSecyState {
                cipher_suite: MacSecCipherId::GcmAesXpn128,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut desired = NlMacSecConfig::new(3);
        let mut sa = NlMacSecSaConfig::new(0);
        sa.key_id = Some(NlMacSecSaKeyId::new([0x01; 16]));
        sa.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x81; 16]),
            salt: Some(MacSecSalt::new([0x83; MACSEC_SALT_LEN])),
            initial_pn: Some(0x1_0000_0001),
        });
        sa.ssci = Some(7);
        desired.tx_sa = Some(vec![sa]);

        let messages = desired.to_messages(&current).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].cmd, MacSecCmd::AddTxSa);
        assert!(matches!(
            messages[0].attributes[1],
            MacSecAttribute::SaConfig(ref attrs)
                if attrs.iter().any(|attr| matches!(attr, MacSecSaAttribute::Pn64(0x1_0000_0001)))
        ));
    }

    #[test]
    fn to_messages_purges_lists() {
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.tx_sa = vec![NlMacSecSaState {
            an: 0,
            active: Some(true),
            ..Default::default()
        }];
        current.rx_sc = vec![NlMacSecRxScState {
            sci: 9,
            ..Default::default()
        }];

        let mut desired = NlMacSecConfig::new(3);
        desired.tx_sa = Some(Vec::new());
        desired.rx_sc = Some(Vec::new());

        let messages = desired.to_messages(&current).unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0].cmd, MacSecCmd::UpdateTxSa);
        assert_eq!(messages[1].cmd, MacSecCmd::DeleteTxSa);
        assert_eq!(messages[2].cmd, MacSecCmd::DeleteRxSc);
    }

    #[test]
    fn to_messages_none_leaves_state_untouched() {
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.tx_sa = vec![NlMacSecSaState::default()];
        current.rx_sc = vec![NlMacSecRxScState {
            sci: 9,
            ..Default::default()
        }];

        let desired = NlMacSecConfig::new(3);
        assert!(desired.to_messages(&current).unwrap().is_empty());
    }

    #[test]
    fn to_messages_overrides_tx_sa_list() {
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.tx_sa = vec![
            NlMacSecSaState {
                an: 0,
                active: Some(true),
                ..Default::default()
            },
            NlMacSecSaState {
                an: 1,
                ..Default::default()
            },
        ];

        let mut desired = NlMacSecConfig::new(3);
        desired.tx_sa = Some(vec![NlMacSecSaConfig::new(1)]);

        let messages = desired.to_messages(&current).unwrap();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].cmd, MacSecCmd::UpdateTxSa);
        assert_eq!(messages[1].cmd, MacSecCmd::DeleteTxSa);
    }

    #[test]
    fn to_messages_rx_sa_list_none_keeps_sas() {
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.rx_sc = vec![NlMacSecRxScState {
            sci: 9,
            sa_list: vec![NlMacSecSaState::default()],
            ..Default::default()
        }];

        let mut desired = NlMacSecConfig::new(3);
        desired.rx_sc = Some(vec![NlMacSecRxScConfig::new(9)]);

        assert!(desired.to_messages(&current).unwrap().is_empty());
    }

    #[test]
    fn to_messages_purges_rx_sa_list() {
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.rx_sc = vec![NlMacSecRxScState {
            sci: 9,
            sa_list: vec![NlMacSecSaState {
                active: Some(true),
                ..Default::default()
            }],
            ..Default::default()
        }];

        let mut desired = NlMacSecConfig::new(3);
        let mut sc = NlMacSecRxScConfig::new(9);
        sc.sa_list = Some(Vec::new());
        desired.rx_sc = Some(vec![sc]);

        let messages = desired.to_messages(&current).unwrap();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].cmd, MacSecCmd::UpdateRxSa);
        assert_eq!(messages[1].cmd, MacSecCmd::DeleteRxSa);
    }

    #[test]
    fn to_messages_adds_rx_sa() {
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.rx_sc = vec![NlMacSecRxScState {
            sci: 9,
            ..Default::default()
        }];

        let mut desired = NlMacSecConfig::new(3);
        let mut sc = NlMacSecRxScConfig::new(9);
        let mut sa = NlMacSecSaConfig::new(0);
        sa.key_id = Some(NlMacSecSaKeyId::new([0x02; 16]));
        sa.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x82; 16]),
            salt: None,
            initial_pn: Some(1),
        });
        sa.active = Some(true);
        sc.sa_list = Some(vec![sa]);
        desired.rx_sc = Some(vec![sc]);

        let messages = desired.to_messages(&current).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].cmd, MacSecCmd::AddRxSa);
    }

    // nlmon capture on the `dev` VM of the kernel reply to
    // `ip macsec show` after adding XPN TX and RX SAs. The generic netlink
    // header is kept at the start of the bytes.
    #[test]
    fn parse_nlmon_dump() {
        const RAW: &[u8] = &[
            0x00, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x09, 0x00, 0x00,
            0x00, 0x0c, 0x00, 0x09, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x74, 0x00, 0x04, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x0e,
            0xd1, 0x49, 0x08, 0x27, 0x84, 0x00, 0x01, 0x0c, 0x00, 0x04, 0x00,
            0x03, 0x00, 0x00, 0x01, 0x00, 0xc2, 0x80, 0x00, 0x05, 0x00, 0x05,
            0x00, 0x10, 0x00, 0x00, 0x00, 0x05, 0x00, 0x08, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05,
            0x00, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x09, 0x00,
            0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x05, 0x00, 0x0b, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00,
            0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0d, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x08, 0x00, 0x03, 0x00, 0x64, 0x00, 0x00, 0x00, 0x34, 0x00, 0x07,
            0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x08, 0x00, 0x0c, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c,
            0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x08, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x54, 0x00, 0x05, 0x00, 0x50,
            0x00, 0x01, 0x00, 0x14, 0x00, 0x06, 0x00, 0x08, 0x00, 0x06, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00,
            0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14,
            0x00, 0x05, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
            0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x08, 0x00, 0x08,
            0x00, 0x00, 0x00, 0x00, 0x07, 0x05, 0x00, 0x02, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x04, 0x01, 0x06, 0x00, 0x00, 0x01, 0x01, 0x00, 0x05,
            0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x01, 0x00,
            0x0e, 0xd1, 0x49, 0x08, 0x27, 0x84, 0x00, 0x09, 0x7c, 0x00, 0x04,
            0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x05, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x06, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x07, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x08,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00,
            0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c,
            0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x6c, 0x00, 0x03, 0x00, 0x68, 0x00, 0x01, 0x00, 0x2c, 0x00, 0x06,
            0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00,
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x08, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x08, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x05, 0x00, 0x02,
            0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
            0x02, 0x02, 0x02, 0x02, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
            0x09, 0x05, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00,
        ];

        let header = GenlHeader::parse(RAW).unwrap();
        let message =
            MacSecMessage::parse_with_param(&RAW[4..], header).unwrap();
        let state = NlMacSecState::try_from(message).unwrap();

        assert_eq!(state.ifindex, 9);
        assert_eq!(state.secy.sci, 0x0ed1490827840001);
        assert_eq!(state.secy.cipher_suite, MacSecCipherId::GcmAesXpn128);
        assert_eq!(state.secy.window, Some(100));
        assert_eq!(state.secy.offload, Some(MacSecOffload::Off));
        assert!(state.is_xpn());
        assert_eq!(state.tx_sa.len(), 1);
        assert_eq!(state.tx_sa[0].an, 0);
        assert_eq!(state.tx_sa[0].pn, Some(1));
        assert_eq!(state.tx_sa[0].ssci, Some(7));
        assert_eq!(state.tx_sa[0].key_id, NlMacSecSaKeyId::new([1; 16]));
        assert_eq!(state.rx_sc.len(), 1);
        assert_eq!(state.rx_sc[0].sci, 0x0ed1490827840009);
        assert_eq!(state.rx_sc[0].sa_list.len(), 1);
        assert_eq!(state.rx_sc[0].sa_list[0].pn, Some(1));
        assert_eq!(state.rx_sc[0].sa_list[0].ssci, Some(9));
        assert_eq!(
            state.rx_sc[0].sa_list[0].key_id,
            NlMacSecSaKeyId::new([2; 16])
        );
    }

    #[test]
    fn default_gcm_aes_128_cipher_is_canonical() {
        const DEFAULT_CIPHER_ID: u64 = 0x0080_0200_0100_0001;
        let message = MacSecMessage::from_parts(
            MacSecCmd::GetTxSc,
            vec![
                MacSecAttribute::IfIndex(3),
                MacSecAttribute::Secy(vec![MacSecSecyAttribute::CipherSuite(
                    MacSecCipherId::Other(DEFAULT_CIPHER_ID),
                )]),
            ],
        );

        let state = NlMacSecState::try_from(message).unwrap();
        assert_eq!(state.secy.cipher_suite, MacSecCipherId::GcmAes128);
        assert_eq!(state.key_len(), Some(16));
        assert_eq!(
            NlMacSecSecyState {
                cipher_suite: MacSecCipherId::Other(DEFAULT_CIPHER_ID),
                ..Default::default()
            }
            .key_len(),
            Some(16)
        );
    }

    #[test]
    fn to_messages_replaces_tx_sa_when_key_changes() {
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.tx_sa = vec![NlMacSecSaState {
            an: 0,
            pn: Some(5),
            key_id: NlMacSecSaKeyId::new([1; 16]),
            active: Some(true),
            ..Default::default()
        }];

        let mut wanted = NlMacSecSaConfig::new(0);
        wanted.key_id = Some(NlMacSecSaKeyId::new([2; 16]));
        wanted.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x82; 16]),
            salt: None,
            initial_pn: Some(1),
        });
        wanted.active = Some(true);
        let mut config = NlMacSecConfig::new(3);
        config.tx_sa = Some(vec![wanted]);

        let messages = config.to_messages(&current).unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0].cmd, MacSecCmd::UpdateTxSa);
        assert_eq!(messages[1].cmd, MacSecCmd::DeleteTxSa);
        assert_eq!(messages[2].cmd, MacSecCmd::AddTxSa);
    }

    #[test]
    fn to_messages_requires_key_to_change_key_id() {
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.tx_sa = vec![NlMacSecSaState {
            an: 0,
            key_id: NlMacSecSaKeyId::new([1; 16]),
            ..Default::default()
        }];

        let mut wanted = NlMacSecSaConfig::new(0);
        wanted.key_id = Some(NlMacSecSaKeyId::new([2; 16]));
        let mut config = NlMacSecConfig::new(3);
        config.tx_sa = Some(vec![wanted]);

        let error = config.to_messages(&current).unwrap_err();
        assert_eq!(error.kind(), NlMacSecErrorKind::InvalidInput);
        assert!(error.message().contains("requires its key"));
    }

    #[test]
    fn to_messages_replaces_xpn_sa_when_key_changes() {
        let mut current = NlMacSecState {
            ifindex: 3,
            secy: NlMacSecSecyState {
                cipher_suite: MacSecCipherId::GcmAesXpn128,
                ..Default::default()
            },
            ..Default::default()
        };
        current.tx_sa = vec![NlMacSecSaState {
            an: 0,
            pn: Some(5),
            ssci: Some(7),
            key_id: NlMacSecSaKeyId::new([1; 16]),
            active: Some(true),
            ..Default::default()
        }];

        let mut wanted = NlMacSecSaConfig::new(0);
        wanted.ssci = Some(7);
        wanted.key_id = Some(NlMacSecSaKeyId::new([2; 16]));
        wanted.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x82; 16]),
            salt: Some(MacSecSalt::new([0x83; MACSEC_SALT_LEN])),
            initial_pn: Some(1),
        });
        wanted.active = Some(true);
        let mut config = NlMacSecConfig::new(3);
        config.tx_sa = Some(vec![wanted]);

        let messages = config.to_messages(&current).unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[2].cmd, MacSecCmd::AddTxSa);
    }

    #[test]
    fn to_messages_replaces_rx_sa_when_key_changes() {
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.rx_sc = vec![NlMacSecRxScState {
            sci: 9,
            sa_list: vec![NlMacSecSaState {
                an: 0,
                key_id: NlMacSecSaKeyId::new([1; 16]),
                active: Some(true),
                ..Default::default()
            }],
            ..Default::default()
        }];

        let mut sa = NlMacSecSaConfig::new(0);
        sa.key_id = Some(NlMacSecSaKeyId::new([2; 16]));
        sa.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x82; 16]),
            salt: None,
            initial_pn: Some(1),
        });
        sa.active = Some(true);
        let mut sc = NlMacSecRxScConfig::new(9);
        sc.sa_list = Some(vec![sa]);
        let mut config = NlMacSecConfig::new(3);
        config.rx_sc = Some(vec![sc]);

        let messages = config.to_messages(&current).unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0].cmd, MacSecCmd::UpdateRxSa);
        assert_eq!(messages[1].cmd, MacSecCmd::DeleteRxSa);
        assert_eq!(messages[2].cmd, MacSecCmd::AddRxSa);
    }

    #[test]
    fn to_messages_requires_xpn_salt_and_ssci_for_replacement() {
        let mut current = NlMacSecState {
            ifindex: 3,
            secy: NlMacSecSecyState {
                cipher_suite: MacSecCipherId::GcmAesXpn128,
                ..Default::default()
            },
            ..Default::default()
        };
        current.tx_sa = vec![NlMacSecSaState {
            an: 0,
            ssci: Some(7),
            key_id: NlMacSecSaKeyId::new([1; 16]),
            ..Default::default()
        }];

        let mut sa = NlMacSecSaConfig::new(0);
        sa.key_id = Some(NlMacSecSaKeyId::new([2; 16]));
        sa.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x82; 16]),
            salt: None,
            initial_pn: Some(1),
        });
        let mut config = NlMacSecConfig::new(3);
        config.tx_sa = Some(vec![sa]);

        let error = config.to_messages(&current).unwrap_err();
        assert_eq!(error.kind(), NlMacSecErrorKind::InvalidInput);
        assert!(error.message().contains("requires its salt and SSCI"));
    }

    #[test]
    fn to_messages_rejects_duplicate_tx_an() {
        let current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        let mut config = NlMacSecConfig::new(3);
        config.tx_sa =
            Some(vec![NlMacSecSaConfig::new(0), NlMacSecSaConfig::new(0)]);

        let error = config.to_messages(&current).unwrap_err();
        assert_eq!(error.kind(), NlMacSecErrorKind::InvalidInput);
        assert!(error.message().contains("duplicate AN"));
    }

    #[test]
    fn to_messages_rejects_duplicate_rx_sci() {
        let current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        let mut config = NlMacSecConfig::new(3);
        config.rx_sc =
            Some(vec![NlMacSecRxScConfig::new(9), NlMacSecRxScConfig::new(9)]);

        let error = config.to_messages(&current).unwrap_err();
        assert_eq!(error.kind(), NlMacSecErrorKind::InvalidInput);
        assert!(error.message().contains("duplicate SCI"));
    }

    #[test]
    fn to_messages_rejects_duplicate_rx_an() {
        let current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        let mut sc = NlMacSecRxScConfig::new(9);
        sc.sa_list =
            Some(vec![NlMacSecSaConfig::new(0), NlMacSecSaConfig::new(0)]);
        let mut config = NlMacSecConfig::new(3);
        config.rx_sc = Some(vec![sc]);

        let error = config.to_messages(&current).unwrap_err();
        assert_eq!(error.kind(), NlMacSecErrorKind::InvalidInput);
        assert!(error.message().contains("duplicate AN"));
    }

    #[test]
    fn to_messages_rejects_wrong_key_length() {
        let current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        let mut sa = NlMacSecSaConfig::new(0);
        sa.key_id = Some(NlMacSecSaKeyId::new([2; 16]));
        sa.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x82; 32]),
            salt: None,
            initial_pn: Some(1),
        });
        let mut config = NlMacSecConfig::new(3);
        config.tx_sa = Some(vec![sa]);

        let error = config.to_messages(&current).unwrap_err();
        assert_eq!(error.kind(), NlMacSecErrorKind::InvalidInput);
        assert!(error.message().contains("16 bytes"));
    }

    #[test]
    fn to_messages_reapplying_installed_tx_sa_is_empty() {
        let key_id = NlMacSecSaKeyId::new([0x01; 16]);
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.tx_sa = vec![NlMacSecSaState {
            an: 0,
            pn: Some(123),
            key_id,
            active: Some(true),
            ..Default::default()
        }];

        let mut desired = NlMacSecConfig::new(3);
        let mut sa = NlMacSecSaConfig::new(0);
        sa.key_id = Some(key_id);
        sa.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x81; 16]),
            salt: None,
            initial_pn: Some(1),
        });
        sa.active = Some(true);
        desired.tx_sa = Some(vec![sa]);

        assert!(desired.to_messages(&current).unwrap().is_empty());
    }

    #[test]
    fn to_messages_reapplying_installed_xpn_tx_sa_is_empty() {
        let key_id = NlMacSecSaKeyId::new([0x01; 16]);
        let mut current = NlMacSecState {
            ifindex: 3,
            secy: NlMacSecSecyState {
                cipher_suite: MacSecCipherId::GcmAesXpn128,
                ..Default::default()
            },
            ..Default::default()
        };
        current.tx_sa = vec![NlMacSecSaState {
            an: 0,
            pn: Some(123),
            ssci: Some(7),
            key_id,
            active: Some(true),
            ..Default::default()
        }];

        let mut desired = NlMacSecConfig::new(3);
        let mut sa = NlMacSecSaConfig::new(0);
        sa.key_id = Some(key_id);
        sa.ssci = Some(7);
        sa.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x81; 16]),
            salt: Some(MacSecSalt::new([0x83; MACSEC_SALT_LEN])),
            initial_pn: Some(1),
        });
        sa.active = Some(true);
        desired.tx_sa = Some(vec![sa]);

        assert!(desired.to_messages(&current).unwrap().is_empty());
    }

    #[test]
    fn to_messages_reapplying_installed_rx_sa_is_empty() {
        let key_id = NlMacSecSaKeyId::new([0x02; 16]);
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.rx_sc = vec![NlMacSecRxScState {
            sci: 9,
            active: Some(true),
            sa_list: vec![NlMacSecSaState {
                an: 0,
                pn: Some(123),
                key_id,
                active: Some(true),
                ..Default::default()
            }],
            ..Default::default()
        }];

        let mut desired = NlMacSecConfig::new(3);
        let mut sc = NlMacSecRxScConfig::new(9);
        sc.active = Some(true);
        let mut sa = NlMacSecSaConfig::new(0);
        sa.key_id = Some(key_id);
        sa.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x82; 16]),
            salt: None,
            initial_pn: Some(1),
        });
        sa.active = Some(true);
        sc.sa_list = Some(vec![sa]);
        desired.rx_sc = Some(vec![sc]);

        assert!(desired.to_messages(&current).unwrap().is_empty());
    }

    #[test]
    fn to_messages_ignores_install_when_key_id_matches() {
        let key_id = NlMacSecSaKeyId::new([0x01; 16]);
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.tx_sa = vec![NlMacSecSaState {
            an: 0,
            pn: Some(12),
            key_id,
            active: Some(false),
            ..Default::default()
        }];

        let mut desired = NlMacSecConfig::new(3);
        let mut sa = NlMacSecSaConfig::new(0);
        sa.key_id = Some(key_id);
        sa.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x82; 16]),
            salt: None,
            initial_pn: Some(99),
        });
        sa.active = Some(false);
        desired.tx_sa = Some(vec![sa]);

        assert!(desired.to_messages(&current).unwrap().is_empty());
    }

    #[test]
    fn to_messages_reapplying_same_key_id_ignores_invalid_install() {
        let key_id = NlMacSecSaKeyId::new([0x01; 16]);
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.tx_sa = vec![NlMacSecSaState {
            an: 0,
            key_id,
            active: Some(true),
            ..Default::default()
        }];
        current.rx_sc = vec![NlMacSecRxScState {
            sci: 9,
            active: Some(true),
            sa_list: vec![NlMacSecSaState {
                an: 0,
                key_id,
                active: Some(true),
                ..Default::default()
            }],
            ..Default::default()
        }];

        let wrong_install = || {
            Some(NlMacSecSaInstall {
                key: NlMacSecSaKey::new(vec![0x82; 32]),
                salt: None,
                initial_pn: Some(99),
            })
        };
        let mut tx_sa = NlMacSecSaConfig::new(0);
        tx_sa.key_id = Some(key_id);
        tx_sa.active = Some(true);
        tx_sa.install = wrong_install();
        let mut rx_sa = NlMacSecSaConfig::new(0);
        rx_sa.key_id = Some(key_id);
        rx_sa.active = Some(true);
        rx_sa.install = wrong_install();

        let mut desired = NlMacSecConfig::new(3);
        desired.tx_sa = Some(vec![tx_sa]);
        desired.rx_sc = Some(vec![NlMacSecRxScConfig {
            sci: 9,
            active: Some(true),
            sa_list: Some(vec![rx_sa]),
        }]);

        assert!(desired.to_messages(&current).unwrap().is_empty());

        desired.tx_sa.as_mut().unwrap()[0].key_id =
            Some(NlMacSecSaKeyId::new([0x02; 16]));
        let error = desired.to_messages(&current).unwrap_err();
        assert_eq!(error.kind(), NlMacSecErrorKind::InvalidInput);
        assert!(error.message().contains("16 bytes"));
    }

    #[test]
    fn to_messages_replacement_uses_initial_pn() {
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.tx_sa = vec![NlMacSecSaState {
            an: 0,
            pn: Some(5),
            key_id: NlMacSecSaKeyId::new([1; 16]),
            active: Some(true),
            ..Default::default()
        }];

        let mut wanted = NlMacSecSaConfig::new(0);
        wanted.key_id = Some(NlMacSecSaKeyId::new([2; 16]));
        wanted.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x82; 16]),
            salt: None,
            initial_pn: Some(10),
        });
        wanted.active = Some(true);
        let mut config = NlMacSecConfig::new(3);
        config.tx_sa = Some(vec![wanted]);

        let messages = config.to_messages(&current).unwrap();
        assert_eq!(messages.len(), 3);
        let MacSecAttribute::SaConfig(attrs) = &messages[2].attributes[1]
        else {
            panic!("unexpected attribute");
        };
        assert!(
            attrs
                .iter()
                .any(|attr| matches!(attr, MacSecSaAttribute::Pn32(10)))
        );
        assert!(
            !attrs
                .iter()
                .any(|attr| matches!(attr, MacSecSaAttribute::Pn32(5)))
        );
    }

    #[test]
    fn to_messages_rejects_ssci_change_on_existing_sa() {
        let mut current = NlMacSecState {
            ifindex: 3,
            secy: NlMacSecSecyState {
                cipher_suite: MacSecCipherId::GcmAesXpn128,
                ..Default::default()
            },
            ..Default::default()
        };
        current.tx_sa = vec![NlMacSecSaState {
            an: 0,
            ssci: Some(7),
            key_id: NlMacSecSaKeyId::new([1; 16]),
            ..Default::default()
        }];

        let mut wanted = NlMacSecSaConfig::new(0);
        wanted.key_id = Some(NlMacSecSaKeyId::new([1; 16]));
        wanted.ssci = Some(8);
        let mut config = NlMacSecConfig::new(3);
        config.tx_sa = Some(vec![wanted]);

        let error = config.to_messages(&current).unwrap_err();
        assert_eq!(error.kind(), NlMacSecErrorKind::InvalidInput);
        assert!(error.message().contains("SSCI"));
    }

    #[test]
    fn config_from_state_is_idempotent() {
        let state = NlMacSecState {
            ifindex: 3,
            secy: NlMacSecSecyState {
                cipher_suite: MacSecCipherId::GcmAesXpn128,
                offload: Some(MacSecOffload::Off),
                ..Default::default()
            },
            tx_sa: vec![NlMacSecSaState {
                an: 0,
                pn: Some(123),
                ssci: Some(7),
                active: Some(true),
                key_id: NlMacSecSaKeyId::new([1; 16]),
                ..Default::default()
            }],
            rx_sc: vec![NlMacSecRxScState {
                sci: 9,
                active: Some(true),
                sa_list: vec![NlMacSecSaState {
                    an: 0,
                    pn: Some(7),
                    ssci: Some(9),
                    active: Some(true),
                    key_id: NlMacSecSaKeyId::new([2; 16]),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        let config = NlMacSecConfig::from_state(&state);
        assert!(config.to_messages(&state).unwrap().is_empty());
    }

    #[test]
    fn to_messages_requires_install_for_new_tx_sa() {
        let current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        let mut sa = NlMacSecSaConfig::new(0);
        sa.key_id = Some(NlMacSecSaKeyId::new([0x01; 16]));
        let mut config = NlMacSecConfig::new(3);
        config.tx_sa = Some(vec![sa]);

        let error = config.to_messages(&current).unwrap_err();
        assert_eq!(error.kind(), NlMacSecErrorKind::InvalidInput);
        assert!(error.message().contains("requires its key"));
    }

    #[test]
    fn to_messages_requires_key_id_for_install() {
        let mut current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        current.tx_sa = vec![NlMacSecSaState {
            an: 0,
            key_id: NlMacSecSaKeyId::new([0x01; 16]),
            ..Default::default()
        }];

        let mut sa = NlMacSecSaConfig::new(0);
        sa.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x81; 16]),
            salt: None,
            initial_pn: Some(1),
        });
        let mut config = NlMacSecConfig::new(3);
        config.tx_sa = Some(vec![sa]);

        let error = config.to_messages(&current).unwrap_err();
        assert_eq!(error.kind(), NlMacSecErrorKind::InvalidInput);
        assert!(error.message().contains("requires its key ID"));
    }

    #[test]
    fn to_messages_defaults_initial_pn_for_new_tx_sa() {
        let current = NlMacSecState {
            ifindex: 3,
            ..Default::default()
        };
        let mut sa = NlMacSecSaConfig::new(0);
        sa.key_id = Some(NlMacSecSaKeyId::new([0x01; 16]));
        sa.install = Some(NlMacSecSaInstall {
            key: NlMacSecSaKey::new(vec![0x81; 16]),
            salt: None,
            initial_pn: None,
        });
        let mut config = NlMacSecConfig::new(3);
        config.tx_sa = Some(vec![sa]);

        let messages = config.to_messages(&current).unwrap();
        let MacSecAttribute::SaConfig(attrs) = &messages[0].attributes[1]
        else {
            panic!("unexpected attribute");
        };
        assert!(
            attrs
                .iter()
                .any(|attr| matches!(attr, MacSecSaAttribute::Pn32(1)))
        );
    }

    #[test]
    fn parse_macsec_state() {
        let message = MacSecMessage::from_parts(
            MacSecCmd::GetTxSc,
            vec![
                MacSecAttribute::IfIndex(3),
                MacSecAttribute::Secy(vec![
                    MacSecSecyAttribute::Sci(MacSecSci::from(
                        0x0ed1490827840001,
                    )),
                    MacSecSecyAttribute::EncodingSa(0),
                    MacSecSecyAttribute::CipherSuite(
                        MacSecCipherId::GcmAesXpn128,
                    ),
                    MacSecSecyAttribute::IcvLen(16),
                    MacSecSecyAttribute::Protect(true),
                    MacSecSecyAttribute::ReplayProtect(true),
                    MacSecSecyAttribute::Oper(true),
                    MacSecSecyAttribute::Validate(MacSecValidate::Strict),
                    MacSecSecyAttribute::Encrypt(true),
                    MacSecSecyAttribute::IncSci(true),
                    MacSecSecyAttribute::Es(false),
                    MacSecSecyAttribute::Scb(false),
                    MacSecSecyAttribute::Window(100),
                ]),
                MacSecAttribute::Offload(vec![MacSecOffloadAttribute::Type(
                    MacSecOffload::Off,
                )]),
                MacSecAttribute::TxSaList(vec![vec![
                    MacSecSaAttribute::An(0),
                    MacSecSaAttribute::Pn64(5),
                    MacSecSaAttribute::Ssci(7),
                    MacSecSaAttribute::KeyId(MacSecKeyId::new([1; 16])),
                    MacSecSaAttribute::Active(true),
                ]]),
                MacSecAttribute::RxScList(vec![vec![
                    MacSecRxScAttribute::Active(true),
                    MacSecRxScAttribute::Sci(MacSecSci::from(
                        0x0ed1490827840009,
                    )),
                    MacSecRxScAttribute::SaList(vec![vec![
                        MacSecSaAttribute::An(0),
                        MacSecSaAttribute::Pn64(8),
                        MacSecSaAttribute::Ssci(9),
                        MacSecSaAttribute::KeyId(MacSecKeyId::new([2; 16])),
                        MacSecSaAttribute::Active(true),
                    ]]),
                ]]),
            ],
        );

        let state = NlMacSecState::try_from(message).unwrap();
        assert_eq!(state.ifindex, 3);
        assert_eq!(state.secy.sci, 0x0ed1490827840001);
        assert_eq!(state.secy.cipher_suite, MacSecCipherId::GcmAesXpn128);
        assert_eq!(state.secy.window, Some(100));
        assert_eq!(state.secy.offload, Some(MacSecOffload::Off));
        assert!(state.is_xpn());
        assert_eq!(state.tx_sa.len(), 1);
        assert_eq!(state.tx_sa[0].an, 0);
        assert_eq!(state.tx_sa[0].pn, Some(5));
        assert_eq!(state.tx_sa[0].ssci, Some(7));
        assert_eq!(state.rx_sc.len(), 1);
        assert_eq!(state.rx_sc[0].sci, 0x0ed1490827840009);
        assert_eq!(state.rx_sc[0].sa_list.len(), 1);
        assert_eq!(state.rx_sc[0].sa_list[0].pn, Some(8));
    }

    #[test]
    fn reject_invalid_input() {
        assert!(NlMacSecTxSa::new(3, 4).build(MacSecCmd::AddTxSa).is_err());
        assert!(
            NlMacSecTxSa {
                pn: Some(0),
                key: Some(NlMacSecSaKey::new(vec![0x81; 16])),
                key_id: Some(vec![1]),
                ..NlMacSecTxSa::new(3, 0)
            }
            .build(MacSecCmd::AddTxSa)
            .is_err()
        );
        assert!(
            NlMacSecTxSa {
                pn: Some(1),
                key: Some(NlMacSecSaKey::new(vec![0x81; 16])),
                key_id: Some(vec![1]),
                salt: Some(MacSecSalt::new([0; 12])),
                ..NlMacSecTxSa::new(3, 0)
            }
            .build(MacSecCmd::AddTxSa)
            .is_err()
        );
    }
}
