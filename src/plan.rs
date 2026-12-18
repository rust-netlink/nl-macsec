// SPDX-License-Identifier: MIT

use netlink_packet_macsec::MacSecMessage;

/// A redacted preview of the netlink requests needed to apply a
/// configuration.
///
/// Keys are zeroed and XPN salts are cleared in the stored messages; the
/// plan is intended for inspection and reporting, not for execution.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct NlMacSecPlan {
    ifindex: u32,
    messages: Vec<MacSecMessage>,
}

impl NlMacSecPlan {
    pub(crate) fn from_messages(
        ifindex: u32,
        messages: &[MacSecMessage],
    ) -> Self {
        let messages = messages
            .iter()
            .map(|message| {
                let mut redacted = message.clone();
                crate::redact::redact_macsec_message(&mut redacted);
                redacted
            })
            .collect();
        Self { ifindex, messages }
    }

    /// Return the ifindex of the MACsec SecY targeted by this plan.
    pub fn ifindex(&self) -> u32 {
        self.ifindex
    }

    /// Return the number of netlink requests in this plan.
    pub fn len(&self) -> usize {
        self.messages.len()
    }

    /// Return whether this plan contains no netlink requests.
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// Return the redacted netlink requests in execution order.
    pub fn messages(&self) -> &[MacSecMessage] {
        &self.messages
    }
}

/// A redacted report of an apply execution.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct NlMacSecApplyReport {
    plan: NlMacSecPlan,
    completed: usize,
}

impl NlMacSecApplyReport {
    pub(crate) fn new(plan: NlMacSecPlan, completed: usize) -> Self {
        let completed = completed.min(plan.len());
        Self { plan, completed }
    }

    /// Return the redacted plan used for this execution.
    pub fn plan(&self) -> &NlMacSecPlan {
        &self.plan
    }

    /// Return the number of requests that completed successfully.
    pub fn completed(&self) -> usize {
        self.completed
    }

    /// Return whether every request in the plan completed.
    pub fn is_complete(&self) -> bool {
        self.completed == self.plan.len()
    }

    /// Return the redacted requests that did not complete.
    pub fn remaining(&self) -> &[MacSecMessage] {
        &self.plan.messages[self.completed..]
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_macsec::{
        MacSecAttribute, MacSecCmd, MacSecKey, MacSecMessage,
        MacSecSaAttribute, MacSecSalt,
    };

    use super::*;

    fn message_with_key(key: u8, salt: u8) -> MacSecMessage {
        MacSecMessage::from_parts(
            MacSecCmd::AddTxSa,
            vec![
                MacSecAttribute::IfIndex(3),
                MacSecAttribute::SaConfig(vec![
                    MacSecSaAttribute::An(0),
                    MacSecSaAttribute::Key(MacSecKey::new(vec![key; 16])),
                    MacSecSaAttribute::Salt(MacSecSalt::new([salt; 12])),
                ]),
            ],
        )
    }

    #[test]
    fn plan_redacts_key_material() {
        let source = message_with_key(0xAA, 0xBB);
        let plan = NlMacSecPlan::from_messages(3, &[source]);

        assert_eq!(plan.ifindex(), 3);
        assert_eq!(plan.len(), 1);
        assert!(!plan.is_empty());

        let message = &plan.messages()[0];
        assert_eq!(message.cmd, MacSecCmd::AddTxSa);
        let MacSecAttribute::SaConfig(attributes) = &message.attributes[1]
        else {
            panic!("unexpected attribute");
        };
        assert!(attributes.iter().any(|attribute| {
            matches!(
                attribute,
                MacSecSaAttribute::Key(key) if key.as_bytes() == [0u8; 16]
            )
        }));
        assert!(attributes.iter().any(|attribute| {
            matches!(
                attribute,
                MacSecSaAttribute::Salt(salt) if salt.as_bytes() == &[0u8; 12]
            )
        }));

        let report = format!("{plan:?}");
        assert!(!report.contains(&format!("{:?}", vec![0xAAu8; 16])));
        assert!(!report.contains(&format!("{:?}", [0xBBu8; 12])));
    }

    #[test]
    fn empty_plan_has_no_messages() {
        let plan = NlMacSecPlan::from_messages(7, &[]);
        assert_eq!(plan.ifindex(), 7);
        assert_eq!(plan.len(), 0);
        assert!(plan.is_empty());
        assert!(plan.messages().is_empty());
    }

    #[test]
    fn report_tracks_completed_and_remaining_messages() {
        let messages = vec![
            message_with_key(0x01, 0x11),
            message_with_key(0x02, 0x22),
            message_with_key(0x03, 0x33),
        ];
        let plan = NlMacSecPlan::from_messages(3, &messages);

        let report = NlMacSecApplyReport::new(plan.clone(), 1);
        assert_eq!(report.plan().ifindex(), 3);
        assert_eq!(report.completed(), 1);
        assert!(!report.is_complete());
        assert_eq!(report.remaining().len(), 2);

        let complete = NlMacSecApplyReport::new(plan, 3);
        assert!(complete.is_complete());
        assert!(complete.remaining().is_empty());
    }
}
