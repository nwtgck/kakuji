use super::{Forward, NetworkHostPolicy, NetworkRule};
use crate::diagnostic::ensure;
use crate::host::HostResult;
use crate::network::Direction;

impl NetworkHostPolicy {
    pub(crate) fn new(rules: Vec<NetworkRule>, forwards: Vec<Forward>) -> HostResult<Self> {
        for (index, rule) in forwards.iter().enumerate() {
            if rule.direction() == Direction::ToHost {
                // The guest identifies a fixed destination by transport and port.
                // Two destinations under the same key would overwrite one another.
                ensure!(
                    !forwards[..index].iter().any(|previous| {
                        previous.direction() == Direction::ToHost
                            && previous.transport() == rule.transport()
                            && previous.guest() == rule.guest()
                    }),
                    "Duplicate guest port forwarding rule: {rule}"
                );
            }
        }
        Ok(Self { rules, forwards })
    }

    pub(crate) fn rules(&self) -> &[NetworkRule] {
        &self.rules
    }

    pub(crate) fn forwards(&self) -> &[Forward] {
        &self.forwards
    }

    pub(in crate::host) fn take_forwards(&mut self) -> Vec<Forward> {
        std::mem::take(&mut self.forwards)
    }

    pub(crate) fn enabled(&self) -> bool {
        self.egress_enabled() || !self.forwards.is_empty()
    }

    pub(crate) fn egress_enabled(&self) -> bool {
        !self.rules.is_empty()
    }
}
