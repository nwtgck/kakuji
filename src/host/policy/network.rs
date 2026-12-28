//! Host network operations available to one guest. The launcher keeps
//! the destinations and gives the guest only its side of each route.
use crate::network::{Forward, NetworkRule};

mod authorize;
mod select;
#[cfg(test)]
mod test;

pub(crate) struct NetworkHostPolicy {
    /// Dynamic connections, checked for every TCP open and UDP send.
    rules: Vec<NetworkRule>,
    /// Fixed listeners and destinations, consumed when binding the relay.
    forwards: Vec<Forward>,
}

impl NetworkHostPolicy {
    pub(crate) const OFFLINE: Self = Self {
        rules: Vec::new(),
        forwards: Vec::new(),
    };
}
