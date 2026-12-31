use serde::{Deserialize, Serialize};

/// Chosen by the caller. Zero is valid. An absent ID denotes a notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct ControlRequestId(u64);

impl ControlRequestId {
    pub(crate) const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub(in crate::control) fn as_raw(self) -> u64 {
        let Self(raw) = self;
        raw
    }
}

/// Assigned by the launcher. Scope is one client, including its HTTP follow-ups.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct ClientStreamId(u64);

impl ClientStreamId {
    pub(crate) const PRIMARY: Self = Self(0);
    pub(in crate::control) const FIRST: Self = Self(1);

    pub(crate) const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub(in crate::control) fn as_raw(self) -> u64 {
        let Self(raw) = self;
        raw
    }

    // Exec and accepted sockets share the same sequence. Leave it exhausted
    // after issuing MAX_ID so that a late notification cannot hit a new stream.
    pub(in crate::control) fn issue(&mut self) -> Option<Self> {
        let id = *self;
        if id.as_raw() > super::MAX_ID {
            return None;
        }
        *self = Self(id.as_raw() + 1);
        Some(id)
    }
}
