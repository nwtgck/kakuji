use super::ShareModeHostPolicy;

impl ShareModeHostPolicy {
    pub(crate) fn allows_write(self) -> bool {
        match self {
            Self::ReadOnly => false,
            Self::ReadWrite => true,
        }
    }
}
