// The generated Linux entry returns a register value, including negative
// errno values. Decode that ABI exactly once at the scheduler boundary.
pub(super) type SyscallResult = Result<Completion, SyscallError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Completion {
    Returned(u64),
    Exited(u8),
}

// Keep conversion to the scheduler error explicit so a guest errno cannot
// propagate through the scheduler with a question mark.
#[derive(Debug, thiserror::Error)]
pub(super) enum SyscallError {
    #[error(transparent)]
    Guest(GuestErrno),
    #[error(transparent)]
    Internal(crate::kernel::KernelError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("Guest errno {0}")]
pub(super) struct GuestErrno(u16);

impl GuestErrno {
    pub(super) fn encode(self) -> u64 {
        u64::from(self.0).wrapping_neg()
    }
}

pub(super) fn decode_return(value: u64) -> SyscallResult {
    // Linux IS_ERR_VALUE reserves the last MAX_ERRNO register values.
    if value >= (-4095i64) as u64 {
        Err(SyscallError::Guest(GuestErrno(value.wrapping_neg() as u16)))
    } else {
        Ok(Completion::Returned(value))
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn linux_errno_range_is_distinct_from_success_and_exit() {
        for value in [0, 1, i64::MAX as u64, (-4096i64) as u64] {
            assert_eq!(decode_return(value).unwrap(), Completion::Returned(value));
        }
        for error in [1, 38, 4095] {
            let encoded = (-i64::from(error)) as u64;
            let Err(SyscallError::Guest(errno)) = decode_return(encoded) else {
                panic!("Expected a guest errno");
            };
            assert_eq!(errno, GuestErrno(error));
            assert_eq!(errno.encode(), encoded);
        }
    }
}
