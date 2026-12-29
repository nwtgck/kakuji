//! Explicit access and redacted diagnostics. Choose a type that clears its
//! storage on drop when the wrapped value needs that additional protection.

use std::fmt;

#[repr(transparent)]
pub(crate) struct Secret<T>(T);

impl<T> Secret<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(value)
    }

    pub(crate) fn expose_secret(&self) -> &T {
        &self.0
    }

    pub(crate) fn expose_secret_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::Secret;

    #[test]
    fn transparent_storage_requires_explicit_access() {
        assert_eq!(size_of::<Secret<[u8; 11]>>(), size_of::<[u8; 11]>());
        assert_eq!(size_of::<Secret<u64>>(), size_of::<u64>());
        assert_eq!(align_of::<Secret<u64>>(), align_of::<u64>());
        let mut secret = Secret::new(1);
        *secret.expose_secret_mut() += 1;
        assert_eq!(*secret.expose_secret(), 2);
    }

    #[test]
    fn debug_is_constant_even_without_inner_debug() {
        struct Opaque;
        assert_eq!(format!("{:?}", Secret::new("sample")), "[REDACTED]");
        assert_eq!(format!("{:#?}", Secret::new(Opaque)), "[REDACTED]");
    }
}
