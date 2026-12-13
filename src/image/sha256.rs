//! Use the same CPU-dispatched SHA-256 implementation as our TLS provider.
use ring::digest::{Context, SHA256};

pub(super) struct Sha256(Context);

impl Sha256 {
    pub(super) fn new() -> Self {
        Self(Context::new(&SHA256))
    }

    pub(super) fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    pub(super) fn finish_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut result = String::with_capacity(64);
        for &byte in self.0.finish().as_ref() {
            result.push(HEX[usize::from(byte >> 4)] as char);
            result.push(HEX[usize::from(byte & 15)] as char);
        }
        result
    }

    pub(super) fn hex(bytes: &[u8]) -> String {
        let mut hash = Self::new();
        hash.update(bytes);
        hash.finish_hex()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_names_and_blob_digests_use_lowercase_sha256() {
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let mut hash = Sha256::new();
        for part in ["a", "", "bc"] {
            hash.update(part.as_bytes());
        }
        assert_eq!(hash.finish_hex(), expected);
        assert_eq!(Sha256::hex(b"abc"), expected);
    }
}
