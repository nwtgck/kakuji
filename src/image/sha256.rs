//! Keep hardware acceleration for large image layers and a portable path
//! for hosts that cannot run the TLS provider.
#[cfg(unix)]
use graviola::hashing::{Hash, HashContext, Sha256 as Accelerated};
use sha2::Digest;

pub(super) struct Sha256(State);

enum State {
    #[cfg(unix)]
    Accelerated(<Accelerated as Hash>::Context),
    Portable(sha2::Sha256),
}

impl Sha256 {
    pub(super) fn new() -> Self {
        #[cfg(unix)]
        if graviola::util::is_cpu_supported() {
            return Self(State::Accelerated(Accelerated::new()));
        }
        Self(State::Portable(sha2::Sha256::new()))
    }

    pub(super) fn update(&mut self, bytes: &[u8]) {
        match &mut self.0 {
            #[cfg(unix)]
            State::Accelerated(hash) => hash.update(bytes),
            State::Portable(hash) => hash.update(bytes),
        }
    }

    pub(super) fn finish_hex(self) -> String {
        match self.0 {
            #[cfg(unix)]
            State::Accelerated(hash) => hex(hash.finish().as_ref()),
            State::Portable(hash) => hex(&hash.finalize()),
        }
    }

    #[cfg(any(unix, test))]
    pub(super) fn hex(bytes: &[u8]) -> String {
        let mut hash = Self::new();
        hash.update(bytes);
        hash.finish_hex()
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(64);
    for &byte in bytes {
        result.push(HEX[usize::from(byte >> 4)] as char);
        result.push(HEX[usize::from(byte & 15)] as char);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_names_and_blob_digests_use_lowercase_sha256() {
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        for mut hash in [Sha256::new(), Sha256(State::Portable(sha2::Sha256::new()))] {
            for part in ["a", "", "bc"] {
                hash.update(part.as_bytes());
            }
            assert_eq!(hash.finish_hex(), expected);
        }
        assert_eq!(Sha256::hex(b"abc"), expected);
    }

    #[test]
    fn layer_hashes_match_across_block_boundaries() {
        let mut selected = Sha256::new();
        let mut portable = Sha256(State::Portable(sha2::Sha256::new()));
        let bytes = [0x7b; 32 * 1024];
        selected.update(&bytes);
        for chunk in bytes.chunks(63) {
            portable.update(chunk);
        }
        assert_eq!(selected.finish_hex(), portable.finish_hex());
    }
}
