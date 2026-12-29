//! VNC Authentication (RFC 6143 §7.2.2) authenticates a viewer. It provides
//! no confidentiality or integrity for subsequent RFB messages.

use std::io;

use des::Des;
use des::cipher::{BlockEncrypt, KeyInit};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::secret::Secret;

// Keep only the expanded key. The des crate clears it on drop with the
// zeroize feature enabled.
pub(in crate::host::gui) struct VncPassword {
    cipher: Secret<Des>,
}

impl VncPassword {
    pub(in crate::host::gui) const MAX_LEN: usize = 8;

    pub(in crate::host::gui) fn new(bytes: &[u8]) -> io::Result<Self> {
        if !(1..=Self::MAX_LEN).contains(&bytes.len())
            || bytes.iter().any(|b| matches!(b, 0 | b'\r' | b'\n'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VNC password must be 1 to 8 bytes without NUL, CR or LF",
            ));
        }
        // VNC uses the opposite bit order within each DES key byte.
        let mut key = Secret::new(Zeroizing::new([0; Self::MAX_LEN]));
        for (dst, byte) in key.expose_secret_mut().iter_mut().zip(bytes) {
            *dst = byte.reverse_bits();
        }
        let padded: &[u8; Self::MAX_LEN] = key.expose_secret();
        Ok(Self {
            cipher: Secret::new(Des::new(padded.into())),
        })
    }
}

pub(super) struct VncChallenge([u8; 16]);

impl VncChallenge {
    pub(super) fn send(out: &mut Vec<u8>) -> io::Result<Self> {
        let mut challenge = [0; 16];
        getrandom::fill(&mut challenge).map_err(io::Error::other)?;
        out.extend_from_slice(&challenge);
        Ok(Self(challenge))
    }

    pub(super) fn verify(&self, password: &VncPassword, response: &[u8; 16]) -> bool {
        let mut expected = Secret::new(Zeroizing::new(self.0));
        for block in expected.expose_secret_mut().as_chunks_mut::<8>().0 {
            password.cipher.expose_secret().encrypt_block(block.into());
        }
        bool::from(expected.expose_secret()[..].ct_eq(response))
    }
}

#[cfg(test)]
mod tests {
    use super::{VncChallenge, VncPassword};

    #[test]
    fn verifies_both_blocks_with_vnc_byte_order_and_zero_padding() {
        let password = VncPassword::new(b"test").unwrap();
        let challenge = VncChallenge(std::array::from_fn(|n| n as u8));
        // OpenSSL DES-ECB over 00..0f with the VNC key for "test".
        let response = [
            0x51, 0xa8, 0x9f, 0xa0, 0x01, 0x3d, 0x72, 0xc6, 0x55, 0x01, 0x95, 0x13, 0xaf, 0x52,
            0xc2, 0x0c,
        ];
        assert!(challenge.verify(&password, &response));
        for offset in 0..response.len() {
            let mut different = response;
            different[offset] ^= 1;
            assert!(!challenge.verify(&password, &different));
        }
    }
}
