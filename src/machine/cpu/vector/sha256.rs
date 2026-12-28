//! AArch64 SHA-256 instructions. All operands are guest vector registers.
//! The host need not provide any cryptographic instruction extensions.

#[derive(Clone, Copy)]
pub(in super::super) enum Operation {
    Hash,
    Hash2,
    Schedule0,
    Schedule1,
}

pub(super) fn decode(word: u32) -> Option<Operation> {
    match word & 0xffe0_fc00 {
        0x5e00_4000 => Some(Operation::Hash),
        0x5e00_5000 => Some(Operation::Hash2),
        0x5e00_6000 => Some(Operation::Schedule1),
        _ if word & 0xffff_fc00 == 0x5e28_2800 => Some(Operation::Schedule0),
        _ => None,
    }
}

fn lanes([lo, hi]: [u64; 2]) -> [u32; 4] {
    [lo as u32, (lo >> 32) as u32, hi as u32, (hi >> 32) as u32]
}

impl Operation {
    pub(super) fn apply(self, dst: [u64; 2], first: [u64; 2], second: [u64; 2]) -> [u64; 2] {
        let d = lanes(dst);
        let n = lanes(first);
        let m = lanes(second);
        let [w, x, y, z] = match self {
            Self::Hash => rounds(d, n, m).0,
            Self::Hash2 => rounds(n, d, m).1,
            Self::Schedule0 => {
                let next = [d[1], d[2], d[3], n[0]];
                core::array::from_fn(|i| {
                    let x = next[i];
                    d[i].wrapping_add(x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3))
                })
            }
            Self::Schedule1 => {
                let add = [n[1], n[2], n[3], m[0]];
                let mut result = [0; 4];
                for i in 0..4 {
                    // Lanes two and three depend on the newly computed words.
                    let x = if i < 2 { m[i + 2] } else { result[i - 2] };
                    let sigma = x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10);
                    result[i] = d[i].wrapping_add(add[i]).wrapping_add(sigma);
                }
                result
            }
        };
        [
            u64::from(w) | (u64::from(x) << 32),
            u64::from(y) | (u64::from(z) << 32),
        ]
    }
}

fn rounds(mut abcd: [u32; 4], mut efgh: [u32; 4], wk: [u32; 4]) -> ([u32; 4], [u32; 4]) {
    for word in wk {
        let [a, b, c, d] = abcd;
        let [e, f, g, h] = efgh;
        let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choose = (e & f) ^ (!e & g);
        let t1 = h.wrapping_add(sum1).wrapping_add(choose).wrapping_add(word);
        let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        abcd = [t1.wrapping_add(sum0).wrapping_add(majority), a, b, c];
        efgh = [d.wrapping_add(t1), e, f, g];
    }
    (abcd, efgh)
}
