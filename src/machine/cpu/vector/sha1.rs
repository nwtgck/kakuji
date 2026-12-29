//! AArch64 SHA-1 instructions. The round constants are part of the guest's
//! message operand. All words are evaluated modulo 2^32.
#[derive(Clone, Copy)]
pub(in super::super) enum Operation {
    Choose,
    Parity,
    Majority,
    Rotate,
    Schedule0,
    Schedule1,
}

pub(super) fn decode(word: u32) -> Option<Operation> {
    match word & 0xffe0_fc00 {
        0x5e00_0000 => Some(Operation::Choose),
        0x5e00_1000 => Some(Operation::Parity),
        0x5e00_2000 => Some(Operation::Majority),
        0x5e00_3000 => Some(Operation::Schedule0),
        _ if word & 0xffff_fc00 == 0x5e28_0800 => Some(Operation::Rotate),
        _ if word & 0xffff_fc00 == 0x5e28_1800 => Some(Operation::Schedule1),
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
            Self::Choose => rounds(d, n[0], m, |b, c, d| (b & c) ^ (!b & d)),
            Self::Parity => rounds(d, n[0], m, |b, c, d| b ^ c ^ d),
            Self::Majority => rounds(d, n[0], m, |b, c, d| (b & c) ^ (b & d) ^ (c & d)),
            Self::Rotate => [n[0].rotate_right(2), 0, 0, 0],
            Self::Schedule0 => {
                let middle = [d[2], d[3], n[0], n[1]];
                core::array::from_fn(|i| d[i] ^ middle[i] ^ m[i])
            }
            Self::Schedule1 => {
                let first = (d[0] ^ n[1]).rotate_left(1);
                [
                    first,
                    (d[1] ^ n[2]).rotate_left(1),
                    (d[2] ^ n[3]).rotate_left(1),
                    (d[3] ^ first).rotate_left(1),
                ]
            }
        };
        [
            u64::from(w) | (u64::from(x) << 32),
            u64::from(y) | (u64::from(z) << 32),
        ]
    }
}

fn rounds(
    mut state: [u32; 4],
    mut e: u32,
    wk: [u32; 4],
    f: impl Fn(u32, u32, u32) -> u32,
) -> [u32; 4] {
    for word in wk {
        let [a, b, c, d] = state;
        let t = a
            .rotate_left(5)
            .wrapping_add(f(b, c, d))
            .wrapping_add(e)
            .wrapping_add(word);
        e = d;
        state = [t, a, b.rotate_right(2), c];
    }
    state
}
