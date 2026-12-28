//! AArch64 SHA-512 instructions operate on pairs of 64-bit words.
#[derive(Clone, Copy)]
pub(in super::super) enum Operation {
    Hash,
    Hash2,
    Schedule0,
    Schedule1,
}

pub(super) fn decode(word: u32) -> Option<Operation> {
    match word & 0xffe0_fc00 {
        0xce60_8000 => Some(Operation::Hash),
        0xce60_8400 => Some(Operation::Hash2),
        0xce60_8800 => Some(Operation::Schedule1),
        _ if word & 0xffff_fc00 == 0xcec0_8000 => Some(Operation::Schedule0),
        _ => None,
    }
}

impl Operation {
    pub(super) fn apply(self, dst: [u64; 2], first: [u64; 2], second: [u64; 2]) -> [u64; 2] {
        let [lo, hi] = dst;
        match self {
            // The high lane holds the first of two consecutive rounds.
            Self::Hash => {
                let [f, g] = first;
                let [d, e] = second;
                let t = hi.wrapping_add(choose(e, f, g));
                [lo.wrapping_add(choose(d.wrapping_add(t), e, f)), t]
            }
            Self::Hash2 => {
                let c = first[0];
                let [a, b] = second;
                let t = hi.wrapping_add(majority(a, b, c));
                [lo.wrapping_add(majority(t, a, b)), t]
            }
            Self::Schedule0 => {
                let sigma = |x: u64| x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7);
                [lo.wrapping_add(sigma(hi)), hi.wrapping_add(sigma(first[0]))]
            }
            Self::Schedule1 => core::array::from_fn(|i| {
                let x = first[i];
                let sigma = x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6);
                dst[i].wrapping_add(sigma).wrapping_add(second[i])
            }),
        }
    }
}

fn choose(e: u64, f: u64, g: u64) -> u64 {
    let sum = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
    sum.wrapping_add((e & f) ^ (!e & g))
}

fn majority(a: u64, b: u64, c: u64) -> u64 {
    let sum = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
    sum.wrapping_add((a & b) ^ (a & c) ^ (b & c))
}
