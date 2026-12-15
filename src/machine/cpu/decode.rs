pub(super) const WFI: u32 = 0xd503_207f;

// Side-effect-free reads in linked EL1 text only. Writes, interrupt masks
// and timers need the complete single-step path.
#[derive(Clone, Copy, Debug)]
pub(super) enum KernelRegister {
    SpEl0,
    TpidrEl1,
    TcrEl1,
    ElrEl1,
    SpsrEl1,
    EsrEl1,
    FarEl1,
}

impl KernelRegister {
    pub(super) fn decode_read(word: u32) -> Option<Self> {
        Some(match word & !31 {
            0xd538_4100 => Self::SpEl0,
            0xd538_d080 => Self::TpidrEl1,
            0xd538_2040 => Self::TcrEl1,
            0xd538_4020 => Self::ElrEl1,
            0xd538_4000 => Self::SpsrEl1,
            0xd538_5200 => Self::EsrEl1,
            0xd538_6000 => Self::FarEl1,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) enum Width {
    Word,
    Double,
}

impl Width {
    pub(super) fn bits(self) -> u32 {
        match self {
            Self::Word => 32,
            Self::Double => 64,
        }
    }

    pub(super) fn mask(self) -> u64 {
        u64::MAX >> (64 - self.bits())
    }

    fn from_sf(word: u32) -> Self {
        if word >> 31 == 0 {
            Self::Word
        } else {
            Self::Double
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Reg {
    X(u8),
    Sp,
    Zero,
}

impl Reg {
    fn new(word: u32, shift: u32, stack: bool) -> Self {
        let register = field(word, shift, 31) as u8;
        match register {
            31 if stack => Self::Sp,
            31 => Self::Zero,
            _ => Self::X(register),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Shift {
    Left,
    Right,
    Signed,
    Rotate,
}

impl Shift {
    fn new(value: u32) -> Self {
        match value {
            0 => Self::Left,
            1 => Self::Right,
            2 => Self::Signed,
            _ => Self::Rotate,
        }
    }

    pub(super) fn apply(self, value: u64, width: Width, shift: u32) -> u64 {
        let value = value & width.mask();
        match self {
            Self::Left => (value << shift) & width.mask(),
            Self::Right => value >> shift,
            Self::Signed => (sign_extend(value, width.bits()) >> shift) as u64 & width.mask(),
            Self::Rotate => rotate(value, width.bits(), shift),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Operand {
    Immediate(u64),
    Register(Reg),
    Shifted(Reg, Shift, u32),
    Extended(Reg, u32, bool, u32),
}

#[derive(Clone, Copy)]
pub(super) enum Logic {
    And,
    Or,
    Xor,
    Test,
}

#[derive(Clone, Copy)]
pub(super) enum Branch {
    Direct(i64, bool),
    Condition(u8, i64),
    Compare(Reg, Width, bool, i64),
    Bit(Reg, u32, bool, i64),
    Register(Reg, bool),
}

#[derive(Clone, Copy)]
pub(super) enum Address {
    Literal(i64),
    Offset(Reg, Operand),
    PreIndex(Reg, i64),
    PostIndex(Reg, i64),
}

impl Address {
    fn immediate(base: Reg, offset: i64, mode: u32) -> Self {
        match mode {
            1 => Self::PostIndex(base, offset),
            3 => Self::PreIndex(base, offset),
            _ => Self::Offset(base, Operand::Immediate(offset as u64)),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum DataReg {
    General(Reg),
    Vector(u8),
}

impl DataReg {
    fn new(word: u32, shift: u32, vector: bool) -> Self {
        if vector {
            Self::Vector(field(word, shift, 31) as u8)
        } else {
            Self::General(Reg::new(word, shift, false))
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Transfer {
    pub(super) address: Address,
    pub(super) first: DataReg,
    pub(super) second: Option<DataReg>,
    pub(super) bytes: u8,
    pub(super) load: bool,
    pub(super) sign: Option<Width>,
}

#[derive(Clone, Copy)]
pub(super) enum AtomicMode {
    Read,
    Write,
    LoadExclusive,
    StoreExclusive(Reg),
}

#[derive(Clone, Copy)]
pub(super) struct Atomic {
    pub(super) base: Reg,
    pub(super) first: Reg,
    pub(super) second: Option<Reg>,
    pub(super) bytes: u8,
    pub(super) mode: AtomicMode,
}

#[derive(Clone, Copy)]
pub(super) struct VectorTransfer {
    pub(super) base: Reg,
    pub(super) post: Option<Operand>,
    pub(super) first: u8,
    pub(super) count: u8,
    pub(super) register_bytes: u8,
    pub(super) element_bytes: u8,
    pub(super) interleaved: bool,
    pub(super) load: bool,
}

#[derive(Clone, Copy)]
pub(super) struct LaneTransfer {
    pub(super) base: Reg,
    pub(super) post: Option<Operand>,
    pub(super) first: u8,
    pub(super) count: u8,
    pub(super) element: Option<u8>,
    pub(super) bytes: u8,
    pub(super) full: bool,
    pub(super) load: bool,
}

#[derive(Clone, Copy)]
pub(super) enum Move {
    Zero,
    Negate,
    Keep,
}

#[derive(Clone, Copy)]
pub(super) enum SystemReg {
    Tls,
    ReadOnlyTls,
    Flags,
    FpControl,
    FpStatus,
    BlockZeroId,
    CacheType,
    CounterFrequency,
    VirtualCounter,
}

#[derive(Clone, Copy)]
pub(super) enum Unary {
    ReverseBits,
    Reverse16,
    Reverse32,
    Reverse64,
    LeadingZeros,
    LeadingSigns,
}

#[derive(Clone, Copy)]
pub(super) enum Binary {
    Divide(bool),
    Shift(Shift),
    Crc32 { bytes: u8, castagnoli: bool },
}

#[derive(Clone, Copy)]
pub(super) enum Op {
    Hint,
    Illegal(u32),
    Supervisor,
    Breakpoint(u32),
    Branch(Branch),
    Address {
        dst: Reg,
        offset: i64,
        page: bool,
    },
    Copy {
        dst: Reg,
        source: Reg,
        width: Width,
    },
    Move {
        dst: Reg,
        value: u64,
        shift: u32,
        width: Width,
        kind: Move,
    },
    Add {
        dst: Reg,
        lhs: Reg,
        rhs: Operand,
        width: Width,
        sub: bool,
        flags: bool,
        carry: bool,
    },
    Logic {
        dst: Reg,
        lhs: Reg,
        rhs: Operand,
        width: Width,
        kind: Logic,
        invert: bool,
    },
    Bitfield {
        dst: Reg,
        source: Reg,
        width: Width,
        rotate: u32,
        sign: Option<u32>,
        keep: bool,
        write_mask: u64,
        top_mask: u64,
    },
    Extract {
        dst: Reg,
        first: Reg,
        second: Reg,
        lsb: u32,
        width: Width,
    },
    Transfer(Transfer),
    Float(super::float::Instruction),
    Vector(super::vector::Op),
    VectorTransfer(VectorTransfer),
    LaneTransfer(LaneTransfer),
    ZeroCacheLine(Reg),
    CleanDataCache(Reg),
    ClearExclusive,
    Atomic(Atomic),
    Compare {
        lhs: Reg,
        rhs: Operand,
        width: Width,
        cond: u8,
        nzcv: u32,
        sub: bool,
    },
    Select {
        dst: Reg,
        first: Reg,
        second: Reg,
        width: Width,
        cond: u8,
        invert: bool,
        increment: bool,
    },
    Multiply {
        dst: Reg,
        first: Reg,
        second: Reg,
        add: Reg,
        width: Width,
        sub: bool,
        long: Option<bool>,
    },
    MultiplyHigh {
        dst: Reg,
        first: Reg,
        second: Reg,
        signed: bool,
    },
    Unary {
        dst: Reg,
        source: Reg,
        width: Width,
        kind: Unary,
    },
    Binary {
        dst: Reg,
        first: Reg,
        second: Reg,
        width: Width,
        kind: Binary,
    },
    System {
        gpr: Reg,
        system: SystemReg,
        read: bool,
    },
}

impl Op {
    pub(super) fn ends_block(self) -> bool {
        matches!(
            self,
            Self::Illegal(_) | Self::Supervisor | Self::Breakpoint(_) | Self::Branch(_)
        )
    }
}

pub(super) fn sign_extend(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

pub(super) fn rotate(value: u64, bits: u32, amount: u32) -> u64 {
    let mask = u64::MAX >> (64 - bits);
    let value = value & mask;
    let amount = amount % bits;
    if amount == 0 {
        value
    } else {
        ((value >> amount) | (value << (bits - amount))) & mask
    }
}

fn field(word: u32, offset: u32, mask: u32) -> u32 {
    (word >> offset) & mask
}

fn bit(word: u32, offset: u32) -> bool {
    field(word, offset, 1) != 0
}

fn relative(word: u32, start: u32, bits: u32) -> i64 {
    sign_extend(u64::from(word >> start), bits) * 4
}

fn shifted(word: u32, width: Width, rotate_allowed: bool) -> Option<Operand> {
    let amount = field(word, 10, 63);
    let shift = field(word, 22, 3);
    (amount < width.bits() && (shift != 3 || rotate_allowed)).then(|| {
        let reg = Reg::new(word, 16, false);
        if amount == 0 {
            Operand::Register(reg)
        } else {
            Operand::Shifted(reg, Shift::new(shift), amount)
        }
    })
}

fn extended(word: u32, amount: u32) -> Operand {
    let option = field(word, 13, 7);
    Operand::Extended(
        Reg::new(word, 16, false),
        8 << (option & 3),
        option >= 4,
        amount,
    )
}

fn replicate(element: u64, bits: u32, width: Width) -> u64 {
    let mut result = 0;
    for offset in (0..width.bits()).step_by(bits as usize) {
        result |= element << offset;
    }
    result
}

fn ones(bits: u32) -> u64 {
    u64::MAX >> (64 - bits)
}

fn masks(word: u32, width: Width, immediate: bool) -> Option<(u64, u64)> {
    let size = field(word, 10, 63);
    let levels = field(word, 22, 1) << 6 | (!size & 63);
    if levels <= 1 {
        return None;
    }
    let bits = 1 << levels.ilog2();
    if bits > width.bits() {
        return None;
    }
    let size = size & (bits - 1);
    if immediate && size == bits - 1 {
        return None;
    }
    let rotate_by = field(word, 16, bits - 1);
    let distance = size.wrapping_sub(rotate_by) & (bits - 1);
    Some((
        replicate(rotate(ones(size + 1), bits, rotate_by), bits, width),
        replicate(ones(distance + 1), bits, width),
    ))
}

fn integer_transfer(word: u32, address: Address, size: u32, kind: u32) -> Option<Op> {
    let sign = match (kind, size) {
        (0 | 1, _) => None,
        (2, 3) => return Some(Op::Hint), // PRFM
        (2, _) => Some(Width::Double),
        (3, 0 | 1) => Some(Width::Word),
        _ => return None,
    };
    Some(Op::Transfer(Transfer {
        address,
        first: DataReg::new(word, 0, false),
        second: None,
        bytes: 1 << size,
        load: kind != 0,
        sign,
    }))
}

fn transfer(word: u32) -> Option<Op> {
    let size = word >> 30;
    let kind = field(word, 22, 3);
    let base = Reg::new(word, 5, true);
    let vector = bit(word, 26);
    if word & 0x3b00_0000 == 0x1800_0000 {
        let address = Address::Literal(relative(word, 5, 19));
        if !vector {
            return match size {
                0 | 1 => integer_transfer(word, address, 2 + size, 1),
                2 => integer_transfer(word, address, 2, 2),
                _ => Some(Op::Hint),
            };
        }
        return (size != 3).then(|| {
            Op::Transfer(Transfer {
                address,
                first: DataReg::new(word, 0, true),
                second: None,
                bytes: 4 << size,
                load: true,
                sign: None,
            })
        });
    }
    if word & 0x3a00_0000 == 0x2800_0000 {
        let load = bit(word, 22);
        let (bytes, sign) = match (vector, size, load) {
            (false, 0, _) => (4, None),
            (false, 2, _) => (8, None),
            (false, 1, true) => (4, Some(Width::Double)),
            (true, 0..=2, _) => (4 << size, None),
            _ => return None,
        };
        let offset = sign_extend(u64::from(field(word, 15, 127)), 7) * i64::from(bytes);
        let mode = match field(word, 23, 3) {
            3 => 3,
            1 => 1,
            _ => 0,
        };
        let first = DataReg::new(word, 0, vector);
        let second = DataReg::new(word, 10, vector);
        if mode != 0
            && base != Reg::Sp
            && [first, second]
                .iter()
                .any(|register| matches!(register, DataReg::General(reg) if *reg == base))
        {
            return None;
        }
        return Some(Op::Transfer(Transfer {
            address: Address::immediate(base, offset, mode),
            first,
            second: Some(second),
            bytes,
            load,
            sign,
        }));
    }
    if vector && kind >= 2 && size != 0 {
        return None;
    }
    let shift = if vector && kind >= 2 { 4 } else { size };
    let address = if word & 0x3b00_0000 == 0x3900_0000 {
        Address::Offset(
            base,
            Operand::Immediate(u64::from(field(word, 10, 4095)) << shift),
        )
    } else if word & 0x3b20_0c00 == 0x3820_0800 && bit(word, 14) {
        Address::Offset(base, extended(word, if bit(word, 12) { shift } else { 0 }))
    } else if word & 0x3b20_0000 == 0x3800_0000 {
        let mode = field(word, 10, 3);
        if !vector && matches!(mode, 1 | 3) && base != Reg::Sp && Reg::new(word, 0, false) == base {
            return None;
        }
        Address::immediate(base, sign_extend(u64::from(field(word, 12, 511)), 9), mode)
    } else {
        return None;
    };
    if !vector {
        return integer_transfer(word, address, size, kind);
    }
    Some(Op::Transfer(Transfer {
        address,
        first: DataReg::new(word, 0, true),
        second: None,
        bytes: 1 << shift,
        load: kind & 1 != 0,
        sign: None,
    }))
}

fn vector_post_offset(word: u32, bytes: u8) -> Option<Option<Operand>> {
    if bit(word, 23) {
        let rm = Reg::new(word, 16, false);
        Some(Some(if rm == Reg::Zero {
            Operand::Immediate(u64::from(bytes))
        } else {
            Operand::Register(rm)
        }))
    } else if field(word, 16, 31) == 0 {
        Some(None)
    } else {
        None
    }
}

fn lane_transfer(word: u32) -> Option<Op> {
    if word & 0xbf00_0000 != 0x0d00_0000 {
        return None;
    }
    let op = field(word, 13, 7) as u8;
    let size = field(word, 10, 3) as u8;
    let q = field(word, 30, 1) as u8;
    let s = field(word, 12, 1) as u8;
    let count = (op & 1) * 2 + field(word, 21, 1) as u8 + 1;
    let load = bit(word, 22);
    let (bytes, element) = match op >> 1 {
        0 => (1, Some(q * 8 + s * 4 + size)),
        1 if size & 1 == 0 => (2, Some(q * 4 + s * 2 + size / 2)),
        2 if size == 0 => (4, Some(q * 2 + s)),
        2 if size == 1 && s == 0 => (8, Some(q)),
        3 if s == 0 && load => (1 << size, None),
        _ => return None,
    };
    Some(Op::LaneTransfer(LaneTransfer {
        base: Reg::new(word, 5, true),
        post: vector_post_offset(word, count * bytes)?,
        first: field(word, 0, 31) as u8,
        count,
        element,
        bytes,
        full: q != 0,
        load,
    }))
}

fn vector_transfer(word: u32) -> Option<Op> {
    if word & 0xbf20_0000 != 0x0c00_0000 {
        return None;
    }
    let (count, interleaved) = match field(word, 12, 15) {
        7 => (1, false),
        10 => (2, false),
        6 => (3, false),
        2 => (4, false),
        8 => (2, true),
        4 => (3, true),
        0 => (4, true),
        _ => return None,
    };
    let register_bytes = if bit(word, 30) { 16 } else { 8 };
    let element_bytes = 1 << field(word, 10, 3);
    if interleaved && register_bytes == 8 && element_bytes == 8 {
        return None;
    }
    Some(Op::VectorTransfer(VectorTransfer {
        base: Reg::new(word, 5, true),
        post: vector_post_offset(word, count * register_bytes)?,
        first: field(word, 0, 31) as u8,
        count,
        register_bytes,
        element_bytes,
        interleaved,
        load: bit(word, 22),
    }))
}

fn exclusive(word: u32) -> Option<Op> {
    let status = Reg::new(word, 16, false);
    let first = Reg::new(word, 0, false);
    let pair = bit(word, 21);
    let second = Reg::new(word, 10, false);
    let load = bit(word, 22);
    let size = word >> 30;
    let ordered = word & 0x3f9f_fc00 == 0x089f_fc00;
    let base = Reg::new(word, 5, true);
    let mode = if ordered {
        if load {
            AtomicMode::Read
        } else {
            AtomicMode::Write
        }
    } else {
        if word & 0x3f80_0000 != 0x0800_0000
            || (pair && size < 2)
            || (!pair && second != Reg::Zero)
            || (load && (status != Reg::Zero || (pair && first == second)))
        {
            return None;
        }
        if load {
            AtomicMode::LoadExclusive
        } else {
            AtomicMode::StoreExclusive(status)
        }
    };
    Some(Op::Atomic(Atomic {
        base,
        first,
        second: pair.then_some(second),
        bytes: 1 << size,
        mode,
    }))
}

pub(super) fn decode(word: u32) -> Op {
    decode_supported(word).unwrap_or(Op::Illegal(word))
}

fn decode_supported(word: u32) -> Option<Op> {
    let width = Width::from_sf(word);
    let dst = Reg::new(word, 0, false);
    let first = Reg::new(word, 5, false);
    let second = Reg::new(word, 16, false);
    let flags = bit(word, 29);
    let sub = bit(word, 30);
    match word {
        _ if word & 0x7c00_0000 == 0x1400_0000 => Some(Op::Branch(Branch::Direct(
            relative(word, 0, 26),
            bit(word, 31),
        ))),
        _ if word & 0xff00_0010 == 0x5400_0000 => Some(Op::Branch(Branch::Condition(
            field(word, 0, 15) as u8,
            relative(word, 5, 19),
        ))),
        _ if word & 0x7e00_0000 == 0x3400_0000 => Some(Op::Branch(Branch::Compare(
            dst,
            width,
            bit(word, 24),
            relative(word, 5, 19),
        ))),
        _ if word & 0x7e00_0000 == 0x3600_0000 => Some(Op::Branch(Branch::Bit(
            dst,
            (word >> 31) << 5 | field(word, 19, 31),
            bit(word, 24),
            relative(word, 5, 14),
        ))),
        _ if matches!(word & 0xffff_fc1f, 0xd61f_0000 | 0xd63f_0000 | 0xd65f_0000)
            && first != Reg::Zero =>
        {
            Some(Op::Branch(Branch::Register(
                first,
                word & 0xffff_fc1f == 0xd63f_0000,
            )))
        }
        _ if word & 0xffe0_001f == 0xd400_0001 => Some(Op::Supervisor),
        _ if word & 0xffe0_001f == 0xd420_0000 => Some(Op::Breakpoint(word)),
        _ if word & 0xffff_f01f == 0xd503_201f => Some(Op::Hint),
        _ if word & 0xffff_f0ff == 0xd503_305f => Some(Op::ClearExclusive),
        _ if matches!(word & 0xffff_f0ff, 0xd503_309f | 0xd503_30bf | 0xd503_30df) => {
            Some(Op::Hint)
        }
        _ if word & 0x1f00_0000 == 0x1000_0000 => {
            let page = bit(word, 31);
            let offset = sign_extend(
                u64::from(field(word, 5, 0x7_ffff) << 2 | field(word, 29, 3)),
                21,
            );
            Some(Op::Address {
                dst,
                offset: if page { offset << 12 } else { offset },
                page,
            })
        }
        _ if word & 0x1f80_0000 == 0x1100_0000 => {
            let rhs = u64::from(field(word, 10, 4095)) << if bit(word, 22) { 12 } else { 0 };
            let dst = Reg::new(word, 0, !flags);
            let lhs = Reg::new(word, 5, true);
            if rhs == 0 && !flags {
                return Some(Op::Copy {
                    dst,
                    source: lhs,
                    width,
                });
            }
            Some(Op::Add {
                dst,
                lhs,
                rhs: Operand::Immediate(rhs),
                width,
                sub,
                flags,
                carry: false,
            })
        }
        _ if word & 0x1f20_0000 == 0x0b00_0000 => Some(Op::Add {
            dst,
            lhs: first,
            rhs: shifted(word, width, false)?,
            width,
            sub,
            flags,
            carry: false,
        }),
        _ if word & 0x1fe0_0000 == 0x0b20_0000 && field(word, 10, 7) <= 4 => Some(Op::Add {
            dst: Reg::new(word, 0, !flags),
            lhs: Reg::new(word, 5, true),
            rhs: extended(word, field(word, 10, 7)),
            width,
            sub,
            flags,
            carry: false,
        }),
        _ if word & 0x1fe0_fc00 == 0x1a00_0000 => Some(Op::Add {
            dst,
            lhs: first,
            rhs: Operand::Register(second),
            width,
            sub,
            flags,
            carry: true,
        }),
        _ if word & 0x1f80_0000 == 0x1280_0000 => {
            let shift = field(word, 21, 3) * 16;
            let kind = match field(word, 29, 3) {
                0 => Move::Negate,
                2 => Move::Zero,
                3 => Move::Keep,
                _ => return None,
            };
            (shift < width.bits()).then_some(Op::Move {
                dst,
                value: u64::from(field(word, 5, 65535)),
                shift,
                width,
                kind,
            })
        }
        _ if word & 0x1f00_0000 == 0x0a00_0000 || word & 0x1f80_0000 == 0x1200_0000 => {
            let immediate = bit(word, 28);
            let kind = match field(word, 29, 3) {
                0 => Logic::And,
                1 => Logic::Or,
                2 => Logic::Xor,
                _ => Logic::Test,
            };
            let rhs = if immediate {
                Operand::Immediate(masks(word, width, true)?.0)
            } else {
                shifted(word, width, true)?
            };
            let invert = !immediate && bit(word, 21);
            if matches!(kind, Logic::Or)
                && !invert
                && first == Reg::Zero
                && let Operand::Register(source) = rhs
            {
                return Some(Op::Copy { dst, source, width });
            }
            Some(Op::Logic {
                dst: Reg::new(word, 0, immediate && !matches!(kind, Logic::Test)),
                lhs: first,
                rhs,
                width,
                kind,
                invert,
            })
        }
        _ if word & 0x1f80_0000 == 0x1300_0000 => {
            let kind = field(word, 29, 3);
            let rotate = field(word, 16, 63);
            let sign = field(word, 10, 63);
            if kind == 3
                || field(word, 22, 1) != word >> 31
                || rotate >= width.bits()
                || sign >= width.bits()
            {
                return None;
            }
            let (write_mask, top_mask) = masks(word, width, false)?;
            Some(Op::Bitfield {
                dst,
                source: first,
                width,
                rotate,
                sign: (kind == 0).then_some(sign),
                keep: kind == 1,
                write_mask,
                top_mask,
            })
        }
        _ if word & 0x7fa0_0000 == 0x1380_0000 => {
            let lsb = field(word, 10, 63);
            if field(word, 22, 1) != word >> 31 || lsb >= width.bits() {
                return None;
            }
            Some(Op::Extract {
                dst,
                first,
                second,
                lsb,
                width,
            })
        }
        _ if word & 0x3fe0_0800 == 0x1a80_0000 => Some(Op::Select {
            dst,
            first,
            second,
            width,
            cond: field(word, 12, 15) as u8,
            invert: sub,
            increment: bit(word, 10),
        }),
        _ if word & 0x3fe0_0410 == 0x3a40_0000 => {
            let rhs = if bit(word, 11) {
                Operand::Immediate(u64::from(field(word, 16, 31)))
            } else {
                Operand::Register(second)
            };
            Some(Op::Compare {
                lhs: first,
                rhs,
                width,
                cond: field(word, 12, 15) as u8,
                nzcv: field(word, 0, 15) << 28,
                sub,
            })
        }
        _ if matches!(word & 0xffe0_fc00, 0x9b40_7c00 | 0x9bc0_7c00) => Some(Op::MultiplyHigh {
            dst,
            first,
            second,
            signed: !bit(word, 23),
        }),
        _ if matches!(word & 0x7fe0_0000, 0x1b00_0000 | 0x1b20_0000 | 0x1ba0_0000) => {
            let long = bit(word, 21).then_some(!bit(word, 23));
            if long.is_some() && !bit(word, 31) {
                return None;
            }
            Some(Op::Multiply {
                dst,
                first,
                second,
                add: Reg::new(word, 10, false),
                width,
                sub: bit(word, 15),
                long,
            })
        }
        _ if word & 0x7fff_0000 == 0x5ac0_0000 => {
            let kind = match field(word, 10, 63) {
                0 => Unary::ReverseBits,
                1 => Unary::Reverse16,
                2 => Unary::Reverse32,
                3 if bit(word, 31) => Unary::Reverse64,
                4 => Unary::LeadingZeros,
                5 => Unary::LeadingSigns,
                _ => return None,
            };
            Some(Op::Unary {
                dst,
                source: first,
                width,
                kind,
            })
        }
        _ if word & 0x7fe0_0000 == 0x1ac0_0000 => {
            let kind = match field(word, 10, 63) {
                2 => Binary::Divide(false),
                3 => Binary::Divide(true),
                shift @ 8..=11 => Binary::Shift(Shift::new(shift - 8)),
                crc @ 16..=23 if bit(word, 31) == (crc & 3 == 3) => Binary::Crc32 {
                    bytes: 1 << (crc & 3),
                    castagnoli: crc & 4 != 0,
                },
                _ => return None,
            };
            Some(Op::Binary {
                dst,
                first,
                second,
                width,
                kind,
            })
        }
        _ if word & 0xffff_ffe0 == 0xd50b_7420 => Some(Op::ZeroCacheLine(dst)),
        _ if matches!(word & 0xffff_ffe0, 0xd50b_7a20 | 0xd50b_7b20 | 0xd50b_7e20) => {
            Some(Op::CleanDataCache(dst))
        }
        // Guest writes invalidate decoded executable code. The data and
        // instruction paths already read the same bytes.
        _ if word & 0xffff_ffe0 == 0xd50b_7520 => Some(Op::Hint),
        _ if word & 0xffd0_0000 == 0xd510_0000 => {
            let read = bit(word, 21);
            let system = match word & 0xffdf_ffe0 {
                0xd51b_d040 => SystemReg::Tls,
                0xd51b_d060 if read => SystemReg::ReadOnlyTls,
                0xd51b_4200 => SystemReg::Flags,
                0xd51b_4400 => SystemReg::FpControl,
                0xd51b_4420 => SystemReg::FpStatus,
                0xd51b_00e0 if read => SystemReg::BlockZeroId,
                0xd51b_0020 if read => SystemReg::CacheType,
                0xd51b_e000 if read => SystemReg::CounterFrequency,
                0xd51b_e040 if read => SystemReg::VirtualCounter,
                _ => return None,
            };
            Some(Op::System {
                gpr: dst,
                system,
                read,
            })
        }
        _ => transfer(word)
            .or_else(|| vector_transfer(word))
            .or_else(|| lane_transfer(word))
            .or_else(|| exclusive(word))
            .or_else(|| super::float::decode(word).map(Op::Float))
            .or_else(|| super::vector::decode(word).map(Op::Vector)),
    }
}
