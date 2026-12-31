// Register and instruction semantics shared by the application CPU and
// the single-core boot probe. Each supplies its own memory and system access.
const N: u32 = 1 << 31;
const Z: u32 = 1 << 30;
const C: u32 = 1 << 29;
const V: u32 = 1 << 28;

pub(super) const fn condition_holds(flags: u32, condition: u8) -> bool {
    let negative = flags & N != 0;
    let overflow = flags & V != 0;
    let zero = flags & Z != 0;
    let carry = flags & C != 0;
    let result = match condition >> 1 {
        0 => zero,
        1 => carry,
        2 => negative,
        3 => overflow,
        4 => carry && !zero,
        5 => negative == overflow,
        6 => !zero && negative == overflow,
        _ => return true,
    };
    result != (condition & 1 != 0)
}

fn vector_bytes([lo, hi]: [u64; 2]) -> [u8; 16] {
    (u128::from(lo) | (u128::from(hi) << 64)).to_le_bytes()
}

fn vector_words(bytes: [u8; 16]) -> [u64; 2] {
    let value = u128::from_le_bytes(bytes);
    [value as u64, (value >> 64) as u64]
}

impl Interpreter {
    fn value(&self, reg: Reg, width: Width) -> u64 {
        let value = match reg {
            Reg::X(reg) => self.regs.x[usize::from(reg)],
            Reg::Sp => self.regs.sp,
            Reg::Zero => 0,
        };
        value & width.mask()
    }

    fn set(&mut self, reg: Reg, width: Width, value: u64) {
        let value = value & width.mask();
        match reg {
            Reg::X(reg) => self.regs.x[usize::from(reg)] = value,
            Reg::Sp => self.regs.sp = value,
            Reg::Zero => {}
        }
    }

    // Linked paths supply constant operands. Inline the shared operations so
    // a known branch, address or transfer does not dispatch a second time.
    #[inline(always)]
    fn operand(&self, operand: Operand, width: Width) -> u64 {
        match operand {
            Operand::Immediate(value) => value & width.mask(),
            Operand::Register(reg) => self.value(reg, width),
            Operand::Shifted(reg, shift, amount) => {
                shift.apply(self.value(reg, width), width, amount)
            }
            Operand::Extended(reg, bits, signed, amount) => {
                let value = self.value(reg, Width::Double);
                let value = if signed {
                    sign_extend(value, bits) as u64
                } else {
                    value & (u64::MAX >> (64 - bits))
                };
                (value << amount) & width.mask()
            }
        }
    }

    fn nz_flags(result: u64, width: Width) -> u32 {
        match (result, (result >> (width.bits() - 1)) != 0) {
            (0, _) => Z,
            (_, true) => N,
            _ => 0,
        }
    }

    #[inline(always)]
    fn add(&mut self, left: u64, right: u64, width: Width, carry: bool, flags: bool) -> u64 {
        let total = left.wrapping_add(right).wrapping_add(u64::from(carry));
        let result = total & width.mask();
        if flags {
            let unsigned = u128::from(left) + u128::from(right) + u128::from(carry);
            let same_sign = (left ^ right) >> (width.bits() - 1) == 0;
            let changed_sign = (left ^ result) >> (width.bits() - 1) != 0;
            self.regs.nzcv = Self::nz_flags(result, width)
                | if unsigned > u128::from(width.mask()) {
                    C
                } else {
                    0
                }
                | if same_sign && changed_sign { V } else { 0 };
        }
        result
    }

    #[inline(always)]
    fn branch(&mut self, branch: Branch, pc: u64, next: u64) -> u64 {
        let mut link = false;
        let dest = match branch {
            Branch::Direct(offset, call) => {
                link = call;
                pc.wrapping_add_signed(offset)
            }
            Branch::Condition(cond, offset) if condition_holds(self.regs.nzcv, cond) => {
                pc.wrapping_add_signed(offset)
            }
            Branch::Compare(reg, width, nonzero, offset)
                if (self.value(reg, width) != 0) == nonzero =>
            {
                pc.wrapping_add_signed(offset)
            }
            Branch::Bit(reg, bit, nonzero, offset)
                if (self.value(reg, Width::Double) & (1 << bit) != 0) == nonzero =>
            {
                pc.wrapping_add_signed(offset)
            }
            Branch::Register(reg, call) => {
                link = call;
                self.value(reg, Width::Double)
            }
            _ => next,
        };
        if link {
            self.regs.x[30] = next;
        }
        dest
    }

    #[inline(always)]
    fn transfer_address(&self, address: Address, pc: u64) -> (u64, Option<(Reg, u64)>) {
        match address {
            Address::Literal(offset) => (pc.wrapping_add_signed(offset), None),
            Address::Offset(base, Operand::Immediate(offset)) => {
                (self.value(base, Width::Double).wrapping_add(offset), None)
            }
            Address::Offset(base, operand) => (
                self.value(base, Width::Double)
                    .wrapping_add(self.operand(operand, Width::Double)),
                None,
            ),
            Address::PreIndex(base, offset) => {
                let updated = self.value(base, Width::Double).wrapping_add_signed(offset);
                (updated, Some((base, updated)))
            }
            Address::PostIndex(base, offset) => {
                let value = self.value(base, Width::Double);
                (value, Some((base, value.wrapping_add_signed(offset))))
            }
        }
    }

    fn load_register(&mut self, target: DataReg, bytes: &[u8], sign: Option<Width>) {
        let low = scalar_from_bytes(bytes);
        match target {
            DataReg::General(reg) => {
                if let Some(width) = sign {
                    self.set(reg, width, sign_extend(low, bytes.len() as u32 * 8) as u64);
                } else {
                    self.set(reg, Width::Double, low);
                }
            }
            DataReg::Vector(reg) => {
                let high = if bytes.len() == 16 {
                    scalar_from_bytes(&bytes[8..])
                } else {
                    0
                };
                self.regs.simd[usize::from(reg)] = [low, high];
            }
        }
    }

    fn store_register(&self, source: DataReg, bytes: &mut [u8]) {
        match source {
            DataReg::General(reg) => {
                bytes.copy_from_slice(&self.value(reg, Width::Double).to_le_bytes()[..bytes.len()])
            }
            DataReg::Vector(reg) => {
                let [low, high] = self.regs.simd[usize::from(reg)];
                if bytes.len() == 16 {
                    bytes[..8].copy_from_slice(&low.to_le_bytes());
                    bytes[8..].copy_from_slice(&high.to_le_bytes());
                } else {
                    bytes.copy_from_slice(&low.to_le_bytes()[..bytes.len()]);
                }
            }
        }
    }

    #[inline(always)]
    fn transfer_vector_pair(&mut self, address: u64, a: u8, b: u8, load: bool) -> Result<(), Stop> {
        // A fault in the second half leaves both registers unchanged.
        if load {
            let pair = self.load_bytes::<32>(address)?;
            let halves = pair.as_chunks::<16>().0;
            self.regs.simd[a as usize] = vector_words(halves[0]);
            self.regs.simd[b as usize] = vector_words(halves[1]);
        } else {
            let pair = [self.regs.simd[a as usize], self.regs.simd[b as usize]].map(vector_bytes);
            self.store(address, pair.as_flattened())?;
        }
        Ok(())
    }

    #[inline(always)]
    fn transfer_vector(&mut self, address: u64, reg: u8, load: bool) -> Result<(), Stop> {
        if load {
            self.regs.simd[reg as usize] = vector_words(self.load_bytes(address)?);
        } else {
            self.store(address, &vector_bytes(self.regs.simd[reg as usize]))?;
        }
        Ok(())
    }

    #[inline(always)]
    fn transfer(&mut self, transfer: Transfer, pc: u64) -> Result<(), Stop> {
        let (address, writeback) = self.transfer_address(transfer.address, pc);
        let bytes = usize::from(transfer.bytes);
        if let (DataReg::General(first), Some(DataReg::General(second)), 8) =
            (transfer.first, transfer.second, bytes)
        {
            if transfer.load {
                let pair = u128::from_le_bytes(self.load_bytes(address)?);
                self.set(first, Width::Double, pair as u64);
                self.set(second, Width::Double, (pair >> 64) as u64);
            } else {
                let low = self.value(first, Width::Double) as u128;
                let high = self.value(second, Width::Double) as u128;
                self.store(address, &(low | (high << 64)).to_le_bytes())?;
            }
        } else if let (DataReg::Vector(a), Some(DataReg::Vector(b)), 16) =
            (transfer.first, transfer.second, bytes)
        {
            self.transfer_vector_pair(address, a, b, transfer.load)?;
        } else if let (DataReg::Vector(reg), None, 16) = (transfer.first, transfer.second, bytes) {
            self.transfer_vector(address, reg, transfer.load)?;
        } else if transfer.second.is_none()
            && let DataReg::General(reg) = transfer.first
        {
            if transfer.load {
                let value = self.load_scalar(address, bytes)?;
                if let Some(width) = transfer.sign {
                    self.set(reg, width, sign_extend(value, bytes as u32 * 8) as u64);
                } else {
                    self.set(reg, Width::Double, value);
                }
            } else {
                self.store(
                    address,
                    &self.value(reg, Width::Double).to_le_bytes()[..bytes],
                )?;
            }
        } else {
            self.transfer_other(transfer, address, bytes)?;
        }
        if let Some((reg, value)) = writeback {
            self.set(reg, Width::Double, value);
        }
        Ok(())
    }

    #[inline(never)]
    fn transfer_other(
        &mut self,
        transfer: Transfer,
        address: u64,
        bytes: usize,
    ) -> Result<(), Stop> {
        let mut buffer = [0; 32];
        let buffer = &mut buffer[..if transfer.second.is_some() {
            2 * bytes
        } else {
            bytes
        }];
        if transfer.load {
            self.load(address, buffer)?;
            self.load_register(transfer.first, &buffer[..bytes], transfer.sign);
            if let Some(second) = transfer.second {
                self.load_register(second, &buffer[bytes..], transfer.sign);
            }
        } else {
            self.store_register(transfer.first, &mut buffer[..bytes]);
            if let Some(second) = transfer.second {
                self.store_register(second, &mut buffer[bytes..]);
            }
            self.store(address, buffer)?;
        }
        Ok(())
    }

    fn vector_transfer(&mut self, transfer: VectorTransfer) -> Result<(), Stop> {
        let address = self.value(transfer.base, Width::Double);
        let increment = transfer.post.map(|post| self.operand(post, Width::Double));
        let count = usize::from(transfer.count);
        let register_bytes = usize::from(transfer.register_bytes);
        let element_bytes = usize::from(transfer.element_bytes);
        let mut buffer = [0; 64];
        let buffer = &mut buffer[..count * register_bytes];
        if transfer.load {
            self.load(address, buffer)?;
        }
        let elements = register_bytes / element_bytes;
        for register in 0..transfer.count {
            let reg = DataReg::Vector((transfer.first + register) % 32);
            let register = usize::from(register);
            let mut lane = [0; 16];
            if !transfer.load {
                self.store_register(reg, &mut lane[..register_bytes]);
            }
            for element in 0..elements {
                let index = if transfer.interleaved {
                    element * count + register
                } else {
                    register * elements + element
                };
                let left = index * element_bytes;
                let right = element * element_bytes;
                let source = &mut buffer[left..left + element_bytes];
                let target = &mut lane[right..right + element_bytes];
                if transfer.load {
                    target.copy_from_slice(source);
                } else {
                    source.copy_from_slice(target);
                }
            }
            if transfer.load {
                self.load_register(reg, &lane[..register_bytes], None);
            }
        }
        if !transfer.load {
            self.store(address, buffer)?;
        }
        if let Some(increment) = increment {
            self.set(
                transfer.base,
                Width::Double,
                address.wrapping_add(increment),
            );
        }
        Ok(())
    }

    fn lane_transfer(&mut self, transfer: LaneTransfer) -> Result<(), Stop> {
        let address = self.value(transfer.base, Width::Double);
        let increment = transfer.post.map(|post| self.operand(post, Width::Double));
        let transfer_bytes = usize::from(transfer.bytes);
        let mut buffer = [0; 32];
        let buffer = &mut buffer[..usize::from(transfer.count) * transfer_bytes];
        if transfer.load {
            self.load(address, buffer)?;
        }
        let bits = transfer_bytes * 8;
        for (index, bytes) in buffer.chunks_exact_mut(transfer_bytes).enumerate() {
            let reg = &mut self.regs.simd[(usize::from(transfer.first) + index) % 32];
            if let Some(element) = transfer.element {
                let offset = usize::from(element) * bits;
                let shift = offset % 64;
                let half = &mut reg[offset / 64];
                if transfer.load {
                    let mut temporary = [0; 8];
                    temporary[..bytes.len()].copy_from_slice(bytes);
                    let mask = u64::MAX >> (64 - bits);
                    *half = (*half & !(mask << shift)) | (u64::from_le_bytes(temporary) << shift);
                } else {
                    bytes.copy_from_slice(&(*half >> shift).to_le_bytes()[..transfer_bytes]);
                }
            } else {
                let mut temporary = [0; 8];
                temporary[..bytes.len()].copy_from_slice(bytes);
                let pattern = super::vector::repeat(u64::from_le_bytes(temporary), bits as u32);
                *reg = [pattern, if transfer.full { pattern } else { 0 }];
            }
        }
        if !transfer.load {
            self.store(address, buffer)?;
        }
        if let Some(increment) = increment {
            self.set(
                transfer.base,
                Width::Double,
                address.wrapping_add(increment),
            );
        }
        Ok(())
    }

    #[inline(never)]
    fn step(&mut self, op: &Op, pc: u64) -> Result<u64, Stop> {
        self.eval(op, pc)
    }

    // Generated code supplies a known operation kind to the same semantics.
    #[inline(always)]
    fn eval(&mut self, op: &Op, pc: u64) -> Result<u64, Stop> {
        let mut next = pc.wrapping_add(4);
        match *op {
            Op::Hint => {}
            Op::Illegal(word) => return Err(Stop::Illegal(word)),
            Op::Breakpoint(word) => return Err(Stop::Breakpoint(word)),
            Op::Supervisor => return Err(Stop::Syscall),
            Op::Branch(branch) => next = self.branch(branch, pc, next),
            Op::Address { dst, offset, page } => {
                let pc = if page { pc & !PAGE_MASK } else { pc };
                self.set(dst, Width::Double, pc.wrapping_add_signed(offset));
            }
            Op::Copy { dst, source, width } => {
                self.set(dst, width, self.value(source, Width::Double));
            }
            Op::Move {
                dst,
                value,
                shift,
                width,
                kind,
            } => {
                let value = value << shift;
                let result = match kind {
                    Move::Zero => value,
                    Move::Negate => !value,
                    Move::Keep => (self.value(dst, width) & !(0xffff << shift)) | value,
                };
                self.set(dst, width, result);
            }
            Op::Add {
                dst,
                lhs,
                rhs,
                width,
                sub,
                flags,
                carry,
            } => {
                let left = self.value(lhs, width);
                let right = self.operand(rhs, width);
                let carry = if carry { self.regs.nzcv & C != 0 } else { sub };
                let right = if sub { !right & width.mask() } else { right };
                let result = self.add(left, right, width, carry, flags);
                self.set(dst, width, result);
            }
            Op::Logic {
                dst,
                lhs,
                rhs,
                width,
                kind,
                invert,
            } => {
                let left = self.value(lhs, width);
                let right = self.operand(rhs, width);
                let right = if invert { !right } else { right };
                let result = match kind {
                    Logic::And | Logic::Test => left & right,
                    Logic::Or => left | right,
                    Logic::Xor => left ^ right,
                } & width.mask();
                if matches!(kind, Logic::Test) {
                    self.regs.nzcv = Self::nz_flags(result, width);
                }
                self.set(dst, width, result);
            }
            Op::Bitfield {
                dst,
                source,
                width,
                rotate: amount,
                sign,
                keep,
                write_mask,
                top_mask,
            } => {
                let source = self.value(source, width);
                let previous = if keep { self.value(dst, width) } else { 0 };
                let bottom =
                    (previous & !write_mask) | (rotate(source, width.bits(), amount) & write_mask);
                let top = if sign.is_some_and(|bit| (source >> bit) & 1 != 0) {
                    u64::MAX
                } else {
                    previous
                };
                self.set(dst, width, (top & !top_mask) | (bottom & top_mask));
            }
            Op::Extract {
                dst,
                first,
                second,
                lsb,
                width,
            } => {
                let mut result = self.value(second, width) >> lsb;
                if lsb != 0 {
                    result |= self.value(first, width) << (width.bits() - lsb);
                }
                self.set(dst, width, result);
            }
            Op::Transfer(transfer) => self.transfer(transfer, pc)?,
            Op::Float(instruction) => super::float::step(&mut self.regs, instruction)?,
            Op::Vector(op) => super::vector::step(&mut self.regs, op),
            Op::VectorTransfer(transfer) => self.vector_transfer(transfer)?,
            Op::LaneTransfer(transfer) => self.lane_transfer(transfer)?,
            Op::ZeroCacheLine(reg) => self.store(self.value(reg, Width::Double) & !63, &[0; 64])?,
            Op::CleanDataCache(reg) => {
                // Guest data is already coherent. Keep the address translation fault.
                self.page(
                    GuestVirtualAddress::from_raw(self.value(reg, Width::Double)),
                    Access::Read,
                )?;
            }
            Op::ClearExclusive => self.reservation = None,
            Op::Atomic(atomic) => self.atomic(atomic, pc)?,
            Op::Compare {
                lhs,
                rhs,
                width,
                cond,
                nzcv,
                sub,
            } => {
                if condition_holds(self.regs.nzcv, cond) {
                    let left = self.value(lhs, width);
                    let right = self.operand(rhs, width);
                    let right = if sub { !right & width.mask() } else { right };
                    self.add(left, right, width, sub, true);
                } else {
                    self.regs.nzcv = nzcv;
                }
            }
            Op::Select {
                dst,
                first,
                second,
                width,
                cond,
                invert,
                increment,
            } => {
                let result = if condition_holds(self.regs.nzcv, cond) {
                    self.value(first, width)
                } else {
                    let value = self.value(second, width);
                    (if invert { !value } else { value }).wrapping_add(u64::from(increment))
                };
                self.set(dst, width, result);
            }
            Op::Multiply {
                dst,
                first,
                second,
                add,
                width,
                sub,
                long,
            } => {
                let lhs = self.value(first, if long.is_some() { Width::Word } else { width });
                let rhs = self.value(second, if long.is_some() { Width::Word } else { width });
                let product = match long {
                    Some(true) => (lhs as i32 as i64).wrapping_mul(rhs as i32 as i64) as u64,
                    _ => lhs.wrapping_mul(rhs),
                };
                let addend = self.value(add, width);
                let result = if sub {
                    addend.wrapping_sub(product)
                } else {
                    addend.wrapping_add(product)
                };
                self.set(dst, width, result);
            }
            Op::MultiplyHigh {
                dst,
                first,
                second,
                signed,
            } => {
                let lhs = self.value(first, Width::Double);
                let rhs = self.value(second, Width::Double);
                let value = if signed {
                    ((i128::from(lhs as i64) * i128::from(rhs as i64)) >> 64) as u64
                } else {
                    ((u128::from(lhs) * u128::from(rhs)) >> 64) as u64
                };
                self.set(dst, Width::Double, value);
            }
            Op::Unary {
                dst,
                source,
                width,
                kind,
            } => {
                self.set(dst, width, unary(self.value(source, width), width, kind));
            }
            Op::Binary {
                dst,
                first,
                second,
                width,
                kind,
            } => {
                let left = self.value(first, width);
                let right = self.value(second, width);
                let result = match kind {
                    Binary::Divide(_) if right == 0 => 0,
                    Binary::Divide(false) => left / right,
                    Binary::Divide(true) => sign_extend(left, width.bits())
                        .wrapping_div(sign_extend(right, width.bits()))
                        as u64,
                    Binary::Shift(shift) => {
                        shift.apply(left, width, right as u32 & (width.bits() - 1))
                    }
                    Binary::Crc32 { bytes, castagnoli } => {
                        u64::from(crc32_update(left as u32, right, bytes, castagnoli))
                    }
                };
                self.set(dst, width, result);
            }
            Op::System { gpr, system, read } => self.system(gpr, system, read),
        }
        Ok(next)
    }
}

fn crc32_update(mut accumulator: u32, value: u64, bytes: u8, castagnoli: bool) -> u32 {
    const fn table(polynomial: u32) -> [u32; 256] {
        let mut entries = [0; 256];
        let mut index = 0;
        while index < entries.len() {
            let mut value = index as u32;
            let mut bit = 0;
            while bit < 8 {
                value = (value >> 1) ^ (polynomial & 0u32.wrapping_sub(value & 1));
                bit += 1;
            }
            entries[index] = value;
            index += 1;
        }
        entries
    }

    static CRC32: [u32; 256] = table(0xedb8_8320);
    static CRC32C: [u32; 256] = table(0x82f6_3b78);
    let table = if castagnoli { &CRC32C } else { &CRC32 };
    for &byte in &value.to_le_bytes()[..usize::from(bytes)] {
        let index = usize::from(accumulator as u8 ^ byte);
        accumulator = (accumulator >> 8) ^ table[index];
    }
    accumulator
}

fn unary(value: u64, width: Width, kind: Unary) -> u64 {
    let bits = width.bits();
    match kind {
        Unary::ReverseBits => value.reverse_bits() >> (64 - bits),
        Unary::Reverse16 => {
            const LOW: u64 = 0x00ff_00ff_00ff_00ff;
            ((value & LOW) << 8) | ((value >> 8) & LOW)
        }
        Unary::Reverse32 => {
            u64::from((value as u32).swap_bytes())
                | u64::from(((value >> 32) as u32).swap_bytes()) << 32
        }
        Unary::Reverse64 => value.swap_bytes(),
        Unary::LeadingZeros => u64::from(value.leading_zeros() - (64 - bits)),
        Unary::LeadingSigns => {
            let value = if value >> (bits - 1) != 0 {
                !value & width.mask()
            } else {
                value
            };
            u64::from(value.leading_zeros() - (65 - bits))
        }
    }
}

fn scalar_from_bytes(bytes: &[u8]) -> u64 {
    match bytes {
        [a] => u64::from(*a),
        [a, b] => u64::from(u16::from_le_bytes([*a, *b])),
        [a, b, c, d] => u64::from(u32::from_le_bytes([*a, *b, *c, *d])),
        [a, b, c, d, e, f, g, h, ..] => u64::from_le_bytes([*a, *b, *c, *d, *e, *f, *g, *h]),
        _ => unreachable!("the decoder supplies a valid transfer width"),
    }
}
