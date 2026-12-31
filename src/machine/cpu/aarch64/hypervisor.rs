//! Optional Arm EL2 for the Linux nVHE hypervisor. Linux owns the vCPU
//! context switches, stage-2 page tables, and every KVM userspace operation.
use super::*;

#[derive(Default)]
pub(super) struct Hyp {
    pub(super) gic: vgic::VirtualInterface,
    pub(super) active: bool,
    pub(super) sys: Sys,
    sp: u64,
    hcr: u64,
    cptr: u64,
    mdcr: u64,
    hstr: u64,
    vpidr: u64,
    vmpidr: u64,
    vttbr: u64,
    vtcr: u64,
    hpfar: u64,
    // EL1 registers that the nVHE switch saves and restores.
    afsr: [u64; 2],
    contextidr: u64,
    amair: u64,
    par: u64,
}

impl Interpreter {
    #[cfg(any(not(kakuji_probe), test))]
    pub(in super::super) fn enable_el2(&mut self) {
        self.hyp = Some(Box::new(Hyp {
            active: true,
            ..Hyp::default()
        }));
    }

    pub(super) fn el2_entry(&mut self, pc: u64, syndrome: Option<u64>) -> u64 {
        let hyp = self.hyp.as_deref_mut().expect("EL2 enabled");
        let (mode, mut vector) = if hyp.active {
            (9, 0x200)
        } else if self.sys.user {
            self.sys.sp_el0 = self.regs.sp;
            self.regs.sp = hyp.sp;
            (0, 0x400)
        } else {
            self.sys.sp_el1 = self.regs.sp;
            self.regs.sp = hyp.sp;
            (5, 0x400)
        };
        if let Some(esr) = syndrome {
            hyp.sys.esr = esr;
        } else {
            vector += 0x80;
        }
        hyp.sys.elr = pc;
        hyp.sys.spsr = u64::from(self.regs.nzcv) | self.sys.daif | mode;
        self.sys.daif = 0x3c0;
        self.sys.user = false;
        hyp.active = true;
        self.stage2 = false;
        self.reservation = None;
        #[cfg(kernel_translation)]
        self.cache.clear_pages();
        hyp.sys.vbar.wrapping_add(vector)
    }

    pub(super) fn el2_return(&mut self, word: u32) -> Result<u64, Stop> {
        let hyp = self.hyp.as_deref_mut().expect("EL2 enabled");
        let state = hyp.sys.spsr;
        match state & 31 {
            mode @ (0 | 5) => {
                hyp.sp = self.regs.sp;
                self.regs.sp = if mode == 0 {
                    self.sys.sp_el0
                } else {
                    self.sys.sp_el1
                };
                self.sys.user = mode == 0;
                hyp.active = false;
                self.stage2 = hyp.hcr & 1 != 0;
                #[cfg(kernel_translation)]
                self.cache.clear_pages();
            }
            9 => {}
            _ => return Err(Stop::Register(word)),
        }
        self.sys.daif = state & 0x3c0;
        self.regs.nzcv = state as u32 & (N | Z | C | V);
        self.reservation = None;
        Ok(hyp.sys.elr)
    }

    pub(super) fn hyp_register(&mut self, key: u32, read: bool, r: Reg, v: u64) -> bool {
        let now = self.irq_counter();
        let Some(hyp) = self.hyp.as_deref_mut() else {
            return false;
        };
        if read {
            let id = match key {
                0x180400 => Some(0x111),       // EL0, EL1, EL2 in AArch64
                0x180720 => Some(0),           // Software access flags for stage 1 and stage 2.
                0x181020 => Some(0),           // ACTLR_EL1 has no implementation-specific controls.
                0x180500 => Some(0x1030_5006), // No PMU
                0x18c100 if self.stage2 && hyp.hcr & (1 << 4) != 0 => {
                    Some(u64::from(hyp.virtual_irq()) << 7)
                }
                0x18c100 => Some(u64::from(self.gic.pending(now).is_some()) << 7),
                0x184240 => Some(if hyp.active { 8 } else { 4 }),
                0x180000 if !hyp.active => Some(hyp.vpidr),
                0x1800a0 if !hyp.active => Some(hyp.vmpidr),
                _ => None,
            };
            if let Some(value) = id {
                self.set(r, Width::Double, value);
                return true;
            }
        }
        let register = match key {
            0x185100 => &mut hyp.afsr[0],
            0x185120 => &mut hyp.afsr[1],
            0x187400 => &mut hyp.par,
            0x18a300 => &mut hyp.amair,
            0x18d020 => &mut hyp.contextidr,
            _ if !hyp.active => return false,
            0x1c0000 => &mut hyp.vpidr,
            0x1c00a0 => &mut hyp.vmpidr,
            0x1c1000 => &mut hyp.sys.sctlr,
            0x1c1100 => &mut hyp.hcr,
            0x1c1120 => &mut hyp.mdcr,
            0x1c1140 => &mut hyp.cptr,
            0x1c1160 => &mut hyp.hstr,
            0x1c2000 => &mut hyp.sys.ttbr[0],
            0x1c2040 => &mut hyp.sys.tcr,
            0x1c2100 => &mut hyp.vttbr,
            0x1c2140 => &mut hyp.vtcr,
            0x1c4000 => &mut hyp.sys.spsr,
            0x1c4020 => &mut hyp.sys.elr,
            0x1c4100 => &mut self.sys.sp_el1,
            0x1c5200 => &mut hyp.sys.esr,
            0x1c6000 => &mut hyp.sys.far,
            0x1c6080 => &mut hyp.hpfar,
            0x1ca200 => &mut hyp.sys.mair,
            0x1cc000 => &mut hyp.sys.vbar,
            0x1cd040 => &mut hyp.sys.tpidr,
            0x1ce060 => &mut self.gic.timers[1].offset,
            0x1ce100 => &mut hyp.sys.cntkctl,
            _ => return false,
        };
        if read {
            let value = *register;
            self.set(r, Width::Double, value);
        } else {
            *register = v;
            #[cfg(kernel_translation)]
            if matches!(key, 0x1c1000 | 0x1c2000 | 0x1c2040 | 0x1c2100 | 0x1c2140) {
                self.cache.clear_pages();
            }
        }
        true
    }
}

impl Interpreter {
    // 4 KiB VTCR_EL2.TG0 with up to sixteen concatenated first-level
    // tables. VMID is separated from the table address. Every access to
    // an inner stage-1 table must pass the outer stage-2 checks as well.
    pub(super) fn translate_stage2(
        &self,
        address: GuestVirtualAddress,
        ipa: Stage1Address,
        access: Access,
        table: bool,
    ) -> Result<GuestPhysicalAddress, Stop> {
        let hyp = self.hyp.as_deref().expect("stage 2 enabled");
        let fault = |status| {
            Stop::Stage2(Box::new(Stage2Fault {
                address,
                ipa,
                access,
                status,
                table,
            }))
        };
        let ipa = ipa.as_raw();
        let size = 64 - (hyp.vtcr & 63);
        let sl0 = (hyp.vtcr >> 6) & 3;
        if !(32..=48).contains(&size) || sl0 > 2 || hyp.vtcr & (3 << 14) != 0 || ipa >> size != 0 {
            return Err(fault(0));
        }
        let first = 2 - sl0;
        let top_bits = size.saturating_sub(39 - first * 9);
        if !(1..=13).contains(&top_bits) {
            return Err(fault(0));
        }
        let mask = 0x0000_ffff_ffff_f000;
        let mut base = hyp.vttbr & mask & !((8 << top_bits) - 1);
        for level in first..4 {
            let shift = 39 - 9 * level;
            let index = (ipa >> shift)
                & if level == first {
                    (1 << top_bits) - 1
                } else {
                    511
                };
            let descriptor = self.table_word(GuestPhysicalAddress::from_raw(base + index * 8))?;
            if descriptor & 1 == 0 || level == 3 && descriptor & 2 == 0 {
                return Err(fault(4 + level as u8));
            }
            base = descriptor & mask;
            if level < 3 && descriptor & 2 != 0 {
                continue;
            }
            if level == 0 {
                return Err(fault(4));
            }
            if descriptor & PTE_AF == 0 {
                return Err(fault(8 + level as u8));
            }
            let permitted = match if table { Access::Read } else { access } {
                Access::Read => descriptor & (1 << 6) != 0,
                Access::Write => descriptor & (1 << 7) != 0,
                Access::Execute => descriptor & (1 << 6) != 0 && descriptor & (1 << 54) == 0,
            };
            if !permitted {
                return Err(fault(12 + level as u8));
            }
            let offset = (1 << shift) - 1;
            return Ok(GuestPhysicalAddress::from_raw(
                (base & !offset) | (ipa & offset),
            ));
        }
        Err(fault(4))
    }

    pub(super) fn at_s1e1r(&mut self, va: u64) {
        let par = match self.stage1::<true>(
            &self.sys,
            GuestVirtualAddress::from_raw(va),
            Access::Read,
            false,
        ) {
            Ok(translation) => translation.output.as_raw() & !PAGE_MASK,
            Err(Stop::Stage2(fault)) => 1 | (1 << 9) | (1 << 8) | (u64::from(fault.status) << 1),
            Err(Stop::Fault(_, _, status)) => 1 | (u64::from(status) << 1),
            Err(_) => 1,
        };
        self.hyp.as_deref_mut().expect("EL2 enabled").par = par;
    }

    pub(super) fn take_stage2_fault(&mut self, fault: &Stage2Fault) {
        let pc = self.regs.pc;
        let mut syndrome = (if fault.access == Access::Execute {
            0x20
        } else {
            0x24
        } << 26)
            | (1 << 25)
            | (u64::from(fault.table) << 7)
            | (u64::from(fault.access == Access::Write) << 6)
            | u64::from(fault.status);
        if !fault.table && fault.access != Access::Execute {
            let word = self.observed_instruction();
            // AArch64 single-register general-purpose load/store. The
            // syndrome supplies the register, size, extension and width.
            if word & 0x3e00_0000 == 0x3800_0000 {
                let size = word >> 30;
                let opc = (word >> 22) & 3;
                syndrome |= (1 << 24)
                    | (u64::from(size) << 22)
                    | (u64::from(opc >= 2) << 21)
                    | (u64::from(word & 31) << 16)
                    | (u64::from(size == 3 || opc == 2) << 15);
            }
        }
        let hyp = self.hyp.as_deref_mut().expect("stage 2 enabled");
        hyp.sys.far = fault.address.as_raw();
        hyp.hpfar = (fault.ipa.as_raw() & 0x0000_ffff_ffff_f000) >> 8;
        self.regs.pc = self.el2_entry(pc, Some(syndrome));
    }

    pub(super) fn nested_irq(&mut self) {
        let hyp = self.hyp.as_deref().expect("stage 2 enabled");
        let physical = self.gic.pending(self.irq_counter()).is_some();
        let route = hyp.hcr & (1 << 4) != 0;
        if route && physical {
            self.regs.pc = self.el2_entry(self.regs.pc, None);
        } else if self.sys.daif & 0x80 == 0 && if route { hyp.virtual_irq() } else { physical } {
            self.exception(self.regs.pc, None);
        }
    }

    pub(super) fn nested_instruction(&mut self, word: u32, pc: u64) -> Result<u64, Stop> {
        let hyp = self.hyp.as_deref().expect("stage 2 enabled");
        if word == WFI || word == 0xd503_205f {
            let wfe = word != WFI;
            if !hyp.virtual_irq() && self.gic.pending(self.irq_counter()).is_none() {
                if hyp.hcr & (1 << if wfe { 14 } else { 13 }) != 0 {
                    return Ok(self.el2_entry(pc, Some(0x0600_0000 | u64::from(wfe))));
                }
                if !wfe && !self.sys.user {
                    self.wait_for_interrupt(self.counter());
                }
            }
            return Ok(pc.wrapping_add(4));
        }
        if !self.sys.user {
            if word & !0x1f_ffe0 == 0xd400_0003 {
                // SMC from EL1 under KVM must not reach the outer firmware.
                if hyp.hcr & (1 << 19) != 0 {
                    return Ok(self.el2_entry(pc, Some(0x5e00_0000)));
                }
                return Err(Stop::Illegal(word));
            }
            if word & 0xffc0_0000 == 0xd500_0000 && hyp.trap_register(word) {
                return Ok(self.el2_entry(pc, Some(sysreg_syndrome(word))));
            }
        }
        #[cfg(kernel_translation)]
        let op = self.cache.user_op(word);
        #[cfg(not(kernel_translation))]
        let op = decode(word);
        if uses_fpsimd(&op) {
            if hyp.cptr & (1 << 10) != 0 {
                return Ok(self.el2_entry(pc, Some(0x1e00_0000)));
            }
            let fpen = self.sys.cpacr >> 20 & 3;
            if fpen & 1 == 0 || self.sys.user && fpen != 3 {
                self.exception(pc, Some(0x1e00_0000));
                return Ok(self.regs.pc);
            }
        }
        match op {
            Op::Supervisor => {
                self.exception(
                    pc.wrapping_add(4),
                    Some(0x56000000 | u64::from((word >> 5) & 65535)),
                );
                Ok(self.regs.pc)
            }
            Op::Illegal(_) if !self.sys.user => self.privileged(word, pc),
            op => self.step(&op, pc),
        }
    }
}

fn uses_fpsimd(op: &Op) -> bool {
    matches!(
        op,
        Op::Float(_)
            | Op::Vector(_)
            | Op::VectorTransfer(_)
            | Op::LaneTransfer(_)
            | Op::Transfer(Transfer {
                first: DataReg::Vector(_),
                ..
            })
            | Op::System {
                system: SystemReg::FpControl | SystemReg::FpStatus,
                ..
            }
    )
}

impl Hyp {
    fn virtual_irq(&self) -> bool {
        self.hcr & (1 << 7) != 0 || self.gic.pending()
    }

    fn trap_register(&self, word: u32) -> bool {
        let read = word & (1 << 21) != 0;
        match word & 0x001f_ffe0 {
            0x180100..=0x1807e0 if read => self.hcr & (1 << 18) != 0, // TID3
            0x1800c0 | 0x1900e0 if read => self.hcr & (1 << 16) != 0, // TID1
            0x181020 => self.hcr & (1 << 21) != 0,                    // TACR
            0x181000 | 0x182000 | 0x182020 | 0x182040 | 0x185200 | 0x185100 | 0x185120
            | 0x186000 | 0x18a200 | 0x18a300 | 0x18d020
                if !read =>
            {
                self.hcr & (1 << 26) != 0
            }
            0x1be020 => self.sys.cntkctl & 1 == 0,
            0x1be200 | 0x1be220 | 0x1be240 => self.sys.cntkctl & 2 == 0,
            0x087640 | 0x087a40 | 0x087e40 => self.hcr & (1 << 22) != 0, // TSW
            _ => false,
        }
    }
}

// ESR_EL2.ISS rearranges the fields of the trapped A64 system instruction.
fn sysreg_syndrome(word: u32) -> u64 {
    let op0 = (word >> 19) & 3;
    let op1 = (word >> 16) & 7;
    let op2 = (word >> 5) & 7;
    let crn = (word >> 12) & 15;
    let crm = (word >> 8) & 15;
    let rt = word & 31;
    let direction = (word >> 21) & 1;
    u64::from(
        0x6200_0000
            | op0 << 20
            | op2 << 17
            | op1 << 14
            | crn << 10
            | rt << 5
            | crm << 1
            | direction,
    )
}

#[cfg(test)]
#[path = "hypervisor/test.rs"]
mod test;
