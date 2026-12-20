//! Linux arm64 KVM bindings and the two unmodified crosvm GIC modules.
#[rustfmt::skip]
#[path = "../../crosvm/devices/src/irqchip/aarch64.rs"]
mod arch;
#[rustfmt::skip]
#[expect(dead_code, reason = "only the full crosvm device bus reads vm and routes")]
#[path = "../../crosvm/devices/src/irqchip/kvm/aarch64.rs"]
mod gic;

use arch::icc_regs;
pub use arch::IrqChipAArch64;
pub use gic::KvmKernelIrqChip;
pub use {base, hypervisor, vm_memory};

// Kakuji handles its own device bus. The upstream Arm interface only needs
// this bound to select and initialize a kernel-backed interrupt controller.
#[forbid(unsafe_code)]
mod bus {
    pub trait IrqChip {}
    impl IrqChip for super::KvmKernelIrqChip {}
}
pub use bus::IrqChip;
