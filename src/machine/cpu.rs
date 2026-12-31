mod aarch64;
mod balloon;
mod block;
#[path = "cpu/decode.rs"]
mod decode;
mod emit;
#[path = "cpu/float.rs"]
mod float;
mod interrupt;
mod ram;
#[path = "cpu/vector.rs"]
mod vector;
mod virtio;

// Boot and instruction validation share one immutable image. A const slice
// can embed another complete copy in each Rust code generation unit.
#[cfg(kernel_translation)]
static LINUX_IMAGE: &[u8] = crate::artifacts::bytes!("linux.bin");

#[derive(Default)]
#[cfg_attr(test, derive(Clone, Debug, Eq, PartialEq))]
struct Registers {
    x: [u64; 31],
    sp: u64,
    pc: u64,
    nzcv: u32,
    fpcr: u32,
    fpsr: u32,
    tpidr_el0: u64,
    simd: [[u64; 2]; 32],
}

impl Registers {
    fn new(pc: u64, sp: u64) -> Self {
        Self {
            pc,
            sp,
            ..Default::default()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
    Read,
    Write,
    Execute,
}

#[derive(Debug)]
struct Stage2Fault {
    address: aarch64::GuestVirtualAddress,
    ipa: aarch64::Stage1Address,
    access: Access,
    status: u8,
    table: bool,
}

#[cfg(host_hvf)]
#[derive(Debug)]
struct HvfMappingError {
    operation: &'static str,
    address: u64,
    error: applevisor::error::HypervisorError,
}

#[derive(Debug)]
enum Stop {
    Stage2(Box<Stage2Fault>),
    Fault(u64, Access, u8),
    #[cfg(kernel_translation)]
    Untranslated(u32),
    Physical(u64),
    MisalignedPc(u64),
    Breakpoint(u32),
    Illegal(u32),
    Syscall,
    Register(u32),
    Reset,
    PowerOff,
    #[cfg(kakuji_probe)]
    Budget,
    Device(u64),
    Queue(virtio::QueueError),
    #[cfg(not(kakuji_probe))]
    Mapping(std::io::Error),
    #[cfg(host_kvm)]
    Kvm(std::io::Error),
    #[cfg(host_hvf)]
    Hvf(std::io::Error),
    #[cfg(host_hvf)]
    HvfMapping(Box<HvfMappingError>),
    #[cfg(all(unix, not(kakuji_probe)))]
    Loading(Box<MachineError>),
    #[cfg(all(unix, not(kakuji_probe)))]
    ShareNotification(std::io::Error),
    Serial(std::io::Error),
}

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stage2(fault) => write!(f, "stage 2 fault {fault:?}"),
            Self::Fault(va, access, status) => write!(f, "{access:?} fault {status} at {va:#x}"),
            #[cfg(kernel_translation)]
            Self::Untranslated(word) => write!(f, "untranslated kernel instruction {word:#x}"),
            #[cfg(all(unix, not(kakuji_probe)))]
            Self::Loading(error) => write!(f, "{error}"),
            Self::Physical(addr) => write!(f, "bus fault at {addr:#x}"),
            Self::MisalignedPc(addr) => write!(f, "misaligned {addr:#x}"),
            #[cfg(not(kakuji_probe))]
            Self::Mapping(e) => write!(f, "mapping guest memory: {e}"),
            #[cfg(host_kvm)]
            Self::Kvm(e) => write!(f, "communicating with the KVM CPU: {e}"),
            #[cfg(host_hvf)]
            Self::Hvf(e) => write!(f, "running the Hypervisor.framework CPU: {e}"),
            #[cfg(host_hvf)]
            Self::HvfMapping(e) => write!(
                f,
                "mapping guest memory: HVF {} at {:#x}: {}",
                e.operation, e.address, e.error
            ),
            #[cfg(all(unix, not(kakuji_probe)))]
            Self::ShareNotification(e) => write!(f, "reading shared filesystem notifications: {e}"),
            Self::Serial(e) => write!(f, "serial output failed: {e}"),
            Self::Queue(error) => write!(f, "invalid virtqueue: {error:?}"),
            Self::Device(addr) => write!(f, "unsupported device access at {addr:#x}"),
            Self::Illegal(word) => write!(f, "unsupported instruction {word:#x}"),
            Self::Breakpoint(word) => write!(f, "breakpoint {word:#x}"),
            Self::Register(word) => write!(f, "unsupported register access {word:#x}"),
            Self::Reset => f.write_str("Linux requested a system reset"),
            Self::PowerOff => f.write_str("PowerOff"),
            #[cfg(kakuji_probe)]
            Self::Budget => f.write_str("Budget"),
            Self::Syscall => f.write_str("unexpected supervisor call"),
        }
    }
}
