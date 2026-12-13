use serde::Serialize;

use super::cpu::{Access, CpuFault, MemoryFault};

use crate::guest::diagnostic::JsonLines;
use crate::network::Destination;

#[derive(Clone, Copy)]
pub(super) struct Events<'a> {
    pub(super) log: Option<&'a JsonLines>,
    pub(super) pid: u64,
    pub(super) tid: u64,
}

#[derive(Serialize)]
struct Record<'a> {
    elapsed_us: u64,
    pid: u64,
    tid: u64,
    #[serde(flatten)]
    event: Event<'a>,
}

#[derive(Serialize)]
#[serde(tag = "event")]
enum Event<'a> {
    #[serde(rename = "syscall.unsupported")]
    Syscall {
        number: u32,
        name: Option<&'static str>,
        errno: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        operation: Option<u32>,
    },
    #[serde(rename = "syscall.aborted")]
    AbortedSyscall {
        number: u32,
        name: Option<&'static str>,
        pc: String,
    },
    #[serde(rename = "socket.unsupported_family")]
    SocketFamily {
        family: i32,
        socket_type: i32,
        protocol: i32,
        errno: &'static str,
    },
    #[serde(rename = "socket.unsupported_option")]
    SocketOption {
        name: &'static str,
        protocol: &'static str,
        level: i32,
        option: i32,
        errno: &'static str,
    },
    #[serde(rename = "network.denied")]
    Network {
        protocol: &'static str,
        host: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        reason: &'static str,
    },
    #[serde(rename = "cpu.unsupported_instruction")]
    Instruction {
        pc: String,
        instruction: String,
        action: &'static str,
    },
    #[serde(rename = "cpu.breakpoint")]
    Breakpoint {
        pc: String,
        instruction: String,
        action: &'static str,
    },
    #[serde(rename = "cpu.memory_fault")]
    MemoryFault {
        pc: String,
        address: String,
        access: &'static str,
        code: &'static str,
        action: &'static str,
    },
}

impl Events<'_> {
    // An internal failure did not return an errno to the guest. Keep the
    // diagnostic text and syscall arguments out of the observation stream.
    pub(super) fn aborted_syscall(self, number: u32, name: Option<&'static str>, pc: u64) {
        if self.log.is_some() {
            self.record(Event::AbortedSyscall {
                number,
                name,
                pc: format!("{pc:#x}"),
            });
        }
    }

    pub(super) fn unsupported_syscall(self, number: u32, name: Option<&'static str>) {
        self.record(Event::Syscall {
            number,
            name,
            errno: "ENOSYS",
            operation: None,
        });
    }

    pub(super) fn unsupported_prctl(self, number: u32, operation: u32) {
        self.record(Event::Syscall {
            number,
            name: Some("prctl"),
            errno: "EINVAL",
            operation: Some(operation),
        });
    }

    pub(super) fn unsupported_family(self, family: i32, socket_type: i32, protocol: i32) {
        self.record(Event::SocketFamily {
            family,
            socket_type,
            protocol,
            errno: "EAFNOSUPPORT",
        });
    }

    pub(super) fn unsupported_socket_option(
        self,
        name: &'static str,
        protocol: &'static str,
        level: i32,
        option: i32,
    ) {
        self.record(Event::SocketOption {
            name,
            protocol,
            level,
            option,
            errno: "ENOPROTOOPT",
        });
    }

    pub(super) fn cpu_fault(self, pc: u64, fault: CpuFault, entered_handler: bool) {
        if self.log.is_none() {
            return;
        }
        let action = if entered_handler {
            "handler"
        } else {
            "terminate"
        };
        let pc = format!("{pc:#x}");
        self.record(match fault {
            CpuFault::Illegal(word) => Event::Instruction {
                pc,
                instruction: format!("{word:#010x}"),
                action,
            },
            CpuFault::Breakpoint(word) => Event::Breakpoint {
                pc,
                instruction: format!("{word:#010x}"),
                action,
            },
            CpuFault::Misaligned {
                address,
                instruction,
            } => Event::MemoryFault {
                pc,
                address: format!("{address:#x}"),
                access: if instruction { "execute" } else { "atomic" },
                code: "BUS_ADRALN",
                action,
            },
            CpuFault::Memory {
                address,
                access,
                cause,
            } => Event::MemoryFault {
                pc,
                address: format!("{address:#x}"),
                access: match access {
                    Access::Read => "read",
                    Access::Write => "write",
                    Access::Execute => "execute",
                },
                code: match cause {
                    MemoryFault::Unmapped => "SEGV_MAPERR",
                    MemoryFault::Protection => "SEGV_ACCERR",
                    MemoryFault::FileAccess => "BUS_ADRERR",
                },
                action,
            },
        });
    }

    pub(super) fn denied_lookup(self, name: &str) {
        self.record(Event::Network {
            protocol: "dns",
            host: name,
            port: None,
            reason: "policy",
        });
    }

    pub(super) fn denied(
        self,
        protocol: &'static str,
        target: Destination<'_>,
        reason: &'static str,
    ) {
        if self.log.is_none() {
            return;
        }
        let ip;
        let (host, port) = match target {
            Destination::Ip(peer) => {
                ip = peer.ip().to_string();
                (ip.as_str(), peer.port())
            }
            Destination::Name(name, port) => (name, port),
        };
        self.record(Event::Network {
            protocol,
            host,
            port: Some(port),
            reason,
        });
    }

    fn record(self, event: Event<'_>) {
        let Some(log) = self.log else { return };
        log.record(Record {
            elapsed_us: log.start.elapsed().as_micros() as u64,
            pid: self.pid,
            tid: self.tid,
            event,
        });
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::io::{Read as _, Seek as _};

    #[test]
    fn aborted_syscall_has_guest_context_and_no_errno() -> anyhow::Result<()> {
        let mut file = tempfile::tempfile()?;
        let log = JsonLines::new(file.try_clone()?, "event log", std::time::Instant::now());
        Events {
            log: Some(&log),
            pid: 2,
            tid: 3,
        }
        .aborted_syscall(222, Some("mmap"), 0x1234);
        file.rewind()?;
        let mut line = String::new();
        file.read_to_string(&mut line)?;
        let event: serde_json::Value = serde_json::from_str(&line)?;
        assert!(event["elapsed_us"].is_u64());
        assert_eq!(
            event,
            serde_json::json!({
                "event": "syscall.aborted", "elapsed_us": event["elapsed_us"],
                "pid": 2, "tid": 3, "number": 222, "name": "mmap", "pc": "0x1234",
            })
        );
        Ok(())
    }
}
