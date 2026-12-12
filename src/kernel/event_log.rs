use serde::Serialize;

use super::cpu::{Access, CpuFault};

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
    pub(super) fn unsupported_syscall(
        self,
        number: u32,
        name: Option<&'static str>,
        operation: Option<u32>,
    ) {
        self.record(Event::Syscall {
            number,
            name,
            errno: "ENOSYS",
            operation,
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
            CpuFault::Memory {
                address,
                access,
                mapped,
            } => Event::MemoryFault {
                pc,
                address: format!("{address:#x}"),
                access: match access {
                    Access::Read => "read",
                    Access::Write => "write",
                    Access::Execute => "execute",
                },
                code: if mapped { "SEGV_ACCERR" } else { "SEGV_MAPERR" },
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
