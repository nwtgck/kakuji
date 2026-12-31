//! Inventory of operations that can appear in a host access report.
//! A label identifies one subject and confers no rights on the holder.
use serde::Serialize;
use serde_json::Value;

// Declaration order is also the order of the sections in the text report.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum AccessSubject {
    Kakuji,
    Guest,
    #[cfg(unix)]
    Client,
    Runtime,
}

#[cfg(unix)]
use AccessSubject::Client;
use AccessSubject::{Guest, Kakuji, Runtime};

pub(in crate::cli) struct HostOperation {
    subject: AccessSubject,
    name: &'static str,
}

impl AccessSubject {
    const fn operation(self, name: &'static str) -> HostOperation {
        HostOperation {
            subject: self,
            name,
        }
    }
}

impl HostOperation {
    pub const ENVIRONMENT_INHERIT: Self = Kakuji.operation("environment.inherit");
    pub const EVENT_LOG_CREATE: Self = Kakuji.operation("event_log.create");
    pub const IMAGE_PUBLISH: Self = Kakuji.operation("image.publish");
    pub const IMAGE_READ: Self = Kakuji.operation("image.read");
    pub const IMAGE_STDIN: Self = Kakuji.operation("image.stdin");
    pub const IMAGE_STDOUT: Self = Kakuji.operation("image.stdout");
    pub const PROFILE_CREATE: Self = Kakuji.operation("profile.create");

    pub const STDIO: Self = Guest.operation("stdio");

    pub const DISK_TEMPORARY: Self = Runtime.operation("disk.temporary");
    pub const DISK_TMPFS: Self = Runtime.operation("disk.tmpfs");
    pub const IMAGE_PREPARE: Self = Runtime.operation("image.prepare");
    pub const IMAGE_SPOOL: Self = Runtime.operation("image.spool");
    pub const IMAGE_UNPACK: Self = Runtime.operation("image.unpack");
    pub const MEMORY: Self = Runtime.operation("memory");
}

#[cfg(unix)]
impl HostOperation {
    pub const ARCHIVE_PUBLISH: Self = Kakuji.operation("archive.publish");
    pub const ARCHIVE_READ: Self = Kakuji.operation("archive.read");
    pub const ARCHIVE_STDIN: Self = Kakuji.operation("archive.stdin");
    pub const BUILD_CONTEXT: Self = Kakuji.operation("build.context");
    pub const BUILD_DOCKERFILE: Self = Kakuji.operation("build.dockerfile");
    pub const CONTROL_CONNECT: Self = Kakuji.operation("control.connect");
    pub const COPY: Self = Kakuji.operation("copy");
    pub const DISK_CREATE: Self = Kakuji.operation("disk.create");
    pub const DISK_IN_PLACE: Self = Kakuji.operation("disk.in_place");
    pub const DISK_OPEN: Self = Kakuji.operation("disk.open");
    pub const ENVIRONMENT_FILE: Self = Kakuji.operation("environment.file");
    pub const EVENT_LOG_STDERR: Self = Kakuji.operation("event_log.stderr");
    pub const IMAGE_NONE: Self = Kakuji.operation("image.none");
    pub const LINK_BIND: Self = Kakuji.operation("network_link.bind");
    pub const LINK_CONNECT: Self = Kakuji.operation("network_link.connect");
    pub const LINK_FD: Self = Kakuji.operation("network_link.inherit");
    pub const LINK_PIPE: Self = Kakuji.operation("network_link.pipe");
    pub const LINK_STDIO: Self = Kakuji.operation("network_link.stdio");
    pub const LINK_LISTEN: Self = Kakuji.operation("network_link.listen");
    pub const LINK_RESOLVE: Self = Kakuji.operation("network_link.resolve");
    pub const REGISTRY_DELIVERY: Self = Kakuji.operation("registry.delivery");
    pub const REGISTRY_PULL: Self = Kakuji.operation("registry.pull");
    pub const SESSION_DIRECTORY: Self = Kakuji.operation("session.directory");
    pub const SESSION_LIST: Self = Kakuji.operation("session.list");
    pub const SESSION_LOOKUP: Self = Kakuji.operation("session.lookup");
    pub const SESSION_REGISTER: Self = Kakuji.operation("session.register");
    pub const STDOUT_WRITE: Self = Kakuji.operation("stdout.write");
    pub const STORE_EXPORT: Self = Kakuji.operation("store.export");
    pub const STORE_IMPORT: Self = Kakuji.operation("store.import");
    pub const STORE_LIST: Self = Kakuji.operation("store.list");
    pub const STORE_LOOKUP: Self = Kakuji.operation("store.lookup");
    pub const STORE_PUBLISH: Self = Kakuji.operation("store.publish");
    pub const STORE_REBUILD_CACHE: Self = Kakuji.operation("store.rebuild_cache");
    pub const STORE_RECOVER: Self = Kakuji.operation("store.recover");
    pub const DATA_DIRECTORY: Self = Kakuji.operation("data_directory.locate");
    pub const STORE_REMOVE: Self = Kakuji.operation("store.remove");

    pub const DISK_WRITE: Self = Guest.operation("disk.write");
    pub const NETWORK_EXCLUDE: Self = Guest.operation("network.exclude");
    pub const NETWORK_OUTBOUND: Self = Guest.operation("network.outbound");
    pub const NETWORK_RESOLVE: Self = Guest.operation("network.resolve");
    pub const PORT_FORWARD: Self = Guest.operation("port.forward");
    pub const SHARE: Self = Guest.operation("share");

    pub const CONTROL_COMMAND: Self = Client.operation("control.command");
    pub const CONTROL_GUEST: Self = Client.operation("control.guest");
    pub const CONTROL_LISTEN: Self = Client.operation("control.listen");
    pub const CONTROL_STDIO: Self = Client.operation("control.stdio");
    pub const VNC_PASSWORD_READ: Self = Kakuji.operation("vnc.password.read");
    pub const GUI_LISTEN: Self = Client.operation("gui.listen");
    pub const PORT_LISTEN: Self = Client.operation("port.listen");
    pub const SESSION_CONNECT: Self = Kakuji.operation("session.connect");
    pub const SESSION_LISTEN: Self = Client.operation("session.listen");
    pub const SESSION_STOP: Self = Kakuji.operation("session.stop");

    pub const BUILD_RUN: Self = Runtime.operation("build.run");
    pub const CPU_HVF: Self = Runtime.operation("cpu.hvf");
    pub const CPU_KVM: Self = Runtime.operation("cpu.kvm");
    pub const IMAGE_PLACEHOLDER: Self = Runtime.operation("image.placeholder");
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub const MEMORY_DETECT: Self = Runtime.operation("memory.detect");
    pub const PTY: Self = Runtime.operation("pty");
    pub const REGISTRY_CURL: Self = Runtime.operation("registry.curl");
    pub const STDERR_REDIRECT: Self = Runtime.operation("stderr.redirect");
    pub const STDIN_CLOSED: Self = Runtime.operation("stdin.closed");
    pub const TERMINAL: Self = Runtime.operation("terminal");
    pub const WORKER: Self = Runtime.operation("worker");
}

#[derive(Serialize)]
pub(in crate::cli) struct AccessEntry {
    pub(super) subject: AccessSubject,
    operation: &'static str,
    target: Value,
    reason: &'static str,
    condition: &'static str,
    lifetime: &'static str,
}

impl HostOperation {
    pub fn at(self, target: Value, reason: &'static str, lifetime: &'static str) -> AccessEntry {
        AccessEntry {
            subject: self.subject,
            operation: self.name,
            target,
            reason,
            condition: "always",
            lifetime,
        }
    }
}

impl AccessEntry {
    pub fn when(mut self, condition: &'static str) -> Self {
        self.condition = condition;
        self
    }
}
