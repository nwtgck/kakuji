//! The launcher checks the guest request against the policy. Only the worker
//! knows the event log's clock and ordering. Keep it the sole file writer.
use crate::control::observe::SubscriptionGeneration;
use crate::guest::diagnostic::JsonLines;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::os::unix::net::UnixDatagram;
use std::sync::Weak;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) struct Denials {
    pub(crate) send: UnixDatagram,
    pub(crate) log: bool,
    pub(crate) subscription: Option<Weak<AtomicU64>>,
}

impl Denials {
    pub(super) fn active(&self) -> Option<(&UnixDatagram, SubscriptionGeneration)> {
        let generation = self
            .subscription
            .as_ref()
            .and_then(Weak::upgrade)
            .map_or(SubscriptionGeneration::INACTIVE, |epoch| {
                SubscriptionGeneration::from_raw(epoch.load(Ordering::Acquire))
            });
        (self.log || generation != SubscriptionGeneration::INACTIVE)
            .then_some((&self.send, generation))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "protocol", rename_all = "lowercase")]
pub(super) enum Denial<'a> {
    Dns { host: &'a str },
    Tcp { host: &'a str, port: u16 },
    Udp { host: &'a str, port: u16 },
}

impl Denial<'_> {
    pub(super) fn send(self, (channel, generation): (&UnixDatagram, SubscriptionGeneration)) {
        // Best effort: a slow observer must never stall the network relay.
        if let Ok(bytes) = serde_json::to_vec(&(generation.as_raw(), self)) {
            let _ = channel.send(&bytes);
        }
    }
}

#[derive(Serialize)]
struct Record<'a> {
    event: &'static str,
    reason: &'static str,
    elapsed_us: u128,
    // A network packet cannot reliably identify a guest task.
    pid: Option<u32>,
    tid: Option<u32>,
    #[serde(flatten)]
    denial: Denial<'a>,
}

pub(crate) fn record_denials(mut source: &File, log: &JsonLines) {
    // The input is a dedicated, nonblocking datagram socket. A normalized
    // hostname is at most 253 ASCII bytes. Bound the work between CPU slices.
    let mut buffer = [0; 512];
    for _ in 0..64 {
        let size = match source.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(size) => size,
        };
        if let Ok((generation, denial)) = serde_json::from_slice::<(u64, Denial)>(&buffer[..size]) {
            log.record_at(
                Record {
                    event: "network.denied",
                    reason: "policy",
                    elapsed_us: log.start.elapsed().as_micros(),
                    pid: None,
                    tid: None,
                    denial,
                },
                Some(SubscriptionGeneration::from_raw(generation)),
            );
        }
    }
}
