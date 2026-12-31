//! Only the keyboard-focused client gets a selection offer. A replacement
//! invalidates existing offers before a later paste can read the new data.

mod drag;
mod primary;
mod transfer;

#[cfg(test)]
mod test;

use super::{Focus, RequestArg, blob, word};
use crate::bridge::{ClipboardReadId, Events};
use crate::protocol::Handler;
use crate::{DisplayConnectionId, Handle, Id, Result, Session, connection_id, emit, missing};
pub(crate) use drag::DragRequest;
pub(super) use primary::PrimarySelection;
use rustix::event::{PollFd, Timespec};
use std::{
    collections::{HashMap, HashSet},
    ffi::{CStr, CString},
    os::fd::{AsRawFd, OwnedFd},
    rc::Rc,
    sync::Arc,
};
use transfer::Transfers;
use wayland_backend::protocol::{Argument as A, Interface};
use wayland_client::protocol::__interfaces::WL_DATA_OFFER_INTERFACE;

// The browser limits clipboard text to 4 MiB. Several MIME aliases can
// reference the same payload and must not multiply the bound.
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_TYPES: usize = 32;
const MAX_TYPE_BYTES: usize = 256;

struct Entry {
    mime: CString,
    bytes: Rc<[u8]>,
}

fn valid_type(bytes: &[u8]) -> bool {
    (1..=MAX_TYPE_BYTES).contains(&bytes.len()) && !bytes.contains(&0)
}

fn advertise(types: &mut Vec<CString>, mime: CString) {
    if types.len() < MAX_TYPES && valid_type(mime.as_bytes()) && !types.contains(&mime) {
        types.push(mime);
    }
}

fn new_offer<'a>(
    h: &Handle,
    device: &Id,
    interface: &'static Interface,
    types: impl IntoIterator<Item = &'a CString>,
) -> Result<Id> {
    let client = h
        .get_client(device.clone())
        .map_err(|_| missing("selection client"))?;
    let info = h
        .object_info(device.clone())
        .map_err(|_| missing("selection device"))?;
    let offer = h
        .create_object::<Session>(client, interface, info.version, Arc::new(Handler))
        .map_err(|_| missing("selection offer"))?;
    emit(h, device, "data_offer", vec![A::NewId(offer.clone())])?;
    for mime in types {
        emit(
            h,
            &offer,
            "offer",
            vec![A::Str(Some(Box::new(mime.clone())))],
        )?;
    }
    Ok(offer)
}

fn send_to_guest(h: &Handle, source: &Id, mime: CString, fd: OwnedFd) -> Result<()> {
    // The guest apps transfer directly through the receiver's fd.
    emit(
        h,
        source,
        "send",
        vec![A::Str(Some(Box::new(mime))), A::Fd(fd.as_raw_fd())],
    )
}

fn unpack(mut packed: &[u8]) -> Option<Vec<Entry>> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut total = 0;
    while !packed.is_empty() {
        let mime = blob(&mut packed)?;
        if entries.len() == MAX_TYPES || !valid_type(mime) {
            return None;
        }
        let len = word(&mut packed)?;
        let bytes = if len == u32::MAX {
            Rc::clone(&entries.last()?.bytes)
        } else {
            total += len as usize;
            if total > MAX_BYTES {
                return None;
            }
            Rc::from(packed.split_off(..len as usize)?)
        };
        entries.push(Entry {
            mime: CString::new(mime).ok()?,
            bytes,
        });
    }
    Some(entries)
}

enum Selection {
    Viewer(Vec<Entry>),
    App { id: Id, conn: DisplayConnectionId },
}

#[derive(Default)]
pub(super) struct Clipboard {
    drag: drag::DragState,
    devices: Vec<Id>,
    sources: HashMap<Id, Vec<CString>>,
    offers: HashSet<Id>,
    selection: Option<Selection>,
    cleared_by: Option<DisplayConnectionId>,
    publish: bool,
    transfers: Transfers,
}

impl Clipboard {
    pub(super) fn request(
        &mut self,
        h: &Handle,
        focus: Option<&Focus>,
        id: &Id,
        name: &str,
        mut args: impl Iterator<Item = RequestArg>,
    ) -> Result<()> {
        if id.interface().name == "wl_data_offer" && !self.offers.contains(id) {
            return self.drag.request(h, &self.sources, id, name, args);
        }
        match (id.interface().name, name, args.next()) {
            ("wl_data_device_manager", "get_data_device", Some(A::NewId(device))) => {
                if let Some(focus) = focus
                    && device.same_client_as(&focus.surface)
                {
                    self.offer(h, &device)?;
                }
                self.devices.push(device);
            }
            ("wl_data_device_manager", "create_data_source", Some(A::NewId(source))) => {
                self.sources.insert(source, Vec::new());
            }
            ("wl_data_source", "set_actions", Some(A::Uint(mask))) => {
                self.drag.set_actions(id, mask)
            }
            ("wl_data_source", "offer", Some(A::Str(Some(mime)))) => {
                if let Some(types) = self.sources.get_mut(id) {
                    advertise(types, *mime);
                }
            }
            ("wl_data_device", "set_selection", Some(A::Object(source))) => {
                let Some(focus) = focus.filter(|f| f.surface.same_client_as(id)) else {
                    return Ok(());
                };
                if source.is_null() {
                    self.replace(h, Some(focus), None)?;
                    self.cleared_by = Some(focus.conn);
                } else if self.sources.contains_key(&source) && source.same_client_as(id) {
                    let owner = Selection::App {
                        id: source,
                        conn: connection_id(h, id)?,
                    };
                    self.replace(h, Some(focus), Some(owner))?;
                }
            }
            ("wl_data_offer", "receive", Some(A::Str(Some(mime)))) => {
                if let Some(A::Fd(fd)) = args.next()
                    && self.offers.contains(id)
                    && focus.is_some_and(|f| id.same_client_as(&f.surface))
                {
                    self.receive(h, *mime, fd)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, h: &Handle, id: &Id) {
        self.drag.remove(h, id);
        self.devices.retain(|device| device != id);
        self.offers.remove(id);
    }

    pub(super) fn remove_source(&mut self, h: &Handle, focus: Option<&Focus>, id: &Id) {
        self.drag.remove(h, id);
        self.sources.remove(id);
        if let Some(Selection::App { id: source, .. }) = &self.selection
            && source == id
        {
            self.invalidate();
            self.selection = None;
            if let Some(focus) = focus {
                for device in self
                    .devices
                    .iter()
                    .filter(|d| d.same_client_as(&focus.surface))
                {
                    // A peer may itself be disappearing in this destruction pass.
                    let _ = emit(h, device, "selection", vec![A::Object(Id::null())]);
                }
            }
        }
    }

    pub(super) fn enter(&mut self, h: &Handle, focus: &Focus) -> Result<()> {
        self.offers.clear();
        for index in 0..self.devices.len() {
            let device = self.devices[index].clone();
            if device.same_client_as(&focus.surface) {
                self.offer(h, &device)?;
            }
        }
        Ok(())
    }

    fn types(&self) -> Vec<&CString> {
        match &self.selection {
            None => Vec::new(),
            Some(Selection::Viewer(entries)) => entries.iter().map(|entry| &entry.mime).collect(),
            Some(Selection::App { id, .. }) => self.sources.get(id).into_iter().flatten().collect(),
        }
    }

    fn offer(&mut self, h: &Handle, device: &Id) -> Result<()> {
        if self.selection.is_none() {
            return emit(h, device, "selection", vec![A::Object(Id::null())]);
        }
        if h.object_info(device.clone()).is_err() {
            return Ok(());
        }
        let offer = new_offer(h, device, &WL_DATA_OFFER_INTERFACE, self.types())?;
        emit(h, device, "selection", vec![A::Object(offer.clone())])?;
        self.offers.insert(offer);
        Ok(())
    }

    fn invalidate(&mut self) {
        self.offers.clear();
        self.transfers.cancel();
        self.cleared_by = None;
        self.publish = true;
    }

    fn replace(
        &mut self,
        h: &Handle,
        focus: Option<&Focus>,
        next: Option<Selection>,
    ) -> Result<()> {
        if let Some(Selection::App { id, .. }) = &self.selection
            && !matches!(&next,Some(Selection::App{id:new,..}) if new == id)
            && h.object_info(id.clone()).is_ok()
        {
            emit(h, id, "cancelled", vec![])?;
        }
        self.invalidate();
        self.selection = next;
        if let Some(focus) = focus {
            self.enter(h, focus)?;
        }
        Ok(())
    }

    pub(super) fn set(&mut self, h: &Handle, focus: Option<&Focus>, packed: &[u8]) -> Result<()> {
        if packed.is_empty() && matches!(self.selection, Some(Selection::App { .. })) {
            self.publish = true;
            return Ok(());
        }
        // Reject an oversized or incomplete update as a whole. A paste key
        // can immediately follow it, so don't leave an older offer active.
        let next = unpack(packed)
            .filter(|entries| !entries.is_empty())
            .map(Selection::Viewer);
        self.replace(h, focus, next)
    }

    fn receive(&mut self, h: &Handle, mime: CString, fd: OwnedFd) -> Result<()> {
        match &self.selection {
            Some(Selection::Viewer(entries)) => {
                if let Some(entry) = entries.iter().find(|entry| entry.mime == mime) {
                    self.transfers.send(fd, &entry.bytes);
                }
            }
            Some(Selection::App { id, .. }) if self.has_mime(id, &mime) => {
                send_to_guest(h, id, mime, fd)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn has_mime(&self, id: &Id, mime: &CStr) -> bool {
        self.sources
            .get(id)
            .is_some_and(|types| types.iter().any(|t| t.as_c_str() == mime))
    }

    pub(super) fn read(
        &mut self,
        h: &Handle,
        mime: &[u8],
        read_id: ClipboardReadId,
        max: u32,
        events: &mut Events,
    ) {
        if let Some(Selection::App { id, .. }) = &self.selection
            && valid_type(mime)
            && let Ok(mime) = CString::new(mime)
            && self.has_mime(id, &mime)
            && let Some(fd) = self.transfers.start(read_id, max)
        {
            if emit(
                h,
                id,
                "send",
                vec![A::Str(Some(Box::new(mime))), A::Fd(fd.as_raw_fd())],
            )
            .is_err()
            {
                self.transfers.cancel();
            }
        } else {
            Transfers::failed(events, read_id);
        }
    }

    pub(super) fn poll_fds<'a>(&'a self, fds: &mut Vec<PollFd<'a>>) {
        self.transfers.poll_fds(fds);
    }

    pub(super) fn timeout(&self) -> Option<Timespec> {
        self.transfers.timeout()
    }

    pub(super) fn pump(&mut self) {
        self.transfers.pump();
    }

    pub(super) fn replay(&mut self) {
        self.cleared_by = None;
        self.publish = true;
    }

    pub(super) fn disconnect(&mut self) {
        self.drag.detach();
        self.transfers.disconnect();
    }

    pub(super) fn flush(&mut self, events: &mut Events) {
        self.drag.flush(events);
        if self.publish {
            let conn = match &self.selection {
                Some(Selection::App { conn, .. }) => Some(*conn),
                Some(Selection::Viewer(_)) | None => self.cleared_by.take(),
            };
            let mut mimes = Vec::new();
            for mime in self.types() {
                if !mimes.is_empty() {
                    mimes.push(0);
                }
                mimes.extend_from_slice(mime.as_bytes());
            }
            events.selection(conn, &mimes);
            self.publish = false;
        }
        self.transfers.flush(events);
    }
}
