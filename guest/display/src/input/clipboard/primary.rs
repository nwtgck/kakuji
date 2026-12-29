//! PRIMARY belongs to guest applications. A middle click is an ordinary
//! pointer button. The receiving toolkit decides when to read this selection.
use super::{advertise, new_offer, send_to_guest};
use crate::input::{Focus, RequestArg};
use crate::{Handle, Id, Result, emit};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use wayland_backend::protocol::Argument as A;
use wayland_protocols::wp::primary_selection::zv1::client::__interfaces::ZWP_PRIMARY_SELECTION_OFFER_V1_INTERFACE;

#[derive(Default)]
pub(in crate::input) struct PrimarySelection {
    devices: Vec<Id>,
    types: HashMap<Id, Vec<CString>>,
    source: Option<Id>,
    offers: HashSet<Id>,
}

impl PrimarySelection {
    pub(in crate::input) fn request(
        &mut self,
        h: &Handle,
        focus: Option<&Focus>,
        id: &Id,
        name: &str,
        mut args: impl Iterator<Item = RequestArg>,
    ) -> Result<()> {
        match (name, args.next()) {
            ("create_source", Some(A::NewId(source))) => {
                self.types.insert(source, Vec::new());
            }
            ("get_device", Some(A::NewId(device))) => {
                if focus.is_some_and(|f| device.same_client_as(&f.surface)) {
                    self.offer(h, &device)?;
                }
                self.devices.push(device);
            }
            ("offer", Some(A::Str(Some(mime)))) => {
                if let Some(types) = self.types.get_mut(id) {
                    advertise(types, *mime);
                }
            }
            ("set_selection", Some(A::Object(source))) => {
                let Some(focus) = focus.filter(|f| id.same_client_as(&f.surface)) else {
                    return Ok(());
                };
                if !source.is_null()
                    && (!self.types.contains_key(&source) || !id.same_client_as(&source))
                {
                    return Ok(());
                }
                if let Some(old) = &self.source
                    && old != &source
                {
                    emit(h, old, "cancelled", vec![])?;
                }
                self.source = (!source.is_null()).then_some(source);
                self.enter(h, focus)?;
            }
            ("receive", Some(A::Str(Some(mime)))) => {
                if self.offers.contains(id)
                    && focus.is_some_and(|f| id.same_client_as(&f.surface))
                    && let Some(source) = &self.source
                    && self
                        .types
                        .get(source)
                        .is_some_and(|types| types.contains(&mime))
                    && let Some(A::Fd(fd)) = args.next()
                {
                    send_to_guest(h, source, *mime, fd)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn offer(&mut self, h: &Handle, device: &Id) -> Result<()> {
        let offer = match self
            .source
            .as_ref()
            .and_then(|source| self.types.get(source))
        {
            Some(types) => {
                let offer = new_offer(h, device, &ZWP_PRIMARY_SELECTION_OFFER_V1_INTERFACE, types)?;
                self.offers.insert(offer.clone());
                offer
            }
            None => Id::null(),
        };
        emit(h, device, "selection", vec![A::Object(offer)])
    }

    pub(in crate::input) fn enter(&mut self, h: &Handle, focus: &Focus) -> Result<()> {
        self.offers.clear();
        for index in 0..self.devices.len() {
            let device = self.devices[index].clone();
            if device.same_client_as(&focus.surface) && h.object_info(device.clone()).is_ok() {
                self.offer(h, &device)?;
            }
        }
        Ok(())
    }

    pub(in crate::input) fn leave(&mut self, h: &Handle, focus: &Focus) -> Result<()> {
        self.offers.clear();
        for device in self
            .devices
            .iter()
            .filter(|d| d.same_client_as(&focus.surface))
        {
            emit(h, device, "selection", vec![A::Object(Id::null())])?;
        }
        Ok(())
    }

    pub(in crate::input) fn remove(&mut self, id: &Id) {
        self.devices.retain(|d| d != id);
        self.offers.remove(id);
    }

    pub(in crate::input) fn remove_source(&mut self, h: &Handle, focus: Option<&Focus>, id: &Id) {
        self.types.remove(id);
        if self.source.as_ref() == Some(id) {
            self.source = None;
            self.offers.clear();
            if let Some(focus) = focus {
                // The focused client can also be closing in this cleanup pass.
                let _ = self.leave(h, focus);
            }
        }
    }
}
