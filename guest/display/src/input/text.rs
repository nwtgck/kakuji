//! zwp_text_input_v3. Only the enabled input and its caret rectangle
//! reach the viewer. Surrounding text and private fields stay in the guest.

use super::{Focus, RequestArg};
use crate::bridge::Events;
use crate::{DisplayConnectionId, Handle, Id, Result, emit};
use std::{collections::HashMap, ffi::CString};
use wayland_backend::protocol::Argument as A;

// A Wayland text message must fit the 4 KiB receive buffer, including
// the header, NUL, cursor indices and padding.
const MAX_TEXT: usize = 4000;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Caret(i32, i32, i32, i32);

#[derive(Default)]
struct Field {
    serial: u32,
    enable: Option<bool>,
    next: Option<Caret>,
    caret: Caret,
}

#[derive(Default)]
pub(super) struct TextInputs {
    fields: HashMap<Id, Field>,
    focused: Option<Id>,
    active: Option<(DisplayConnectionId, Id)>,
    published: Option<(DisplayConnectionId, Caret)>,
}

impl TextInputs {
    pub(super) fn request(
        &mut self,
        h: &Handle,
        focus: Option<&Focus>,
        id: &Id,
        name: &str,
        mut args: impl Iterator<Item = RequestArg>,
    ) -> Result<()> {
        if name == "get_text_input" {
            if let Some(A::NewId(field)) = args.next() {
                if let Some(focus) = focus
                    && field.same_client_as(&focus.surface)
                {
                    emit(h, &field, "enter", vec![A::Object(focus.surface.clone())])?;
                }
                self.fields.insert(field, Field::default());
            }
            return Ok(());
        }
        let Some(field) = self.fields.get_mut(id) else {
            return Ok(());
        };
        // The serial counts all commits since object creation, even across
        // leave/enter. Only a focused client's pending state can take effect.
        if name == "commit" {
            field.serial = field.serial.wrapping_add(1);
        }
        let Some(focus) = focus.filter(|f| id.same_client_as(&f.surface)) else {
            return Ok(());
        };
        match name {
            "enable" | "disable" => {
                field.enable = Some(name == "enable");
                field.next = Some(Caret::default());
            }
            "set_cursor_rectangle" => {
                if let (Some(A::Int(x)), Some(A::Int(y)), Some(A::Int(w)), Some(A::Int(h))) =
                    (args.next(), args.next(), args.next(), args.next())
                {
                    field.next = Some(Caret(x, y, w, h));
                }
            }
            "commit" => {
                match field.enable.take() {
                    Some(true) => self.active = Some((focus.conn, id.clone())),
                    Some(false)
                        if self
                            .active
                            .as_ref()
                            .is_some_and(|(_, current)| current == id) =>
                    {
                        self.active = None
                    }
                    _ => {}
                }
                if let Some(next) = field.next.take() {
                    field.caret = next;
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn enter(&mut self, h: &Handle, focus: &Focus) -> Result<()> {
        self.focused = Some(focus.surface.clone());
        for id in self
            .fields
            .keys()
            .filter(|id| id.same_client_as(&focus.surface))
        {
            emit(h, id, "enter", vec![A::Object(focus.surface.clone())])?;
        }
        Ok(())
    }

    fn reset(&mut self) {
        self.focused = None;
        self.active = None;
        for field in self.fields.values_mut() {
            field.enable = None;
            field.next = None;
            field.caret = Caret::default();
        }
    }

    pub(super) fn leave(&mut self, h: &Handle, old: &Focus) -> Result<()> {
        self.reset();
        for id in self
            .fields
            .keys()
            .filter(|id| id.same_client_as(&old.surface))
        {
            emit(h, id, "leave", vec![A::Object(old.surface.clone())])?;
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, id: &Id) {
        self.fields.remove(id);
        if self.focused.as_ref() == Some(id) {
            self.reset();
        } else if self
            .active
            .as_ref()
            .is_some_and(|(_, current)| current == id)
        {
            self.active = None;
        }
    }

    pub(super) fn replay(&mut self) {
        self.published = None;
    }

    pub(super) fn flush(&mut self, events: &mut Events) {
        let current = self
            .active
            .as_ref()
            .and_then(|(conn, id)| self.fields.get(id).map(|field| (*conn, field.caret)));
        if current == self.published {
            return;
        }
        if let Some((old, _)) = self.published
            && current.is_none_or(|(conn, _)| old != conn)
        {
            events.text_input(old, false, 0, 0, 0, 0);
        }
        if let Some((conn, Caret(x, y, w, h))) = current {
            events.text_input(conn, true, x, y, w, h);
        }
        self.published = current;
    }

    fn target(&self) -> Option<(&Id, u32)> {
        let (_, id) = self.active.as_ref()?;
        Some((id, self.fields.get(id)?.serial))
    }

    pub(super) fn preedit(&self, h: &Handle, bytes: &[u8], begin: i32, end: i32) -> Result<()> {
        let Some((id, serial)) = self.target() else {
            return Ok(());
        };
        let Ok(text) = str::from_utf8(bytes) else {
            return Ok(());
        };
        let (text, _) = split_message(text);
        let Ok(value) = CString::new(text) else {
            return Ok(());
        };
        emit(
            h,
            id,
            "preedit_string",
            vec![
                A::Str(Some(Box::new(value))),
                A::Int(cursor(text, begin)),
                A::Int(cursor(text, end)),
            ],
        )?;
        emit(h, id, "done", vec![A::Uint(serial)])
    }

    pub(super) fn commit(&self, h: &Handle, bytes: &[u8]) -> Result<()> {
        let Some((id, serial)) = self.target() else {
            return Ok(());
        };
        let Ok(mut text) = str::from_utf8(bytes) else {
            return Ok(());
        };
        if bytes.contains(&0) {
            return Ok(());
        }
        loop {
            let (part, rest) = split_message(text);
            let Ok(value) = CString::new(part) else {
                return Ok(());
            };
            emit(h, id, "commit_string", vec![A::Str(Some(Box::new(value)))])?;
            emit(h, id, "done", vec![A::Uint(serial)])?;
            if rest.is_empty() {
                return Ok(());
            }
            text = rest;
        }
    }
}

fn split_message(text: &str) -> (&str, &str) {
    text.split_at(text.floor_char_boundary(MAX_TEXT))
}

fn cursor(text: &str, index: i32) -> i32 {
    if index < 0 {
        -1
    } else {
        text.floor_char_boundary(index as usize) as i32
    }
}
