use super::{Focus, Seat};
use crate::bridge::Events;
use crate::{DisplayConnectionId, Handle, Id, Result, emit};
use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
use std::{collections::BTreeSet, fs::File, io::Write, os::fd::AsRawFd};
use wayland_backend::protocol::Argument as A;

const KEYMAP: &[u8] = concat!(include_str!("../../us.xkb"), "\0").as_bytes();
const XKB_V1: u32 = 1;
const REPEAT_HZ: i32 = 25;
const REPEAT_DELAY_MS: i32 = 400;

// Linux input-event-codes.h and the virtual keyboard's XKB modifier map.
const KEY_CNT: u32 = 0x300;
const CAPS_LOCK: u32 = 58;
const NUM_LOCK: u32 = 69;
const XKB_SHIFT: u32 = 1;
const XKB_LOCK: u32 = 1 << 1;
const XKB_CONTROL: u32 = 1 << 2;
const XKB_ALT: u32 = 1 << 3;
const XKB_NUM: u32 = 1 << 4;
const XKB_SUPER: u32 = 1 << 6;

fn depressed(keys: &BTreeSet<u32>) -> u32 {
    keys.iter().fold(0, |mask, key| {
        mask | match key {
            42 | 54 => XKB_SHIFT,
            29 | 97 => XKB_CONTROL,
            56 | 100 => XKB_ALT,
            125 | 126 => XKB_SUPER,
            _ => 0,
        }
    })
}

pub(super) struct Keyboard {
    keymap: File,
    devices: Vec<Id>,
    pub(super) focus: Option<Focus>,
    keys: BTreeSet<u32>,
    locks: u32,
    locks_changed: bool,
}

impl Keyboard {
    pub(super) fn new() -> Result<Self> {
        let mut keymap = File::from(memfd_create(
            "keymap",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )?);
        keymap.write_all(KEYMAP)?;
        fcntl_add_seals(
            &keymap,
            SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
        )?;
        Ok(Self {
            keymap,
            devices: Vec::new(),
            focus: None,
            keys: BTreeSet::new(),
            locks: 0,
            locks_changed: false,
        })
    }

    pub(super) fn remove(&mut self, id: &Id) {
        self.devices.retain(|device| device != id);
        if self
            .focus
            .as_ref()
            .is_some_and(|focus| &focus.surface == id)
        {
            self.focus = None;
            self.keys.clear();
        }
    }

    pub(super) fn targets(&self, conn: DisplayConnectionId) -> bool {
        self.focus.as_ref().is_some_and(|focus| focus.conn == conn)
    }

    pub(super) fn replay(&mut self, events: &mut Events) {
        events.keyboard_locks(self.locks);
        self.locks_changed = false;
    }

    pub(super) fn flush(&mut self, events: &mut Events) {
        if self.locks_changed {
            self.replay(events);
        }
    }

    fn enter(&self, h: &Handle, device: &Id, target: &Id, serial: u32) -> Result<()> {
        let held = self.keys.iter().flat_map(|k| k.to_ne_bytes()).collect();
        emit(
            h,
            device,
            "enter",
            vec![
                A::Uint(serial),
                A::Object(target.clone()),
                A::Array(Box::new(held)),
            ],
        )?;
        self.modifiers(h, device, serial)
    }

    fn modifiers(&self, h: &Handle, device: &Id, serial: u32) -> Result<()> {
        let caps = if self.locks & 1 != 0 { XKB_LOCK } else { 0 };
        let num = if self.locks & 2 != 0 { XKB_NUM } else { 0 };
        emit(
            h,
            device,
            "modifiers",
            vec![
                A::Uint(serial),
                A::Uint(depressed(&self.keys)),
                A::Uint(0),
                A::Uint(caps | num),
                A::Uint(0),
            ],
        )
    }
}

impl Seat {
    pub(super) fn add_keyboard(&mut self, h: &Handle, device: Id) -> Result<()> {
        emit(
            h,
            &device,
            "keymap",
            vec![
                A::Uint(XKB_V1),
                A::Fd(self.keyboard.keymap.as_raw_fd()),
                A::Uint(KEYMAP.len() as u32),
            ],
        )?;
        emit(
            h,
            &device,
            "repeat_info",
            vec![A::Int(REPEAT_HZ), A::Int(REPEAT_DELAY_MS)],
        )?;
        let serial = self.serial();
        if let Some(focus) = &self.keyboard.focus
            && device.same_client_as(&focus.surface)
        {
            self.keyboard.enter(h, &device, &focus.surface, serial)?;
        }
        self.keyboard.devices.push(device);
        Ok(())
    }

    pub fn focus(&mut self, h: &Handle, surface: &Id, conn: DisplayConnectionId) -> Result<()> {
        if self
            .keyboard
            .focus
            .as_ref()
            .is_some_and(|focus| &focus.surface == surface)
        {
            return Ok(());
        }
        self.keyboard_leave(h)?;
        let serial = self.serial();
        for device in self
            .keyboard
            .devices
            .iter()
            .filter(|d| d.same_client_as(surface))
        {
            self.keyboard.enter(h, device, surface, serial)?;
        }
        let focus = Focus {
            surface: surface.clone(),
            conn,
        };
        self.text.enter(h, &focus)?;
        self.clipboard.enter(h, &focus)?;
        self.primary.enter(h, &focus)?;
        self.keyboard.focus = Some(focus);
        Ok(())
    }

    pub(crate) fn keyboard_leave(&mut self, h: &Handle) -> Result<()> {
        while let Some(code) = self.keyboard.keys.first().copied() {
            self.key(h, self.release_time(), code, 0)?;
        }
        if let Some(old) = self.keyboard.focus.take() {
            let serial = self.serial();
            for device in self
                .keyboard
                .devices
                .iter()
                .filter(|d| d.same_client_as(&old.surface))
            {
                emit(
                    h,
                    device,
                    "leave",
                    vec![A::Uint(serial), A::Object(old.surface.clone())],
                )?;
            }
            self.text.leave(h, &old)?;
            self.primary.leave(h, &old)?;
        }
        Ok(())
    }

    pub(super) fn key(&mut self, h: &Handle, time: u32, code: u32, state: u32) -> Result<()> {
        let serial = self.serial();
        let k = &mut self.keyboard;
        let Some(focus) = &k.focus else { return Ok(()) };
        if code >= KEY_CNT {
            return Ok(());
        }
        let before = depressed(&k.keys);
        match state {
            0 if k.keys.remove(&code) => {}
            1 if k.keys.insert(code) => {}
            _ => return Ok(()),
        }
        let toggle = match (state, code) {
            (1, CAPS_LOCK) => 1,
            (1, NUM_LOCK) => 2,
            _ => 0,
        };
        k.locks ^= toggle;
        k.locks_changed |= toggle != 0;
        let changed = toggle != 0 || before != depressed(&k.keys);
        for device in k
            .devices
            .iter()
            .filter(|d| d.same_client_as(&focus.surface))
        {
            emit(
                h,
                device,
                "key",
                vec![
                    A::Uint(serial),
                    A::Uint(time),
                    A::Uint(code),
                    A::Uint(state),
                ],
            )?;
            if changed {
                k.modifiers(h, device, serial)?;
            }
        }
        Ok(())
    }

    pub(super) fn set_locks(&mut self, h: &Handle, locks: u32) -> Result<()> {
        let serial = self.serial();
        let k = &mut self.keyboard;
        let locks = locks & 3;
        if k.locks != locks {
            k.locks = locks;
            k.locks_changed = true;
            if let Some(focus) = &k.focus {
                for device in k
                    .devices
                    .iter()
                    .filter(|d| d.same_client_as(&focus.surface))
                {
                    k.modifiers(h, device, serial)?;
                }
            }
        }
        Ok(())
    }
}
