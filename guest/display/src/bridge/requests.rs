//! Each length-delimited viewer message contains one or more little-endian
//! CALL frames. IME and selection arguments may be unaligned byte strings.
use super::{Call, Viewer, display_call::CALL, word};
use crate::input::PointerMotion;
use crate::shell::{POPUP, SUB, TOP};
use crate::{DisplayConnectionId, Handle, Id, Result, Session, check, emit, missing};

const CALL_HEADER: usize = 7;
// A full clipboard payload, MIME names and length fields.
const MAX_MESSAGE: usize = 4 * 1024 * 1024 + 32 * 1024;

const INIT: u16 = Call::Init as u16;
const SET_GPU_SOURCE: u16 = Call::SetGpuSource as u16;
const SET_DPR: u16 = 3;
const DESKTOP_SIZE: u16 = Call::DesktopSize as u16;
const SET_SUSPENDED: u16 = Call::SetSuspended as u16;
const POINTER_ENTER: u16 = Call::PointerEnter as u16;
const POINTER_LEAVE: u16 = Call::PointerLeave as u16;
const POINTER_MOTION: u16 = Call::PointerMotion as u16;
const LOCK_GRANTED: u16 = 9;
const LOCK_LOST: u16 = 10;
const KEYBOARD_ENTER: u16 = Call::KeyboardEnter as u16;
const KEYBOARD_LEAVE: u16 = Call::KeyboardLeave as u16;
const MAXIMIZE: u16 = 19;
const FULLSCREEN: u16 = 20;
const MINIMIZE: u16 = Call::SetMinimized as u16;
const POPUP_DISMISS: u16 = Call::PopupDismiss as u16;
const REQUEST_RESIZE: u16 = Call::RequestResize as u16;
const DRAG_MOTION: u16 = 24;
const DRAG_DROP: u16 = 25;
const DRAG_CANCEL: u16 = 26;
const CLOSE: u16 = 29;
const SET_BOUNDS: u16 = Call::SetBounds as u16;
const SET_VISIBLE: u16 = 31;
const SET_TILED: u16 = 32;
const SET_POSITION: u16 = Call::SetWindowPosition as u16;
const TOUCH_DOWN: u16 = 34;
const TOUCH_MOTION: u16 = 35;
const TOUCH_UP: u16 = 36;
const TOUCH_FRAME: u16 = 37;
const TOUCH_CANCEL: u16 = 38;

fn args<const N: usize>(data: &[u8]) -> Result<[u32; N]> {
    check(data.len() >= N * 4, "short display call")?;
    Ok(std::array::from_fn(|i| word(&data[i * 4..])))
}

fn connection_args<const N: usize>(data: &[u8]) -> Result<(DisplayConnectionId, [u32; N])> {
    check(data.len() >= (N + 1) * 4, "short display call")?;
    Ok((
        DisplayConnectionId::from_raw(word(data)),
        std::array::from_fn(|i| word(&data[(i + 1) * 4..])),
    ))
}

fn target(s: &Session, conn: DisplayConnectionId, number: u32) -> Option<Id> {
    s.windows.iter().find_map(|(id, w)| {
        (w.conn == conn
            && w.number == number
            && matches!(w.kind, Some(TOP | SUB | POPUP))
            && super::Placement::mapped(s, w).is_some())
        .then(|| id.clone())
    })
}

fn motion(time_ms: u32, data: &[u8]) -> PointerMotion {
    // STREAM includes four signed 24.8 deltas and a double timestamp
    // after the absolute position. Older senders may omit that part.
    let (deltas, time_us) = match data.get(16..40) {
        Some(relative) => {
            let deltas = std::array::from_fn(|i| word(&relative[i * 4..]) as i32);
            let time = f64::from_le_bytes(relative[16..].try_into().expect("timestamp"));
            let time_us = if (0.0..(1u64 << 53) as f64).contains(&time) {
                time as u64
            } else {
                0
            };
            (deltas, time_us)
        }
        None => ([0; 4], 0),
    };
    PointerMotion {
        time_ms,
        deltas,
        time_us,
    }
}

impl Viewer {
    pub(super) fn receive(
        &mut self,
        messages: &[u8],
        s: &mut Session,
        h: &Handle,
    ) -> Result<usize> {
        let mut used = 0;
        while messages.len() - used >= 4 {
            let len = word(&messages[used..]) as usize;
            check(
                (CALL_HEADER..=MAX_MESSAGE).contains(&len),
                "display message size",
            )?;
            let end = used + 4 + len;
            let Some(mut packet) = messages.get(used + 4..end) else {
                break;
            };
            while !packet.is_empty() {
                check(
                    packet.len() >= CALL_HEADER && packet[0] == CALL,
                    "expected display call",
                )?;
                let op = u16::from_le_bytes([packet[1], packet[2]]);
                let size = word(&packet[3..]) as usize;
                let (data, rest) = packet[CALL_HEADER..]
                    .split_at_checked(size)
                    .ok_or_else(|| missing("truncated display call"))?;
                self.call(op, data, s, h)?;
                packet = rest;
            }
            used = end;
        }
        Ok(used)
    }

    fn call(&mut self, op: u16, data: &[u8], s: &mut Session, h: &Handle) -> Result<()> {
        if op == INIT {
            check(!s.events.attached, "duplicate display init")?;
            let [integer, density] = args(data)?;
            // A browser need not send SetBounds. The initial snapshot and
            // Synced reply follow Init, even when no windows are mapped.
            // Don't inherit the previous viewer's reserved screen area.
            s.set_scale(h, integer, density)?;
            s.set_bounds(h, 0, 0, 0, 0)?;
            s.set_suspended(h, false)?;
            s.events.attached = true;
            self.replay = true;
            s.seat.replay(&mut s.events);
            return Ok(());
        }
        if !s.events.attached {
            return Ok(());
        }
        match op {
            // The guest server only publishes CPU buffers.
            SET_GPU_SOURCE => Ok(()),
            SET_DPR => {
                let [integer, density] = args(data)?;
                s.set_scale(h, integer, density)
            }
            DESKTOP_SIZE => {
                let [width, height] = args(data)?;
                s.desktop_size(h, width, height)
            }
            SET_SUSPENDED => {
                let [hidden] = args(data)?;
                s.set_suspended(h, hidden != 0)
            }
            SET_BOUNDS => {
                let [width, height, max_width, max_height] = args(data)?;
                s.set_bounds(h, width, height, max_width, max_height)
            }
            POINTER_ENTER | POINTER_MOTION => {
                let (conn, [surface_or_time, x, y]) = connection_args(data)?;
                if op == POINTER_ENTER {
                    self.hover = Some((conn, surface_or_time));
                }
                // STREAM motion uses the current surface and a time, not
                // a surface number. Keep Wayland's signed 24.8 coordinates.
                if let Some((owner, number)) = self.hover
                    && owner == conn
                    && let Some(id) = target(s, conn, number)
                    && let Ok((hit, x, y)) = s.input_target(id, Some((x as i32, y as i32)))
                {
                    s.seat.motion(
                        h,
                        &hit,
                        conn,
                        x,
                        y,
                        (op == POINTER_MOTION).then(|| motion(surface_or_time, data)),
                    )
                } else {
                    s.seat.pointer_leave(h)
                }
            }
            LOCK_GRANTED => {
                let (conn, [number]) = connection_args(data)?;
                s.seat.pointer_lock_granted(h, conn, number)
            }
            LOCK_LOST => {
                let (conn, []) = connection_args(data)?;
                s.seat.pointer_lock_lost(h, conn)
            }
            POINTER_LEAVE => {
                let (conn, []) = connection_args(data)?;
                if self.hover.is_some_and(|(owner, _)| conn == owner) {
                    self.hover = None;
                    s.seat.pointer_leave(h)?;
                }
                Ok(())
            }
            KEYBOARD_ENTER => {
                let (conn, [number]) = connection_args(data)?;
                if let Some(id) = target(s, conn, number)
                    && let Ok((hit, _, _)) = s.input_target(id, None)
                {
                    s.focus(h, &hit, conn)?;
                }
                Ok(())
            }
            KEYBOARD_LEAVE => {
                let (conn, []) = connection_args(data)?;
                s.keyboard_leave(h, conn)
            }
            DRAG_MOTION => {
                let (conn, [number, time, x, y]) = connection_args(data)?;
                let hit = target(s, conn, number);
                s.seat
                    .drag_motion(h, hit.as_ref(), time, x as i32, y as i32)
            }
            DRAG_DROP => s.seat.drag_drop(h),
            DRAG_CANCEL => s.seat.drag_cancel(h),
            TOUCH_DOWN => {
                let (conn, [time, number, point, x, y]) = connection_args(data)?;
                if let Some(id) = target(s, conn, number) {
                    s.touch_down(h, id, time, point as i32, x as i32, y as i32)?;
                }
                Ok(())
            }
            TOUCH_MOTION => {
                let (conn, [time, point, x, y]) = connection_args(data)?;
                s.seat
                    .touch_motion(h, conn, time, point as i32, x as i32, y as i32)
            }
            TOUCH_UP => {
                let (conn, [time, point]) = connection_args(data)?;
                s.seat.touch_up(h, conn, time, point as i32)
            }
            TOUCH_FRAME | TOUCH_CANCEL => {
                let (conn, []) = connection_args(data)?;
                if op == TOUCH_FRAME {
                    s.seat.touch_frame(h, conn)
                } else {
                    s.seat.touch_cancel(h, conn)
                }
            }
            MAXIMIZE | FULLSCREEN | MINIMIZE | POPUP_DISMISS | REQUEST_RESIZE | CLOSE
            | SET_VISIBLE | SET_TILED | SET_POSITION => {
                let (conn, [number]) = connection_args(data)?;
                // A viewer may be reacting to a surface destroyed while its
                // last update was still in transit.
                let Some(id) = target(s, conn, number) else {
                    return Ok(());
                };
                let rest = &data[8..];
                if op == POPUP_DISMISS {
                    if let Some(w) = s.windows.get_mut(&id)
                        && w.kind == Some(POPUP)
                        && let Some(role) = &w.role
                        && h.object_info(role.clone()).is_ok()
                    {
                        emit(h, role, "popup_done", vec![])?;
                        w.popup_grabbed = false;
                    }
                    return Ok(());
                }
                if s.windows.get(&id).is_none_or(|w| w.kind != Some(TOP)) {
                    return Ok(());
                }
                match op {
                    MAXIMIZE | FULLSCREEN | MINIMIZE => {
                        let [on] = args(rest)?;
                        let cause = rest.get(4..8).map_or(0, word);
                        if op == MAXIMIZE {
                            s.maximize(h, &id, on != 0, cause)
                        } else if op == FULLSCREEN {
                            s.fullscreen(h, &id, on != 0, cause)
                        } else {
                            s.minimize(h, &id, on != 0)
                        }
                    }
                    REQUEST_RESIZE => {
                        let [width, height] = args(rest)?;
                        let cause = rest.get(8..12).map_or(0, word);
                        s.resize(h, &id, width, height, cause)
                    }
                    SET_VISIBLE => {
                        let [visible] = args(rest)?;
                        // Per-window visibility belongs to the active viewer.
                        // Hiding it must not release the keyboard or pointer.
                        s.set_visible(h, &id, visible != 0)
                    }
                    SET_TILED => {
                        let [edges, width, height] = args(rest)?;
                        let cause = rest.get(12..16).map_or(0, word);
                        s.tile(h, &id, edges, width, height, cause)
                    }
                    SET_POSITION => {
                        let [x, y] = args(rest)?;
                        s.set_position(h, &id, x as i32, y as i32)
                    }
                    CLOSE => s.close(h, &id),
                    _ => unreachable!(),
                }
            }
            _ => s.seat.call(h, op, data, &mut s.events),
        }
    }
}
