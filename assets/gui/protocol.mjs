// The guest's display server (guest/display/src/bridge) sends one record per
// binary WebSocket message. The host handles the Unix link's length prefix.
// All fields are little-endian, including those after an unaligned string.
export const Role = Object.freeze({ TOPLEVEL: 1, SUBSURFACE: 2, CURSOR: 3, POPUP: 4, DRAG_ICON: 5 });
// Placement flags. Configure events use a different set of bits.
export const State = Object.freeze({ MAXIMIZED: 1, FULLSCREEN: 2, MINIMIZED: 4, POPUP_GRABBED: 0x10 });
export const Edge = Object.freeze({ TOP: 1, BOTTOM: 2, LEFT: 4, RIGHT: 8 });
export const Interactive = Object.freeze({
  MOVE: 0, RESIZE: 1, MAXIMIZE: 2, UNMAXIMIZE: 3, DRAG_START: 4, DRAG_END: 5,
  FULLSCREEN: 6, UNFULLSCREEN: 7, MINIMIZE: 8,
});

const MAX_RECORD = 64 * 1024 * 1024;
const MAX_SELECTION = 4 * 1024 * 1024;
const MAX_CALL = MAX_SELECTION + 32 * 1024;
const MAX_SIDE = 8192;
const MAX_LOGICAL = 32768;
const MAX_RECTS = 64;
const MAX_FRAMES = 16384;
const MAX_MIMES = 32;
const MAX_MIME_BYTES = 256;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function check(ok) {
  if (!ok) throw new Error("Invalid guest display message");
}

class Reader {
  offset = 0;

  constructor(bytes) {
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  get remaining() {
    return this.view.byteLength - this.offset;
  }

  u8() {
    return this.view.getUint8(this.offset++);
  }

  u16() {
    const value = this.view.getUint16(this.offset, true);
    this.offset += 2;
    return value;
  }

  u32() {
    const value = this.view.getUint32(this.offset, true);
    this.offset += 4;
    return value;
  }

  signed() {
    return this.u32() | 0;
  }

  flag() {
    const value = this.u32();
    check(value <= 1);
    return value === 1;
  }

  take(length, Type = Uint8Array) {
    check(length <= this.remaining);
    const bytes = new Type(this.view.buffer, this.view.byteOffset + this.offset, length);
    this.offset += length;
    return bytes;
  }

  blob(limit) {
    const size = this.u32();
    check(size <= limit);
    return this.take(size);
  }

  window() {
    return { conn: this.u32(), surface: this.u32() };
  }

  area() {
    return { x: this.signed(), y: this.signed(), width: this.signed(), height: this.signed() };
  }
}

function placement(input) {
  const { conn, surface } = input.window();
  const role = input.u32(), scale = input.u32();
  const viewWidth = input.signed(), viewHeight = input.signed();
  const state = input.u32(), root = input.u32(), parent = input.u32();
  const x = input.signed(), y = input.signed(), z = input.signed();
  const { x: geometryX, y: geometryY, width: geometryWidth, height: geometryHeight } = input.area();
  check(role >= Role.TOPLEVEL && role <= Role.DRAG_ICON && scale >= 1 && scale <= MAX_SIDE);
  check([viewWidth, viewHeight, x, y, geometryX, geometryY, geometryWidth, geometryHeight]
    .every(value => Math.abs(value) <= MAX_LOGICAL));
  return {
    type: "surface", conn, surface, role, scale, viewWidth, viewHeight, state,
    root, parent, x, y, z, geometryX, geometryY, geometryWidth, geometryHeight,
  };
}

function pixels(input) {
  const { conn, surface } = input.window();
  const width = input.u32(), height = input.u32(), count = input.u32();
  check(width > 0 && height > 0 && width <= MAX_SIDE && height <= MAX_SIDE &&
    width * height * 4 < MAX_RECORD && count > 0 && count <= MAX_RECTS);
  // All descriptors precede all pixel bytes. A rectangle's view refers
  // directly to this message. Consumers can unpremultiply RGBA in place.
  const rects = [];
  for (let i = 0; i < count; i++) {
    const r = input.area();
    check(r.x >= 0 && r.y >= 0 && r.width > 0 && r.height > 0 &&
      r.x + r.width <= width && r.y + r.height <= height);
    rects.push(r);
  }
  for (const rect of rects) {
    rect.rgba = input.take(rect.width * rect.height * 4, Uint8ClampedArray);
  }
  return { type: "pixels", conn, surface, width, height, rects };
}

// Event numbers and payload layouts come from bridge/events.rs. Unlike
// bare record tags, events have lengths, so new optional ones can be skipped.
function event(op, data) {
  switch (op) {
    case 2: return { type: "title", ...data.window(), title: decoder.decode(data.blob(4096)) };
    case 3: {
      const id = data.window(), role = data.u32();
      if (role === 0xffffffff) return { type: "destroy", ...id };
      // The preceding placement already carries the complete role.
      check(role >= Role.TOPLEVEL && role <= Role.DRAG_ICON);
      return null;
    }
    case 4: return { type: "interactive", ...data.window(), kind: data.u32(), value: data.u32() };
    case 5: return { type: "cursor-shape", conn: data.u32(), shape: data.u32() };
    case 6: return { type: "cursor-surface", ...data.window(), hx: data.signed(), hy: data.signed() };
    case 7: return { type: "text-input", conn: data.u32(), active: data.flag(), ...data.area() };
    case 8: {
      const id = data.window(), infinite = data.flag(), count = data.u32();
      check(count <= 1024 && (!infinite || count === 0));
      const rects = Array.from({ length: count }, () => data.area());
      return { type: "input-region", ...id, infinite, rects };
    }
    case 9: return { type: "pointer-lock", ...data.window() };
    case 10: {
      const conn = data.u32();
      const names = decoder.decode(data.blob(MAX_MIMES * (MAX_MIME_BYTES + 1)));
      const mimes = names ? names.split("\0") : [];
      check(mimes.length <= MAX_MIMES);
      return { type: "selection", conn, mimes };
    }
    case 11: return {
      type: "selection-data", id: data.u32(), status: data.u32(), data: data.blob(MAX_SELECTION),
    };
    case 12: return { type: "keyboard-locks", locks: data.u32() };
    case 13: return { type: "open" }; // Synced: every initial surface has been replayed.
    case 14: return { type: "app-id", ...data.window(), appId: decoder.decode(data.blob(4096)) };
    case 17: return {
      type: "configure", ...data.window(), serial: data.u32(), width: data.signed(),
      height: data.signed(), states: data.u32(), cause: data.u32(),
    };
    case 18: return {
      type: "acked", ...data.window(), serial: data.u32(), width: data.signed(), height: data.signed(),
    };
    case 19: return { type: "touch-bound", conn: data.u32(), bound: data.flag() };
    default: return undefined;
  }
}

function frame(input) {
  switch (input.u8()) {
    case 2: return pixels(input);
    case 3: return { type: "connect", conn: input.u32() };
    case 4: return { type: "disconnect", conn: input.u32() };
    case 12: {
      const feature = input.u32(), value = input.blob(MAX_RECORD);
      if (feature !== 4) return null;
      check(value.length === 8);
      const id = new DataView(value.buffer, value.byteOffset, 8).getBigUint64(0, true);
      return { type: "session", id: id.toString(16).padStart(16, "0") };
    }
    case 16: {
      const op = input.u16(), body = new Reader(input.blob(MAX_RECORD));
      const result = event(op, body);
      check(result === undefined || body.remaining === 0);
      return result;
    }
    case 17: return placement(input);
    default: throw new Error("Unsupported guest display frame");
  }
}

export function decodeRecord(record) {
  const bytes = record instanceof ArrayBuffer ? new Uint8Array(record) : record;
  check(bytes instanceof Uint8Array && bytes.length > 0 && bytes.length <= MAX_RECORD);
  const input = new Reader(bytes), events = [];
  let count = 0, areas = 0;
  while (input.remaining) {
    check(++count <= MAX_FRAMES);
    const item = frame(input);
    if (!item) continue;
    areas += item.rects?.length ?? 0;
    check(areas <= MAX_FRAMES);
    events.push(item);
  }
  return events;
}

// CALL arguments are 32-bit words or explicitly sized byte sequences.
// The method signatures below own the unit conversions and field order.
function call(op, ...fields) {
  let length = 7;
  for (const field of fields) length += typeof field === "number" ? 4 : field.byteLength;
  check(length <= MAX_CALL);
  const packet = new Uint8Array(length);
  const view = new DataView(packet.buffer);
  packet[0] = 15;
  view.setUint16(1, op, true);
  view.setUint32(3, length - 7, true);
  let offset = 7;
  for (const value of fields) {
    if (typeof value === "number") {
      check(Number.isInteger(value) && value >= -0x80000000 && value <= 0xffffffff);
      view.setUint32(offset, value, true);
      offset += 4;
    } else {
      packet.set(value, offset);
      offset += value.byteLength;
    }
  }
  return packet;
}

function fixed(pixels) {
  return Math.max(-0x80000000, Math.min(0x7fffffff, Math.round(pixels * 256)));
}

function position(pixels) {
  return Math.min(MAX_LOGICAL, Math.max(-MAX_LOGICAL, Math.round(pixels)));
}

function size(pixels) {
  return Math.max(1, position(pixels));
}

function mimeBytes(mime) {
  if (!mime || mime.length > MAX_MIME_BYTES || mime.includes("\0")) return null;
  const encoded = encoder.encode(mime);
  return encoded.length <= MAX_MIME_BYTES ? encoded : null;
}

function selection(entries) {
  if (entries.length > MAX_MIMES) return null;
  const fields = [];
  let length = 0, total = 0, previous;
  for (const { mime, data } of entries) {
    const name = mimeBytes(mime);
    if (!name || !(data instanceof Uint8Array)) return null;
    fields.push(name.length, name);
    length += 8 + name.length;
    if (data === previous) {
      // input/clipboard.rs: adjacent MIME aliases share the preceding bytes.
      fields.push(0xffffffff);
    } else {
      total += data.length;
      if (total > MAX_SELECTION) return null;
      fields.push(data.length, data);
      length += data.length;
      previous = data;
    }
  }
  return call(27, length, ...fields);
}

function commands(send) {
  let cause = 0;
  function configure(op, ...fields) {
    // The guest returns this token in Configure. Serial numbers in Acked
    // belong to the guest, so they are a different sequence.
    cause = (cause + 1) >>> 0 || 1;
    return send(call(op, ...fields, cause)) ? cause : 0;
  }

  function text(op, conn, string, ...cursor) {
    if (string.length > MAX_SELECTION || string.includes("\0")) return false;
    const utf8 = encoder.encode(string);
    return utf8.length <= MAX_SELECTION && send(call(op, conn, utf8.length, utf8, ...cursor));
  }

  return {
    pointerEnter: (conn, surface, x, y) => send(call(6, conn, surface, fixed(x), fixed(y))),
    pointerLeave: conn => send(call(7, conn)),
    pointerMotion(conn, time, x, y, { dx = 0, dy = 0, rawX = dx, rawY = dy, timeUs = time * 1000 } = {}) {
      const stamp = new Uint8Array(8);
      new DataView(stamp.buffer).setFloat64(0, timeUs, true);
      return send(call(8, conn, time >>> 0, fixed(x), fixed(y),
        fixed(dx), fixed(dy), fixed(rawX), fixed(rawY), stamp));
    },
    pointerLockGranted: (conn, surface) => send(call(9, conn, surface)),
    pointerLockLost: conn => send(call(10, conn)),
    pointerButton: (conn, time, code, down) => send(call(11, conn, time >>> 0, code, Number(down))),
    pointerAxis: (conn, time, axis, distance, value120) =>
      send(call(12, conn, time >>> 0, axis, fixed(distance), value120)),
    keyboardEnter: (conn, surface) => send(call(13, conn, surface)),
    keyboardLeave: conn => send(call(14, conn)),
    key: (conn, time, code, down) => send(call(15, conn, time >>> 0, code, Number(down))),
    keyboardLocks: (capsLock, numLock) => send(call(16, Number(capsLock) | (Number(numLock) << 1))),
    preedit: (conn, string, begin, end) => text(17, conn, string, begin, end),
    commitString: (conn, string) => text(18, conn, string),
    maximize: (conn, surface, on) => configure(19, conn, surface, Number(on)),
    fullscreen: (conn, surface, on) => configure(20, conn, surface, Number(on)),
    minimize: (conn, surface, on) => send(call(21, conn, surface, Number(on))),
    popupDismiss: (conn, surface) => send(call(22, conn, surface)),
    requestResize: (conn, surface, width, height) => configure(23, conn, surface, size(width), size(height)),
    dragMotion: (conn, surface, time, x, y) =>
      send(call(24, conn, surface, time >>> 0, fixed(x), fixed(y))),
    dragDrop: () => send(call(25)),
    dragCancel: () => send(call(26)),
    setSelection(entries) {
      const bytes = selection(entries);
      return bytes !== null && send(bytes);
    },
    readSelection(mime, id) {
      const name = mimeBytes(mime);
      return name !== null && send(call(28, name.length, name, id, MAX_SELECTION));
    },
    closeWindow: (conn, surface) => send(call(29, conn, surface)),
    setVisible: (conn, surface, on) => send(call(31, conn, surface, Number(on))),
    setTiled: (conn, surface, edges, width, height) =>
      configure(32, conn, surface, edges, size(width), size(height)),
    setWindowPosition: (conn, surface, x, y) => send(call(33, conn, surface, position(x), position(y))),
    touchDown: (conn, time, surface, id, x, y) =>
      send(call(34, conn, time >>> 0, surface, id, fixed(x), fixed(y))),
    touchMotion: (conn, time, id, x, y) => send(call(35, conn, time >>> 0, id, fixed(x), fixed(y))),
    touchUp: (conn, time, id) => send(call(36, conn, time >>> 0, id)),
    touchFrame: conn => send(call(37, conn)),
    touchCancel: conn => send(call(38, conn)),
  };
}

// Send the display settings together. Input calls must each occupy their
// own message so the host can track held buttons and keys on disconnect.
function monitorCalls(previous, next) {
  const { width, height, density120, hidden } = next;
  const scale = Math.min(4, Math.max(1, Math.round(density120 / 120)));
  const parts = [];
  if (!previous) {
    parts.push(call(1, scale, density120, 0), call(2, 0)); // CPU-backed surfaces.
  } else if (density120 !== previous.density120) {
    parts.push(call(3, scale, density120));
  }
  if (previous?.width !== width || previous?.height !== height) {
    parts.push(call(4, width, height), call(30, width, height, width, height));
  }
  if (previous?.hidden !== hidden) parts.push(call(5, Number(hidden)));
  const bytes = new Uint8Array(parts.reduce((len, part) => len + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    bytes.set(part, offset);
    offset += part.length;
  }
  return bytes;
}

export function connectDisplay(url, { monitor, onEvent, onRecordEnd }) {
  const socket = new WebSocket(url);
  socket.binaryType = "arraybuffer";
  let stopped = false, synced = false, current;

  function close() {
    if (!stopped) {
      stopped = true;
      socket.close();
    }
  }

  function error(detail) {
    close();
    onEvent({ type: "error", detail });
  }

  function send(bytes) {
    if (stopped || !current || socket.readyState !== WebSocket.OPEN) return false;
    // Never discard an individual button release if the guest falls behind.
    // Disconnecting lets the guest release all input for this viewer.
    if (socket.bufferedAmount + bytes.length > 2 * MAX_CALL) {
      error("Display input queue is full");
      return false;
    }
    socket.send(bytes);
    return true;
  }

  function updateMonitor() {
    const { width, height, density120, hidden } = monitor();
    const next = {
      width: size(width), height: size(height), hidden: Boolean(hidden),
      density120: Math.max(1, Math.round(density120 ?? 120)),
    };
    const bytes = monitorCalls(current, next);
    current = next;
    if (bytes.length) send(bytes);
  }

  socket.onmessage = ({ data }) => {
    if (stopped) return;
    try {
      // Validate the complete record before applying any of its changes.
      const events = decodeRecord(data);
      let started = Boolean(current);
      for (const item of events) {
        if (item.type === "session") {
          check(!started);
          started = true;
        } else {
          check(started);
          if (item.type === "open") {
            check(!synced);
            synced = true;
          }
        }
      }
      for (const item of events) {
        if (item.type === "session") updateMonitor();
        if (stopped) return;
        onEvent(item);
        if (stopped) return;
      }
      onRecordEnd?.();
    } catch {
      // Rendering also checks state spanning records (surface lifetimes
      // and total canvas memory). Don't continue after a rejected update.
      error("Invalid guest display data");
    }
  };
  socket.onclose = ({ code }) => {
    stopped = true;
    onEvent({ type: "close", code, takenOver: code === 4000 });
  };
  return {
    ...commands(send),
    updateMonitor() { if (current && !stopped) updateMonitor(); },
    close,
  };
}
