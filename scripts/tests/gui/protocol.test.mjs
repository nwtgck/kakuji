import assert from "node:assert/strict";
import { test } from "node:test";
import { State, connectDisplay, decodeRecord } from "../../../assets/gui/protocol.mjs";

// Build independent byte fixtures for the guest/display server protocol.
const words = (...values) => {
  const bytes = Buffer.alloc(4 * values.length);
  values.forEach((value, i) => bytes.writeUInt32LE(value >>> 0, i * 4));
  return bytes;
};
const concat = (...parts) => Buffer.concat(parts);
const blob = data => concat(words(data.length), data);
const tag = (op, ...fields) => concat(Buffer.of(op), words(...fields));
const event = (op, ...parts) => concat(Buffer.of(16, op, 0), blob(concat(...parts)));
const session = tag(12, 4, 8, 0xffcc3344, 0x11223344);
const synced = event(13);
const placement = tag(17, 2, 7, 4, 2, 300, 120, 0x10, 6, 6, -9, 10, -5, 1, 2, 298, 118);
const pixels = concat(tag(2, 2, 7, 3, 2, 2), words(1, 0, 2, 1, 0, 1, 1, 1),
  Buffer.of(4, 3, 2, 128, 8, 7, 6, 255, 0, 0, 0, 0));

test("one message contains placement, variable-length events and disjoint RGBA views", () => {
  const record = concat(Buffer.of(0), tag(3, 2), placement, event(3, words(2, 7, 4)),
    event(2, words(2, 7), blob(Buffer.from("編集!"))), pixels, synced, Buffer.of(9));
  const slice = record.subarray(1, -1);
  const events = decodeRecord(slice);
  assert.deepEqual(events.map(e => e.type), ["connect", "surface", "title", "pixels", "open"]);
  assert.deepEqual(events[1], {
    type: "surface", conn: 2, surface: 7, role: 4, scale: 2, viewWidth: 300, viewHeight: 120,
    state: State.POPUP_GRABBED, root: 6, parent: 6, x: -9, y: 10, z: -5, geometryX: 1, geometryY: 2,
    geometryWidth: 298, geometryHeight: 118,
  });
  assert.equal(events[2].title, "編集!");
  const { width, height, rects } = events[3];
  assert.deepEqual([width, height], [3, 2]);
  assert.deepEqual(rects, [
    { x: 1, y: 0, width: 2, height: 1, rgba: Uint8ClampedArray.of(4, 3, 2, 128, 8, 7, 6, 255) },
    { x: 0, y: 1, width: 1, height: 1, rgba: Uint8ClampedArray.of(0, 0, 0, 0) },
  ]);
  assert.equal(rects[0].rgba.buffer, slice.buffer);
  rects[0].rgba[0] = 9;
  assert.equal(slice[slice.length - synced.length - 12], 9);
});

test("surface deletion, input, configure, text and selection stay in wire order", () => {
  const record = concat(
    event(4, words(2, 7, 4, 3)), event(5, words(2, 1)), event(6, words(2, 7, -4, 5)),
    event(7, words(2, 1, -1, 2, 3, 4)), event(8, words(2, 7, 0, 1, -2, 1, 3, 4)),
    event(9, words(2, 7)), event(10, words(2), blob(Buffer.from("text/plain\0UTF8_STRING"))),
    event(11, words(8, 0), blob(Buffer.of(3, 4, 5))), event(12, words(3)),
    event(14, words(2, 7), blob(Buffer.from("my.app"))), event(99, Buffer.of(1)),
    event(17, words(2, 7, -1, 320, 240, 1, 42)), event(18, words(2, 7, 0, 320, 240)),
    event(19, words(2, 1)), event(3, words(2, 7, -1)), tag(4, 2));
  assert.deepEqual(decodeRecord(record), [
    { type: "interactive", conn: 2, surface: 7, kind: 4, value: 3 },
    { type: "cursor-shape", conn: 2, shape: 1 },
    { type: "cursor-surface", conn: 2, surface: 7, hx: -4, hy: 5 },
    { type: "text-input", conn: 2, active: true, x: -1, y: 2, width: 3, height: 4 },
    { type: "input-region", conn: 2, surface: 7, infinite: false, rects: [{ x: -2, y: 1, width: 3, height: 4 }] },
    { type: "pointer-lock", conn: 2, surface: 7 },
    { type: "selection", conn: 2, mimes: ["text/plain", "UTF8_STRING"] },
    { type: "selection-data", id: 8, status: 0, data: Uint8Array.of(3, 4, 5) },
    { type: "keyboard-locks", locks: 3 }, { type: "app-id", conn: 2, surface: 7, appId: "my.app" },
    { type: "configure", conn: 2, surface: 7, serial: 0xffffffff, width: 320, height: 240, states: 1, cause: 42 },
    { type: "acked", conn: 2, surface: 7, serial: 0, width: 320, height: 240 },
    { type: "touch-bound", conn: 2, bound: true }, { type: "destroy", conn: 2, surface: 7 },
    { type: "disconnect", conn: 2 },
  ]);
});

test("all incomplete prefixes fail even when the backing buffer holds the complete record", () => {
  for (const valid of [placement, pixels, session, event(2, words(2, 7), blob(Buffer.from("title")))]) {
    decodeRecord(valid);
    for (let i = 0; i < valid.length; i++) assert.throws(() => decodeRecord(valid.subarray(0, i)));
  }
});

test("reject invalid dimensions, frame counts and nested lengths", () => {
  for (const invalid of [
    Buffer.of(99), event(13, words(0)), event(2, words(2, 7, -1)), event(8, words(2, 7, 1, 1025)),
    tag(2, 1, 1, 1, 1, -1), tag(2, 1, 1, 1, 1, 0), tag(12, 4, 4, 2),
    concat(tag(2, 1, 1, 8192, 8192, 1), words(0, 0, 1, 1, 0)),
    concat(tag(2, 1, 1, 8193, 1, 1), words(0, 0, 1, 1, 0)),
    concat(tag(2, 1, 1, 2, 2, 1), words(1, 2, 1, 1, 0)),
    concat(tag(2, 1, 1, 2, 2, 1), words(-1, 1, 1, 1, 0)),
    Buffer.alloc(5 * 16385, tag(3, 1)),
  ]) assert.throws(() => decodeRecord(invalid));
});

// Exercise browser-style event ordering without a network or a DOM.
const originalSocket = Object.getOwnPropertyDescriptor(globalThis, "WebSocket");

function open(t, handlers = {}) {
  let socket;
  class TestSocket {
    static OPEN = 1;
    readyState = 1;
    bufferedAmount = 0;
    sent = [];
    constructor() { socket = this; }
    send(bytes) { this.sent.push(Buffer.from(bytes)); }
    close() { this.readyState = 2; }
    finish(code) { this.readyState = 3; this.onclose({ code }); }
    receive(bytes) { this.onmessage({ data: Uint8Array.from(bytes).buffer }); }
  }
  Object.defineProperty(globalThis, "WebSocket", { value: TestSocket, configurable: true });
  t.after(() => {
    if (originalSocket) Object.defineProperty(globalThis, "WebSocket", originalSocket);
    else delete globalThis.WebSocket;
  });
  const monitor = { width: 640, height: 480, density120: 180 };
  const events = [];
  const display = connectDisplay("ws://localhost/ws", {
    monitor: () => monitor,
    onEvent: e => events.push(e),
    onRecordEnd: () => events.push({ type: "end" }),
    ...handlers,
  });
  assert.equal(socket.binaryType, "arraybuffer");
  return { display, socket, monitor, events };
}

function request(op, ...args) {
  return concat(Buffer.of(15, op, 0), blob(words(...args)));
}

test("session triggers a single initialization and only changed monitor settings are sent", t => {
  const { display, socket, events, monitor } = open(t);
  display.updateMonitor();
  assert.equal(display.key(2, 3, 4, true), false);
  assert.equal(socket.sent.length, 0);
  socket.receive(session);
  assert.deepEqual(events, [{ type: "session", id: "11223344ffcc3344" }, { type: "end" }]);
  assert.deepEqual(socket.sent.shift(), concat(request(1, 2, 180, 0), request(2, 0),
    request(4, 640, 480), request(30, 640, 480, 640, 480), request(5, 0)));
  socket.receive(concat(tag(3, 11), synced));
  assert.deepEqual(events.slice(2).map(item => item.type), ["connect", "open", "end"]);
  display.updateMonitor();
  assert.equal(socket.sent.length, 0);
  monitor.hidden = true;
  monitor.density120 = 96;
  display.updateMonitor();
  assert.deepEqual(socket.sent.shift(), concat(request(3, 1, 96), request(5, 1)));
  monitor.width = 810;
  display.updateMonitor();
  assert.deepEqual(socket.sent.shift(), concat(request(4, 810, 480), request(30, 810, 480, 810, 480)));
  socket.finish(4000);
  socket.receive(tag(3, 20));
  assert.equal(display.key(2, 3, 4, true), false);
  assert.deepEqual(events.at(-1), { type: "close", code: 4000, takenOver: true });
});

test("malformed records cannot deliver even their leading frames", t => {
  for (const bad of [synced, concat(session, session), concat(session, synced, synced),
    concat(session, placement, pixels.subarray(0, -1))]) {
    const { socket, events } = open(t);
    socket.receive(bad);
    assert.equal(socket.readyState, 2);
    assert.deepEqual(events.map(e => e.type), ["error"]);
    assert.equal(socket.sent.length, 0);
  }
});

test("input records remain separate and use signed 24.8 positions, guest keys and clock units", t => {
  const { display, socket } = open(t);
  socket.receive(session);
  socket.sent.length = 0;
  display.pointerEnter(2, 7, -0.25, 1.5);
  display.pointerMotion(2, 4294967301.5, 1, 2, { dx: 0.5, dy: -0.25, rawX: -1, rawY: 1 });
  display.pointerButton(2, 15.8, 0x110, true);
  display.pointerAxis(2, 17, 0, -2.5, -30);
  display.keyboardEnter(2, 7);
  display.key(2, 21, 16, true);
  display.keyboardLocks(false, true);
  display.key(2, 23, 16, false);
  display.touchDown(2, 24, 7, 3, 10.5, 6);
  display.touchMotion(2, 25, 3, -1, 6);
  display.touchUp(2, 26, 3);
  display.touchFrame(2);
  display.dragMotion(2, 7, 27, 1, 2);
  display.dragDrop();
  const motion = request(8, 2, 5, 256, 512, 128, -64, -256, 256, 0, 0);
  motion.writeDoubleLE(4294967301500, 39);
  assert.deepEqual(socket.sent, [
    request(6, 2, 7, -64, 384), motion, request(11, 2, 15, 0x110, 1), request(12, 2, 17, 0, -640, -30),
    request(13, 2, 7), request(15, 2, 21, 16, 1), request(16, 2), request(15, 2, 23, 16, 0),
    request(34, 2, 24, 7, 3, 2688, 1536), request(35, 2, 25, 3, -256, 1536), request(36, 2, 26, 3),
    request(37, 2), request(24, 2, 7, 27, 256, 512), request(25),
  ]);
});

test("IME uses UTF-8 byte counts with no padding before cursor offsets", t => {
  const { display, socket } = open(t);
  socket.receive(session);
  socket.sent.length = 0;
  display.preedit(2, "猫", -1, 3);
  display.commitString(2, "猫");
  assert.equal(display.commitString(2, "a\0b"), false);
  const string = Buffer.from("猫");
  assert.deepEqual(socket.sent, [
    concat(Buffer.of(15, 17, 0), blob(concat(words(2), blob(string), words(-1, 3)))),
    concat(Buffer.of(15, 18, 0), blob(concat(words(2), blob(string)))),
  ]);
});

test("a 4 MiB selection with three MIME aliases sends its bytes exactly once", t => {
  const { display, socket } = open(t);
  socket.receive(session);
  socket.sent.length = 0;
  const max = 4 * 1024 * 1024;
  const data = new Uint8Array(max + 1).fill(53).subarray(1);
  const entries = ["text/plain;charset=utf-8", "UTF8_STRING", "text/plain"].map(mime => ({ mime, data }));
  assert.equal(display.setSelection(entries), true);
  assert.equal(display.setSelection([...entries, { mime: "x", data: Uint8Array.of(0) }]), false);
  assert.equal(display.setSelection([{ mime: "a\0b", data }]), false);
  const [packet] = socket.sent;
  assert.equal(socket.sent.length, 1);
  assert.equal(packet.readUInt16LE(1), 27);
  assert.equal(packet.readUInt32LE(3), packet.length - 7);
  assert.equal(packet.readUInt32LE(7), packet.length - 11);
  let offset = 11;
  for (const [i, { mime }] of entries.entries()) {
    assert.equal(packet.readUInt32LE(offset), mime.length);
    offset += 4;
    assert.equal(packet.toString("utf8", offset, offset + mime.length), mime);
    offset += mime.length;
    assert.equal(packet.readUInt32LE(offset), i ? 0xffffffff : max);
    offset += 4;
    if (!i) {
      assert.equal(packet.compare(data, 0, max, offset, offset + max), 0);
      offset += max;
    }
  }
  assert.equal(offset, packet.length);
  display.readSelection("text/plain", 9);
  assert.deepEqual(socket.sent[1], concat(Buffer.of(15, 28, 0),
    blob(concat(blob(Buffer.from("text/plain")), words(9, max)))));
});

test("resize returns its token and never reuses an old link after close", t => {
  const { display, socket, events } = open(t);
  socket.receive(session);
  socket.receive(synced);
  const serial = display.requestResize(3, 7, 845, 615);
  assert.deepEqual(socket.sent.at(-1), request(23, 3, 7, 845, 615, serial));
  assert.notEqual(display.requestResize(3, 7, 850, 620), serial);
  display.close();
  assert.equal(display.requestResize(3, 7, 1, 1), 0);
  socket.finish(1000);
  assert.deepEqual(events.at(-1), { type: "close", code: 1000, takenOver: false });
  const next = open(t);
  next.socket.receive(session);
  assert.equal(next.socket.sent.length, 1);
  assert.equal(next.socket.sent[0].readUInt16LE(1), 1);
});

test("window updates send bounded logical coordinates and independent configure tokens", t => {
  const { display, socket } = open(t);
  socket.receive(session);
  socket.sent.length = 0;
  display.setWindowPosition(2, 7, -40000, -0.7);
  display.setVisible(2, 7, false);
  display.minimize(2, 7, true);
  const maximize = display.maximize(2, 7, true);
  const fullscreen = display.fullscreen(2, 7, false);
  const tile = display.setTiled(2, 7, 5, 70000, 0);
  display.popupDismiss(2, 9);
  display.closeWindow(2, 7);
  assert.deepEqual([maximize, fullscreen, tile], [1, 2, 3]);
  assert.deepEqual(socket.sent, [
    request(33, 2, 7, -32768, -1), request(31, 2, 7, 0), request(21, 2, 7, 1),
    request(19, 2, 7, 1, maximize), request(20, 2, 7, 0, fullscreen),
    request(32, 2, 7, 5, 32768, 1, tile), request(22, 2, 9), request(29, 2, 7),
  ]);
});

test("canceling input preserves connection and surface field order", t => {
  const { display, socket } = open(t);
  socket.receive(session);
  socket.sent.length = 0;
  display.pointerLockGranted(2, 7);
  display.pointerLockLost(2);
  display.pointerLeave(2);
  display.keyboardLeave(2);
  display.dragCancel();
  display.touchCancel(2);
  assert.deepEqual(socket.sent, [
    request(9, 2, 7), request(10, 2), request(7, 2),
    request(14, 2), request(26), request(38, 2),
  ]);
});

test("excess input closes the link so the guest releases held keys", t => {
  const { display, socket, events } = open(t);
  socket.receive(session);
  display.key(2, 1, 30, true);
  socket.bufferedAmount = 9 * 1024 * 1024;
  assert.equal(display.key(2, 2, 30, false), false);
  assert.equal(socket.readyState, 2);
  assert.equal(socket.sent.length, 2);
  assert.equal(events.at(-1).type, "error");
});

test("rendering rejection ends the session without exposing guest data", t => {
  const { socket, events } = open(t, { onRecordEnd() { throw new Error("guest text"); } });
  socket.receive(session);
  assert.equal(socket.readyState, 2);
  assert.equal(events.at(-1).type, "error");
  assert.doesNotMatch(events.at(-1).detail, /guest text/);
});
