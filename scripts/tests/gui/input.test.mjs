import { test } from "node:test";
import assert from "node:assert/strict";
import { Input } from "../../../assets/gui/input.mjs";
import { Interactive } from "../../../assets/gui/protocol.mjs";

class Element {
  style = {};
  listeners = new Map();
  addEventListener(type, callback, { signal }) {
    this.listeners.set(type, { callback, signal });
  }
  send(type, fields = {}) {
    const entry = this.listeners.get(type);
    const event = {
      timeStamp: 23, isPrimary: true, pointerId: 1, clientX: 21, clientY: 18,
      preventDefault() { this.prevented = true; }, ...fields,
    };
    if (entry && !entry.signal.aborted) entry.callback(event);
    return event;
  }
  setPointerCapture() {}
  focus() {}
}

const first = { conn: 1, surface: 11 };
const second = { conn: 2, surface: 22 };

function fixture(t) {
  const calls = [], notices = [];
  const root = new Element(), keyboard = new Element();
  const display = new Proxy({}, {
    get: (_, name) => (...args) => { calls.push([name, ...args]); return true; },
  });
  const local = (conn, surface, x, y) => ({ x: conn === 1 ? x : x - 100, y: y - 10 });
  let active = first;
  const windows = {
    focused: () => active, moving: () => false, cursor() {},
    startAltMove: () => false, windowShortcut: () => false,
    local, client: (_, __, x, y) => ({ x, y: y + 10 }),
    hit(x, y) {
      if (x < 0 || x >= 200) return null;
      const id = x < 100 ? first : second;
      return { ...id, ...local(id.conn, id.surface, x, y) };
    },
    activate(target) {
      if (!target) return false;
      active = target;
      return true;
    },
  };
  globalThis.window = new Element();
  globalThis.document = new Element();
  document.hasFocus = () => true;
  const input = new Input({ root, keyboard, windows, display, notice: text => notices.push(text) });
  t.after(() => {
    input.dispose();
    delete globalThis.window;
    delete globalThis.document;
  });
  input.focusChanged(null, first);
  calls.length = 0;
  const key = (code, down, mods) => keyboard.send(down ? "keydown" : "keyup", { code, ...mods });
  const paste = text => keyboard.send("paste", { clipboardData: { getData: () => text } });
  return { input, root, keyboard, windows, calls, notices, key, paste, by: name => calls.filter(c => c[0] === name) };
}

test("Linux keycodes, lock state and original timestamps survive; blur releases held keys", t => {
  const { key, calls, by } = fixture(t);
  key("ShiftRight", true, { timeStamp: 5, getModifierState: name => name === "NumLock" });
  key("KeyA", true, { timeStamp: 188 });
  key("KeyA", true, { repeat: true });
  key("KeyA", false, { timeStamp: 201 });
  window.send("blur");
  assert.deepEqual(by("keyboardLocks"), [["keyboardLocks", false, true]]);
  assert.deepEqual(by("key").slice(0, 3), [
    ["key", 1, 5, 54, true], ["key", 1, 188, 30, true], ["key", 1, 201, 30, false],
  ]);
  assert.deepEqual(calls.at(-2).slice(3), [54, false]);
  assert.deepEqual(calls.at(-1), ["keyboardLeave", 1]);
  key("ShiftRight", false);
  assert.equal(by("key").length, 4);
});

test("Command release recovers missing letter keyup without releasing unrelated modifiers", t => {
  const { key, by } = fixture(t);
  key("ShiftLeft", true);
  key("MetaLeft", true, { metaKey: true });
  key("KeyA", true, { metaKey: true });
  key("MetaLeft", false);
  key("KeyA", false);
  key("ShiftLeft", false);
  key("KeyA", true);
  key("KeyA", false);
  assert.deepEqual(by("key").map(([, , , code, down]) => down ? code : -code),
    [42, 125, 30, -30, -125, -42, 30, -30]);
});

test("window shortcuts consume the button and track the moving cursor", t => {
  const { input, key, by, root, windows } = fixture(t);
  windows.windowShortcut = event => event.altKey && event.code === "F10";
  windows.startAltMove = event => event.altKey;
  key("AltLeft", true);
  assert(key("F10", true, { altKey: true }).prevented);
  key("F10", false);
  root.send("pointermove");
  root.send("pointerdown", { pointerType: "mouse", altKey: true, buttons: 1 });
  windows.moving = () => true;
  const move = root.send("pointermove", { altKey: true, buttons: 1, clientX: 92 });
  input.layoutChanged(Object.freeze(move));
  input.layoutChanged();
  assert.deepEqual(by("pointerMotion").map(call => call.slice(1, 5)), [[1, 23, 21, 8], [1, 23, 92, 8]]);
  root.send("pointerup", { altKey: true, buttons: 0 });
  key("AltLeft", false);
  assert.deepEqual(by("key"), [["key", 1, 23, 56, true], ["key", 1, 23, 56, false]]);
  assert.equal(by("pointerButton").length, 0);
});

test("IME uses UTF-8 byte offsets, ignores intervening keys and cancels stale commits", t => {
  const { input, key, keyboard, by } = fixture(t);
  input.handle({ type: "text-input", conn: 1, active: true, x: 4, y: 7, height: 12 });
  assert.deepEqual(keyboard.style, { left: "4px", top: "29px" });
  keyboard.send("compositionstart");
  keyboard.send("compositionupdate", { data: "にほん" });
  key("Enter", true);
  keyboard.send("compositionend", { data: "日本" });
  keyboard.send("compositionstart");
  input.focusChanged(first, second);
  keyboard.send("compositionend", { data: "late" });
  assert.deepEqual(by("preedit"), [["preedit", 1, "にほん", 9, 9]]);
  assert.deepEqual(by("commitString"), [["commitString", 1, "日本"]]);
  assert.equal(by("key").length, 0);
});

const max = 4 * 1024 * 1024;
test("paste requires a complete selection before the shortcut, never an older offer", t => {
  const { key, paste, calls, by, notices } = fixture(t);
  const text = "字".repeat((max - 1) / 3);
  key("ControlLeft", true);
  for (const sample of ["first", text, text + "X", text + "XY", "X".repeat(max + 1), "", "last"]) {
    assert(!key("KeyV", true, { ctrlKey: true }).prevented);
    assert(paste(sample).prevented);
    key("KeyV", false);
  }
  key("ControlLeft", false);
  const selections = by("setSelection");
  assert.deepEqual(selections.map(([, entries]) => entries[0].data.length), [5, max - 1, max, 4]);
  for (const [index, call] of calls.entries()) {
    if (call[0] !== "setSelection") continue;
    assert(call[1].every(entry => entry.data === call[1][0].data));
    assert.deepEqual(calls[index + 1], ["key", 1, 23, 47, true]);
  }
  assert.equal(by("key").length, 10);
  assert.equal(notices.length, 3);
});

test("no paste on keyup, missing text, late arrival or focus change", t => {
  const { key, paste, by, input, notices } = fixture(t);
  key("KeyV", true, { ctrlKey: true });
  key("KeyV", false);
  paste("late");
  key("KeyV", true, { ctrlKey: true });
  input.focusChanged(first, second);
  paste("wrong destination");
  assert.equal(by("key").length, 0);
  assert.equal(by("setSelection").length, 0);
  assert.equal(notices.length, 1);
});

test("rejected text never issues Command+V, Shift+Insert or Ctrl+Shift+V", t => {
  const { key, paste, by, notices } = fixture(t);
  const oversized = "a".repeat(max + 1);
  for (const [code, mods] of [
    ["KeyV", { metaKey: true }], ["Insert", { shiftKey: true }],
    ["KeyV", { ctrlKey: true, shiftKey: true }],
  ]) {
    key(code, true, mods);
    paste(oversized);
    key(code, false, mods);
  }
  assert.equal(notices.length, 3);
  assert.equal(by("setSelection").length, 0);
  assert.equal(by("key").length, 0);
});

test("Ctrl+Shift+V, Shift+Insert and Command+V preserve the intended Linux shortcuts", t => {
  const { key, paste, by } = fixture(t);
  key("ControlLeft", true);
  key("ShiftLeft", true);
  key("KeyV", true, { ctrlKey: true, shiftKey: true });
  paste("terminal");
  key("ControlLeft", false);
  key("Insert", true, { shiftKey: true });
  paste("insert");
  key("ShiftLeft", false);
  key("MetaLeft", true);
  key("KeyV", true, { metaKey: true });
  paste("macOS");
  key("MetaLeft", false);
  assert.deepEqual(by("key").map(([, , , code, down]) => down ? code : -code),
    [29, 42, 47, -47, -29, 110, -110, -42, 125, -125, 29, 47, -47, -29, 125, -125]);
});

test("only a requested copy reaches the browser and stale replies cannot follow focus", t => {
  const { key, by, input } = fixture(t);
  const navigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const writes = [];
  Object.defineProperty(globalThis, "navigator", {
    configurable: true, value: { clipboard: { writeText: async value => writes.push(value) } },
  });
  t.after(() => {
    if (navigator) Object.defineProperty(globalThis, "navigator", navigator);
    else delete globalThis.navigator;
  });
  const offer = { type: "selection", conn: 1, mimes: ["image/png", "text/plain"] };
  const data = new TextEncoder().encode("日本");
  input.handle(offer);
  key("KeyC", true, { ctrlKey: true, isTrusted: false });
  input.handle(offer);
  assert.equal(by("readSelection").length, 0);
  key("KeyC", true, { metaKey: true, isTrusted: true });
  input.handle(offer);
  assert.deepEqual(by("readSelection"), [["readSelection", "text/plain", 1]]);
  input.handle({ type: "selection-data", id: 1, status: 0, data });
  key("KeyX", true, { ctrlKey: true, isTrusted: true });
  input.handle(offer);
  input.focusChanged(first, second);
  input.handle({ type: "selection-data", id: 2, status: 0, data });
  key("KeyC", true, { ctrlKey: true, isTrusted: true });
  input.handle({ ...offer, conn: 2 });
  input.handle({ type: "disconnect", conn: 2 });
  input.handle({ type: "selection-data", id: 3, status: 0, data });
  assert.deepEqual(writes, ["日本"]);
});

test("enter preserves physical motion but clicks and window placement never duplicate it", t => {
  const { input, root, windows, calls, by } = fixture(t);
  root.send("pointermove", { clientX: 32, movementX: 42, movementY: 0, timeStamp: 123 });
  assert.deepEqual(calls, [
    ["pointerEnter", 1, 11, 32, 8],
    ["pointerMotion", 1, 123, 32, 8, { dx: 42, dy: 0 }],
  ]);
  root.send("pointermove", { clientX: 40, clientY: 26, movementX: 8, movementY: 8, timeStamp: 126 });
  assert.equal(by("pointerMotion").length, 2);
  windows.hit = () => ({ ...second, x: 10, y: 20 });
  input.layoutChanged();
  root.send("pointerleave");
  root.send("pointerdown", { buttons: 1, clientX: 110, clientY: 30 });
  root.send("pointerup", { buttons: 0, clientX: 110, clientY: 30 });
  assert.equal(by("pointerEnter").length, 3);
  assert.equal(by("pointerMotion").length, 2);
});

test("an implicit grab retains local motion and button order, then enters the next client", t => {
  const { input, root, by, calls } = fixture(t);
  root.send("pointerdown", { buttons: 1 });
  assert.equal(input.press().pointerId, 1);
  root.send("pointermove", { buttons: 3, clientX: 140 });
  root.send("pointermove", { buttons: 2, clientX: 147 });
  root.send("pointerup", { buttons: 0, clientX: 150 });
  assert.equal(input.press(), null);
  assert.deepEqual(by("pointerButton").map(call => call.slice(1)),
    [[1, 23, 272, true], [1, 23, 273, true], [1, 23, 272, false], [1, 23, 273, false]]);
  assert.deepEqual(by("pointerMotion")[0].slice(1, 5), [1, 23, 140, 8]);
  assert.deepEqual(by("pointerMotion").at(-1).slice(1, 5), [1, 23, 150, 8]);
  assert.deepEqual(calls.slice(-2), [["pointerLeave", 1], ["pointerEnter", 2, 22, 50, 8]]);
  root.send("wheel", { clientX: 150, deltaX: -50, deltaY: 100, deltaMode: 0 });
  assert.deepEqual(by("pointerAxis"), [
    ["pointerAxis", 2, 23, 0, 10, 120], ["pointerAxis", 2, 23, 1, -5, -60],
  ]);
});

test("DnD takes the grab, sends destination-local coordinates and cancels on blur", t => {
  const { input, root, by } = fixture(t);
  const start = { ...first, type: "interactive", kind: Interactive.DRAG_START };
  root.send("pointerdown", { buttons: 1 });
  input.handle(start);
  root.send("pointermove", { clientX: 170, buttons: 1 });
  root.send("pointerup", { clientX: 170, buttons: 0 });
  assert.deepEqual(by("dragMotion")[0], ["dragMotion", 2, 22, 23, 70, 8]);
  assert.equal(by("dragDrop").length, 1);
  assert.deepEqual(by("pointerButton"), [["pointerButton", 1, 23, 272, true]]);
  root.send("pointerdown", { buttons: 1 });
  input.handle(start);
  window.send("blur");
  assert.equal(by("dragCancel").length, 1);
  assert.equal(input.press(), null);
  root.send("pointerdown", { buttons: 1 });
  input.handle(start);
  assert(document.send("keydown", { code: "Escape", stopPropagation() {} }).prevented);
  root.send("pointerup", { buttons: 0 });
  assert.equal(by("dragCancel").length, 2);
  assert.equal(by("dragDrop").length, 1);
});

test("touch contact follows its own surface; cancellation affects only that client", t => {
  const { input, root, by } = fixture(t);
  for (const conn of [1, 2]) input.handle({ type: "touch-bound", conn, bound: true });
  const a = { pointerType: "touch", pointerId: 21 };
  const b = { pointerType: "touch", pointerId: 22, clientX: 111, isPrimary: false };
  root.send("pointerdown", a);
  root.send("pointerdown", b);
  root.send("pointermove", { ...a, clientX: 150 });
  root.send("pointercancel", b);
  root.send("pointerup", a);
  input.handle({ type: "touch-bound", conn: 2, bound: false });
  assert.equal(by("touchDown").length, 2);
  assert.deepEqual(by("touchMotion"), [["touchMotion", 1, 23, 21, 150, 8]]);
  assert.deepEqual(by("touchCancel"), [["touchCancel", 2]]);
  assert.deepEqual(by("touchUp"), [["touchUp", 1, 23, 21]]);
  assert.equal(by("touchFrame").length, 4);
  assert.equal(by("pointerButton").length, 0);
});

test("pointer lock waits for a click and browser confirmation; disposal releases held input", t => {
  const { root, input, by, key } = fixture(t);
  let requested = 0;
  root.requestPointerLock = () => { ++requested; };
  document.exitPointerLock = () => { document.pointerLockElement = null; };
  input.handle({ type: "pointer-lock", ...first });
  root.send("pointermove");
  assert.equal(requested, 0);
  root.send("pointerdown", { isTrusted: true, buttons: 1 });
  assert.equal(requested, 1);
  assert.equal(by("pointerLockGranted").length, 0);
  document.pointerLockElement = root;
  document.send("pointerlockchange");
  assert.deepEqual(by("pointerLockGranted"), [["pointerLockGranted", 1, 11]]);
  root.send("pointermove", { buttons: 1, movementX: 5, movementY: -7 });
  assert.deepEqual(by("pointerMotion").at(-1).at(-1), { dx: 5, dy: -7 });
  key("ControlRight", true);
  input.dispose();
  assert.equal(document.pointerLockElement, null);
  assert.deepEqual(by("pointerLockLost"), [["pointerLockLost", 1]]);
  assert.deepEqual(by("pointerButton").at(-1).slice(3), [272, false]);
  root.send("pointerdown", { buttons: 1 });
  assert.equal(by("pointerButton").length, 2);
  assert.deepEqual(by("key").at(-1).slice(3), [97, false]);
});
