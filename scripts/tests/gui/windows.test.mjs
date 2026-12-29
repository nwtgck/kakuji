import assert from "node:assert/strict";
import { test } from "node:test";
import { unpremultiply } from "../../../assets/gui/pixels.mjs";
import { Edge, Role, State } from "../../../assets/gui/protocol.mjs";
import { Windows, hitTest, loadLayout, logicalSize, resizeRect, stackingOrder } from "../../../assets/gui/windows.mjs";

test("viewport dimensions take precedence over integer scale and keep the last pixel", () => {
  assert.deepEqual(logicalSize({ scale: 2 }, 1001, 701), { width: 501, height: 351 });
  assert.deepEqual(logicalSize({ viewWidth: 801, viewHeight: 561, scale: 2 }, 1001, 701),
    { width: 801, height: 561 });
});

test("a popup's subtree stays above siblings and input follows the same order", () => {
  const layer = (surface, role, parent, z) => ({
    conn: 3, surface, place: { role, parent, z, root: 1 },
    left: -2, top: 4, width: 12, height: 14,
  });
  const top = layer(1, Role.TOPLEVEL, 0, 0);
  const back = layer(2, Role.SUBSURFACE, 1, -1);
  const front = layer(3, Role.SUBSURFACE, 1, 9999);
  const popup = layer(4, Role.POPUP, 1, -1);
  const content = layer(5, Role.SUBSURFACE, 4, 0);
  const foreign = { ...front, conn: 4 };
  const order = stackingOrder(top, [popup, content, top, back, front, foreign]);
  assert.deepEqual(order, [back, top, front, popup, content]);
  content.region = [];
  popup.region = [{ x: 1, y: 2, width: 2, height: 2 }];
  assert.deepEqual(hitTest(order, 0.5, 6), { conn: 3, surface: 4, x: 2.5, y: 2 });
  assert.equal(hitTest(order, 1, 6).surface, 3);
  assert.equal(hitTest(order, 10, 6), null);
  assert.equal(hitTest(order, 0, 18), null);
});

test("clicks on the popup client's own surfaces reach it, including another window", () => {
  const dismissed = [];
  const windows = new Windows({ clientWidth: 640, clientHeight: 480 }, null, {
    popupDismiss: (conn, surface) => dismissed.push([conn, surface]),
  });
  const add = (conn, surface, role, root = surface) => {
    const layer = { conn, surface, place: { role, root }, element: {} };
    windows.surfaces.set(conn + ":" + surface, layer);
    windows.layers.push(layer);
    return layer;
  };
  const otherClient = add(4, 1, Role.TOPLEVEL);
  const second = add(3, 2, Role.TOPLEVEL);
  const first = add(3, 1, Role.TOPLEVEL);
  const content = add(3, 3, Role.SUBSURFACE, 1);
  const popup = add(3, 4, Role.POPUP, 1);
  popup.place.state = State.POPUP_GRABBED;
  const submenu = add(3, 5, Role.POPUP, 1);
  windows.active = first;
  windows.raise = root => { windows.active = root; };
  for (const target of [submenu, popup, content, first, second]) {
    assert.equal(windows.activate(target), true);
  }
  assert.equal(windows.active, second);
  assert.deepEqual(dismissed, []);

  // A grabbed parent consumes the click even with an ungrabbed popup above it.
  for (const target of [otherClient, null]) {
    assert.equal(windows.activate(target), false);
    assert.deepEqual(dismissed.splice(0), [[3, 5], [3, 4]]);
    assert.equal(windows.active, second);
  }
  // A tooltip from a different client must not swallow the first click.
  popup.place.state = 0;
  assert.equal(windows.activate(otherClient), true);
  assert.deepEqual(dismissed, [[3, 5], [3, 4]]);
  assert.equal(windows.active, otherClient);
});

test("corner resizing keeps the opposite edges fixed and stays on the desktop", () => {
  const start = { x: 20, y: 50, width: 300, height: 200 };
  assert.deepEqual(resizeRect(start, Edge.LEFT | Edge.TOP, -60, 5, 800, 600),
    { x: 0, y: 55, width: 320, height: 195 });
  assert.deepEqual(resizeRect(start, Edge.RIGHT | Edge.BOTTOM, 500, 800, 800, 600),
    { x: 20, y: 50, width: 780, height: 550 });
  assert.deepEqual(resizeRect(start, Edge.LEFT, 700, 50, 800, 600),
    { x: 240, y: 50, width: 80, height: 200 });
});

test("restore waits for the floating geometry without losing the requested position", () => {
  const sent = [];
  const windows = new Windows({ clientWidth: 640, clientHeight: 480 }, null, {
    setWindowPosition: (...args) => sent.push(args),
  });
  const element = { style: {} };
  const root = {
    conn: 4, surface: 7, floatingX: 113, floatingY: 57, pixels: 1,
    place: { role: Role.TOPLEVEL, x: 0, y: 0 },
    element, canvas: { style: {}, parentNode: element },
  };
  const place = (state, width, height) => {
    root.place.state = state;
    root.geometry = { x: 0, y: 0, width, height };
    windows.arrange(root);
    return [root.left, root.top];
  };
  assert.deepEqual(place(0, 300, 200), [113, 57]);
  for (const state of [State.MAXIMIZED, State.FULLSCREEN]) {
    assert.deepEqual(place(state, 300, 200), [0, 0]);
    assert.deepEqual(place(state, 640, 480), [0, 0]);
    assert.deepEqual(place(0, 640, 480), [0, 0]);
    assert.deepEqual(place(0, 300, 200), [113, 57]);
    assert.equal(element.style.left, "113px");
    assert.equal(element.style.top, "57px");
  }
  assert.deepEqual(sent, [
    [4, 7, 113, 57], [4, 7, 0, 0], [4, 7, 113, 57], [4, 7, 0, 0], [4, 7, 113, 57],
  ]);
});

test("only the same guest on reload restores its stack, without titles or pixels", t => {
  t.mock.method(performance, "getEntriesByType", () => [{ type: "reload" }]);
  const prior = Object.getOwnPropertyDescriptor(globalThis, "sessionStorage");
  t.after(() => {
    if (prior) Object.defineProperty(globalThis, "sessionStorage", prior);
    else delete globalThis.sessionStorage;
  });
  const storage = new Map();
  Object.defineProperty(globalThis, "sessionStorage", {
    configurable: true, value: { getItem: k => storage.get(k), setItem: (k, v) => storage.set(k, v) },
  });
  const windows = new Windows({ clientWidth: 1280, clientHeight: 720 });
  windows.handle({ type: "session", id: "0123456789abcdef" });
  windows.ready = true;
  windows.roots = [
    { conn: 4, surface: 10, floatingX: 43, floatingY: 16, title: "not for storage" },
    { conn: 4, surface: 2, x: 0, y: 0, expanded: true, floatingX: 87, floatingY: 42 },
  ];
  windows.saveLayout();
  const positions = [[4, 10, 43, 16], [4, 2, 87, 42]];
  assert.deepEqual([...storage.values()].map(JSON.parse), [{ id: windows.session, positions }]);
  assert.deepEqual(loadLayout(windows.session), positions);
  assert.deepEqual(loadLayout("different"), []);
  t.mock.method(performance, "getEntriesByType", () => [{ type: "navigate" }]);
  assert.deepEqual(loadLayout(windows.session), []);
  t.mock.method(performance, "getEntriesByType", () => [{ type: "reload" }]);
  Object.defineProperty(globalThis, "sessionStorage", { get() { throw Error("denied"); } });
  assert.deepEqual(loadLayout(windows.session), []);
  windows.saveLayout();
});

test("opaque runs stop at every translucent pixel and handle unaligned short tails", () => {
  for (let count = 1; count <= 19; count++) {
    for (let special = -1; special < count; special++) {
      const bytes = new Uint8ClampedArray(count * 4 + 2).fill(255);
      const rgba = bytes.subarray(1, -1);
      for (let i = 0; i < count; i++) rgba.set([8, 63, 124, 255], i * 4);
      if (special >= 0) rgba[special * 4 + 3] = 128;
      const expected = bytes.slice();
      if (special >= 0) expected.set([16, 126, 247, 128], 1 + special * 4);
      unpremultiply(rgba);
      assert.deepEqual(bytes, expected);
    }
  }
});

test("window shortcuts use Alt alone, preserve other combinations and toggle current state", () => {
  const calls = [];
  const windows = new Windows({ clientWidth: 640, clientHeight: 480 }, null, {
    minimize: (...args) => calls.push(["minimize", ...args]),
    maximize: (...args) => calls.push(["maximize", ...args]),
    fullscreen: (...args) => calls.push(["fullscreen", ...args]),
  });
  const shortcut = (code, options) => windows.windowShortcut({ code, altKey: true, ...options });
  assert.equal(shortcut("F9"), false);
  windows.active = { conn: 1, surface: 2, place: { state: State.MAXIMIZED } };
  for (const key of ["ctrlKey", "metaKey", "shiftKey"]) assert.equal(shortcut("F9", { [key]: true }), false);
  assert.equal(shortcut("F9", { getModifierState: key => key === "AltGraph" }), false);
  assert.equal(shortcut("F9", { altKey: false }), false);
  assert.equal(shortcut("F8"), false);
  assert.equal(shortcut("F9"), true);
  assert.equal(shortcut("F10"), true);
  assert.equal(shortcut("F11"), true);
  assert.deepEqual(calls, [["minimize", 1, 2, true], ["maximize", 1, 2, false], ["fullscreen", 1, 2, true]]);
});
