import assert from "node:assert/strict";
import { test } from "node:test";

// Load the actual page entry point and exercise both directions of the
// display link. The browser handles layout, painting and native events.
test("the viewer connects, paints a guest surface and sends keyboard focus", async () => {
  let socket;
  const calls = [], draws = [];
  class Element extends EventTarget {
    style = {};
    dataset = {};
    classList = { toggle() {} };
    clientWidth = 800;
    clientHeight = 600;
    append() {}
    remove() {}
    setAttribute() {}
    focus() {}
    getContext() { return { putImageData: (...args) => draws.push(args) }; }
  }
  const elements = new Map();
  const document = Object.assign(new EventTarget(), {
    hidden: false,
    hasFocus: () => true,
    createElement: () => new Element(),
    getElementById(id) {
      if (!elements.has(id)) elements.set(id, new Element());
      return elements.get(id);
    },
  });
  Object.assign(globalThis, {
    window: new EventTarget(), document, devicePixelRatio: 2,
    location: { protocol: "http:", host: "localhost" },
    matchMedia: () => new EventTarget(),
    ResizeObserver: class { observe() {} disconnect() {} },
    ImageData: class { constructor(data) { this.data = data; } },
    WebSocket: class {
      static OPEN = 1;
      readyState = 1;
      bufferedAmount = 0;
      constructor() { socket = this; }
      send(data) { calls.push(data); }
      close() {}
    },
  });
  await import("../../../assets/gui/desktop.mjs");
  const words = (...values) => {
    const bytes = Buffer.alloc(values.length * 4);
    values.forEach((value, i) => bytes.writeUInt32LE(value, i * 4));
    return bytes;
  };
  const message = (...parts) => socket.onmessage({ data: Buffer.concat(parts) });
  message(Buffer.of(12), words(4, 8, 0, 0));
  message(Buffer.of(3), words(1), Buffer.of(17), words(1, 5, 1, 2, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0),
    Buffer.of(2), words(1, 5, 2, 1, 1, 0, 0, 2, 1), Buffer.of(128, 32, 0, 128, 1, 2, 3, 255));
  message(Buffer.of(16, 13, 0), words(0));
  message(Buffer.of(2), words(1, 5, 2, 1, 1, 1, 0, 1, 1), Buffer.of(0, 0, 0, 0));
  assert.equal(elements.get("status").dataset.state, "open");
  assert.deepEqual(draws.map(([image, x, y]) => [[...image.data], x, y]), [
    [[255, 64, 0, 128, 1, 2, 3, 255], 0, 0],
    [[0, 0, 0, 0], 1, 0],
  ]);
  const keyboardEnter = Buffer.concat([Buffer.of(15, 13, 0), words(8, 1, 5)]);
  assert.ok(calls.some(bytes => keyboardEnter.equals(bytes)));
  socket.onclose({ code: 4000 });
  assert.equal(elements.get("status").textContent, "Open in another tab");
});
