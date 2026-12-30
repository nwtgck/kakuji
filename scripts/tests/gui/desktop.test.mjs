import assert from "node:assert/strict";
import { test } from "node:test";

// Load the actual page entry point and exercise both directions of the
// display link. The browser handles layout, painting and native events.
async function viewer(name, desktopOptions = {}) {
  let socket, observer;
  const calls = [], draws = [], retries = [];
  let reloads = 0;
  class Element extends EventTarget {
    style = {};
    dataset = {};
    classList = { toggle() {} };
    clientWidth = 800;
    clientHeight = 600;
    append() {}
    replaceWith(node) { elements.set(node.id, node); }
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
  Object.assign(document.getElementById("desktop").dataset, desktopOptions);
  Object.assign(globalThis, {
    window: Object.assign(new EventTarget(), {
      setTimeout(fn, ms) { retries.push({ fn, ms }); },
    }),
    document, devicePixelRatio: 2,
    location: { protocol: "http:", host: "localhost", reload() { reloads++; } },
    matchMedia: () => new EventTarget(),
    ResizeObserver: class {
      constructor(callback) { observer = this; this.notify = callback; }
      observe(element) { this.element = element; }
      disconnect() { this.element = null; }
    },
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
  await import(`../../../assets/gui/desktop.mjs?${name}`);
  const words = (...values) => {
    const bytes = Buffer.alloc(values.length * 4);
    values.forEach((value, i) => bytes.writeUInt32LE(value, i * 4));
    return bytes;
  };
  const message = (...parts) => socket.onmessage({ data: Buffer.concat(parts) });
  const session = () => message(Buffer.of(12), words(4, 8, 0, 0));
  return { socket, observer, calls, draws, elements, words, message, session, retries, reloads: () => reloads };
}

test("centering a fixed desktop updates the stationary pointer without resizing the guest", async () => {
  const { socket, observer, calls, elements, words, message, session } =
    await viewer("fixed", { width: "800", height: "600", density120: "120" });
  const desktop = elements.get("desktop"), viewport = elements.get("viewport");
  assert.equal(observer.element, viewport);
  let left = 0;
  desktop.getBoundingClientRect = () => ({ left, top: 10, right: left + 800, bottom: 610 });
  session();
  message(Buffer.of(3), words(1), Buffer.of(17), words(1, 5, 1, 1, 100, 100, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0),
    Buffer.of(2), words(1, 5, 1, 1, 1, 0, 0, 1, 1), Buffer.of(0, 0, 0, 255));
  message(Buffer.of(16, 13, 0), words(0));
  desktop.dispatchEvent(Object.assign(new Event("pointermove"), {
    isPrimary: true, pointerType: "mouse", clientX: 84, clientY: 88,
  }));
  calls.length = 0;
  left = 20;
  observer.notify();
  observer.notify();
  left = 15;
  viewport.dispatchEvent(new Event("scroll"));
  assert.deepEqual(calls.map(bytes => {
    const call = Buffer.from(bytes);
    return [call.readUInt16LE(1), call.readInt32LE(15) / 256, call.readInt32LE(19) / 256];
  }), [[8, 40, 30], [8, 45, 30]]);
  socket.onclose({ code: 4000 });
  assert.equal(observer.element, null);
});

test("the viewer connects, paints a guest surface and sends keyboard focus", async () => {
  const { socket, observer, calls, draws, elements, words, message, session } = await viewer("paint");
  assert.equal(observer.element, elements.get("desktop"));
  session();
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

test("disconnect during the first repaint cannot take the display back from a new tab", async () => {
  const { socket, session, elements, retries, reloads } = await viewer("replay");
  session();
  // A slow viewer may get EOF before the takeover close frame reaches it.
  socket.onclose({ code: 1006 });
  assert.equal(elements.get("status").textContent, "Disconnected");
  assert.equal(elements.get("sound").disabled, true);
  assert.equal(retries.length, 0);
  const reconnect = elements.get("reconnect");
  assert.equal(reconnect.hidden, false);
  reconnect.dispatchEvent(new Event("click"));
  assert.equal(reloads(), 1);
});

test("a viewer still waiting for the guest retries without user input", async () => {
  const { socket, elements, retries, reloads } = await viewer("waiting");
  socket.onclose({ code: 1006 });
  assert.equal(elements.get("status").textContent, "Waiting for guest display");
  assert.equal(retries.length, 1);
  assert.equal(retries[0].ms, 3000);
  retries[0].fn();
  assert.equal(reloads(), 1);
});
