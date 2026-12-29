import { Keys } from "./keys.mjs";
import { Interactive } from "./protocol.mjs";

// DOM buttons is a bit mask. Linux BTN_LEFT, BTN_RIGHT, BTN_MIDDLE,
// BTN_SIDE and BTN_EXTRA are consecutive evdev codes in that order.
const firstButton = 0x110;
const buttonMask = 31;
const same = (a, b) => a?.conn === b?.conn && a?.surface === b?.surface;

export class Input {
  constructor({ root, keyboard, display, windows, notice }) {
    this.root = root;
    this.keyboard = keyboard;
    this.display = display;
    this.windows = windows;
    this.abort = new AbortController();
    const { signal } = this.abort;
    this.keys = new Keys(display, keyboard, windows, notice, signal);
    this.touchClients = new Set();
    this.contacts = new Map();
    this.buttons = 0;

    const on = (node, type, fn) => node.addEventListener(type, fn, { signal, passive: false });
    on(root, "pointerdown", event => this.down(event));
    on(root, "pointermove", event => this.move(event));
    on(root, "pointerup", event => this.up(event));
    on(root, "pointercancel", event => this.cancel(event));
    on(root, "lostpointercapture", event => this.cancel(event));
    on(root, "pointerleave", event => {
      if (!this.mouse && !this.locked && event.pointerType !== "touch") this.leave();
    });
    on(root, "wheel", event => this.wheel(event));
    on(root, "contextmenu", event => event.preventDefault());
    on(root, "auxclick", event => event.preventDefault());
    on(document, "pointerlockchange", () => this.lockChanged());
    document.addEventListener("keydown", event => {
      if (this.drag && event.code === "Escape" && !event.isComposing) {
        event.preventDefault();
        event.stopPropagation();
        this.cancelPointer();
      }
    }, { signal, capture: true });
    on(keyboard, "focus", () => this.keys.setFocus(windows.focused()));
    on(keyboard, "blur", () => this.keys.setFocus(null));
    on(window, "focus", () => this.restore());
    on(window, "blur", () => this.release());
    on(document, "visibilitychange", () => document.hidden ? this.release() : this.restore());
  }

  restore() {
    if (!document.hidden && document.hasFocus()) {
      const next = this.windows.focused();
      if (next) {
        this.keyboard.focus({ preventScroll: true });
        this.keys.setFocus(next);
      }
    }
  }

  focusChanged(previous, next) {
    if (!next || !document.hasFocus() || document.hidden) this.keys.setFocus(null);
    else {
      this.keyboard.focus({ preventScroll: true });
      this.keys.setFocus(next);
    }
  }

  press() {
    return this.mouse ?? this.contacts.values().next().value?.press ?? null;
  }

  handle(event) {
    switch (event.type) {
      case "interactive":
        if (event.kind === Interactive.DRAG_START) {
          if (!this.mouse || !this.buttons || event.conn !== this.hover?.conn) {
            this.display.dragCancel();
            return;
          }
          // The data device takes ownership of the press. A normal button
          // release here would cancel the drag before the destination sees it.
          this.drag = event;
          this.buttons = 0;
          this.leave();
        } else if (event.kind === Interactive.DRAG_END && same(this.drag, event)) {
          this.drag = null;
          this.mouse = null;
        }
        break;
      case "touch-bound":
        if (event.bound) this.touchClients.add(event.conn);
        else {
          this.touchClients.delete(event.conn);
          this.cancelTouches(event.conn);
        }
        break;
      case "pointer-lock":
        this.lockRequest = event.surface ? event : null;
        if (this.locked && !same(this.locked, this.lockRequest)) this.unlock();
        break;
      case "disconnect":
      case "destroy": {
        const removed = target => target?.conn === event.conn &&
          (event.type === "disconnect" || event.surface === target.surface);
        // Disconnect means a Wayland app exited inside this desktop.
        // Losing the browser session instead goes through dispose().
        if (event.type === "disconnect") this.touchClients.delete(event.conn);
        if (removed(this.keys.focus)) this.keys.leaveSurface();
        if (removed(this.lockRequest)) this.lockRequest = null;
        if (removed(this.hover) || removed(this.drag)) {
          // A menu may vanish under a stationary mouse. Re-hit the exposed
          // surface after layout, but never transfer a grab to another client.
          const point = this.mouse || this.drag || this.locked ? null : this.position;
          this.cancelPointer();
          if (!document.hidden && document.hasFocus()) this.position = point;
        }
        for (const contact of this.contacts.values()) {
          if (removed(contact)) this.cancelTouches(contact.conn);
        }
        break;
      }
      default:
        this.keys.handle(event);
    }
  }

  layoutChanged(pointer = this.position) {
    this.keys.position();
    if (pointer && !this.mouse && !this.locked) this.point(pointer);
  }

  down(event) {
    event.preventDefault();
    const hit = this.locked ? this.hover : this.windows.hit(event.clientX, event.clientY);
    if (!this.windows.activate(hit) || !hit) return;
    this.restore();
    const touch = event.pointerType === "touch" && this.touchClients.has(hit.conn);
    if (!touch && (!event.isPrimary || this.mouse)) return;
    if (!this.locked) this.root.setPointerCapture(event.pointerId);
    if (!this.locked && event.pointerType === "mouse" && !this.keys.composing &&
        this.windows.startAltMove(event, hit)) return;
    this.keys.resumeModifiers(event);
    if (touch) {
      this.contacts.set(event.pointerId, { ...hit, press: event });
      this.display.touchDown(hit.conn, event.timeStamp, hit.surface, event.pointerId, hit.x, hit.y);
      this.display.touchFrame(hit.conn);
      return;
    }
    this.point(event);
    if (!this.hover) return;
    this.mouse = event;
    this.updateButtons(event.buttons, event.timeStamp);
    // A request from the guest is not permission to capture a cursor.
    // Only ask during a click on the requested surface.
    if (event.isTrusted && !this.locked && same(this.lockRequest, this.hover)) {
      this.root.requestPointerLock?.()?.catch(() => {});
    }
  }

  lockChanged() {
    if (document.pointerLockElement === this.root) {
      if (!this.lockRequest || !same(this.lockRequest, this.hover)) {
        document.exitPointerLock();
        return;
      }
      this.locked = this.lockRequest;
      this.display.pointerLockGranted(this.locked.conn, this.locked.surface);
    } else if (this.locked) {
      this.display.pointerLockLost(this.locked.conn);
      this.locked = null;
    }
  }

  unlock() {
    if (document.pointerLockElement === this.root) document.exitPointerLock();
    if (this.locked) this.display.pointerLockLost(this.locked.conn);
    this.locked = null;
  }

  updateButtons(buttons, time) {
    buttons &= buttonMask;
    const changed = this.buttons ^ buttons;
    for (let i = 0; (changed >>> i) !== 0; ++i) {
      const mask = 1 << i;
      if (changed & mask) this.display.pointerButton(this.hover.conn, time, firstButton + i, Boolean(buttons & mask));
    }
    this.buttons = buttons;
  }

  leave() {
    if (this.hover) this.display.pointerLeave(this.hover.conn);
    if (this.position) this.windows.cursor(this.position.clientX, this.position.clientY, null);
    this.position = null;
    this.hover = null;
  }

  // An implicit grab must keep the original coordinate space, even when
  // the pointer crosses a child or leaves the guest's desktop altogether.
  point(event, moving = false) {
    const { clientX, clientY, timeStamp, movementX, movementY } = event;
    let hit;
    if (this.locked) hit = this.hover;
    else if (this.mouse && this.hover) {
      const { conn, surface } = this.hover;
      const point = this.windows.local(conn, surface, clientX, clientY);
      if (!point) {
        this.cancelPointer();
        return;
      }
      hit = { conn, surface, ...point };
    } else hit = this.windows.hit(clientX, clientY);

    const entered = !same(hit, this.hover);
    if (entered) {
      this.leave();
      if (hit) this.display.pointerEnter(hit.conn, hit.surface, hit.x, hit.y);
    }
    // Enter carries only a position. A real pointermove also carries a
    // timestamp and relative deltas, including the first move onto a surface.
    if (hit && (moving || (!entered && (hit.x !== this.hover.x || hit.y !== this.hover.y)))) {
      const motion = moving ? { dx: movementX, dy: movementY } : undefined;
      // A changed position can arrive with a click. Stamping its motion
      // with delivery time could push the following button/key forward.
      this.display.pointerMotion(hit.conn, timeStamp ?? performance.now(), hit.x, hit.y, motion);
    }
    // A future window layout can move a surface under a stationary pointer.
    // Keep just that point, not the original DOM event or its old timestamp.
    this.position ??= {};
    this.position.clientX = clientX;
    this.position.clientY = clientY;
    this.hover = hit;
    this.windows.cursor(clientX, clientY, hit?.conn ?? null);
  }

  move(event) {
    const touch = this.contacts.get(event.pointerId);
    if (touch) {
      const local = this.windows.local(touch.conn, touch.surface, event.clientX, event.clientY);
      if (!local) return this.cancelTouches(touch.conn);
      this.display.touchMotion(touch.conn, event.timeStamp, event.pointerId, local.x, local.y);
      this.display.touchFrame(touch.conn);
      return;
    }
    // Cancelling one Wayland touch sequence cancels all its contacts.
    // A remaining finger must not become a mouse halfway through a gesture.
    if (event.pointerType === "touch" && !this.mouse) return;
    if (!event.isPrimary || (this.mouse && event.pointerId !== this.mouse.pointerId)) return;
    if (this.drag) {
      this.dragPoint(event);
      return;
    }
    if (!this.windows.moving()) this.point(event, true);
    // Chorded buttons change on pointermove between the first down and
    // the last up. A motion entering from outside cannot initiate a grab.
    if (this.mouse) this.updateButtons(event.buttons, event.timeStamp);
  }

  dragPoint(event) {
    const hit = this.windows.hit(event.clientX, event.clientY);
    this.windows.cursor(event.clientX, event.clientY, hit?.conn ?? null);
    this.display.dragMotion(hit?.conn ?? 0, hit?.surface ?? 0, event.timeStamp, hit?.x ?? 0, hit?.y ?? 0);
    return hit;
  }

  up(event) {
    const touch = this.contacts.get(event.pointerId);
    if (touch) {
      this.contacts.delete(event.pointerId);
      this.display.touchUp(touch.conn, event.timeStamp, event.pointerId);
      this.display.touchFrame(touch.conn);
      return;
    }
    if (event.pointerId !== this.mouse?.pointerId) return;
    if (this.drag) {
      if (this.dragPoint(event)) this.display.dragDrop();
      else this.display.dragCancel();
      this.drag = null;
    } else {
      this.point(event);
      this.updateButtons(0, event.timeStamp);
    }
    this.mouse = null;
    if (event.pointerType === "touch") this.leave();
    else this.point(event);
  }

  wheel(event) {
    if (this.drag) return;
    this.point(event);
    if (!this.hover) return;
    event.preventDefault();
    // One detent is 120 Wayland units, conventionally 3 lines / 100 CSS
    // pixels. Preserve high resolution deltas for trackpads.
    const factor = event.deltaMode === 1 ? 1 / 3 : event.deltaMode === 2 ? this.root.clientHeight / 100 : 0.01;
    for (const [axis, delta] of [event.deltaY, event.deltaX].entries()) {
      if (!delta) continue;
      const steps = delta * factor;
      this.display.pointerAxis(this.hover.conn, event.timeStamp, axis, steps * 10, Math.round(steps * 120));
    }
  }

  cancelTouches(conn) {
    let active = false;
    for (const [id, contact] of this.contacts) {
      if (contact.conn === conn) {
        this.contacts.delete(id);
        active = true;
      }
    }
    if (active) this.display.touchCancel(conn);
  }

  cancelPointer() {
    if (this.drag) this.display.dragCancel();
    this.drag = null;
    this.mouse = null;
    this.updateButtons(0, performance.now());
    this.unlock();
    this.leave();
  }

  cancel(event) {
    const touch = this.contacts.get(event.pointerId);
    if (touch) this.cancelTouches(touch.conn);
    if (this.mouse?.pointerId === event.pointerId) this.cancelPointer();
  }

  release() {
    this.keys.setFocus(null);
    this.cancelPointer();
    for (const contact of this.contacts.values()) this.cancelTouches(contact.conn);
  }

  dispose() {
    this.abort.abort();
    this.release();
  }
}
