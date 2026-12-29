import { Edge, Interactive, Role, State } from "./protocol.mjs";
import { putPixels } from "./pixels.mjs";

// Keep the browser's retained canvas sizes within the same limits as the
// host compositor. A large dimension in a tiny patch cannot create a canvas.
const MAX_SURFACES = 256;
const MAX_WINDOWS = 64;
const MAX_PIXELS = 128 * 1024 * 1024 / 4;
const layoutKey = "kakuji.display.layout";

// sessionStorage may be copied to a newly opened tab. Only a reload (also
// used by the Reconnect button) should apply the previous desktop layout.
export function loadLayout(session) {
  try {
    if (performance.getEntriesByType("navigation")[0]?.type !== "reload") return [];
    const text = sessionStorage.getItem(layoutKey);
    if (!text || text.length > 4096) return [];
    const { id, positions } = JSON.parse(text);
    if (id === session && Array.isArray(positions) && positions.length <= MAX_WINDOWS &&
        positions.every(row => Array.isArray(row) && row.length === 4 &&
          row.every(Number.isSafeInteger))) return positions;
  } catch {
    // Browser policy can disable storage. The guest is still usable.
  }
  return [];
}

// wp_cursor_shape_device_v1.shape numbers, with 0 restoring the default.
const cursorShapes = [
  "default", "default", "context-menu", "help", "pointer", "progress", "wait", "cell",
  "crosshair", "text", "vertical-text", "alias", "copy", "move", "no-drop", "not-allowed",
  "grab", "grabbing", "e-resize", "n-resize", "ne-resize", "nw-resize", "s-resize",
  "se-resize", "sw-resize", "w-resize", "ew-resize", "ns-resize", "nesw-resize",
  "nwse-resize", "col-resize", "row-resize", "all-scroll", "zoom-in", "zoom-out",
];

const key = (conn, surface) => conn + ":" + surface;
const altOnly = event => event.altKey && !event.ctrlKey && !event.shiftKey &&
  !event.metaKey && !event.getModifierState?.("AltGraph");
const position = (element, x, y) => {
  element.style.left = x + "px";
  element.style.top = y + "px";
};
const size = (element, width, height) => {
  element.style.width = width + "px";
  element.style.height = height + "px";
};

// Placement offsets have already been accumulated relative to the root by
// the guest. Parentage determines stacking and dismissal, never another offset.
export function stackingOrder(root, surfaces) {
  const children = new Map();
  for (const child of surfaces) {
    const p = child.place;
    if (child.conn !== root.conn || p.root !== root.surface ||
        (p.role !== Role.SUBSURFACE && p.role !== Role.POPUP)) continue;
    const parent = p.parent || root.surface;
    if (!children.has(parent)) children.set(parent, []);
    children.get(parent).push(child);
  }
  const order = [];
  function visit(parent) {
    const group = children.get(parent.surface) ?? [];
    group.sort((a, b) =>
      Number(a.place.role === Role.POPUP) - Number(b.place.role === Role.POPUP) ||
      a.place.z - b.place.z);
    let i = 0;
    while (i < group.length && group[i].place.role !== Role.POPUP && group[i].place.z < 0) {
      visit(group[i++]);
    }
    order.push(parent);
    while (i < group.length) visit(group[i++]);
  }
  visit(root);
  return order;
}

export function logicalSize(place, width, height) {
  if (place.viewWidth > 0 && place.viewHeight > 0) {
    return { width: place.viewWidth, height: place.viewHeight };
  }
  return { width: Math.ceil(width / place.scale), height: Math.ceil(height / place.scale) };
}

export function hitTest(layers, x, y) {
  for (let i = layers.length - 1; i >= 0; i--) {
    const layer = layers[i];
    const u = x - layer.left, v = y - layer.top;
    if (u < 0 || v < 0 || u >= layer.width || v >= layer.height) continue;
    if (layer.region && !layer.region.some(r =>
      u >= r.x && v >= r.y && u < r.x + r.width && v < r.y + r.height)) continue;
    return { conn: layer.conn, surface: layer.surface, x: u, y: v };
  }
  return null;
}

class Surface {
  constructor(place) {
    const { conn, surface } = place;
    this.conn = conn;
    this.surface = surface;
    this.id = { conn, surface };
    this.place = place;
    this.canvas = document.createElement("canvas");
    this.canvas.width = this.canvas.height = 0;
    Object.assign(this.canvas.dataset, { conn, surface, role: place.role });
  }

  get pixels() {
    return this.canvas.width * this.canvas.height;
  }

  paint({ width, height, rects }, remaining) {
    const resized = this.canvas.width !== width || this.canvas.height !== height;
    if (resized) {
      if (width * height > remaining || rects.length !== 1 ||
          rects[0].width !== width || rects[0].height !== height) {
        throw new Error("Invalid display surface resize");
      }
      // Drop the previous backing store before switching aspect ratio.
      this.canvas.width = 0;
      this.canvas.height = height;
      this.canvas.width = width;
      this.context ??= this.canvas.getContext("2d");
      if (!this.context) throw new Error("Canvas unavailable");
    }
    for (const rect of rects) putPixels(this.context, rect);
    return resized;
  }

  layout() {
    const { width, height } = logicalSize(this.place, this.canvas.width, this.canvas.height);
    this.width = width;
    this.height = height;
    size(this.canvas, width, height);
  }

  get geometry() {
    const p = this.place;
    if (p.geometryWidth > 0 && p.geometryHeight > 0) {
      return { x: p.geometryX, y: p.geometryY, width: p.geometryWidth, height: p.geometryHeight };
    }
    return { x: 0, y: 0, width: this.width, height: this.height };
  }
}

export class Windows {
  surfaces = new Map();
  roots = [];
  layers = [];
  pixels = 0;
  active = null;
  dirty = false;
  cursorShape = null;
  pointer = null;

  constructor(desktop, tasks, display) {
    this.desktop = desktop;
    this.tasks = tasks;
    this.display = display;
    this.resize();
  }

  resize() {
    this.width = Math.max(1, Math.min(this.desktop.clientWidth, 32768));
    this.height = Math.max(1, Math.min(this.desktop.clientHeight, 32768));
    this.dirty = true;
    if (this.input) this.flush();
  }

  handle(event) {
    const id = key(event.conn, event.surface);
    let layer = this.surfaces.get(id);
    switch (event.type) {
      case "session":
        this.session = event.id;
        this.positions = loadLayout(event.id);
        break;
      case "surface":
        if (!layer) {
          if (this.surfaces.size >= MAX_SURFACES) throw new Error("Too many surfaces");
          layer = new Surface(event);
          this.surfaces.set(id, layer);
        }
        if (layer.place.role !== event.role) throw new Error("Surface changed role");
        layer.place = event;
        this.dirty = true;
        break;
      case "pixels": {
        if (!layer) throw new Error("Unknown surface");
        const prior = layer.pixels;
        if (layer.paint(event, MAX_PIXELS - this.pixels + prior)) {
          this.pixels += layer.pixels - prior;
          this.dirty = true;
        }
        break;
      }
      case "destroy":
        if (layer) this.remove(layer);
        break;
      case "disconnect":
        for (const item of this.surfaces.values()) {
          if (item.conn === event.conn) this.remove(item);
        }
        if (event.conn === this.cursorShape?.conn) this.cursorShape = null;
        break;
      case "title":
      case "app-id":
        if (layer) {
          if (event.type === "title") layer.title = event.title;
          else layer.appId = event.appId;
          this.label(layer);
        }
        break;
      case "input-region":
        if (layer) {
          layer.region = event.infinite ? null : event.rects;
          this.dirty = true;
        }
        break;
      case "interactive":
        if (event.kind === Interactive.MOVE || event.kind === Interactive.RESIZE) {
          if (layer?.element) this.beginMove(layer, event);
        } else if (event.kind === Interactive.DRAG_START) {
          this.drag = key(event.conn, event.value);
          this.updateCursor();
        } else if (event.kind === Interactive.DRAG_END) {
          this.drag = null;
          this.updateCursor();
        }
        break;
      case "configure":
      case "acked":
        if (this.grab?.root === layer) this.grab?.observe(event);
        break;
      case "cursor-shape":
      case "cursor-surface":
        this.cursorShape = event;
        this.updateCursor();
        break;
      case "open":
        this.ready = true;
        this.dirty = true;
        break;
    }
  }

  remove(layer) {
    if (this.grab?.root === layer) this.grab.clear();
    this.surfaces.delete(key(layer.conn, layer.surface));
    this.pixels -= layer.pixels;
    layer.canvas.remove();
    layer.canvas.width = 0;
    if (layer.element) {
      layer.element.remove();
      layer.button.remove();
      this.roots.splice(this.roots.indexOf(layer), 1);
    }
    this.dirty = true;
  }

  dispose() {
    this.grab?.clear();
    for (const layer of this.surfaces.values()) this.remove(layer);
    this.desktop.style.cursor = "";
    this.layers = [];
    this.active = null;
  }

  saveLayout() {
    if (!this.ready || !this.session) return;
    // Back to front. Do not store window titles, pixels or user input.
    const positions = this.roots.map(root => {
      const { x, y } = root.expanded ? root.restore : root;
      return [root.conn, root.surface, x, y];
    });
    try {
      sessionStorage.setItem(layoutKey, JSON.stringify({ id: this.session, positions }));
    } catch {
      // Storage may be unavailable or full.
    }
  }

  label(root) {
    if (!root.button) return;
    // Window titles stay out of browser history.
    const label = root.title || root.appId || "Untitled";
    root.button.textContent = label;
    root.button.title = label;
  }

  map(root) {
    if (this.roots.length >= MAX_WINDOWS) throw new Error("Too many windows");
    const n = this.roots.length;
    const saved = this.positions?.find(([conn, surface]) => conn === root.conn && surface === root.surface);
    root.x = saved?.[2] ?? 24 + (n % 8) * 40;
    root.y = saved?.[3] ?? 48 + (n % 6) * 36;
    root.element = document.createElement("div");
    root.element.className = "window";
    this.desktop.append(root.element);
    const button = root.button = document.createElement("button");
    button.type = "button";
    this.label(root);
    button.addEventListener("pointerdown", e => e.preventDefault());
    button.addEventListener("click", () => {
      this.dismiss(null);
      if (this.active === root) {
        this.display.minimize(root.conn, root.surface, true);
      } else {
        if (root.place.state & State.MINIMIZED) {
          this.display.minimize(root.conn, root.surface, false);
          root.place.state &= ~State.MINIMIZED;
        }
        this.raise(root);
      }
    });
    this.tasks.append(button);
    if (saved) {
      root.rank = this.positions.indexOf(saved);
      const index = this.roots.findIndex(other => root.rank < (other.rank ?? MAX_WINDOWS));
      this.roots.splice(index < 0 ? n : index, 0, root);
    } else {
      this.roots.push(root);
    }
  }

  // A record can contain placement, pixels and a new input region together.
  // Pixel-only updates do not walk the window tree or measure the DOM.
  flush() {
    if (!this.dirty) return;
    this.dirty = false;
    for (const layer of this.surfaces.values()) {
      if (!layer.pixels) continue;
      layer.layout();
      if (layer.place.role === Role.TOPLEVEL && !layer.element) this.map(layer);
    }
    if (this.ready) this.positions = null;
    const layers = [];
    let top = null;
    for (const [index, root] of this.roots.entries()) {
      root.element.style.zIndex = String(index);
      root.element.hidden = Boolean(root.place.state & State.MINIMIZED);
      if (root.element.hidden && this.grab?.root === root) this.grab.clear();
      if (root.element.hidden) continue;
      top = root;
      this.arrange(root);
      layers.push(...root.layers);
    }
    for (const layer of this.layers) {
      if (!layers.includes(layer)) layer.canvas.remove();
    }
    this.layers = layers;
    if (this.ready && this.active !== top) {
      const previous = this.focused();
      this.active = top;
      this.input.focusChanged(previous, this.focused());
    }
    for (const root of this.roots) {
      root.button.classList.toggle("focused", root === this.active);
      root.button.setAttribute("aria-pressed", String(root === this.active));
    }
    this.updateCursor();
    this.input.layoutChanged();
  }

  arrange(root) {
    const g = root.geometry;
    const expanded = root.place.state & (State.MAXIMIZED | State.FULLSCREEN);
    if (expanded && !root.expanded) {
      root.restore = { x: root.x, y: root.y };
      root.x = root.y = 0;
    } else if (!expanded && root.expanded) {
      Object.assign(root, root.restore);
    }
    root.expanded = expanded;
    if (this.grab?.root === root && expanded) this.grab.clear();
    // A minimum size may exceed the desktop. Ask once per target and let the
    // app decide, avoiding a loop of rejected configure requests.
    if (!expanded && (g.width > this.width || g.height > this.height)) {
      const width = Math.min(g.width, this.width);
      const height = Math.min(g.height, this.height);
      if (width !== root.fit?.width || height !== root.fit?.height) {
        root.fit = { width, height };
        this.display.requestResize(root.conn, root.surface, width, height);
      }
    } else {
      root.fit = null;
    }
    size(root.element, g.width, g.height);
    root.layers = stackingOrder(root, this.surfaces.values()).filter(layer => layer.pixels);
    for (const [index, layer] of root.layers.entries()) {
      if (layer.canvas.parentNode !== root.element) root.element.append(layer.canvas);
      layer.canvas.style.zIndex = String(index);
      position(layer.canvas, layer.place.x - g.x, layer.place.y - g.y);
    }
    this.place(root, g);
  }

  place(root, g) {
    root.x = Math.max(0, Math.min(root.x, this.width - g.width));
    root.y = Math.max(0, Math.min(root.y, this.height - g.height));
    position(root.element, root.x, root.y);
    for (const layer of root.layers) {
      layer.left = root.x - g.x + layer.place.x;
      layer.top = root.y - g.y + layer.place.y;
    }
    if (root.x !== root.sentX || root.y !== root.sentY) {
      this.display.setWindowPosition(root.conn, root.surface, root.x, root.y);
      root.sentX = root.x;
      root.sentY = root.y;
    }
  }

  focused() {
    return this.active?.id ?? null;
  }

  local(conn, surface, clientX, clientY) {
    const layer = this.surfaces.get(key(conn, surface));
    if (!layer || !this.layers.includes(layer)) return null;
    const bounds = this.desktop.getBoundingClientRect();
    return { x: clientX - bounds.left - layer.left, y: clientY - bounds.top - layer.top };
  }

  client(conn, surface, x, y) {
    const offset = this.local(conn, surface, 0, 0);
    return offset && { x: x - offset.x, y: y - offset.y };
  }

  hit(clientX, clientY) {
    const bounds = this.desktop.getBoundingClientRect();
    if (clientX < bounds.left || clientY < bounds.top ||
        clientX >= bounds.right || clientY >= bounds.bottom) return null;
    return hitTest(this.layers, clientX - bounds.left, clientY - bounds.top);
  }

  raise(root) {
    this.roots.splice(this.roots.indexOf(root), 1);
    this.roots.push(root);
    this.dirty = true;
    this.flush();
  }

  dismiss(target) {
    let dismissed = false;
    // A subsurface may be below its parent in paint order. Keep its popup
    // ancestors regardless of z order, then dismiss other popups top down.
    const keep = new Set();
    while (target && !keep.has(target)) {
      keep.add(target);
      target = this.surfaces.get(key(target.conn, target.place.parent));
    }
    for (let i = this.layers.length - 1; i >= 0; i--) {
      const layer = this.layers[i];
      if (layer.place.role === Role.POPUP && !keep.has(layer)) {
        this.display.popupDismiss(layer.conn, layer.surface);
        dismissed = true;
      }
    }
    return dismissed;
  }

  activate(hit) {
    const layer = hit && this.surfaces.get(key(hit.conn, hit.surface));
    if (this.dismiss(layer)) return false;
    if (!layer) return false;
    const root = this.surfaces.get(key(layer.conn, layer.place.root));
    if (!root?.element) return false;
    if (root !== this.active) this.raise(root);
    return true;
  }

  cursor(clientX, clientY, conn) {
    this.pointer = conn == null && !this.drag ? null : { clientX, clientY, conn };
    this.updateCursor();
  }

  updateCursor() {
    const point = this.pointer;
    const shape = point && point.conn === this.cursorShape?.conn ? this.cursorShape : null;
    const cursor = shape?.type === "cursor-surface" &&
      this.surfaces.get(key(shape.conn, shape.surface));
    const icon = point && this.surfaces.get(this.drag);
    const image = cursor?.place?.role === Role.CURSOR ? cursor.canvas : null;
    const drag = icon?.place.role === Role.DRAG_ICON ? icon.canvas : null;
    if (this.cursorImage && image !== this.cursorImage) this.cursorImage.remove();
    if (this.dragImage && drag !== this.dragImage) this.dragImage.remove();
    this.cursorImage = image;
    this.dragImage = drag;
    if (image || drag) {
      const bounds = this.desktop.getBoundingClientRect();
      const x = point.clientX - bounds.left, y = point.clientY - bounds.top;
      if (image) {
        if (!image.isConnected) this.desktop.append(image);
        image.style.zIndex = "2147483647";
        position(image, x - shape.hx, y - shape.hy);
      }
      if (drag) {
        if (!drag.isConnected) this.desktop.append(drag);
        drag.style.zIndex = "2147483645";
        position(drag, x, y);
      }
    }
    // A null surface explicitly hides the pointer. While a new cursor is
    // still arriving, keep the browser pointer visible.
    const hidden = image || (shape?.type === "cursor-surface" && shape.surface === 0);
    const css = hidden ? "none" : cursorShapes[shape?.shape] ?? "default";
    if (this.desktop.style.cursor !== css) this.desktop.style.cursor = css;
  }

  moving() {
    return Boolean(this.grab?.active);
  }

  // Also provide window management to clients without a title bar. Use
  // only the shortcuts delivered by the browser, leaving AltGr to the app.
  windowShortcut(event) {
    const root = this.active;
    if (!root || this.moving() || !altOnly(event)) return false;
    const { conn, surface, place } = root;
    switch (event.code) {
      case "F9":
        if (!event.repeat) this.display.minimize(conn, surface, true);
        break;
      case "F10":
        if (!event.repeat) this.display.maximize(conn, surface, !(place.state & State.MAXIMIZED));
        break;
      case "F11":
        if (!event.repeat) this.display.fullscreen(conn, surface, !(place.state & State.FULLSCREEN));
        break;
      default:
        return false;
    }
    return true;
  }

  startAltMove(event, hit) {
    if (!altOnly(event) || event.button !== 0 || event.buttons !== 1) return false;
    const layer = this.surfaces.get(key(hit.conn, hit.surface));
    const root = this.active;
    if (!root || root.conn !== hit.conn || root.surface !== layer?.place.root) return false;
    return this.beginMove(root, { kind: Interactive.MOVE }, event);
  }

  beginMove(root, { kind, value }, press = this.input.press()) {
    if (!press || root.expanded || this.moving()) return false;
    this.grab?.clear();
    this.raise(root);
    const resizing = kind === Interactive.RESIZE;
    const edges = resizing ? value : 0;
    const start = { x: root.x, y: root.y, width: root.geometry.width, height: root.geometry.height };
    const events = new AbortController();
    const outline = document.createElement("div");
    outline.className = "resize-preview";
    let target = start, sent = start;
    let timer, cause, serial;

    // Move a preview locally. Defer expensive guest repaints during a
    // continuous drag, but let the application catch up during a pause.
    const send = () => {
      if (target.width === sent.width && target.height === sent.height) return;
      sent = target;
      root.x = target.x;
      root.y = target.y;
      serial = undefined;
      cause = this.display.requestResize(root.conn, root.surface, target.width, target.height);
    };
    const move = e => {
      if (e.pointerId !== press.pointerId) return;
      this.cursor(e.clientX, e.clientY, root.conn);
      const dx = Math.round(e.clientX - press.clientX);
      const dy = Math.round(e.clientY - press.clientY);
      if (resizing) {
        target = resizeRect(start, edges, dx, dy, this.width, this.height);
        position(outline, target.x, target.y);
        size(outline, target.width, target.height);
        if (!outline.isConnected) this.desktop.append(outline);
        clearTimeout(timer);
        timer = setTimeout(send, 150);
      } else {
        root.x = start.x + dx;
        root.y = start.y + dy;
        this.place(root, root.geometry);
        // Alt+drag has no guest button grab. Hit-test the new window
        // position against this pointer, not the one before the drag.
        this.input.layoutChanged(e.pointerType === "mouse" ? e : undefined);
      }
    };
    const clear = () => {
      clearTimeout(timer);
      events.abort();
      outline.remove();
      this.grab = null;
    };
    const end = e => {
      if (e.type !== "blur" && e.pointerId !== press.pointerId) return;
      if (e.type === "pointerup") move(e);
      events.abort();
      clearTimeout(timer);
      this.grab.active = false;
      send();
      if (cause) timer = setTimeout(clear, 2000);
      else clear();
    };
    this.grab = {
      root, clear, active: true,
      observe(event) {
        if (!cause) return;
        if (event.type === "configure" && event.cause === cause) serial = event.serial;
        // Serials wrap, and a client may skip intermediate sizes.
        if (event.type === "acked" && serial !== undefined && ((event.serial - serial) | 0) >= 0) {
          cause = undefined;
          if (!this.active) clear();
        }
      },
    };
    const options = { capture: true, signal: events.signal };
    document.addEventListener("pointermove", move, options);
    document.addEventListener("pointerup", end, options);
    document.addEventListener("pointercancel", end, options);
    document.addEventListener("lostpointercapture", end, options);
    window.addEventListener("blur", end, { signal: events.signal });
    return true;
  }
}

export function resizeRect(start, edges, dx, dy, maxWidth, maxHeight) {
  const { x, y, width, height } = start;
  const clamp = (value, minimum, available) => Math.max(1, Math.min(available, Math.max(minimum, value)));
  const result = { ...start };
  if (edges & Edge.LEFT) {
    result.width = clamp(width - dx, 80, x + width);
    result.x = x + width - result.width;
  } else if (edges & Edge.RIGHT) {
    result.width = clamp(width + dx, 80, maxWidth - x);
  }
  if (edges & Edge.TOP) {
    result.height = clamp(height - dy, 60, y + height);
    result.y = y + height - result.height;
  } else if (edges & Edge.BOTTOM) {
    result.height = clamp(height + dy, 60, maxHeight - y);
  }
  return result;
}
