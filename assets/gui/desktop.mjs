import {
  createWland, createWsLink, EDGE_BOTTOM, EDGE_LEFT, EDGE_RIGHT, EDGE_TOP,
} from "./client.mjs";
import { displayUrl, soundButton } from "./audio.mjs";

const desktop = document.getElementById("desktop");
const windows = document.getElementById("windows");
const status = document.getElementById("status");
const reconnect = document.getElementById("reconnect");
const soundAvailable = soundButton(
  document.getElementById("sound"), document.getElementById("sound-status"),
);

let viewer;
let resize;
let connected = false;

// An intermediate size can cost a full guest repaint. Follow the pointer
// locally, asking the app to reflow only on a pause or release.
function beginResize({ type, conn, surface, edges }, press) {
  if (type !== "resize" || !viewer) return false;
  if (resize?.hold.active) return true;
  resize?.clear();

  const { engine, input, view } = viewer;
  const win = view.window(conn, surface);
  if (!win || win.fullscreen || win.maximized) return false;
  const el = win.element;
  const x = el.offsetLeft, y = el.offsetTop, w = el.offsetWidth, h = el.offsetHeight;
  const horizontal = edges & EDGE_LEFT ? "w" : edges & EDGE_RIGHT ? "e" : "";
  const vertical = edges & EDGE_TOP ? "n" : edges & EDGE_BOTTOM ? "s" : "";
  const frame = document.createElement("div");
  frame.className = "resize-preview";
  let width = w, height = h, sentWidth = w, sentHeight = h;
  let timer, token, serial;

  function send() {
    if (width === sentWidth && height === sentHeight) return;
    sentWidth = width;
    sentHeight = height;
    if (horizontal === "w") el.style.left = frame.style.left;
    if (vertical === "n") el.style.top = frame.style.top;
    serial = undefined;
    token = engine.requestResize(conn, surface, width, height);
  }

  function move(event) {
    if (event.pointerId !== press.pointerId) return;
    const dx = Math.round(event.clientX - press.clientX);
    const dy = Math.round(event.clientY - press.clientY);
    if (horizontal) {
      const requested = w + (horizontal === "w" ? -dx : dx);
      width = Math.min(win.maxW || Infinity, Math.max(80, win.minW, requested));
    }
    if (vertical) {
      const requested = h + (vertical === "n" ? -dy : dy);
      height = Math.min(win.maxH || Infinity, Math.max(60, win.minH, requested));
    }
    frame.style.left = `${horizontal === "w" ? x + w - width : x}px`;
    frame.style.top = `${vertical === "n" ? Math.max(0, y + h - height) : y}px`;
    frame.style.width = `${width}px`;
    frame.style.height = `${height}px`;
    if (!frame.isConnected) desktop.append(frame);
    clearTimeout(timer);
    timer = setTimeout(send, 150);
  }

  function clear() {
    clearTimeout(timer);
    frame.remove();
    resize = null;
  }

  function observe(event) {
    const ours = event.conn === conn && event.surface === surface;
    const modeChanged = ours &&
      (event.type === "maximize" || event.type === "fullscreen" || event.type === "minimize");
    if (event.type === "close" || !el.isConnected || modeChanged) {
      if (hold.active) hold.end();
      else clear();
      return;
    }
    if (!ours || !token) return;
    if (event.type === "configure" && event.cause === token) serial = event.serial;
    // Match the wrapping 32-bit serial. Apps may skip earlier configures
    // or round the requested size, so comparing dimensions is insufficient.
    if (event.type === "acked" && serial !== undefined && ((event.serial - serial) | 0) >= 0) {
      token = undefined;
      if (!hold.active) clear();
    }
  }

  const hold = input.grab(press.pointerId, {
    onEnd(reason, event) {
      document.removeEventListener("pointermove", move, true);
      document.body.style.cursor = "";
      if (reason === "release") move(event);
      clearTimeout(timer);
      if (reason !== "end") send();
      // Keep the outline until the app answers, even on a slow link.
      if (token && reason !== "end") timer = setTimeout(clear, 2000);
      else clear();
    },
  });
  if (!hold.active) return true;
  resize = { hold, clear, observe };
  view.raise(conn, surface);
  document.body.style.cursor = `${vertical}${horizontal}-resize`;
  document.addEventListener("pointermove", move, true);
  return true;
}

function setStatus(state, message) {
  status.dataset.state = state;
  status.textContent = message;
}

function renderWindows() {
  const list = viewer?.windows() ?? [];
  // Keep guest window titles in the viewer. Browsers may save the page
  // title in history even after the guest has exited.
  windows.replaceChildren(...list.map((window) => {
    const button = document.createElement("button");
    const title = window.title || window.appId || "Untitled";
    const focused = window.focused && !window.minimized;
    button.type = "button";
    button.textContent = title;
    button.title = title;
    button.classList.toggle("focused", focused);
    button.setAttribute("aria-pressed", String(focused));
    button.addEventListener("pointerdown", (event) => event.preventDefault());
    button.addEventListener("click", () => {
      if (focused) window.minimize();
      else window.raise();
    });
    return button;
  }));
}

reconnect.addEventListener("click", () => location.reload());

try {
  // wland watches the container for changes in logical size. Keep the
  // scrollport outside it so the initial handshake and every reconnect
  // see the same desktop, even when the browser viewport gets smaller.
  const { width, height, density120 } = desktop.dataset;
  if (width && height) {
    const viewport = document.createElement("div");
    viewport.id = "viewport";
    desktop.replaceWith(viewport);
    viewport.append(desktop);
    desktop.style.width = `${width}px`;
    desktop.style.height = `${height}px`;
  }
  viewer = await createWland({
    container: desktop,
    scale: density120 === undefined ? undefined : Number(density120) / 120,
    interactive: beginResize,
    link: createWsLink(displayUrl),
    onWindowsChange: renderWindows,
    onEvent(event) {
      resize?.observe(event);
      if (event.type === "open") {
        connected = true;
        soundAvailable(true);
        reconnect.hidden = true;
        setStatus("open", "Connected");
      } else if (event.type === "close") {
        soundAvailable(false);
        if (connected || event.takenOver) {
          setStatus("closed", event.takenOver ? "Open in another tab" : "Disconnected");
          reconnect.hidden = false;
        } else {
          setStatus("connecting", "Waiting for guest display");
          window.setTimeout(() => location.reload(), 3000);
        }
      } else if (event.type === "error") {
        console.warn("Kakuji viewer:", event.detail);
      }
    },
  });
  renderWindows();
} catch (error) {
  soundAvailable(false);
  setStatus("closed", "Viewer could not start");
  reconnect.hidden = false;
  console.error(error);
}
