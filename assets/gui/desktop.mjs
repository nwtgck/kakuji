import { displayUrl, soundButton } from "./audio.mjs";
import { connectDisplay } from "./protocol.mjs";
import { Windows } from "./windows.mjs";
import { Input } from "./input.mjs";

const desktop = document.getElementById("desktop");
const status = document.getElementById("status");
const reconnect = document.getElementById("reconnect");
const soundAvailable = soundButton(
  document.getElementById("sound"), document.getElementById("sound-status"),
);

function setStatus(state, message) {
  status.dataset.state = state;
  status.textContent = message;
  reconnect.hidden = state !== "closed";
  soundAvailable(state === "open");
}

let noticeTimer;
function notice(message) {
  const box = document.getElementById("notice");
  box.textContent = message;
  box.hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { box.hidden = true; }, 4000);
}

function start() {
  const { width, height, density120 } = desktop.dataset;
  let viewport;
  // Scrolling and browser zoom change the outside viewport. A fixed guest
  // desktop always negotiates the same logical resolution on reconnect.
  if (width && height) {
    viewport = document.createElement("div");
    viewport.id = "viewport";
    desktop.replaceWith(viewport);
    viewport.append(desktop);
    desktop.style.width = `${width}px`;
    desktop.style.height = `${height}px`;
  }

  const monitor = () => ({
    width: Math.max(1, Math.min(32768, desktop.clientWidth)),
    height: Math.max(1, Math.min(32768, desktop.clientHeight)),
    density120: Number(density120) || Math.max(1, Math.round(devicePixelRatio * 120)),
    hidden: document.hidden,
  });

  let sessionStarted = false;
  let failed = false;
  function onEvent(event) {
    if (event.type === "error") {
      failed = true;
      setStatus("closed", event.detail);
      return;
    } else if (event.type === "session") {
      sessionStarted = true;
    } else if (event.type === "open") {
      setStatus("open", "Connected");
    } else if (event.type === "close") {
      observer.disconnect();
      events.abort();
      windows.saveLayout();
      input.dispose();
      windows.dispose();
      if (failed) return;
      // The first repaint can still be in flight when another tab takes
      // over. If its close frame never arrives, retrying would steal focus.
      if (sessionStarted || event.takenOver) {
        setStatus("closed", event.takenOver ? "Open in another tab" : "Disconnected");
      } else {
        setStatus("connecting", "Waiting for guest display");
        window.setTimeout(() => location.reload(), 3000);
      }
      return;
    }
    windows.handle(event);
    input.handle(event);
  }

  const display = connectDisplay(displayUrl, { monitor, onEvent, onRecordEnd: () => windows.flush() });
  const windows = new Windows(desktop, document.getElementById("windows"), display);
  const input = new Input({
    root: desktop, keyboard: document.getElementById("keyboard"), display, windows, notice,
  });
  windows.input = input;

  const events = new AbortController();
  const { signal } = events;
  function update() {
    display.updateMonitor();
    windows.resize();
  }
  // Centering moves a fixed desktop under a stationary pointer. Treat
  // viewport changes like scrolling, without resizing guest windows.
  const reposition = () => input.layoutChanged();
  const observer = new ResizeObserver(viewport ? reposition : update);
  observer.observe(viewport ?? desktop);
  window.addEventListener("pagehide", () => windows.saveLayout(), { signal });
  document.addEventListener("visibilitychange", update, { signal });
  viewport?.addEventListener("scroll", reposition, { signal });
  // Moving to another monitor can change density without a resize.
  function watchDensity() {
    const query = matchMedia(`(resolution: ${devicePixelRatio}dppx)`);
    query.addEventListener("change", () => {
      update();
      watchDensity();
    }, { once: true, signal });
  }
  if (!density120) watchDensity();
}

reconnect.addEventListener("click", () => location.reload());
try {
  start();
} catch (error) {
  setStatus("closed", "Viewer could not start");
  console.error(error);
}
