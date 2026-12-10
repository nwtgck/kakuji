import { createWland } from "./client.mjs";

const desktop = document.getElementById("desktop");
const windows = document.getElementById("windows");
const status = document.getElementById("status");
const reconnect = document.getElementById("reconnect");

let viewer;
let connected = false;

function setStatus(state, message) {
  status.dataset.state = state;
  status.textContent = message;
}

function renderWindows() {
  const list = viewer?.windows() ?? [];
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
  const title = list.find((window) => window.focused && !window.minimized)?.title;
  document.title = title ? `${title} — Kakuji` : "Kakuji";
}

reconnect.addEventListener("click", () => location.reload());

try {
  viewer = await createWland({
    container: desktop,
    reconnect: false,
    onWindowsChange: renderWindows,
    onEvent(event) {
      if (event.type === "open") {
        connected = true;
        reconnect.hidden = true;
        setStatus("open", "Connected");
      } else if (event.type === "close") {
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
  setStatus("closed", "Viewer could not start");
  reconnect.hidden = false;
  console.error(error);
}
