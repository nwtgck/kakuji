import { createWland, createWsLink } from "./client.mjs";
import { displayUrl, soundButton } from "./audio.mjs";

const desktop = document.getElementById("desktop");
const windows = document.getElementById("windows");
const status = document.getElementById("status");
const reconnect = document.getElementById("reconnect");
const soundAvailable = soundButton(
  document.getElementById("sound"), document.getElementById("sound-status"),
);

let viewer;
let connected = false;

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
  viewer = await createWland({
    container: desktop,
    link: createWsLink(displayUrl),
    onWindowsChange: renderWindows,
    onEvent(event) {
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
