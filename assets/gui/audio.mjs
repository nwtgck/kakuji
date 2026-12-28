// This tag pairs this page's two sockets. It does not authenticate the client.
const base = (location.protocol === "https:" ? "wss://" : "ws://") + location.host;
const tag = Array.from(crypto.getRandomValues(new Uint8Array(16)), (n) =>
  n.toString(16).padStart(2, "0")).join("");
export const displayUrl = base + "/ws?viewer=" + tag;
const audioUrl = base + "/audio?viewer=" + tag;
const ack = new Uint8Array([1]);

// The browser resamples from the virtual sound card to its own output rate.
// Schedule a short lead for jitter. Never accumulate seconds of old audio.
function play(stream, packet) {
  const frames = (packet.byteLength - 8) / 4;
  if (!Number.isInteger(frames) || frames < 1 || frames > 480) {
    throw new Error("Invalid audio packet");
  }
  const context = stream.context;
  const now = context.currentTime;
  if (stream.next > now + 0.15) return;
  const bytes = new DataView(packet);
  const start = bytes.getBigUint64(0, true);
  if (stream.expected !== start || stream.next < now) {
    stream.next = Math.max(stream.next, now + 0.045);
  }
  const buffer = context.createBuffer(2, frames, 48000);
  for (let c = 0; c < 2; ++c) {
    const samples = buffer.getChannelData(c);
    for (let i = 0; i < frames; ++i) {
      samples[i] = bytes.getInt16(8 + 4 * i + 2 * c, true) / 32768;
    }
  }
  const source = context.createBufferSource();
  source.buffer = buffer;
  source.connect(context.destination);
  source.start(stream.next);
  stream.next += buffer.duration;
  stream.expected = start + BigInt(frames);
}

export function soundButton(button, notice) {
  let active;

  function stop(message = "") {
    const previous = active;
    active = undefined;
    previous?.socket?.close();
    previous?.context?.close().catch(() => {});
    button.setAttribute("aria-pressed", "false");
    button.title = "Enable sound";
    notice.textContent = message;
    notice.hidden = !message;
  }

  // Keep the guest's text input and IME focused on a pointer click. A native
  // button is still operable with Enter or Space when the user focuses it.
  button.addEventListener("pointerdown", (event) => event.preventDefault());
  button.addEventListener("click", async () => {
    if (active) {
      stop();
      return;
    }
    const stream = { next: 0 };
    active = stream;
    const failed = () => {
      if (active === stream) stop("Sound unavailable");
    };
    try {
      notice.hidden = true;
      button.title = "Cancel sound";
      const context = stream.context = new AudioContext({ latencyHint: "interactive" });
      await context.resume();
      if (active !== stream) return;
      // Stop requesting packets if playback is interrupted by the browser.
      context.onstatechange = () => {
        if (context.state !== "running") failed();
      };
      const socket = stream.socket = new WebSocket(audioUrl);
      socket.binaryType = "arraybuffer";
      socket.onopen = () => {
        if (active !== stream) return;
        button.setAttribute("aria-pressed", "true");
        button.title = "Mute sound";
      };
      socket.onmessage = ({ data }) => {
        if (active !== stream) return;
        try {
          play(stream, data);
          socket.send(ack);
        } catch {
          failed();
        }
      };
      socket.onclose = failed;
    } catch {
      failed();
    }
  });

  window.addEventListener("pagehide", () => stop());
  return (connected) => {
    button.disabled = !connected;
    if (!connected) stop();
  };
}
