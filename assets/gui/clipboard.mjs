// The guest owns its clipboard. Transfer only plain text for an explicit
// shortcut. A selection announcement, focus change or reconnect by itself
// must never reach the browser's clipboard API.
const maxText = 4 * 1024 * 1024;
const formats = ["text/plain;charset=utf-8", "UTF8_STRING", "text/plain"];
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const copyLifetime = 5000;

export class Clipboard {
  constructor(display, notice) {
    this.display = display;
    this.notice = notice;
    this.nextId = 0;
  }

  reset() {
    this.pasteKey = null;
    this.copy = null;
  }

  // Let the browser perform its usual paste gesture on the hidden input.
  // Never issue a guest paste on a timer, keyup, or failed transfer. It
  // would paste the previous content, potentially into a different app.
  waitForPaste(chord) {
    this.copy = null;
    this.pasteKey = chord;
  }

  cancelPaste() {
    if (this.pasteKey) this.notice("No text received. Try Paste in the guest app.");
    this.pasteKey = null;
  }

  paste(event) {
    event.preventDefault();
    const chord = this.pasteKey;
    this.pasteKey = null;
    if (!chord) return;
    const text = event.clipboardData?.getData("text/plain");
    if (!text) {
      this.notice("No plain text to paste.");
      return;
    }
    // UTF-8 never has fewer bytes than UTF-16 has code units. Even for
    // very large multibyte input, keep temporary storage within the cap.
    if (text.length <= maxText) {
      const buffer = new Uint8Array(Math.min(text.length * 3, maxText));
      const { read, written } = encoder.encodeInto(text, buffer);
      if (read === text.length) {
        const data = buffer.subarray(0, written);
        if (this.display.setSelection(formats.map(mime => ({ mime, data })))) return chord;
        this.notice("Could not send clipboard text.");
        return;
      }
    }
    this.notice("Cannot paste more than 4 MiB of text.");
  }

  requestCopy(conn, trusted) {
    this.copy = trusted ? { conn, until: performance.now() + copyLifetime } : null;
  }

  handle(event) {
    const request = this.copy;
    if (!request) return;
    if (performance.now() > request.until) {
      this.copy = null;
      return;
    }
    if (event.type === "selection") {
      this.copy = null;
      if (request.id !== undefined || event.conn !== request.conn) return;
      const mime = formats.map(type =>
        event.mimes.find(value => value.toLowerCase() === type.toLowerCase())).find(Boolean);
      if (!mime) return;
      this.nextId = (this.nextId + 1) >>> 0;
      request.id = this.nextId;
      this.copy = request;
      this.display.readSelection(mime, request.id);
    } else if (event.type === "selection-data" && event.id === request.id) {
      this.copy = null;
      if (event.status !== 0 || event.data.length > maxText) {
        this.notice("Could not copy guest text to the browser.");
        return;
      }
      try {
        const text = decoder.decode(event.data);
        navigator.clipboard.writeText(text).catch(() => this.copyDenied());
      } catch {
        this.copyDenied();
      }
    }
  }

  copyDenied() {
    this.notice("Browser copy unavailable. Use Paste in the guest app.");
  }
}
