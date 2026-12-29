import { Clipboard } from "./clipboard.mjs";

// KeyboardEvent.code identifies the physical key. The guest's XKB map
// assigns symbols to the Linux input-event-codes, including key repeats.
const codes = new Map();
function row(first, names) {
  for (const name of names.split(" ")) codes.set(name, first++);
}
row(1, "Escape Digit1 Digit2 Digit3 Digit4 Digit5 Digit6 Digit7 Digit8 Digit9 Digit0 Minus Equal Backspace Tab");
row(16, "KeyQ KeyW KeyE KeyR KeyT KeyY KeyU KeyI KeyO KeyP BracketLeft BracketRight Enter ControlLeft");
row(30, "KeyA KeyS KeyD KeyF KeyG KeyH KeyJ KeyK KeyL Semicolon Quote Backquote ShiftLeft Backslash");
row(44, "KeyZ KeyX KeyC KeyV KeyB KeyN KeyM Comma Period Slash ShiftRight NumpadMultiply AltLeft Space CapsLock");
row(59, "F1 F2 F3 F4 F5 F6 F7 F8 F9 F10 NumLock ScrollLock");
row(71, "Numpad7 Numpad8 Numpad9 NumpadSubtract Numpad4 Numpad5 Numpad6 NumpadAdd Numpad1 Numpad2 Numpad3 Numpad0 NumpadDecimal");
row(85, "Lang5 IntlBackslash F11 F12 IntlRo Lang3 Lang4 Convert KanaMode NonConvert");
row(96, "NumpadEnter ControlRight NumpadDivide PrintScreen AltRight");
row(102, "Home ArrowUp PageUp ArrowLeft ArrowRight End ArrowDown PageDown Insert Delete");
row(113, "AudioVolumeMute AudioVolumeDown AudioVolumeUp Power NumpadEqual");
row(119, "Pause");
row(121, "NumpadComma Lang1 Lang2 IntlYen MetaLeft MetaRight ContextMenu BrowserStop Again Props Undo");
row(133, "Copy Open Paste Find Cut Help");
row(140, "LaunchApp2");
row(142, "Sleep WakeUp");
row(155, "LaunchMail BrowserFavorites LaunchApp1 BrowserBack BrowserForward");
row(161, "Eject");
row(163, "MediaTrackNext MediaPlayPause MediaTrackPrevious MediaStop MediaRecord MediaRewind");
row(172, "BrowserHome BrowserRefresh");
row(179, "NumpadParenLeft NumpadParenRight");
row(183, "F13 F14 F15 F16 F17 F18 F19 F20 F21 F22 F23 F24");
row(207, "MediaPlay MediaFastForward");
row(217, "BrowserSearch");
row(224, "BrightnessDown BrightnessUp MediaSelect");

const encoder = new TextEncoder();
const ctrl = codes.get("ControlLeft");
const shift = codes.get("ShiftLeft");
const metaKeys = [codes.get("MetaLeft"), codes.get("MetaRight")];
const modifiers = new Map([
  [ctrl, "ctrlKey"], [codes.get("ControlRight"), "ctrlKey"],
  [shift, "shiftKey"], [codes.get("ShiftRight"), "shiftKey"],
  [codes.get("AltLeft"), "altKey"], [codes.get("AltRight"), "altKey"],
  [metaKeys[0], "metaKey"], [metaKeys[1], "metaKey"],
]);

function shortcut(event) {
  if (event.altKey) return;
  if (event.code === "Insert" && !event.metaKey) {
    if (event.shiftKey && !event.ctrlKey) return "paste";
    if (event.ctrlKey && !event.shiftKey) return "copy";
  }
  if (!event.ctrlKey && !event.metaKey) return;
  if (event.code === "KeyV") return "paste";
  if (event.code === "KeyC" || event.code === "KeyX") return "copy";
}

export class Keys {
  constructor(display, keyboard, windows, notice, signal) {
    this.display = display;
    this.keyboard = keyboard;
    this.windows = windows;
    this.clipboard = new Clipboard(display, notice);
    this.held = new Set();
    this.pendingModifiers = new Set();
    this.metaChord = new Set();
    this.focus = null;
    const on = (type, fn) => keyboard.addEventListener(type, fn, { signal });
    on("keydown", event => this.down(event));
    on("keyup", event => this.up(event));
    on("paste", event => {
      const chord = this.clipboard.paste(event);
      if (chord) this.tap(chord);
    });
    on("compositionstart", () => { this.composing = !!this.field; });
    on("compositionupdate", event => {
      if (!this.composing) return;
      const offset = encoder.encode(event.data).length;
      this.display.preedit(this.focus.conn, event.data, offset, offset);
    });
    on("compositionend", event => {
      if (this.composing) {
        if (event.data) this.display.commitString(this.focus.conn, event.data);
        else this.display.preedit(this.focus.conn, "", 0, 0);
      }
      this.composing = false;
      keyboard.value = "";
    });
    // A virtual keyboard may provide text without any physical key.
    on("beforeinput", event => {
      if (!this.composing && !event.isComposing && event.inputType === "insertText"
          && event.data && this.field) {
        event.preventDefault();
        this.display.commitString(this.focus.conn, event.data);
      }
    });
  }

  setFocus(next) {
    if (next && this.focus?.conn === next.conn && this.focus.surface === next.surface) return;
    this.leaveSurface();
    this.focus = next;
    if (next) this.display.keyboardEnter(next.conn, next.surface);
    else this.pendingModifiers.clear();
  }

  // When a dialog closes, its surface is destroyed before the window
  // manager chooses the next target. Drop the old focus immediately.
  leaveSurface() {
    if (!this.focus) return;
    const { conn } = this.focus;
    const now = performance.now();
    for (const code of this.held) {
      if (modifiers.has(code)) this.pendingModifiers.add(code);
      this.display.key(conn, now, code, false);
    }
    this.held.clear();
    this.metaChord.clear();
    this.clipboard.reset();
    this.composing = false;
    this.field = null;
    this.keyboard.value = "";
    this.display.keyboardLeave(conn);
    this.focus = null;
  }

  // A window switch releases every key in the old window. Only restore
  // modifiers we saw go down and the next physical event confirms are
  // still held. A browser blur forgets them all.
  resumeModifiers(event) {
    if (!this.focus || !this.pendingModifiers.size) return;
    for (const code of this.pendingModifiers) {
      if (code !== codes.get(event.code) && event[modifiers.get(code)]) {
        this.held.add(code);
        this.display.key(this.focus.conn, event.timeStamp, code, true);
      }
    }
    this.pendingModifiers.clear();
  }

  handle(event) {
    switch (event.type) {
      case "keyboard-locks":
        this.locks = event.locks;
        break;
      case "text-input":
        if (this.focus?.conn !== event.conn) return;
        this.field = event.active ? event : null;
        if (!event.active) this.composing = false;
        this.position();
        break;
      case "selection":
      case "selection-data":
        this.clipboard.handle(event);
        break;
    }
  }

  position() {
    if (!this.field) return;
    const { x, y, height } = this.field;
    const point = this.windows.client(this.focus.conn, this.focus.surface, x, y + height);
    if (point) {
      this.keyboard.style.left = point.x + "px";
      this.keyboard.style.top = point.y + "px";
    }
  }

  syncLocks(event) {
    if (!event.getModifierState || event.code === "CapsLock" || event.code === "NumLock") return;
    const caps = event.getModifierState("CapsLock");
    const num = event.getModifierState("NumLock");
    const locks = Number(caps) + 2 * Number(num);
    if (this.locks !== locks) {
      this.locks = locks;
      this.display.keyboardLocks(caps, num);
    }
  }

  down(event) {
    if (!this.focus || this.composing || event.isComposing || event.keyCode === 229 ||
        event.key === "Process" || event.key === "Dead") return;
    const code = codes.get(event.code);
    if (!code) return;
    const action = shortcut(event);
    // Paste needs the browser's native paste event, including clipboardData.
    if (action !== "paste") event.preventDefault();
    if (event.repeat || this.held.has(code)) return;
    this.syncLocks(event);
    this.clipboard.cancelPaste();
    if (this.windows.windowShortcut(event)) return;
    this.resumeModifiers(event);
    if (action) {
      const chord = { code, shift: event.shiftKey, time: event.timeStamp };
      if (action === "paste") {
        if (!this.clipboard.waitForPaste(chord)) event.preventDefault();
      } else {
        this.clipboard.requestCopy(this.focus.conn, event.isTrusted);
        this.tap(chord);
      }
      return;
    }
    this.held.add(code);
    if (event.metaKey && !modifiers.has(code)) this.metaChord.add(code);
    this.display.key(this.focus.conn, event.timeStamp, code, true);
  }

  // Command+C/X/V maps to the Linux Control shortcut. Preserve any real
  // Control and Shift keys, including Ctrl+Shift+V in a terminal.
  tap({ code, time, shift: withShift }) {
    const send = (key, pressed) => this.display.key(this.focus.conn, time, key, pressed);
    const meta = metaKeys.filter(key => this.held.has(key));
    for (const key of meta) send(key, false);
    const shiftInsert = code === codes.get("Insert") && withShift;
    const addCtrl = !shiftInsert && !this.held.has(ctrl) && !this.held.has(codes.get("ControlRight"));
    const addShift = withShift && !this.held.has(shift) && !this.held.has(codes.get("ShiftRight"));
    if (addCtrl) send(ctrl, true);
    if (addShift) send(shift, true);
    send(code, true);
    send(code, false);
    if (addShift) send(shift, false);
    if (addCtrl) send(ctrl, false);
    for (const key of meta) send(key, true);
  }

  up(event) {
    const code = codes.get(event.code);
    this.pendingModifiers.delete(code);
    if (!this.focus) return;
    if (this.clipboard.pasteKey?.code === code || this.held.has(code)) this.clipboard.cancelPaste();
    if (this.held.delete(code)) {
      event.preventDefault();
      this.metaChord.delete(code);
      // Some browsers on macOS omit letter keyup events while Command
      // is down. Release just those keys when the last Command goes up.
      if (metaKeys.includes(code) && !metaKeys.some(key => this.held.has(key))) {
        for (const key of this.metaChord) {
          this.held.delete(key);
          this.display.key(this.focus.conn, event.timeStamp, key, false);
        }
        this.metaChord.clear();
      }
      this.display.key(this.focus.conn, event.timeStamp, code, false);
    }
  }
}
