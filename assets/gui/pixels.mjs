// Canvas2D retains the committed image for each independent Wayland surface.
// Patches replace pixels (including transparent ones), with no desktop-sized
// staging buffer or separate GPU context per popup.
export function putPixels(context, { x, y, width, height, rgba }) {
  unpremultiply(rgba);
  context.putImageData(new ImageData(rgba, width, height), x, y);
}

export function unpremultiply(rgba) {
  // The display server sends premultiplied RGBA. ImageData expects straight
  // alpha. The record is ours to consume, so convert only translucent pixels
  // in place and leave opaque runs and transparent black alone.
  for (let i = 3; i < rgba.length; i += 4) {
    const a = rgba[i];
    if (a === 255) {
      // Skip eight opaque pixels at once. Check bytes directly because
      // the first pixel of a record need not be word-aligned.
      if (i + 28 < rgba.length && (rgba[i + 4] & rgba[i + 8] & rgba[i + 12] & rgba[i + 16] &
          rgba[i + 20] & rgba[i + 24] & rgba[i + 28]) === 255) i += 28;
    } else if (a !== 0) {
      const factor = 255 / a;
      rgba[i - 3] *= factor;
      rgba[i - 2] *= factor;
      rgba[i - 1] *= factor;
    }
  }
}
