import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const ASSETS_DIR = path.resolve(SCRIPT_DIR, '../assets');
const SIZE = 500;

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let j = 0; j < 8; j += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function clamp01(v) {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

function sdfRoundedRect(px, py, cx, cy, hw, hh, r) {
  const dx = Math.abs(px - cx) - (hw - r);
  const dy = Math.abs(py - cy) - (hh - r);
  const outside = Math.hypot(Math.max(dx, 0), Math.max(dy, 0));
  const inside = Math.min(Math.max(dx, dy), 0);
  return outside + inside - r;
}

function sdfSegment(px, py, ax, ay, bx, by) {
  const vx = bx - ax;
  const vy = by - ay;
  const wx = px - ax;
  const wy = py - ay;
  const t = clamp01((wx * vx + wy * vy) / (vx * vx + vy * vy));
  return Math.hypot(wx - vx * t, wy - vy * t);
}

function blendPixel(rgba, idx, r, g, b, alpha) {
  if (alpha <= 0) return;
  const dstA = rgba[idx + 3] / 255;
  const outA = alpha + dstA * (1 - alpha);
  if (outA <= 0) return;
  rgba[idx] = Math.round((r * alpha + rgba[idx] * dstA * (1 - alpha)) / outA);
  rgba[idx + 1] = Math.round((g * alpha + rgba[idx + 1] * dstA * (1 - alpha)) / outA);
  rgba[idx + 2] = Math.round((b * alpha + rgba[idx + 2] * dstA * (1 - alpha)) / outA);
  rgba[idx + 3] = Math.round(outA * 255);
}

function renderIcon(palette, size = SIZE) {
  const scale = size / 500;
  const rgba = Buffer.alloc(size * size * 4);
  const [pr, pg, pb] = palette.primary;
  const [ar, ag, ab] = palette.accent;
  const [kr, kg, kb] = palette.check;

  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      const px = (x + 0.5) / scale;
      const py = (y + 0.5) / scale;
      const idx = (y * size + x) * 4;

      // Rounded calendar outline (hollow frame)
      const outer = sdfRoundedRect(px, py, 250, 268, 166, 152, 42);
      const inner = sdfRoundedRect(px, py, 250, 286, 134, 102, 24);
      const frameDist = Math.max(outer, -inner);
      blendPixel(rgba, idx, pr, pg, pb, clamp01(1 - frameDist * scale));

      // Top binding pins
      const leftPin = sdfRoundedRect(px, py, 168, 102, 20, 40, 18);
      const rightPin = sdfRoundedRect(px, py, 332, 102, 20, 40, 18);
      blendPixel(rgba, idx, ar, ag, ab, clamp01(1 - Math.min(leftPin, rightPin) * scale));

      // Clean schedule bars inside left half
      const bar1 = sdfRoundedRect(px, py, 210, 242, 62, 14, 14);
      const bar2 = sdfRoundedRect(px, py, 198, 294, 50, 14, 14);
      const bar3 = sdfRoundedRect(px, py, 186, 346, 38, 14, 14);
      blendPixel(rgba, idx, pr, pg, pb, clamp01(1 - Math.min(bar1, bar2, bar3) * scale) * 0.85);

      // Circular check badge overlapping bottom-right corner
      const badgeCenterX = 368;
      const badgeCenterY = 366;
      const badgeOuter = Math.hypot(px - badgeCenterX, py - badgeCenterY) - 86;
      // Clear tiny ring behind badge so it reads cleanly on transparent bg
      if (badgeOuter < 14) {
        const eraseAlpha = clamp01(1 - (badgeOuter - 10) * scale);
        rgba[idx + 3] = Math.round(rgba[idx + 3] * (1 - eraseAlpha));
      }
      blendPixel(rgba, idx, ar, ag, ab, clamp01(1 - badgeOuter * scale));

      // Crisp checkmark inside badge
      const s1 = sdfSegment(px, py, 330, 368, 356, 396);
      const s2 = sdfSegment(px, py, 356, 396, 408, 336);
      const checkDist = Math.min(s1, s2) - 13;
      blendPixel(rgba, idx, kr, kg, kb, clamp01(1 - checkDist * scale));
    }
  }

  return encodePngRgba(size, rgba);
}

/**
 * Compact 256x256 composer/mention icon using the same MyPlan calendar + check-badge
 * identity with heavier strokes and two simplified bars for crisp small-size legibility.
 */
function renderComposerIcon(palette, size = 256) {
  const scale = size / 500;
  const rgba = Buffer.alloc(size * size * 4);
  const [pr, pg, pb] = palette.primary;
  const [ar, ag, ab] = palette.accent;
  const [kr, kg, kb] = palette.check;

  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      const px = (x + 0.5) / scale;
      const py = (y + 0.5) / scale;
      const idx = (y * size + x) * 4;

      // Slightly bolder rounded calendar frame filling more of the small square
      const outer = sdfRoundedRect(px, py, 246, 266, 184, 168, 48);
      const inner = sdfRoundedRect(px, py, 246, 290, 136, 102, 26);
      const frameDist = Math.max(outer, -inner);
      blendPixel(rgba, idx, pr, pg, pb, clamp01(1 - frameDist * scale));

      // Top binding pins
      const leftPin = sdfRoundedRect(px, py, 162, 88, 25, 44, 22);
      const rightPin = sdfRoundedRect(px, py, 330, 88, 25, 44, 22);
      blendPixel(rgba, idx, ar, ag, ab, clamp01(1 - Math.min(leftPin, rightPin) * scale));

      // Two high-contrast schedule bars for legibility at 16-32px composer sizes
      const bar1 = sdfRoundedRect(px, py, 212, 262, 66, 21, 21);
      const bar2 = sdfRoundedRect(px, py, 194, 332, 48, 21, 21);
      blendPixel(rgba, idx, pr, pg, pb, clamp01(1 - Math.min(bar1, bar2) * scale));

      // Slightly larger check badge for crisp inline recognition
      const badgeCenterX = 374;
      const badgeCenterY = 370;
      const badgeOuter = Math.hypot(px - badgeCenterX, py - badgeCenterY) - 96;
      if (badgeOuter < 18) {
        const eraseAlpha = clamp01(1 - (badgeOuter - 12) * scale);
        rgba[idx + 3] = Math.round(rgba[idx + 3] * (1 - eraseAlpha));
      }
      blendPixel(rgba, idx, ar, ag, ab, clamp01(1 - badgeOuter * scale));

      // Heavier checkmark inside badge
      const s1 = sdfSegment(px, py, 332, 372, 362, 404);
      const s2 = sdfSegment(px, py, 362, 404, 420, 336);
      const checkDist = Math.min(s1, s2) - 18;
      blendPixel(rgba, idx, kr, kg, kb, clamp01(1 - checkDist * scale));
    }
  }

  return encodePngRgba(size, rgba);
}

function encodePngRgba(size, rgba) {
  // Raw scanlines with filter byte 0
  const raw = Buffer.alloc(size * (1 + size * 4));
  for (let y = 0; y < size; y += 1) {
    const rowStart = y * (1 + size * 4);
    raw[rowStart] = 0;
    rgba.copy(raw, rowStart + 1, y * size * 4, (y + 1) * size * 4);
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // color type RGBA (supports transparency)
  ihdr[10] = 0; // compression deflate
  ihdr[11] = 0; // filter adaptive
  ihdr[12] = 0; // interlace none

  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    signature,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

fs.mkdirSync(ASSETS_DIR, { recursive: true });

const LIGHT_PALETTE = {
  primary: [15, 23, 42], // slate-900
  accent: [2, 132, 199], // sky-600
  check: [255, 255, 255], // white
};

const DARK_PALETTE = {
  primary: [248, 250, 252], // slate-50
  accent: [56, 189, 248], // sky-400
  check: [15, 23, 42], // slate-900
};

// Primary listing logos (500x500 transparent RGBA)
fs.writeFileSync(path.join(ASSETS_DIR, 'logo-light.png'), renderIcon(LIGHT_PALETTE, 500));
fs.writeFileSync(path.join(ASSETS_DIR, 'logo-dark.png'), renderIcon(DARK_PALETTE, 500));

// Independent composer/mention icons (256x256 transparent RGBA, bolder strokes)
fs.writeFileSync(path.join(ASSETS_DIR, 'composer-light.png'), renderComposerIcon(LIGHT_PALETTE, 256));
fs.writeFileSync(path.join(ASSETS_DIR, 'composer-dark.png'), renderComposerIcon(DARK_PALETTE, 256));

console.log(
  'Generated 4 distinct transparent RGBA icons: assets/logo-light.png (500x500), assets/logo-dark.png (500x500), assets/composer-light.png (256x256), assets/composer-dark.png (256x256)',
);
