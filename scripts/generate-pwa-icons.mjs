// Generate the PWA icons (public/icons/*.png) at build time from the app
// icon already in the repo (src-tauri/icons/app-icon.png, 1024x1024).
//
// Why: the generated PNGs are binary and must not live in git (the snapshot
// push used for releases only carries UTF-8 text), so they are gitignored
// and recreated by `npm run build` via the prebuild hook. Vite then copies
// public/ into dist/, and src-tauri/build.rs embeds dist/ (icons included)
// into the exe for the LAN Remote server. Manifest paths stay /icons/*.png.
//
// Zero dependencies on purpose: only node:fs/path/zlib, so this runs on any
// machine that can run Vite. PNG decode supports 8-bit RGB/RGBA,
// non-interlaced (what app-icon.png is); anything else fails loudly.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateSync, inflateSync } from 'node:zlib';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const SOURCE = join(root, 'src-tauri', 'icons', 'app-icon.png');
const OUT_DIR = join(root, 'public', 'icons');
const BG = [0x0b, 0x0d, 0x10]; // manifest theme/background #0B0D10

// ---------- PNG decode ----------
function decodePng(buf) {
  const signature = [137, 80, 78, 71, 13, 10, 26, 10];
  if (signature.some((b, i) => buf[i] !== b)) throw new Error('not a PNG');
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  let interlace = 0;
  const idat = [];
  for (let off = 8; off + 8 <= buf.length;) {
    const len = buf.readUInt32BE(off);
    const type = buf.toString('ascii', off + 4, off + 8);
    const data = buf.subarray(off + 8, off + 8 + len);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
      interlace = data[12];
    } else if (type === 'IDAT') {
      idat.push(data);
    } else if (type === 'IEND') {
      break;
    }
    off += 12 + len;
  }
  if (bitDepth !== 8 || interlace !== 0 || (colorType !== 6 && colorType !== 2)) {
    throw new Error(
      `unsupported PNG (bitDepth=${bitDepth} colorType=${colorType} interlace=${interlace}); expected 8-bit RGB/RGBA non-interlaced`,
    );
  }
  const channels = colorType === 6 ? 4 : 3;
  const stride = width * channels;
  const raw = inflateSync(Buffer.concat(idat));
  const px = Buffer.alloc(height * stride);
  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)];
    const row = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1));
    const out = px.subarray(y * stride, (y + 1) * stride);
    const prev = y > 0 ? px.subarray((y - 1) * stride, y * stride) : null;
    for (let x = 0; x < stride; x++) {
      const a = x >= channels ? out[x - channels] : 0;
      const b = prev ? prev[x] : 0;
      const c = prev && x >= channels ? prev[x - channels] : 0;
      let v = row[x];
      if (filter === 1) v += a;
      else if (filter === 2) v += b;
      else if (filter === 3) v += (a + b) >> 1;
      else if (filter === 4) {
        const p = a + b - c;
        const pa = Math.abs(p - a);
        const pb = Math.abs(p - b);
        const pc = Math.abs(p - c);
        v += pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
      } else if (filter !== 0) {
        throw new Error(`unknown PNG filter ${filter}`);
      }
      out[x] = v & 0xff;
    }
  }
  // Normalize to RGBA.
  const rgba = Buffer.alloc(width * height * 4);
  for (let i = 0; i < width * height; i++) {
    rgba[i * 4] = px[i * channels];
    rgba[i * 4 + 1] = px[i * channels + 1];
    rgba[i * 4 + 2] = px[i * channels + 2];
    rgba[i * 4 + 3] = channels === 4 ? px[i * 4 + 3] : 255;
  }
  return { width, height, rgba };
}

// ---------- PNG encode ----------
const CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  return table;
})();

function chunk(type, data) {
  const out = Buffer.alloc(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  out.write(type, 4, 'ascii');
  data.copy(out, 8);
  let crc = -1;
  for (let i = 4; i < 8 + data.length; i++) {
    crc = CRC_TABLE[(crc ^ out[i]) & 0xff] ^ (crc >>> 8);
  }
  out.writeInt32BE(crc ^ -1, 8 + data.length);
  return out;
}

/** Encode RGBA (alpha=true) or RGB (alpha=false) pixels as PNG. */
function encodePng(width, height, pixels, alpha) {
  const channels = alpha ? 4 : 3;
  const stride = width * channels;
  const raw = Buffer.alloc(height * (stride + 1));
  for (let y = 0; y < height; y++) {
    raw[y * (stride + 1)] = 0; // filter: none
    pixels.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = alpha ? 6 : 2; // color type RGBA / RGB
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

// ---------- Image ops ----------
/** Area-average downscale (premultiplied alpha) to size x size RGBA. */
function resize(img, size) {
  const { width, height, rgba } = img;
  const out = Buffer.alloc(size * size * 4);
  for (let oy = 0; oy < size; oy++) {
    const y0 = (oy * height) / size;
    const y1 = ((oy + 1) * height) / size;
    for (let ox = 0; ox < size; ox++) {
      const x0 = (ox * width) / size;
      const x1 = ((ox + 1) * width) / size;
      let r = 0;
      let g = 0;
      let b = 0;
      let a = 0;
      let wsum = 0;
      for (let y = Math.floor(y0); y < Math.ceil(y1); y++) {
        const wy = Math.min(y1, y + 1) - Math.max(y0, y);
        if (wy <= 0) continue;
        for (let x = Math.floor(x0); x < Math.ceil(x1); x++) {
          const wx = Math.min(x1, x + 1) - Math.max(x0, x);
          if (wx <= 0) continue;
          const w = wx * wy;
          const i = (y * width + x) * 4;
          const alpha = rgba[i + 3] / 255;
          r += rgba[i] * alpha * w;
          g += rgba[i + 1] * alpha * w;
          b += rgba[i + 2] * alpha * w;
          a += rgba[i + 3] * w;
          wsum += w;
        }
      }
      const o = (oy * size + ox) * 4;
      const alphaAvg = a / wsum;
      const un = alphaAvg > 0 ? 255 / alphaAvg : 0;
      out[o] = Math.min(255, Math.round((r / wsum) * un));
      out[o + 1] = Math.min(255, Math.round((g / wsum) * un));
      out[o + 2] = Math.min(255, Math.round((b / wsum) * un));
      out[o + 3] = Math.round(alphaAvg);
    }
  }
  return out;
}

/**
 * Composite the icon, scaled to `scale` of the canvas and centered, over the
 * opaque background color. Returns RGB pixels (iOS/maskable want no alpha).
 */
function onBackground(img, size, scale) {
  const inner = Math.round(size * scale);
  const scaled = resize(img, inner);
  const off = Math.round((size - inner) / 2);
  const out = Buffer.alloc(size * size * 3);
  for (let i = 0; i < size * size; i++) {
    out[i * 3] = BG[0];
    out[i * 3 + 1] = BG[1];
    out[i * 3 + 2] = BG[2];
  }
  for (let y = 0; y < inner; y++) {
    for (let x = 0; x < inner; x++) {
      const s = (y * inner + x) * 4;
      const d = ((y + off) * size + (x + off)) * 3;
      const alpha = scaled[s + 3] / 255;
      for (let ch = 0; ch < 3; ch++) {
        out[d + ch] = Math.round(scaled[s + ch] * alpha + BG[ch] * (1 - alpha));
      }
    }
  }
  return out;
}

// ---------- Generate ----------
const img = decodePng(readFileSync(SOURCE));
mkdirSync(OUT_DIR, { recursive: true });
const jobs = [
  // purpose "any": the icon as-is, transparency kept
  ['icon-192.png', encodePng(192, 192, resize(img, 192), true)],
  ['icon-512.png', encodePng(512, 512, resize(img, 512), true)],
  // purpose "maskable": 80% safe zone on the theme background, opaque
  ['icon-maskable-192.png', encodePng(192, 192, onBackground(img, 192, 0.8), false)],
  ['icon-maskable-512.png', encodePng(512, 512, onBackground(img, 512, 0.8), false)],
  // iOS home screen: full-bleed, opaque (iOS adds its own corner mask)
  ['apple-touch-icon.png', encodePng(180, 180, onBackground(img, 180, 1), false)],
];
for (const [name, data] of jobs) {
  writeFileSync(join(OUT_DIR, name), data);
  console.log(`generated public/icons/${name} (${data.length} bytes)`);
}
