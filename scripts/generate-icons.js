import fs from 'fs';
import path from 'path';
import zlib from 'zlib';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const publicDir = path.resolve(__dirname, '../public');

if (!fs.existsSync(publicDir)) {
  fs.mkdirSync(publicDir, { recursive: true });
}

// CRC32 implementation for PNG chunks
const crcTable = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    if (c & 1) c = 0xedb88320 ^ (c >>> 1);
    else c = c >>> 1;
  }
  crcTable[n] = c;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeChunk(type, data) {
  const len = data.length;
  const buf = Buffer.alloc(4 + 4 + len + 4);
  buf.writeUInt32BE(len, 0);
  buf.write(type, 4, 4, 'ascii');
  data.copy(buf, 8);
  const typeAndData = buf.subarray(4, 8 + len);
  const crc = crc32(typeAndData);
  buf.writeUInt32BE(crc, 8 + len);
  return buf;
}

function generatePngBuffer(width, height, isMaskable = false) {
  const scanlines = [];
  const cx = width / 2;
  const cy = height / 2;
  const scale = width / 100;

  for (let y = 0; y < height; y++) {
    const line = Buffer.alloc(1 + width * 4);
    line[0] = 0; // Filter byte: None

    for (let x = 0; x < width; x++) {
      const offset = 1 + x * 4;
      // Coordinate in 100x100 space
      const nx = (x - cx) / scale;
      const ny = (y - cy) / scale;

      // Background color: Deep slate-950 (#020617)
      let r = 2;
      let g = 6;
      let b = 23;
      let a = 255;

      // Shield boundaries in normalized coordinates (-35 to +35 in x, -35 to +35 in y)
      // If maskable, draw slightly smaller safe zone
      const radius = isMaskable ? 28 : 34;
      const inSafeZone = Math.hypot(nx, ny) < radius;

      // Shield shape:
      // Top horizontal: -28 to 28 at y = -26
      // Sides curve down to (0, 32)
      const inShieldTop = ny >= -26 && ny <= 0 && Math.abs(nx) <= 28;
      const inShieldBottom = ny > 0 && ny <= 32 && Math.abs(nx) <= (28 * (1 - (ny / 32) ** 1.3));

      if (inShieldTop || inShieldBottom) {
        // Gradient shield: Blue (#2563eb) to Cyan (#06b6d4)
        const t = (ny + 26) / 58;
        r = Math.floor(37 * (1 - t) + 6 * t);
        g = Math.floor(99 * (1 - t) + 182 * t);
        b = Math.floor(235 * (1 - t) + 212 * t);

        // Inner lock/check icon in center
        const inCenterHole = Math.hypot(nx, ny + 3) < 8;
        const inKeyHole = Math.abs(nx) < 3.5 && ny >= -3 && ny <= 14;
        if (inCenterHole || inKeyHole) {
          r = 255;
          g = 255;
          b = 255;
        }
      }

      line[offset] = r;
      line[offset + 1] = g;
      line[offset + 2] = b;
      line[offset + 3] = a;
    }
    scanlines.push(line);
  }

  const rawData = Buffer.concat(scanlines);
  const compressedData = zlib.deflateSync(rawData);

  // PNG Signature
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

  // IHDR Chunk
  const ihdrData = Buffer.alloc(13);
  ihdrData.writeUInt32BE(width, 0);
  ihdrData.writeUInt32BE(height, 4);
  ihdrData[8] = 8; // bit depth
  ihdrData[9] = 6; // color type: RGBA
  ihdrData[10] = 0; // compression
  ihdrData[11] = 0; // filter
  ihdrData[12] = 0; // interlace
  const ihdrChunk = makeChunk('IHDR', ihdrData);

  // IDAT Chunk
  const idatChunk = makeChunk('IDAT', compressedData);

  // IEND Chunk
  const iendChunk = makeChunk('IEND', Buffer.alloc(0));

  return Buffer.concat([signature, ihdrChunk, idatChunk, iendChunk]);
}

// Generate PNGs
fs.writeFileSync(path.join(publicDir, 'pwa-192x192.png'), generatePngBuffer(192, 192, false));
fs.writeFileSync(path.join(publicDir, 'pwa-512x512.png'), generatePngBuffer(512, 512, false));
fs.writeFileSync(path.join(publicDir, 'pwa-maskable-512x512.png'), generatePngBuffer(512, 512, true));
fs.writeFileSync(path.join(publicDir, 'apple-touch-icon.png'), generatePngBuffer(180, 180, false));

// Generate SVG icon
const svgContent = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" width="100%" height="100%">
  <defs>
    <linearGradient id="shieldGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#3b82f6" />
      <stop offset="50%" stop-color="#4f46e5" />
      <stop offset="100%" stop-color="#06b6d4" />
    </linearGradient>
  </defs>
  <rect width="100" height="100" rx="20" fill="#020617" />
  <path d="M50 16 L76 26 C76 56 50 78 50 84 C50 78 24 56 24 26 Z" fill="url(#shieldGrad)" />
  <circle cx="50" cy="46" r="7" fill="#ffffff" />
  <path d="M47 46 L53 46 L55 62 L45 62 Z" fill="#ffffff" />
</svg>`;

fs.writeFileSync(path.join(publicDir, 'icon.svg'), svgContent);
fs.writeFileSync(path.join(publicDir, 'favicon.svg'), svgContent);

console.log('Successfully generated all PWA icons in public/');
