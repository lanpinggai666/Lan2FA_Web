/**
 * QR Code Decoder for Images, Clipboard Screenshots, and Live Camera Video.
 * Fast path: Browser native BarcodeDetector (Chrome/Edge/Android/macOS).
 * Fallback: Pure-JS QR finder + projective grid sampler + BCH format + Reed-Solomon decoder (Versions 1..15).
 */

let nativeDetector = null;
let nativeChecked = false;

async function getNativeDetector() {
  if (nativeChecked) return nativeDetector;
  nativeChecked = true;
  if ('BarcodeDetector' in window) {
    try {
      const formats = await window.BarcodeDetector.getSupportedFormats();
      if (formats.includes('qr_code')) {
        nativeDetector = new window.BarcodeDetector({ formats: ['qr_code'] });
      }
    } catch {
      nativeDetector = null;
    }
  }
  return nativeDetector;
}

export async function decodeQrFromImageBlob(blob) {
  const bitmap = await createImageBitmap(blob);
  try {
    return await decodeQrFromSource(bitmap, bitmap.width, bitmap.height);
  } finally {
    bitmap.close();
  }
}

export async function decodeQrFromVideo(video) {
  if (!video || video.readyState < 2 || !video.videoWidth) return [];
  return decodeQrFromSource(video, video.videoWidth, video.videoHeight);
}

async function decodeQrFromSource(source, width, height) {
  const detector = await getNativeDetector();
  if (detector) {
    try {
      const found = await detector.detect(source);
      const values = found.map(f => f.rawValue).filter(Boolean);
      if (values.length > 0) return [...new Set(values)];
    } catch {
      // fall through to pure-JS decoder
    }
  }

  // Draw to offscreen canvas (cap max dimension to 900px for crisp fast decoding)
  const scale = Math.min(1, 900 / Math.max(width, height));
  const w = Math.max(1, Math.round(width * scale));
  const h = Math.max(1, Math.round(height * scale));
  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(source, 0, 0, w, h);
  const imgData = ctx.getImageData(0, 0, w, h);

  const decoded = decodeQrFromImageData(imgData);
  return decoded ? [decoded] : [];
}

/* ============================================================================
 * Pure-JS Fallback QR Decoder (Binarize -> Finder Patterns -> Sample -> RS -> Decode)
 * ========================================================================== */

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) { return (a === 0 || b === 0) ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]; }
function gfInv(a) { return GF_EXP[255 - GF_LOG[a]]; }

// EC blocks table: version -> level(0=M,1=L,2=H,3=Q) -> [ecPerBlock, g1Count, g1Data, g2Count, g2Data]
const EC_BLOCKS = {
  1:  { 1:[7,1,19,0,0],  0:[10,1,16,0,0], 3:[13,1,13,0,0], 2:[17,1,9,0,0] },
  2:  { 1:[10,1,34,0,0], 0:[16,1,28,0,0], 3:[22,1,22,0,0], 2:[28,1,16,0,0] },
  3:  { 1:[15,1,55,0,0], 0:[26,1,44,0,0], 3:[18,2,17,0,0], 2:[22,2,13,0,0] },
  4:  { 1:[20,1,80,0,0], 0:[18,2,32,0,0], 3:[26,2,24,0,0], 2:[16,4,9,0,0] },
  5:  { 1:[26,1,108,0,0],0:[24,2,43,0,0], 3:[18,2,15,2,16],2:[22,2,11,2,12] },
  6:  { 1:[18,2,68,0,0], 0:[16,4,27,0,0], 3:[24,4,19,0,0], 2:[28,4,15,0,0] },
  7:  { 1:[20,2,78,0,0], 0:[18,4,31,0,0], 3:[18,2,14,4,15],2:[26,4,13,1,14] },
  8:  { 1:[24,2,97,0,0], 0:[22,2,38,2,39],3:[22,4,18,2,19],2:[26,4,14,2,15] },
  9:  { 1:[30,2,116,0,0],0:[22,3,36,2,37],3:[20,4,16,4,17],2:[24,4,12,4,13] },
  10: { 1:[18,2,68,2,69],0:[26,4,43,1,44],3:[24,6,19,2,20],2:[28,6,15,2,16] },
  11: { 1:[20,4,81,0,0], 0:[30,1,50,4,51],3:[28,4,22,4,23],2:[24,3,12,8,13] },
  12: { 1:[24,2,92,2,93],0:[22,6,36,2,37],3:[26,4,20,6,21],2:[28,7,14,4,15] },
  13: { 1:[26,4,107,0,0],0:[22,8,37,1,38],3:[24,8,20,4,21],2:[22,12,11,4,12] },
  14: { 1:[30,3,115,1,116],0:[24,4,40,5,41],3:[20,11,16,5,17],2:[24,11,12,5,13] },
  15: { 1:[22,5,87,1,88],0:[24,5,41,5,42],3:[30,5,24,7,25],2:[24,11,12,7,13] },
};

const ALIGN_TABLE = {
  1:[], 2:[6,18], 3:[6,22], 4:[6,26], 5:[6,30], 6:[6,34],
  7:[6,22,38], 8:[6,24,42], 9:[6,26,46], 10:[6,28,50],
  11:[6,30,54], 12:[6,32,58], 13:[6,34,62], 14:[6,26,46,66], 15:[6,26,48,70],
};

function binarizeAdaptive(imageData) {
  const { width: w, height: h, data } = imageData;
  const gray = new Uint8Array(w * h);
  for (let i = 0, j = 0; i < gray.length; i++, j += 4) {
    gray[i] = (data[j] * 77 + data[j + 1] * 150 + data[j + 2] * 29) >> 8;
  }

  // Block-based local mean threshold (fast integral image)
  const integral = new Uint32Array((w + 1) * (h + 1));
  for (let y = 0; y < h; y++) {
    let rowSum = 0;
    const rowOff = y * w;
    const intRow = (y + 1) * (w + 1);
    const prevRow = y * (w + 1);
    for (let x = 0; x < w; x++) {
      rowSum += gray[rowOff + x];
      integral[intRow + x + 1] = integral[prevRow + x + 1] + rowSum;
    }
  }

  const bin = new Uint8Array(w * h);
  const rad = Math.max(8, Math.floor(Math.min(w, h) / 16));
  for (let y = 0; y < h; y++) {
    const y0 = Math.max(0, y - rad);
    const y1 = Math.min(h - 1, y + rad);
    for (let x = 0; x < w; x++) {
      const x0 = Math.max(0, x - rad);
      const x1 = Math.min(w - 1, x + rad);
      const area = (x1 - x0 + 1) * (y1 - y0 + 1);
      const sum =
        integral[(y1 + 1) * (w + 1) + (x1 + 1)] -
        integral[y0 * (w + 1) + (x1 + 1)] -
        integral[(y1 + 1) * (w + 1) + x0] +
        integral[y0 * (w + 1) + x0];
      bin[y * w + x] = gray[y * w + x] * area < sum * 0.92 ? 1 : 0;
    }
  }
  return bin;
}

function checkFinderRatio(c) {
  const total = c[0] + c[1] + c[2] + c[3] + c[4];
  if (total < 7) return false;
  const mod = total / 7;
  const tol = mod * 0.55;
  return (
    Math.abs(c[0] - mod) < tol &&
    Math.abs(c[1] - mod) < tol &&
    Math.abs(c[2] - 3 * mod) < tol * 2 &&
    Math.abs(c[3] - mod) < tol &&
    Math.abs(c[4] - mod) < tol
  );
}

function findFinderCenters(bin, w, h) {
  const candidates = [];
  const step = Math.max(1, Math.floor(h / 180));
  for (let y = 0; y < h; y += step) {
    const counts = [0, 0, 0, 0, 0];
    let state = 0;
    for (let x = 0; x < w; x++) {
      const dark = bin[y * w + x] === 1;
      if (dark) {
        if ((state & 1) === 1) state++;
        counts[state]++;
      } else {
        if ((state & 1) === 0) {
          if (state === 4) {
            if (checkFinderRatio(counts)) {
              const cx = x - counts[4] - counts[3] - counts[2] / 2;
              const estMod = (counts[0] + counts[1] + counts[2] + counts[3] + counts[4]) / 7;
              const cy = verifyVerticalFinder(bin, w, h, Math.round(cx), y, estMod);
              if (cy !== null) {
                mergeCandidate(candidates, cx, cy, estMod);
              }
            }
            counts[0] = counts[2];
            counts[1] = counts[3];
            counts[2] = counts[4];
            counts[3] = 1;
            counts[4] = 0;
            state = 3;
          } else {
            counts[++state]++;
          }
        } else {
          counts[state]++;
        }
      }
    }
  }
  candidates.sort((a, b) => b.count - a.count);
  return candidates.slice(0, 6);
}

function verifyVerticalFinder(bin, w, h, cx, sy, estMod) {
  if (cx < 0 || cx >= w) return null;
  const maxRun = Math.ceil(estMod * 5);
  let y = sy;
  const c = [0, 0, 0, 0, 0];
  while (y >= 0 && bin[y * w + cx] === 1) { c[2]++; y--; }
  while (y >= 0 && bin[y * w + cx] === 0 && c[1] <= maxRun) { c[1]++; y--; }
  while (y >= 0 && bin[y * w + cx] === 1 && c[0] <= maxRun) { c[0]++; y--; }
  y = sy + 1;
  while (y < h && bin[y * w + cx] === 1) { c[2]++; y++; }
  while (y < h && bin[y * w + cx] === 0 && c[3] <= maxRun) { c[3]++; y++; }
  while (y < h && bin[y * w + cx] === 1 && c[4] <= maxRun) { c[4]++; y++; }
  if (!checkFinderRatio(c)) return null;
  return y - c[4] - c[3] - c[2] / 2;
}

function mergeCandidate(list, x, y, mod) {
  for (const item of list) {
    if (Math.hypot(item.x - x, item.y - y) < Math.max(10, mod * 2.5)) {
      const n = item.count + 1;
      item.x = (item.x * item.count + x) / n;
      item.y = (item.y * item.count + y) / n;
      item.mod = (item.mod * item.count + mod) / n;
      item.count = n;
      return;
    }
  }
  list.push({ x, y, mod, count: 1 });
}

function orderThreeFinders(pts) {
  const [a, b, c] = pts;
  const dab = Math.hypot(a.x - b.x, a.y - b.y);
  const dbc = Math.hypot(b.x - c.x, b.y - c.y);
  const dac = Math.hypot(a.x - c.x, a.y - c.y);
  let tl, p1, p2;
  if (dbc >= dab && dbc >= dac) { tl = a; p1 = b; p2 = c; }
  else if (dac >= dab && dac >= dbc) { tl = b; p1 = a; p2 = c; }
  else { tl = c; p1 = a; p2 = b; }
  // Cross product (p1 - tl) x (p2 - tl): in screen coords (y down), TR x BL > 0
  const cross = (p1.x - tl.x) * (p2.y - tl.y) - (p1.y - tl.y) * (p2.x - tl.x);
  const tr = cross > 0 ? p1 : p2;
  const bl = cross > 0 ? p2 : p1;
  return { tl, tr, bl };
}

function decodeQrFromImageData(imageData) {
  const { width: w, height: h } = imageData;
  const bin = binarizeAdaptive(imageData);
  const centers = findFinderCenters(bin, w, h);
  if (centers.length < 3) return null;

  // Try top triples of candidate finders
  for (let i = 0; i < centers.length - 2; i++) {
    for (let j = i + 1; j < centers.length - 1; j++) {
      for (let k = j + 1; k < centers.length; k++) {
        const res = tryDecodeTriple(bin, w, h, [centers[i], centers[j], centers[k]]);
        if (res) return res;
      }
    }
  }
  return null;
}

function tryDecodeTriple(bin, w, h, triple) {
  const { tl, tr, bl } = orderThreeFinders(triple);
  const mod = (tl.mod + tr.mod + bl.mod) / 3;
  const distTop = Math.hypot(tr.x - tl.x, tr.y - tl.y);
  const distLeft = Math.hypot(bl.x - tl.x, bl.y - tl.y);
  if (mod < 1 || distTop < 10 || distLeft < 10) return null;

  const estDim = Math.round(((distTop + distLeft) / (2 * mod)) + 7);
  const baseVer = Math.max(1, Math.min(15, Math.round((estDim - 17) / 4)));

  // Try nearest version candidates (handles minor scale drift)
  for (const dv of [0, -1, 1]) {
    const ver = baseVer + dv;
    if (!EC_BLOCKS[ver]) continue;
    const dim = ver * 4 + 17;
    const grid = sampleGridAffine(bin, w, h, tl, tr, bl, dim);
    const text = decodeMatrix(grid, ver);
    if (text) return text;
  }
  return null;
}

function sampleGridAffine(bin, w, h, tl, tr, bl, dim) {
  const span = dim - 7;
  const vx = (tr.x - tl.x) / span;
  const vy = (tr.y - tl.y) / span;
  const ux = (bl.x - tl.x) / span;
  const uy = (bl.y - tl.y) / span;
  const originX = tl.x - 3 * vx - 3 * ux;
  const originY = tl.y - 3 * vy - 3 * uy;

  const grid = Array.from({ length: dim }, () => new Uint8Array(dim));
  for (let r = 0; r < dim; r++) {
    for (let c = 0; c < dim; c++) {
      const px = Math.round(originX + c * vx + r * ux);
      const py = Math.round(originY + c * vy + r * uy);
      if (px >= 0 && px < w && py >= 0 && py < h) {
        grid[r][c] = bin[py * w + px];
      }
    }
  }
  return grid;
}

function decodeFormatInfo(grid) {
  const dim = grid.length;
  let fmt1 = 0;
  for (let i = 0; i <= 5; i++) fmt1 = (fmt1 << 1) | grid[8][i];
  fmt1 = (fmt1 << 1) | grid[8][7];
  fmt1 = (fmt1 << 1) | grid[8][8];
  fmt1 = (fmt1 << 1) | grid[7][8];
  for (let i = 5; i >= 0; i--) fmt1 = (fmt1 << 1) | grid[i][8];

  let fmt2 = 0;
  for (let i = 0; i < 7; i++) fmt2 = (fmt2 << 1) | grid[dim - 1 - i][8];
  for (let i = 7; i >= 0; i--) fmt2 = (fmt2 << 1) | grid[8][dim - 1 - i];

  let best = -1;
  let bestDist = 4;
  for (let code = 0; code < 32; code++) {
    let rem = code;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const target = ((code << 10) | rem) ^ 0x5412;
    const d1 = popcount15(fmt1 ^ target);
    const d2 = popcount15(fmt2 ^ target);
    const d = Math.min(d1, d2);
    if (d < bestDist) {
      bestDist = d;
      best = code;
    }
  }
  if (best < 0) return null;
  return { ecLevel: (best >>> 3) & 3, mask: best & 7 };
}

function popcount15(n) {
  let c = 0;
  while (n) { n &= n - 1; c++; }
  return c;
}

function buildFunctionMask(ver, dim) {
  const f = Array.from({ length: dim }, () => new Uint8Array(dim));
  const markRect = (r0, c0, h, w) => {
    for (let r = r0; r < r0 + h; r++) {
      for (let c = c0; c < c0 + w; c++) {
        if (r >= 0 && r < dim && c >= 0 && c < dim) f[r][c] = 1;
      }
    }
  };
  markRect(0, 0, 9, 9);
  markRect(0, dim - 8, 9, 8);
  markRect(dim - 8, 0, 8, 9);
  for (let i = 8; i < dim - 8; i++) { f[6][i] = 1; f[i][6] = 1; }
  const pos = ALIGN_TABLE[ver] || [];
  for (const r of pos) {
    for (const c of pos) {
      if (f[r][c]) continue;
      markRect(r - 2, c - 2, 5, 5);
    }
  }
  if (ver >= 7) {
    markRect(0, dim - 11, 6, 3);
    markRect(dim - 11, 0, 3, 6);
  }
  return f;
}

function unmaskBit(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function decodeMatrix(grid, ver) {
  const fmt = decodeFormatInfo(grid);
  if (!fmt) return null;
  const spec = EC_BLOCKS[ver]?.[fmt.ecLevel];
  if (!spec) return null;

  const [ecLen, g1, d1, g2, d2] = spec;
  const dim = grid.length;
  const isFunc = buildFunctionMask(ver, dim);
  const totalCw = g1 * (d1 + ecLen) + g2 * (d2 + ecLen);
  const raw = new Uint8Array(totalCw);
  let bitIdx = 0;

  for (let right = dim - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < dim; vert++) {
      const upward = ((right + 1) & 2) === 0;
      const r = upward ? (dim - 1 - vert) : vert;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (isFunc[r][c]) continue;
        if (bitIdx >= totalCw * 8) break;
        const bit = grid[r][c] ^ (unmaskBit(fmt.mask, r, c) ? 1 : 0);
        raw[bitIdx >>> 3] = (raw[bitIdx >>> 3] << 1) | bit;
        bitIdx++;
      }
    }
  }

  // De-interleave blocks
  const numBlocks = g1 + g2;
  const blocks = [];
  for (let i = 0; i < g1; i++) blocks.push(new Uint8Array(d1 + ecLen));
  for (let i = 0; i < g2; i++) blocks.push(new Uint8Array(d2 + ecLen));

  let pos = 0;
  const maxData = Math.max(d1, d2);
  for (let i = 0; i < maxData; i++) {
    for (let b = 0; b < numBlocks; b++) {
      const dataLen = b < g1 ? d1 : d2;
      if (i < dataLen) blocks[b][i] = raw[pos++];
    }
  }
  for (let i = 0; i < ecLen; i++) {
    for (let b = 0; b < numBlocks; b++) {
      const dataLen = b < g1 ? d1 : d2;
      blocks[b][dataLen + i] = raw[pos++];
    }
  }

  // Reed-Solomon correct each block
  const dataStream = [];
  for (let b = 0; b < numBlocks; b++) {
    const dataLen = b < g1 ? d1 : d2;
    const corrected = rsCorrectBlock(blocks[b], ecLen);
    if (!corrected) return null;
    for (let i = 0; i < dataLen; i++) dataStream.push(corrected[i]);
  }

  return parseBitPayload(new Uint8Array(dataStream), ver);
}

function rsCorrectBlock(cw, ecLen) {
  const n = cw.length;
  const syndromes = new Uint8Array(ecLen);
  let hasErr = false;
  for (let i = 0; i < ecLen; i++) {
    let val = 0;
    const alpha = GF_EXP[i];
    for (let j = 0; j < n; j++) val = gfMul(val, alpha) ^ cw[j];
    syndromes[i] = val;
    if (val !== 0) hasErr = true;
  }
  if (!hasErr) return cw;

  // Berlekamp-Massey
  let C = [1];
  let B = [1];
  let L = 0;
  let m = 1;
  let b = 1;
  for (let k = 0; k < ecLen; k++) {
    let d = syndromes[k];
    for (let i = 1; i <= L; i++) d ^= gfMul(C[i], syndromes[k - i]);
    if (d === 0) {
      m++;
    } else {
      const T = C.slice();
      const coef = gfMul(d, gfInv(b));
      while (C.length < B.length + m) C.push(0);
      for (let i = 0; i < B.length; i++) C[i + m] ^= gfMul(coef, B[i]);
      if (2 * L <= k) {
        L = k + 1 - L;
        B = T;
        b = d;
        m = 1;
      } else {
        m++;
      }
    }
  }
  if (L > Math.floor(ecLen / 2)) return null;

  // Chien search
  const errPos = [];
  for (let i = 0; i < n; i++) {
    const xInv = GF_EXP[255 - i];
    let sum = 0;
    let xPow = 1;
    for (let j = 0; j < C.length; j++) {
      sum ^= gfMul(C[j], xPow);
      xPow = gfMul(xPow, xInv);
    }
    if (sum === 0) errPos.push(i);
  }
  if (errPos.length !== L) return null;

  // Forney algorithm
  const omega = new Uint8Array(ecLen);
  for (let i = 0; i < ecLen; i++) {
    let val = 0;
    for (let j = 0; j <= Math.min(i, C.length - 1); j++) {
      val ^= gfMul(C[j], syndromes[i - j]);
    }
    omega[i] = val;
  }

  const out = cw.slice();
  for (const pos of errPos) {
    const xInv = GF_EXP[255 - pos];
    let num = 0;
    let xp = 1;
    for (let i = 0; i < L; i++) {
      num ^= gfMul(omega[i], xp);
      xp = gfMul(xp, xInv);
    }
    let den = 0;
    xp = 1;
    for (let i = 1; i < C.length; i += 2) {
      den ^= gfMul(C[i], xp);
      xp = gfMul(xp, gfMul(xInv, xInv));
    }
    if (den === 0) return null;
    const errMag = gfMul(num, gfInv(den));
    out[n - 1 - pos] ^= errMag;
  }

  // Re-verify syndromes === 0
  for (let i = 0; i < ecLen; i++) {
    let val = 0;
    const alpha = GF_EXP[i];
    for (let j = 0; j < n; j++) val = gfMul(val, alpha) ^ out[j];
    if (val !== 0) return null;
  }
  return out;
}

function parseBitPayload(bytes, ver) {
  let bitPos = 0;
  const totalBits = bytes.length * 8;
  const readBits = (n) => {
    if (bitPos + n > totalBits) return -1;
    let v = 0;
    for (let i = 0; i < n; i++) {
      const b = (bytes[bitPos >>> 3] >>> (7 - (bitPos & 7))) & 1;
      v = (v << 1) | b;
      bitPos++;
    }
    return v;
  };

  const outBytes = [];
  const alphaChars = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';
  while (bitPos + 4 <= totalBits) {
    const mode = readBits(4);
    if (mode === 0) break;
    if (mode === 4) {
      // Byte mode
      const len = readBits(ver <= 9 ? 8 : 16);
      if (len < 0) return null;
      for (let i = 0; i < len; i++) {
        const b = readBits(8);
        if (b < 0) return null;
        outBytes.push(b);
      }
    } else if (mode === 2) {
      // Alphanumeric
      const len = readBits(ver <= 9 ? 9 : 11);
      if (len < 0) return null;
      let rem = len;
      while (rem >= 2) {
        const pair = readBits(11);
        if (pair < 0) return null;
        outBytes.push(alphaChars.charCodeAt(Math.floor(pair / 45)));
        outBytes.push(alphaChars.charCodeAt(pair % 45));
        rem -= 2;
      }
      if (rem === 1) {
        const single = readBits(6);
        if (single < 0) return null;
        outBytes.push(alphaChars.charCodeAt(single));
      }
    } else if (mode === 1) {
      // Numeric
      const len = readBits(ver <= 9 ? 10 : 12);
      if (len < 0) return null;
      let rem = len;
      while (rem >= 3) {
        const v = readBits(10);
        if (v < 0) return null;
        const s = String(v).padStart(3, '0');
        for (const ch of s) outBytes.push(ch.charCodeAt(0));
        rem -= 3;
      }
      if (rem === 2) {
        const v = readBits(7);
        if (v < 0) return null;
        for (const ch of String(v).padStart(2, '0')) outBytes.push(ch.charCodeAt(0));
      } else if (rem === 1) {
        const v = readBits(4);
        if (v < 0) return null;
        outBytes.push(String(v).charCodeAt(0));
      }
    } else if (mode === 7) {
      // ECI assignment header
      const first = readBits(8);
      if ((first & 0x80) !== 0) {
        if ((first & 0xc0) === 0x80) readBits(8);
        else readBits(16);
      }
    } else {
      break;
    }
  }

  if (outBytes.length === 0) return null;
  try {
    return new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(outBytes));
  } catch {
    return null;
  }
}
