/**
 * Local 2FA OTP Engine (TOTP / HOTP / Steam Guard) + otpauth:// & Google Migration Parser + Pure-JS QR SVG Generator
 * All cryptographic computations execute purely in browser via Web Crypto API.
 */
import { matchProvider } from './providers.js';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEAM_ALPHABET = '23456789BCDFGHJKMNPQRTVWXY';

export function normalizeBase32(secret) {
  return String(secret || '')
    .toUpperCase()
    .replace(/[\s\-=]+/g, '')
    .replace(/[^A-Z2-7]/g, '');
}

export function base32Decode(input) {
  const clean = normalizeBase32(input);
  if (!clean) throw new Error('无效的 Base32 密钥');
  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) throw new Error('密钥包含非法 Base32 字符');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

function normalizeAlgorithm(alg) {
  const a = String(alg || 'SHA1').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (a === 'SHA256') return 'SHA-256';
  if (a === 'SHA512') return 'SHA-512';
  return 'SHA-1';
}

export function canonicalAlgorithm(alg) {
  const a = String(alg || 'SHA1').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (a === 'SHA256') return 'SHA256';
  if (a === 'SHA512') return 'SHA512';
  return 'SHA1';
}

async function computeHmacCounter(secretBytes, counterBigInt, algorithm) {
  const counterBytes = new Uint8Array(8);
  let c = BigInt(counterBigInt);
  for (let i = 7; i >= 0; i--) {
    counterBytes[i] = Number(c & 0xffn);
    c >>= 8n;
  }
  const key = await crypto.subtle.importKey(
    'raw',
    secretBytes,
    { name: 'HMAC', hash: { name: normalizeAlgorithm(algorithm) } },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, counterBytes);
  return new Uint8Array(sig);
}

export async function generateOtpCode(account, timeMs = Date.now(), stepOffset = 0) {
  const secretBytes = base32Decode(account.secret);
  const isHotp = String(account.type || 'totp').toLowerCase() === 'hotp';
  const period = Math.max(5, Number(account.period) || 30);
  const digits = Number(account.digits) === 8 ? 8 : 6;
  const isSteam = Boolean(account.isSteam);

  let counter;
  let remaining = period;
  if (isHotp) {
    counter = BigInt(Math.max(0, Number(account.counter) || 0) + stepOffset);
  } else {
    const epochSec = Math.floor(timeMs / 1000);
    counter = BigInt(Math.floor(epochSec / period) + stepOffset);
    remaining = period - (epochSec % period);
  }

  const alg = isSteam ? 'SHA1' : (account.algorithm || 'SHA1');
  const hmac = await computeHmacCounter(secretBytes, counter, alg);
  const offset = hmac[hmac.length - 1] & 0x0f;
  let binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  if (isSteam) {
    let code = '';
    for (let i = 0; i < 5; i++) {
      code += STEAM_ALPHABET[binary % STEAM_ALPHABET.length];
      binary = Math.floor(binary / STEAM_ALPHABET.length);
    }
    return { code, remaining, period };
  }

  const mod = 10 ** digits;
  const code = String(binary % mod).padStart(digits, '0');
  return { code, remaining, period };
}

export function formatCodeDisplay(code, isSteam = false) {
  if (!code) return '--- ---';
  if (isSteam || code.length === 5) return code;
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

export function createAccountObject(fields = {}) {
  const now = Math.floor(Date.now() / 1000);
  const issuer = String(fields.issuer || '').trim();
  const account = String(fields.account || '').trim();
  const matched = matchProvider(issuer, account);
  const isSteam = Boolean(fields.isSteam) || (issuer.toLowerCase() === 'steam' && Number(fields.digits) === 5);

  return {
    id: fields.id || generateUuidV4(),
    issuer: issuer || matched?.name || '未命名服务',
    account,
    secret: normalizeBase32(fields.secret || ''),
    type: String(fields.type || 'totp').toLowerCase() === 'hotp' ? 'hotp' : 'totp',
    algorithm: canonicalAlgorithm(fields.algorithm || 'SHA1'),
    digits: isSteam ? 5 : (Number(fields.digits) === 8 ? 8 : 6),
    period: Math.max(5, Math.min(300, Number(fields.period) || 30)),
    counter: Math.max(0, Number(fields.counter) || 0),
    isSteam,
    isFavorite: Boolean(fields.isFavorite),
    group: String(fields.group || matched?.group || '默认').trim() || '默认',
    colorHex: fields.colorHex || matched?.colorHex || '#0067C0',
    iconType: fields.iconType || (matched ? 'builtin' : 'auto'),
    iconValue: fields.iconValue !== undefined ? String(fields.iconValue) : (matched ? matched.id : ''),
    createdAt: Number(fields.createdAt) || now,
    updatedAt: Number(fields.updatedAt) || now,
  };
}

export function generateUuidV4() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map(x => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export function buildOtpAuthUri(acc) {
  const type = acc.type === 'hotp' ? 'hotp' : 'totp';
  const label = acc.issuer
    ? (acc.account ? `${acc.issuer}:${acc.account}` : acc.issuer)
    : (acc.account || 'Account');
  const params = new URLSearchParams();
  params.set('secret', normalizeBase32(acc.secret));
  if (acc.issuer) params.set('issuer', acc.issuer);
  params.set('algorithm', canonicalAlgorithm(acc.algorithm));
  params.set('digits', String(acc.isSteam ? 5 : (acc.digits || 6)));
  if (type === 'hotp') {
    params.set('counter', String(acc.counter || 0));
  } else {
    params.set('period', String(acc.period || 30));
  }
  if (acc.isSteam) {
    params.set('encoder', 'steam');
  }
  return `otpauth://${type}/${encodeURIComponent(label)}?${params.toString()}`;
}

export function parseOtpAuthUri(rawUri) {
  const str = String(rawUri || '').trim();
  if (!/^otpauth:\/\//i.test(str)) {
    throw new Error('不是有效的 otpauth:// 链接');
  }
  const url = new URL(str);
  const type = url.host.toLowerCase();
  if (type !== 'totp' && type !== 'hotp') {
    throw new Error(`不支持的 OTP 类型: ${type}`);
  }

  const rawLabel = decodeURIComponent(url.pathname.replace(/^\/+/, ''));
  let labelIssuer = '';
  let account = rawLabel;
  const colonIdx = rawLabel.indexOf(':');
  if (colonIdx !== -1) {
    labelIssuer = rawLabel.slice(0, colonIdx).trim();
    account = rawLabel.slice(colonIdx + 1).trim();
  }

  const secret = normalizeBase32(url.searchParams.get('secret') || '');
  if (!secret || secret.length < 8) {
    throw new Error('链接缺少有效的 Base32 secret');
  }

  const issuer = (url.searchParams.get('issuer') || labelIssuer || '').trim();
  const encoder = (url.searchParams.get('encoder') || '').toLowerCase();
  const isSteam = encoder === 'steam' || url.searchParams.get('steam') === '1';
  const digits = isSteam ? 5 : (Number(url.searchParams.get('digits')) === 8 ? 8 : 6);
  const period = Math.max(5, Number(url.searchParams.get('period')) || 30);
  const counter = Math.max(0, Number(url.searchParams.get('counter')) || 0);
  const algorithm = canonicalAlgorithm(url.searchParams.get('algorithm') || 'SHA1');

  return createAccountObject({
    issuer: issuer || (isSteam ? 'Steam' : ''),
    account,
    secret,
    type,
    algorithm,
    digits,
    period,
    counter,
    isSteam,
  });
}

/**
 * Pure-JS Protobuf parser for Google Authenticator `otpauth-migration://offline?data=...`
 */
export function parseGoogleMigrationUri(rawUri) {
  const str = String(rawUri || '').trim();
  if (!/^otpauth-migration:\/\//i.test(str)) {
    throw new Error('不是有效的 Google 迁移链接');
  }
  const url = new URL(str);
  const dataParam = url.searchParams.get('data');
  if (!dataParam) throw new Error('迁移链接缺少 data 参数');

  const b64 = dataParam.replace(/\s/g, '+').replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const binStr = atob(padded);
  const bytes = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);

  const accounts = [];
  let offset = 0;

  while (offset < bytes.length) {
    const [tag, nextOff] = readVarint(bytes, offset);
    offset = nextOff;
    const fieldNum = Number(tag >> 3n);
    const wireType = Number(tag & 7n);

    if (fieldNum === 1 && wireType === 2) {
      const [len, start] = readVarint(bytes, offset);
      const end = start + Number(len);
      const entry = parseMigrationEntry(bytes.subarray(start, end));
      if (entry) accounts.push(entry);
      offset = end;
    } else {
      offset = skipProtoField(bytes, offset, wireType);
    }
  }
  return accounts;
}

function parseMigrationEntry(buf) {
  const td = new TextDecoder();
  let offset = 0;
  let secretBytes = null;
  let name = '';
  let issuer = '';
  let algEnum = 1;
  let digitsEnum = 1;
  let typeEnum = 2;
  let counter = 0;

  while (offset < buf.length) {
    const [tag, nextOff] = readVarint(buf, offset);
    offset = nextOff;
    const fieldNum = Number(tag >> 3n);
    const wireType = Number(tag & 7n);

    if (wireType === 2) {
      const [len, start] = readVarint(buf, offset);
      const end = start + Number(len);
      const slice = buf.subarray(start, end);
      if (fieldNum === 1) secretBytes = slice;
      else if (fieldNum === 2) name = td.decode(slice);
      else if (fieldNum === 3) issuer = td.decode(slice);
      offset = end;
    } else if (wireType === 0) {
      const [val, next] = readVarint(buf, offset);
      const num = Number(val);
      if (fieldNum === 4) algEnum = num;
      else if (fieldNum === 5) digitsEnum = num;
      else if (fieldNum === 6) typeEnum = num;
      else if (fieldNum === 7) counter = num;
      offset = next;
    } else {
      offset = skipProtoField(buf, offset, wireType);
    }
  }

  if (!secretBytes || secretBytes.length === 0) return null;
  let accountName = name;
  let finalIssuer = issuer;
  if (!finalIssuer && name.includes(':')) {
    const idx = name.indexOf(':');
    finalIssuer = name.slice(0, idx).trim();
    accountName = name.slice(idx + 1).trim();
  }

  const algMap = { 0: 'SHA1', 1: 'SHA1', 2: 'SHA256', 3: 'SHA512' };
  const digits = digitsEnum === 2 ? 8 : 6;
  const type = typeEnum === 1 ? 'hotp' : 'totp';

  return createAccountObject({
    issuer: finalIssuer,
    account: accountName,
    secret: base32Encode(secretBytes),
    type,
    algorithm: algMap[algEnum] || 'SHA1',
    digits,
    period: 30,
    counter,
  });
}

function readVarint(buf, offset) {
  let result = 0n;
  let shift = 0n;
  while (offset < buf.length) {
    const b = BigInt(buf[offset++]);
    result |= (b & 0x7fn) << shift;
    if ((b & 0x80n) === 0n) return [result, offset];
    shift += 7n;
    if (shift > 70n) throw new Error('Protobuf varint overflow');
  }
  throw new Error('Unexpected EOF in protobuf');
}

function skipProtoField(buf, offset, wireType) {
  if (wireType === 0) return readVarint(buf, offset)[1];
  if (wireType === 1) return offset + 8;
  if (wireType === 2) {
    const [len, start] = readVarint(buf, offset);
    return start + Number(len);
  }
  if (wireType === 5) return offset + 4;
  throw new Error(`Unsupported protobuf wireType ${wireType}`);
}

/**
 * Multi-format text importer: otpauth://, otpauth-migration://, Lan2FA JSON, generic JSON arrays.
 */
export function parseImportText(text) {
  const raw = String(text || '').trim();
  if (!raw) return [];

  // Try JSON first
  if (raw.startsWith('{') || raw.startsWith('[')) {
    try {
      const parsed = JSON.parse(raw);
      const list = Array.isArray(parsed)
        ? parsed
        : (Array.isArray(parsed.accounts) ? parsed.accounts : (Array.isArray(parsed.entries) ? parsed.entries : []));
      const out = [];
      for (const item of list) {
        if (!item) continue;
        // Support Lan2FA format & Aegis/2FAS-like objects
        const sec = item.secret || item.info?.secret || item.otp?.secret || '';
        if (!normalizeBase32(sec)) continue;
        out.push(createAccountObject({
          id: item.id,
          issuer: item.issuer || item.service || item.name || '',
          account: item.account || item.label || item.note || '',
          secret: sec,
          type: item.type || item.otp?.tokenType || 'totp',
          algorithm: item.algorithm || item.info?.algo || item.otp?.algorithm || 'SHA1',
          digits: item.digits || item.info?.digits || item.otp?.digits || 6,
          period: item.period || item.info?.period || item.otp?.period || 30,
          counter: item.counter || item.info?.counter || 0,
          isSteam: Boolean(item.isSteam || item.type === 'steam'),
          isFavorite: Boolean(item.isFavorite),
          group: item.group || '',
          colorHex: item.colorHex || '',
          iconType: item.iconType,
          iconValue: item.iconValue,
          createdAt: item.createdAt,
          updatedAt: item.updatedAt,
        }));
      }
      if (out.length > 0) return out;
    } catch {
      // Fall through to line-by-line parsing
    }
  }

  const lines = raw.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  const results = [];
  for (const line of lines) {
    if (/^otpauth-migration:\/\//i.test(line)) {
      results.push(...parseGoogleMigrationUri(line));
    } else if (/^otpauth:\/\//i.test(line)) {
      results.push(parseOtpAuthUri(line));
    }
  }
  return results;
}

/* ============================================================================
 * Pure-JS Spec-Compliant QR Code SVG Encoder (Versions 1..14, Byte Mode, EC M)
 * Zero external dependencies — safe under strict CSP.
 * ========================================================================== */

// EC Level M parameters: [totalCodewords, ecCodewordsPerBlock, numBlocksGroup1, dataCwGroup1, numBlocksGroup2, dataCwGroup2]
const QR_M_TABLE = [
  null,
  [26, 10, 1, 16, 0, 0],
  [44, 16, 1, 28, 0, 0],
  [70, 26, 1, 44, 0, 0],
  [100, 18, 2, 32, 0, 0],
  [134, 24, 2, 43, 0, 0],
  [172, 16, 4, 27, 0, 0],
  [196, 18, 4, 31, 0, 0],
  [242, 22, 2, 38, 2, 39],
  [292, 22, 3, 36, 2, 37],
  [346, 26, 4, 43, 1, 44],
  [404, 30, 1, 50, 4, 51],
  [466, 22, 6, 36, 2, 37],
  [532, 22, 8, 37, 1, 38],
  [581, 24, 4, 40, 5, 41],
];

const ALIGN_POS = [
  [], [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34],
  [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50],
  [6, 30, 54], [6, 32, 58], [6, 34, 62], [6, 26, 46, 66],
];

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

function gfMul(a, b) {
  return (a === 0 || b === 0) ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data, ecLen) {
  const gen = rsGeneratorPoly(ecLen);
  const res = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ res[0];
    res.copyWithin(0, 1);
    res[ecLen - 1] = 0;
    for (let j = 0; j < ecLen; j++) {
      res[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return res;
}

export function generateQrMatrix(text) {
  const bytes = new TextEncoder().encode(String(text));
  let ver = 0;
  for (let v = 1; v < QR_M_TABLE.length; v++) {
    const [, , g1, d1, g2, d2] = QR_M_TABLE[v];
    const capBytes = g1 * d1 + g2 * d2;
    const headerBits = 4 + (v <= 9 ? 8 : 16);
    if (headerBits + bytes.length * 8 <= capBytes * 8) {
      ver = v;
      break;
    }
  }
  if (!ver) throw new Error('二维码内容过长');

  const [, ecLen, g1, d1, g2, d2] = QR_M_TABLE[ver];
  const totalData = g1 * d1 + g2 * d2;

  // Build bit stream: Byte mode (0100) + length + data + terminator + pad bytes
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  pushBits(0b0100, 4);
  pushBits(bytes.length, ver <= 9 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);
  const maxBits = totalData * 8;
  pushBits(0, Math.min(4, maxBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);
  const dataBytes = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    dataBytes.push(b);
  }
  const padSeq = [0xec, 0x11];
  let pi = 0;
  while (dataBytes.length < totalData) {
    dataBytes.push(padSeq[pi++ & 1]);
  }

  // Split blocks & compute RS EC
  const blocks = [];
  const ecs = [];
  let off = 0;
  for (let i = 0; i < g1; i++) {
    const blk = dataBytes.slice(off, off + d1);
    off += d1;
    blocks.push(blk);
    ecs.push(rsRemainder(blk, ecLen));
  }
  for (let i = 0; i < g2; i++) {
    const blk = dataBytes.slice(off, off + d2);
    off += d2;
    blocks.push(blk);
    ecs.push(rsRemainder(blk, ecLen));
  }

  const codewords = [];
  const maxD = Math.max(d1, d2);
  for (let i = 0; i < maxD; i++) {
    for (const blk of blocks) {
      if (i < blk.length) codewords.push(blk[i]);
    }
  }
  for (let i = 0; i < ecLen; i++) {
    for (const ec of ecs) codewords.push(ec[i]);
  }

  const size = ver * 4 + 17;
  const mat = Array.from({ length: size }, () => new Uint8Array(size));
  const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

  const setFunc = (r, c, v) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      mat[r][c] = v ? 1 : 0;
      isFunc[r][c] = 1;
    }
  };

  // Finder patterns + separators
  const drawFinder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = r0 + dr, c = c0 + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const d = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
        setFunc(r, c, d !== 2 && d !== 4);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Alignment patterns
  const pos = ALIGN_POS[ver];
  for (const r of pos) {
    for (const c of pos) {
      if (isFunc[r][c]) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          setFunc(r + dr, c + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
        }
      }
    }
  }

  // Reserve format info + dark module
  for (let i = 0; i <= 8; i++) {
    if (!isFunc[8][i]) setFunc(8, i, 0);
    if (!isFunc[i][8]) setFunc(i, 8, 0);
  }
  for (let i = 0; i < 8; i++) {
    setFunc(8, size - 1 - i, 0);
    setFunc(size - 1 - i, 8, 0);
  }
  setFunc(size - 8, 8, 1);

  // Version info for ver >= 7
  if (ver >= 7) {
    let rem = ver;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const vbits = (ver << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const bit = (vbits >>> i) & 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunc(b, a, bit);
      setFunc(a, b, bit);
    }
  }

  // Place data bits zigzag
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      const upward = ((right + 1) & 2) === 0;
      const r = upward ? (size - 1 - vert) : vert;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (isFunc[r][c]) continue;
        let bit = 0;
        if (bitIdx < totalBits) {
          bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        mat[r][c] = bit;
      }
    }
  }

  // Apply Mask 0 ((r + c) % 2 === 0) with EC Level M (00) format bits
  const bestMask = pickBestMask(mat, isFunc, size);
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (!isFunc[r][c] && maskFn(bestMask, r, c)) {
        mat[r][c] ^= 1;
      }
    }
  }

  // Write format bits: EC Level M = 0b00
  const fmtData = (0b00 << 3) | bestMask;
  let rem = fmtData;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  const fmtBits = ((fmtData << 10) | rem) ^ 0x5412;
  for (let i = 0; i <= 5; i++) mat[8][i] = (fmtBits >>> (14 - i)) & 1;
  mat[8][7] = (fmtBits >>> 8) & 1;
  mat[8][8] = (fmtBits >>> 7) & 1;
  mat[7][8] = (fmtBits >>> 6) & 1;
  for (let i = 9; i < 15; i++) mat[14 - i][8] = (fmtBits >>> (14 - i)) & 1;
  for (let i = 0; i < 8; i++) mat[8][size - 1 - i] = (fmtBits >>> i) & 1;
  for (let i = 0; i < 7; i++) mat[size - 1 - i][8] = (fmtBits >>> (14 - i)) & 1;
  mat[size - 8][8] = 1;

  return mat;
}

function maskFn(mask, r, c) {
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

function pickBestMask(mat, isFunc, size) {
  let best = 0;
  let minScore = Infinity;
  for (let m = 0; m < 8; m++) {
    let dark = 0;
    let penalty = 0;
    const grid = Array.from({ length: size }, (_, r) => {
      const row = new Uint8Array(size);
      for (let c = 0; c < size; c++) {
        const v = isFunc[r][c] ? mat[r][c] : (mat[r][c] ^ (maskFn(m, r, c) ? 1 : 0));
        row[c] = v;
        dark += v;
      }
      return row;
    });
    for (let r = 0; r < size; r++) {
      let run = 1;
      for (let c = 1; c < size; c++) {
        if (grid[r][c] === grid[r][c - 1]) run++;
        else { if (run >= 5) penalty += run - 2; run = 1; }
      }
      if (run >= 5) penalty += run - 2;
    }
    for (let c = 0; c < size; c++) {
      let run = 1;
      for (let r = 1; r < size; r++) {
        if (grid[r][c] === grid[r - 1][c]) run++;
        else { if (run >= 5) penalty += run - 2; run = 1; }
      }
      if (run >= 5) penalty += run - 2;
    }
    const ratio = Math.abs((dark * 100) / (size * size) - 50);
    penalty += Math.floor(ratio / 5) * 10;
    if (penalty < minScore) {
      minScore = penalty;
      best = m;
    }
  }
  return best;
}

export function renderQrSvg(text, quietZone = 3) {
  const mat = generateQrMatrix(text);
  const size = mat.length;
  const full = size + quietZone * 2;
  let d = '';
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (mat[r][c]) {
        d += `M${c + quietZone},${r + quietZone}h1v1h-1z`;
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${full} ${full}" shape-rendering="crispEdges"><rect width="${full}" height="${full}" fill="#FFFFFF"/><path d="${d}" fill="#111111"/></svg>`;
}
