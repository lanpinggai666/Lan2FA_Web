/**
 * Guest Cookie Chunked Storage (lan2fa_g_meta + lan2fa_g_0..N <= 3400B)
 * + Bidirectional LWW + Tombstone Merge Engine (100% aligned with Lan2FA Windows)
 * + Local UI Preferences
 */
import {
  base64ToBytes,
  bytesToBase64,
  decryptLanp,
  encryptLanp,
} from './crypto-lanp.js';
import { canonicalAlgorithm, generateUuidV4, normalizeBase32 } from './otp.js';

const COOKIE_META = 'lan2fa_g_meta';
const COOKIE_PREFIX = 'lan2fa_g_';
const CHUNK_SIZE = 3400; // Strictly <= 3500 bytes to satisfy all browsers' 4KB cookie cap
const MAX_COOKIE_AGE = 31536000; // 1 year
const TOMBSTONE_TTL_SEC = 90 * 86400; // 90 days
const PREFS_KEY = 'lan2fa_ui_prefs_v1';
const DEVICE_ID_KEY = 'lan2fa_device_id_v1';

export function lockModeRank(mode) {
  if (mode === 'sync_password') return 2;
  if (mode === 'password') return 1;
  return 0;
}

export function resolveVaultLockMode(vault) {
  if (!vault) return 'none';
  if (vault.lockMode === 'none' || vault.lockMode === 'password' || vault.lockMode === 'sync_password') {
    return vault.lockMode;
  }
  return vault.lockEnabled ? 'password' : 'none';
}

export function emptyVault(lockModeOrEnabled = 'none') {
  const mode = (lockModeOrEnabled === 'password' || lockModeOrEnabled === 'sync_password')
    ? lockModeOrEnabled
    : (lockModeOrEnabled === true ? 'password' : 'none');
  return {
    format: 'Lan2FA',
    version: 1,
    lockMode: mode,
    lockEnabled: mode !== 'none',
    accounts: [],
    tombstones: [],
  };
}

export function getOrCreateDeviceId() {
  let id = localStorage.getItem(DEVICE_ID_KEY);
  if (!id || !/^[a-zA-Z0-9._:-]{8,128}$/.test(id)) {
    id = 'web-' + generateUuidV4();
    localStorage.setItem(DEVICE_ID_KEY, id);
  }
  return id;
}

export function loadUiPrefs() {
  const defaults = {
    theme: 'system', // 'system' | 'light' | 'dark'
    hideCodes: true,
    previewNext: true,
    copyNoSpace: true,
    autoSync: true,
    appLockEnabled: false,
    autoLockMinutes: 0, // 0 = startup only
    sidebarCollapsed: false,
  };
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    if (!raw) return defaults;
    return { ...defaults, ...JSON.parse(raw) };
  } catch {
    return defaults;
  }
}

export function saveUiPrefs(prefs) {
  localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
}

/* ==================== Guest Chunked Cookie Storage ==================== */

function parseCookies() {
  const map = new Map();
  const raw = document.cookie || '';
  if (!raw) return map;
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    map.set(k, v);
  }
  return map;
}

function setRawCookie(name, value, maxAge = MAX_COOKIE_AGE) {
  const secure = location.protocol === 'https:' ? '; Secure' : '';
  document.cookie = `${name}=${value}; Path=/; Max-Age=${maxAge}; SameSite=Lax${secure}`;
}

function deleteRawCookie(name) {
  const secure = location.protocol === 'https:' ? '; Secure' : '';
  document.cookie = `${name}=; Path=/; Max-Age=0; SameSite=Lax${secure}`;
}

export function getGuestCookieMeta() {
  const map = parseCookies();
  const raw = map.get(COOKIE_META);
  if (!raw) return null;
  try {
    return JSON.parse(decodeURIComponent(raw));
  } catch {
    return null;
  }
}

export function hasGuestCookieData() {
  const meta = getGuestCookieMeta();
  return Boolean(meta && Number(meta.chunks) > 0);
}

export function isGuestCookieEncrypted() {
  const meta = getGuestCookieMeta();
  return Boolean(meta && meta.enc === 1);
}

export function clearGuestCookies() {
  const map = parseCookies();
  for (const key of map.keys()) {
    if (key === COOKIE_META || key.startsWith(COOKIE_PREFIX)) {
      deleteRawCookie(key);
    }
  }
}

/**
 * Reads raw guest payload from chunked cookies.
 * Returns { encrypted: boolean, vault?: object, lanpBytes?: Uint8Array, meta: object }
 */
export function readGuestCookieRaw() {
  const map = parseCookies();
  const meta = getGuestCookieMeta();
  if (!meta || !meta.chunks) {
    return { encrypted: false, vault: emptyVault(false), meta: null };
  }

  let joined = '';
  for (let i = 0; i < meta.chunks; i++) {
    const part = map.get(`${COOKIE_PREFIX}${i}`);
    if (part === undefined) {
      throw new Error('本地 Cookie 分片不完整，可能已被浏览器清理。');
    }
    joined += part;
  }

  // Convert URL-safe base64 back to standard base64
  const b64 = joined.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const bytes = base64ToBytes(padded);

  if (meta.enc === 1) {
    return { encrypted: true, lanpBytes: bytes, meta };
  }

  const text = new TextDecoder().decode(bytes);
  const vault = JSON.parse(text);
  return { encrypted: false, vault, meta };
}

/**
 * Writes guest vault into chunked cookies (<= 3400 bytes per chunk).
 * If guestLockKeyOrPassword is provided, encrypts with .lanp v1 AES-256-GCM first!
 */
export async function writeGuestCookieVault(vault, guestLockKeyOrPassword = null) {
  let rawBytes;
  let encFlag = 0;
  let encryptMeta = null;

  if (guestLockKeyOrPassword) {
    const res = await encryptLanp({ ...vault, lockMode: 'password', lockEnabled: true }, guestLockKeyOrPassword);
    rawBytes = res.bytes;
    encFlag = 1;
    encryptMeta = res;
  } else {
    rawBytes = new TextEncoder().encode(JSON.stringify({ ...vault, lockMode: 'none', lockEnabled: false }));
    encFlag = 0;
  }

  const b64url = bytesToBase64(rawBytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const totalChunks = Math.max(1, Math.ceil(b64url.length / CHUNK_SIZE));

  // Browser safety guard: warn if cookies approach ~12 chunks (~40KB)
  if (totalChunks > 14) {
    throw new Error('COOKIE_QUOTA_EXCEEDED');
  }

  const oldMeta = getGuestCookieMeta();
  const oldChunks = Number(oldMeta?.chunks || 0);

  for (let i = 0; i < totalChunks; i++) {
    const slice = b64url.slice(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE);
    setRawCookie(`${COOKIE_PREFIX}${i}`, slice);
  }
  // Remove leftover old chunks if payload shrank
  for (let i = totalChunks; i < oldChunks; i++) {
    deleteRawCookie(`${COOKIE_PREFIX}${i}`);
  }

  const metaObj = {
    v: 1,
    enc: encFlag,
    chunks: totalChunks,
    cnt: Array.isArray(vault.accounts) ? vault.accounts.length : 0,
    bytes: b64url.length,
    ts: Math.floor(Date.now() / 1000),
  };
  setRawCookie(COOKIE_META, encodeURIComponent(JSON.stringify(metaObj)));

  return { meta: metaObj, encryptMeta };
}

export async function decryptGuestCookieVault(passwordOrKey) {
  const raw = readGuestCookieRaw();
  if (!raw.encrypted) {
    return { vault: raw.vault, keyInfo: null };
  }
  const res = await decryptLanp(raw.lanpBytes, passwordOrKey);
  return { vault: res.vault, keyInfo: res };
}

/* ==================== LWW + Tombstone Bidirectional Merge ==================== */

function dedupeSignature(acc) {
  return [
    normalizeBase32(acc.secret),
    String(acc.type || 'totp').toLowerCase(),
    canonicalAlgorithm(acc.algorithm || 'SHA1'),
    String(acc.isSteam ? 5 : (Number(acc.digits) === 8 ? 8 : 6)),
    String(Number(acc.period) || 30),
    acc.isSteam ? '1' : '0',
  ].join('|');
}

export function mergeVaults(localVault, remoteVault) {
  const now = Math.floor(Date.now() / 1000);
  const cutoff = now - TOMBSTONE_TTL_SEC;

  const tombMap = new Map();
  for (const list of [localVault?.tombstones || [], remoteVault?.tombstones || []]) {
    for (const t of list) {
      if (!t || !t.id) continue;
      const deletedAt = Number(t.deletedAt) || 0;
      if (deletedAt < cutoff) continue; // Auto-prune tombstones older than 90 days
      const prev = tombMap.get(t.id) || 0;
      if (deletedAt > prev) tombMap.set(t.id, deletedAt);
    }
  }

  // Step 1: Merge by ID (LWW using updatedAt)
  const byId = new Map();
  for (const list of [localVault?.accounts || [], remoteVault?.accounts || []]) {
    for (const acc of list) {
      if (!acc || !acc.id || !acc.secret) continue;
      const updatedAt = Number(acc.updatedAt) || Number(acc.createdAt) || 0;
      const existing = byId.get(acc.id);
      if (!existing || updatedAt > (Number(existing.updatedAt) || 0)) {
        byId.set(acc.id, { ...acc, updatedAt });
      }
    }
  }

  // Step 2: Apply tombstones (deletedAt >= updatedAt wins)
  const alive = [];
  for (const [id, acc] of byId.entries()) {
    const delAt = tombMap.get(id);
    if (delAt !== undefined && delAt >= (Number(acc.updatedAt) || 0)) {
      continue;
    }
    alive.push(acc);
  }

  // Step 3: Cross-device duplicate secret deduplication
  const bySig = new Map();
  for (const acc of alive) {
    const sig = dedupeSignature(acc);
    const prev = bySig.get(sig);
    if (!prev) {
      bySig.set(sig, acc);
    } else {
      const prevTs = Number(prev.updatedAt) || 0;
      const curTs = Number(acc.updatedAt) || 0;
      const winner = curTs >= prevTs ? { ...acc } : { ...prev };
      const loser = curTs >= prevTs ? prev : acc;
      // Preserve favorite state if favorited on either side with same/newer edit
      if (curTs === prevTs) {
        winner.isFavorite = Boolean(prev.isFavorite || acc.isFavorite);
      }
      winner.createdAt = Math.min(Number(prev.createdAt) || now, Number(acc.createdAt) || now);
      // Record tombstone for dropped duplicate ID so it won't resurrect from other devices
      if (loser.id && loser.id !== winner.id) {
        tombMap.set(loser.id, Math.max(tombMap.get(loser.id) || 0, now));
      }
      bySig.set(sig, winner);
    }
  }

  const mergedAccounts = [...bySig.values()].sort((a, b) => (Number(a.createdAt) || 0) - (Number(b.createdAt) || 0));
  const mergedTombstones = [...tombMap.entries()].map(([id, deletedAt]) => ({ id, deletedAt }));

  const localMode = resolveVaultLockMode(localVault);
  const remoteMode = resolveVaultLockMode(remoteVault);
  const mergedLockMode = lockModeRank(localMode) >= lockModeRank(remoteMode) ? localMode : remoteMode;

  return {
    format: 'Lan2FA',
    version: 1,
    lockMode: mergedLockMode,
    lockEnabled: mergedLockMode !== 'none',
    accounts: mergedAccounts,
    tombstones: mergedTombstones,
  };
}
