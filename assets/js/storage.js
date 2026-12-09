/**
 * Guest Local Storage (localStorage `lan2fa_guest_vault_v2` — never transmitted in HTTP Cookie headers,
 * with automatic one-time migration & cleanup of legacy `lan2fa_g_*` cookies)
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

const LEGACY_COOKIE_META = 'lan2fa_g_meta';
const LEGACY_COOKIE_PREFIX = 'lan2fa_g_';
const GUEST_STORAGE_KEY = 'lan2fa_guest_vault_v2';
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
    appLockSetAt: 0,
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

/* ==================== Guest Local Storage (with Legacy Cookie Auto-Migration) ==================== */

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

function deleteLegacyCookie(name) {
  const secure = location.protocol === 'https:' ? '; Secure' : '';
  document.cookie = `${name}=; Path=/; Max-Age=0; SameSite=Lax${secure}`;
  // Also clear without Secure flag in case legacy cookie was created prior to HTTPS upgrade
  document.cookie = `${name}=; Path=/; Max-Age=0; SameSite=Lax`;
}

function purgeLegacyGuestCookiesOnly() {
  const map = parseCookies();
  for (const key of map.keys()) {
    if (key === LEGACY_COOKIE_META || key.startsWith(LEGACY_COOKIE_PREFIX)) {
      deleteLegacyCookie(key);
    }
  }
}

/**
 * One-time transparent migration from legacy chunked cookies to localStorage,
 * immediately deleting cookies so 2FA secrets are never sent in HTTP request headers.
 */
function migrateLegacyGuestCookiesIfNeeded() {
  const map = parseCookies();
  const rawMeta = map.get(LEGACY_COOKIE_META);
  if (!rawMeta) return;

  try {
    if (!localStorage.getItem(GUEST_STORAGE_KEY)) {
      const meta = JSON.parse(decodeURIComponent(rawMeta));
      if (meta && Number(meta.chunks) > 0) {
        let joined = '';
        let complete = true;
        for (let i = 0; i < Number(meta.chunks); i++) {
          const part = map.get(`${LEGACY_COOKIE_PREFIX}${i}`);
          if (part === undefined) {
            complete = false;
            break;
          }
          joined += part;
        }
        if (complete && joined) {
          const b64 = joined.replace(/-/g, '+').replace(/_/g, '/');
          const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
          const bytes = base64ToBytes(padded);
          const record = meta.enc === 1
            ? {
                v: 2,
                enc: 1,
                cnt: Number(meta.cnt || 0),
                bytes: bytes.length,
                ts: Number(meta.ts || Math.floor(Date.now() / 1000)),
                payload_b64: bytesToBase64(bytes),
              }
            : {
                v: 2,
                enc: 0,
                cnt: Number(meta.cnt || 0),
                bytes: bytes.length,
                ts: Number(meta.ts || Math.floor(Date.now() / 1000)),
                vault: JSON.parse(new TextDecoder().decode(bytes)),
              };
          localStorage.setItem(GUEST_STORAGE_KEY, JSON.stringify(record));
        }
      }
    }
  } catch {
    // ignore corrupt legacy cookies and still purge them below
  } finally {
    purgeLegacyGuestCookiesOnly();
  }
}

function readGuestStorageRecord() {
  migrateLegacyGuestCookiesIfNeeded();
  try {
    const raw = localStorage.getItem(GUEST_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

export function getGuestCookieMeta() {
  const rec = readGuestStorageRecord();
  if (!rec) return null;
  return {
    v: rec.v || 2,
    enc: rec.enc === 1 ? 1 : 0,
    chunks: 1,
    cnt: Number(rec.cnt || 0),
    bytes: Number(rec.bytes || 0),
    ts: Number(rec.ts || 0),
  };
}

export function hasGuestCookieData() {
  const rec = readGuestStorageRecord();
  if (!rec) return false;
  if (rec.enc === 1) return Boolean(rec.payload_b64);
  return Boolean(rec.vault && Array.isArray(rec.vault.accounts) && rec.vault.accounts.length > 0);
}

export function isGuestCookieEncrypted() {
  const rec = readGuestStorageRecord();
  return Boolean(rec && rec.enc === 1 && rec.payload_b64);
}

export function clearGuestCookies() {
  try {
    localStorage.removeItem(GUEST_STORAGE_KEY);
  } catch {
    // ignore
  }
  purgeLegacyGuestCookiesOnly();
}

/**
 * Reads guest payload from localStorage (never sent to server).
 * Returns { encrypted: boolean, vault?: object, lanpBytes?: Uint8Array, meta: object }
 */
export function readGuestCookieRaw() {
  const rec = readGuestStorageRecord();
  if (!rec) {
    return { encrypted: false, vault: emptyVault(false), meta: null };
  }
  const meta = {
    v: rec.v || 2,
    enc: rec.enc === 1 ? 1 : 0,
    chunks: 1,
    cnt: Number(rec.cnt || 0),
    bytes: Number(rec.bytes || 0),
    ts: Number(rec.ts || 0),
  };

  if (rec.enc === 1) {
    if (!rec.payload_b64) {
      throw new Error('本地加密存储数据损坏。');
    }
    return { encrypted: true, lanpBytes: base64ToBytes(rec.payload_b64), meta };
  }

  const vault = rec.vault && typeof rec.vault === 'object' ? rec.vault : emptyVault(false);
  return { encrypted: false, vault, meta };
}

/**
 * Writes guest vault purely into browser localStorage (never into HTTP Cookies).
 * If guestLockKeyOrPassword is provided, encrypts with .lanp v1 AES-256-GCM first!
 */
export async function writeGuestCookieVault(vault, guestLockKeyOrPassword = null) {
  let encFlag = 0;
  let encryptMeta = null;
  let record;
  const now = Math.floor(Date.now() / 1000);
  const cnt = Array.isArray(vault.accounts) ? vault.accounts.length : 0;

  if (guestLockKeyOrPassword) {
    const res = await encryptLanp({ ...vault, lockMode: 'password', lockEnabled: true }, guestLockKeyOrPassword);
    encFlag = 1;
    encryptMeta = res;
    const b64 = bytesToBase64(res.bytes);
    record = {
      v: 2,
      enc: 1,
      cnt,
      bytes: b64.length,
      ts: now,
      payload_b64: b64,
    };
  } else {
    const plainVault = { ...vault, lockMode: 'none', lockEnabled: false };
    const serialized = JSON.stringify(plainVault);
    encFlag = 0;
    record = {
      v: 2,
      enc: 0,
      cnt,
      bytes: serialized.length,
      ts: now,
      vault: plainVault,
    };
  }

  try {
    localStorage.setItem(GUEST_STORAGE_KEY, JSON.stringify(record));
  } catch {
    throw new Error('LOCAL_STORAGE_QUOTA_EXCEEDED');
  }
  // Ensure no legacy guest cookies remain
  purgeLegacyGuestCookiesOnly();

  const metaObj = {
    v: 2,
    enc: encFlag,
    chunks: 1,
    cnt,
    bytes: record.bytes,
    ts: now,
  };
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
