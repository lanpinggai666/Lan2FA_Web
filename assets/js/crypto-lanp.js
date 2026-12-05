/**
 * Lan2FA Zero-Knowledge E2EE Module (.lanp v1 Binary Specification)
 * 100% byte-for-byte compatible with Lan2FA Windows (WinUI 3 + C++ CNG).
 *
 * Binary layout (60 + N bytes):
 *   0..7   (8B) : Magic 'L','A','N','P' + version 0x01, 0x00, 0x00, 0x00
 *   8..11  (4B) : uint32 LE PBKDF2 iterations (default 300000)
 *   12..27 (16B): Random Salt
 *   28..39 (12B): Random AES-GCM Nonce/IV
 *   40..55 (16B): AES-256-GCM Auth Tag (split from Web Crypto ciphertext||tag)
 *   56..59 (4B) : uint32 LE ciphertext length N
 *   60..   (NB) : AES-256-GCM Ciphertext
 * AAD: bytes[0..39] (first 40 bytes)
 * KDF: PBKDF2-HMAC-SHA256(passwordUtf8, salt, iterations, 256 bits)
 */

export const LANP_MAGIC = new Uint8Array([0x4c, 0x41, 0x4e, 0x50, 0x01, 0x00, 0x00, 0x00]);
export const LANP_HEADER_LEN = 60;
export const LANP_DEFAULT_ITERATIONS = 300000;

const enc = new TextEncoder();
const dec = new TextDecoder();

export function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const clean = String(b64 || '').replace(/\s+/g, '');
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
}

export function isLanpBinary(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < LANP_HEADER_LEN) return false;
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== LANP_MAGIC[i]) return false;
  }
  return true;
}

export function parseLanpHeader(bytes) {
  if (!isLanpBinary(bytes)) {
    throw new Error('无效的 .lanp v1 文件头');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const iterations = view.getUint32(8, true);
  if (iterations < 100000 || iterations > 5000000) {
    throw new Error('PBKDF2 迭代次数超出安全范围');
  }
  const salt = bytes.slice(12, 28);
  const nonce = bytes.slice(28, 40);
  const tag = bytes.slice(40, 56);
  const cipherLen = view.getUint32(56, true);
  if (LANP_HEADER_LEN + cipherLen !== bytes.length) {
    throw new Error('.lanp 密文长度校验失败，文件可能已损坏');
  }
  const aad = bytes.slice(0, 40);
  const ciphertext = bytes.slice(60, 60 + cipherLen);
  return { iterations, salt, nonce, tag, cipherLen, aad, ciphertext };
}

export async function importPbkdf2Key(password) {
  const pwBytes = enc.encode(password);
  return crypto.subtle.importKey(
    'raw',
    pwBytes,
    { name: 'PBKDF2' },
    false, // non-extractable
    ['deriveKey']
  );
}

export async function deriveAesKeyFromPbkdf2(pbkdf2Key, salt, iterations = LANP_DEFAULT_ITERATIONS) {
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations,
      hash: 'SHA-256',
    },
    pbkdf2Key,
    { name: 'AES-GCM', length: 256 },
    false, // non-extractable
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypts a plain vault JSON object into exact .lanp v1 binary bytes.
 * Accepts either a raw password string or a cached key descriptor ({ pbkdf2Key, aesKey, salt, iterations }).
 */
export async function encryptLanp(vaultObj, passwordOrKey) {
  const plaintext = enc.encode(JSON.stringify(vaultObj));
  let iterations = LANP_DEFAULT_ITERATIONS;
  let salt;
  let aesKey;
  let pbkdf2Key = null;

  if (typeof passwordOrKey === 'string') {
    salt = crypto.getRandomValues(new Uint8Array(16));
    pbkdf2Key = await importPbkdf2Key(passwordOrKey);
    aesKey = await deriveAesKeyFromPbkdf2(pbkdf2Key, salt, iterations);
  } else if (passwordOrKey && passwordOrKey.pbkdf2Key) {
    salt = crypto.getRandomValues(new Uint8Array(16));
    pbkdf2Key = passwordOrKey.pbkdf2Key;
    aesKey = await deriveAesKeyFromPbkdf2(pbkdf2Key, salt, iterations);
  } else if (passwordOrKey && passwordOrKey.aesKey && passwordOrKey.salt) {
    // Fallback when browser only stored derived AES-GCM key: reuse salt with fresh 96-bit random nonce
    salt = passwordOrKey.salt;
    iterations = passwordOrKey.iterations || LANP_DEFAULT_ITERATIONS;
    aesKey = passwordOrKey.aesKey;
  } else {
    throw new Error('缺少加密密码或密钥');
  }

  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const aad = new Uint8Array(40);
  aad.set(LANP_MAGIC, 0);
  const aadView = new DataView(aad.buffer);
  aadView.setUint32(8, iterations, true);
  aad.set(salt, 12);
  aad.set(nonce, 28);

  const encryptedBuf = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: nonce,
      additionalData: aad,
      tagLength: 128,
    },
    aesKey,
    plaintext
  );

  const encrypted = new Uint8Array(encryptedBuf);
  if (encrypted.length < 16) {
    throw new Error('AES-GCM 加密输出异常');
  }
  const cipherLen = encrypted.length - 16;
  const ciphertext = encrypted.subarray(0, cipherLen);
  const tag = encrypted.subarray(cipherLen);

  const out = new Uint8Array(LANP_HEADER_LEN + cipherLen);
  out.set(aad, 0);             // 0..39
  out.set(tag, 40);            // 40..55
  const outView = new DataView(out.buffer);
  outView.setUint32(56, cipherLen, true); // 56..59
  out.set(ciphertext, 60);     // 60..60+N-1

  return {
    bytes: out,
    salt,
    iterations,
    aesKey,
    pbkdf2Key,
  };
}

/**
 * Decrypts .lanp v1 binary bytes into parsed vault JSON object.
 * Accepts either a raw password string or a cached key descriptor ({ pbkdf2Key, aesKey, salt, iterations }).
 */
export async function decryptLanp(bytes, passwordOrKey) {
  const hdr = parseLanpHeader(bytes);
  let aesKey = null;
  let pbkdf2Key = null;

  if (typeof passwordOrKey === 'string') {
    pbkdf2Key = await importPbkdf2Key(passwordOrKey);
    aesKey = await deriveAesKeyFromPbkdf2(pbkdf2Key, hdr.salt, hdr.iterations);
  } else if (passwordOrKey) {
    // Fast path: cached AES key matches exact salt + iterations
    if (
      passwordOrKey.aesKey &&
      passwordOrKey.salt &&
      passwordOrKey.iterations === hdr.iterations &&
      bytesEqual(passwordOrKey.salt, hdr.salt)
    ) {
      aesKey = passwordOrKey.aesKey;
      pbkdf2Key = passwordOrKey.pbkdf2Key || null;
    } else if (passwordOrKey.pbkdf2Key) {
      // Cross-device revision with a fresh salt: derive on the fly from non-extractable PBKDF2 key
      pbkdf2Key = passwordOrKey.pbkdf2Key;
      aesKey = await deriveAesKeyFromPbkdf2(pbkdf2Key, hdr.salt, hdr.iterations);
    }
  }

  if (!aesKey) {
    throw new Error('KEY_MISMATCH');
  }

  // Web Crypto expects ciphertext || tag (16 bytes at end)
  const combined = new Uint8Array(hdr.cipherLen + 16);
  combined.set(hdr.ciphertext, 0);
  combined.set(hdr.tag, hdr.cipherLen);

  let plainBuf;
  try {
    plainBuf = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: hdr.nonce,
        additionalData: hdr.aad,
        tagLength: 128,
      },
      aesKey,
      combined
    );
  } catch {
    throw new Error('DECRYPT_FAILED');
  }

  const parsed = JSON.parse(dec.decode(plainBuf));
  if (!parsed || parsed.format !== 'Lan2FA') {
    throw new Error('解密内容格式不兼容 Lan2FA');
  }

  return {
    vault: parsed,
    salt: hdr.salt,
    iterations: hdr.iterations,
    aesKey,
    pbkdf2Key,
  };
}

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * IndexedDB Non-Extractable CryptoKey Store (Verify Once Per Device).
 * Never stores plaintext passwords. Cleared on logout / manual lock / password change.
 */
const IDB_NAME = 'Lan2FAKeyStore';
const IDB_STORE = 'keys';
const IDB_VERSION = 1;

function openKeyDb() {
  return new Promise((resolve, reject) => {
    if (!window.indexedDB) {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const req = indexedDB.open(IDB_NAME, IDB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(IDB_STORE)) {
        db.createObjectStore(IDB_STORE, { keyPath: 'scope' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function saveCachedKey(scope, { pbkdf2Key, aesKey, salt, iterations }) {
  try {
    const db = await openKeyDb();
    const record = {
      scope: String(scope),
      pbkdf2Key: pbkdf2Key || null,
      aesKey: aesKey || null,
      salt: salt ? new Uint8Array(salt) : null,
      iterations: iterations || LANP_DEFAULT_ITERATIONS,
      savedAt: Date.now(),
    };
    try {
      await idbPut(db, record);
    } catch {
      // Fallback if browser disallows structured clone of PBKDF2 key: store AES-GCM key only
      await idbPut(db, { ...record, pbkdf2Key: null });
    }
    db.close();
  } catch (e) {
    console.warn('[Lan2FA] Key cache skipped:', e);
  }
}

export async function loadCachedKey(scope) {
  try {
    const db = await openKeyDb();
    const rec = await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const req = tx.objectStore(IDB_STORE).get(String(scope));
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
    db.close();
    if (!rec) return null;
    if (rec.salt && !(rec.salt instanceof Uint8Array)) {
      rec.salt = new Uint8Array(rec.salt);
    }
    return rec;
  } catch {
    return null;
  }
}

export async function clearCachedKey(scope) {
  try {
    const db = await openKeyDb();
    await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      const req = tx.objectStore(IDB_STORE).delete(String(scope));
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
    });
    db.close();
  } catch {
    // ignore
  }
}

export async function clearAllCachedKeys() {
  try {
    const db = await openKeyDb();
    await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      const req = tx.objectStore(IDB_STORE).clear();
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
    });
    db.close();
  } catch {
    // ignore
  }
}

function idbPut(db, value) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readwrite');
    const req = tx.objectStore(IDB_STORE).put(value);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}
