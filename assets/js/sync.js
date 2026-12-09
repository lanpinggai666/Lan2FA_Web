/**
 * Lan2FA Cloud Sync Coordinator (Strict 3-State lock_mode: none < password < sync_password)
 * - none: passwordless encrypted sync using HKDF-wrapped per-user 256-bit vault_key
 * - password: App Lock password used directly as .lanp encryption password
 * - sync_password: Dedicated Sync Password (only active when a Windows client enables Windows Hello)
 */
import { ApiError, apiRequest } from './api.js';
import {
  base64ToBytes,
  bytesToBase64,
  clearCachedKey,
  decryptLanp,
  deriveAesKeyFromPbkdf2,
  encryptLanp,
  importPbkdf2Key,
  loadCachedKey,
  saveCachedKey,
  sha256Hex,
} from './crypto-lanp.js';

const SYNC_META_KEY = 'lan2fa_sync_meta_v1';
const UI_PREFS_KEY = 'lan2fa_ui_prefs_v1';

function isUnacknowledgedLockReset(remoteResetAt) {
  if (!remoteResetAt || remoteResetAt <= 0) return false;
  let lastHandled = 0;
  let lockSetAt = 0;
  try {
    const rawMeta = localStorage.getItem(SYNC_META_KEY);
    if (rawMeta) lastHandled = Number(JSON.parse(rawMeta).lastHandledResetAt || 0);
  } catch {
    lastHandled = 0;
  }
  try {
    const rawPrefs = localStorage.getItem(UI_PREFS_KEY);
    if (rawPrefs) lockSetAt = Number(JSON.parse(rawPrefs).appLockSetAt || 0);
  } catch {
    lockSetAt = 0;
  }
  return remoteResetAt > lastHandled && remoteResetAt >= lockSetAt;
}

function markLockResetHandled(remoteResetAt) {
  if (!remoteResetAt || remoteResetAt <= 0) return;
  try {
    const rawMeta = localStorage.getItem(SYNC_META_KEY);
    const meta = rawMeta ? JSON.parse(rawMeta) : {};
    meta.lastHandledResetAt = Number(remoteResetAt);
    meta.lastServerLockMode = 'none';
    localStorage.setItem(SYNC_META_KEY, JSON.stringify(meta));
  } catch {
    // ignore storage errors
  }
}
import {
  clearGuestCookies,
  emptyVault,
  getOrCreateDeviceId,
  lockModeRank,
  mergeVaults,
} from './storage.js';

export class CloudSyncEngine {
  constructor() {
    this.user = null;
    this.revision = 0;
    this.lockMode = 'none'; // 'none' | 'password' | 'sync_password'
    this.otherDevicesLockMode = 'none';
    this.lockRequired = false;
    this.vaultKey = null; // ONLY populated when lockMode === 'none' or downgrade verified
    this.lastSyncedAt = 0;
    this.unlockedKey = null; // { pbkdf2Key, aesKey, salt, iterations } in memory (non-extractable)
    this.syncing = false;
  }

  setUser(user) {
    if (!user) {
      this.user = null;
      this.revision = 0;
      this.lockMode = 'none';
      this.otherDevicesLockMode = 'none';
      this.lockRequired = false;
      this.vaultKey = null;
      this.unlockedKey = null;
      return;
    }
    this.user = user;
    this.revision = Number(user.revision || 0);
    this.lockMode = user.lock_mode || (user.lock_required ? 'sync_password' : 'none');
    this.otherDevicesLockMode = user.other_devices_lock_mode || 'none';
    this.lockRequired = this.lockMode !== 'none';
    this.vaultKey = this.lockMode === 'none' ? (user.vault_key || null) : null;
    this.lastSyncedAt = Number(user.updated_at || 0);
  }

  keyScope() {
    return this.user ? `cloud_user_${this.user.user_id}` : null;
  }

  isLoggedIn() {
    return Boolean(this.user && this.user.user_id);
  }

  isUnlocked() {
    return Boolean(this.unlockedKey && (this.unlockedKey.pbkdf2Key || this.unlockedKey.aesKey));
  }

  passwordLabel() {
    return this.lockMode === 'sync_password' ? '同步密码' : '应用锁密码';
  }

  async lockLocalCache() {
    const scope = this.keyScope();
    this.unlockedKey = null;
    if (scope) await clearCachedKey(scope);
  }

  async fetchRemoteVault() {
    return apiRequest('/api/v1/vault', { method: 'GET' });
  }

  async verifyRemoteState(requestVaultKey = false) {
    const url = requestVaultKey ? '/api/v1/auth/verify?request_vault_key=1' : '/api/v1/auth/verify';
    const res = await apiRequest(url, { method: 'GET' });
    this.revision = Number(res.revision || 0);
    this.lockMode = res.lock_mode || (res.lock_required ? 'sync_password' : 'none');
    this.otherDevicesLockMode = res.other_devices_lock_mode || 'none';
    this.lockRequired = this.lockMode !== 'none';
    this.lastSyncedAt = Number(res.updated_at || 0);
    if (res.vault_key) {
      this.vaultKey = res.vault_key;
    } else if (this.lockMode !== 'none') {
      this.vaultKey = null;
    }
    return res;
  }

  async _keyFromSecret(secretStr) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const pbkdf2Key = await importPbkdf2Key(secretStr);
    const aesKey = await deriveAesKeyFromPbkdf2(pbkdf2Key, salt);
    return { pbkdf2Key, aesKey, salt, iterations: 300000 };
  }

  /**
   * Attempts silent unlock without prompting:
   *  - lock_mode === 'none': automatically decrypts/initializes with server vault_key (NO prompt).
   *  - lock_mode === 'password' | 'sync_password': tries IndexedDB cached non-extractable CryptoKey.
   */
  async trySilentUnlock() {
    if (!this.isLoggedIn()) return { status: 'not_logged_in' };

    const remote = await this.fetchRemoteVault();
    this.revision = Number(remote.revision || 0);
    this.lockMode = remote.lock_mode || (remote.lock_required ? 'sync_password' : 'none');
    this.otherDevicesLockMode = remote.other_devices_lock_mode || 'none';
    this.lockRequired = this.lockMode !== 'none';
    this.lastSyncedAt = Number(remote.updated_at || 0);
    if (remote.vault_key && this.lockMode === 'none') {
      this.vaultKey = remote.vault_key;
    } else if (this.lockMode !== 'none') {
      this.vaultKey = null;
    }

    // Mode 1: lock_mode === 'none' -> passwordless encrypted sync using vault_key
    if (this.lockMode === 'none') {
      if (!this.vaultKey) {
        await this.verifyRemoteState(false);
      }
      if (this.vaultKey) {
        if (!remote.payload_b64 || this.revision === 0) {
          this.unlockedKey = await this._keyFromSecret(this.vaultKey);
          return { status: 'unlocked', vault: emptyVault('none'), remote };
        }
        try {
          const dec = await decryptLanp(base64ToBytes(remote.payload_b64), this.vaultKey);
          this.unlockedKey = {
            pbkdf2Key: dec.pbkdf2Key,
            aesKey: dec.aesKey,
            salt: dec.salt,
            iterations: dec.iterations,
          };
          return { status: 'unlocked', vault: dec.vault, remote };
        } catch {
          // Remote ciphertext doesn't match vault_key; fall through to cached key / prompt
        }
      }
    }

    // Mode 2 & 3: lock_mode === 'password' or 'sync_password' -> check IndexedDB cache
    const cached = await loadCachedKey(this.keyScope());
    if (!remote.payload_b64 || this.revision === 0) {
      if (cached && (cached.pbkdf2Key || cached.aesKey)) {
        this.unlockedKey = cached;
        return { status: 'unlocked', vault: emptyVault(this.lockMode), remote };
      }
      return { status: 'need_password', remote };
    }

    if (!cached) {
      return { status: 'need_password', remote };
    }

    try {
      const dec = await decryptLanp(base64ToBytes(remote.payload_b64), cached);
      this.unlockedKey = {
        pbkdf2Key: dec.pbkdf2Key || cached.pbkdf2Key || null,
        aesKey: dec.aesKey,
        salt: dec.salt,
        iterations: dec.iterations,
      };
      await saveCachedKey(this.keyScope(), this.unlockedKey);
      return { status: 'unlocked', vault: dec.vault, remote };
    } catch {
      await clearCachedKey(this.keyScope());
      return { status: 'need_password', remote };
    }
  }

  /**
   * Unlocks a locked cloud vault (password or sync_password) with user-entered password,
   * caches non-extractable CryptoKey in IndexedDB, and merges optional guest data.
   */
  async unlockWithPassword(password, {
    mergeSourceVault = null,
    clearGuestAfter = false,
    deviceLockMode = 'none',
    skipIdbCache = false,
  } = {}) {
    if (!this.isLoggedIn()) throw new Error('尚未登录');
    if (!password || password.length < 6) throw new Error('密码长度至少为 6 位');

    const remote = await this.fetchRemoteVault();
    this.revision = Number(remote.revision || 0);
    this.lockMode = remote.lock_mode || (remote.lock_required ? 'sync_password' : 'none');
    this.otherDevicesLockMode = remote.other_devices_lock_mode || 'none';
    this.lockRequired = this.lockMode !== 'none';

    let remoteVault = emptyVault(this.lockMode);
    let keyDesc;

    if (remote.payload_b64 && this.revision > 0) {
      const dec = await decryptLanp(base64ToBytes(remote.payload_b64), password);
      remoteVault = dec.vault;
      keyDesc = {
        pbkdf2Key: dec.pbkdf2Key,
        aesKey: dec.aesKey,
        salt: dec.salt,
        iterations: dec.iterations,
      };
    } else {
      const targetMode = this.lockMode !== 'none' ? this.lockMode : (deviceLockMode !== 'none' ? deviceLockMode : 'password');
      const initial = mergeSourceVault ? mergeVaults(mergeSourceVault, emptyVault(targetMode)) : emptyVault(targetMode);
      initial.lockMode = targetMode;
      initial.lockEnabled = targetMode !== 'none';
      const pushed = await this.pushVault(initial, {
        deviceLockMode,
        lockMode: targetMode,
        newPassword: password,
        skipIdbCache,
      });
      if (clearGuestAfter) clearGuestCookies();
      return { vault: pushed.vault, migrated: Boolean(clearGuestAfter) };
    }

    this.unlockedKey = keyDesc;
    if (skipIdbCache) {
      await clearCachedKey(this.keyScope());
    } else {
      await saveCachedKey(this.keyScope(), keyDesc);
    }

    if (mergeSourceVault && ((mergeSourceVault.accounts?.length || 0) > 0 || (mergeSourceVault.tombstones?.length || 0) > 0)) {
      const merged = mergeVaults(mergeSourceVault, remoteVault);
      const targetMode = lockModeRank(deviceLockMode) > lockModeRank(this.lockMode) ? deviceLockMode : this.lockMode;
      const pushed = await this.pushVault(merged, {
        deviceLockMode,
        lockMode: targetMode,
        skipIdbCache,
      });
      if (clearGuestAfter) clearGuestCookies();
      return { vault: pushed.vault, migrated: Boolean(clearGuestAfter) };
    }

    if (clearGuestAfter) clearGuestCookies();
    return { vault: remoteVault, migrated: false };
  }

  /**
   * Enables or changes Web App Lock password and re-encrypts cloud vault (lock_mode = 'password' unless remote is 'sync_password').
   */
  async enableOrChangeAppPassword(newAppPassword, currentVault) {
    if (!this.isLoggedIn()) throw new Error('尚未登录');
    // Pull & merge latest first if unlocked
    let merged = currentVault;
    if (this.isUnlocked()) {
      try {
        const synced = await this.syncNow(currentVault, 'password', { skipIdbCache: true });
        merged = synced.vault;
      } catch {
        // continue with local
      }
    }

    // If cloud is already 'sync_password' (Windows Hello on another device), do NOT overwrite sync_password;
    // keep cloud lock_mode = 'sync_password' and only record device_lock_mode = 'password'.
    if (this.lockMode === 'sync_password') {
      const pushed = await this.pushVault(merged, {
        deviceLockMode: 'password',
        lockMode: 'sync_password',
        skipIdbCache: true,
      });
      await clearCachedKey(this.keyScope());
      return { vault: pushed.vault, keptSyncPassword: true };
    }

    const pushed = await this.pushVault(merged, {
      deviceLockMode: 'password',
      lockMode: 'password',
      newPassword: newAppPassword,
      skipIdbCache: true,
    });
    await clearCachedKey(this.keyScope());
    return { vault: pushed.vault, keptSyncPassword: false };
  }

  /**
   * Disables Web App Lock after verifying password:
   *  - Calls GET /api/v1/auth/verify?request_vault_key=1
   *  - If other_devices_lock_mode === 'none' and vault_key returned -> re-encrypts with vault_key & downgrades cloud to 'none'.
   *  - Otherwise -> only updates this device's device_lock_mode = 'none', keeping cloud lock_mode intact.
   */
  async disableWebAppLock(currentPassword, currentVault) {
    if (!this.isLoggedIn()) throw new Error('尚未登录');

    // Verify password against current remote vault when cloud is locked
    const remote = await this.fetchRemoteVault();
    let merged = currentVault || emptyVault('none');
    if (remote.payload_b64 && Number(remote.revision || 0) > 0) {
      const verifyKey = (this.lockMode !== 'none') ? currentPassword : (this.unlockedKey || this.vaultKey);
      const dec = await decryptLanp(base64ToBytes(remote.payload_b64), verifyKey);
      merged = mergeVaults(merged, dec.vault);
      this.revision = Number(remote.revision);
      if (this.lockMode !== 'none') {
        this.unlockedKey = {
          pbkdf2Key: dec.pbkdf2Key,
          aesKey: dec.aesKey,
          salt: dec.salt,
          iterations: dec.iterations,
        };
      }
    }

    const verified = await this.verifyRemoteState(true);
    if (verified.other_devices_lock_mode === 'none' && verified.vault_key) {
      merged.lockMode = 'none';
      merged.lockEnabled = false;
      const pushed = await this.pushVault(merged, {
        deviceLockMode: 'none',
        lockMode: 'none',
        newPassword: verified.vault_key,
        skipIdbCache: true,
      });
      this.vaultKey = verified.vault_key;
      await clearCachedKey(this.keyScope());
      return { vault: pushed.vault, downgradedToNone: true };
    }

    // Other devices still have lock enabled -> keep cloud lock_mode, only report this device as 'none'
    const keepMode = verified.lock_mode !== 'none' ? verified.lock_mode : verified.other_devices_lock_mode;
    const pushed = await this.pushVault(merged, {
      deviceLockMode: 'none',
      lockMode: keepMode,
    });
    return { vault: pushed.vault, downgradedToNone: false };
  }

  /**
   * Pushes encrypted .lanp v1 vault to PUT /api/v1/vault with automatic 409 conflict merge & retry.
   */
  async pushVault(vaultObj, {
    deviceLockMode = null,
    lockMode = null,
    newPassword = null,
    skipIdbCache = false,
  } = {}) {
    if (!this.isLoggedIn()) throw new Error('尚未登录');
    const keyMaterial = newPassword || this.unlockedKey;
    if (!keyMaterial) throw new Error('NEED_UNLOCK');

    this.syncing = true;
    let targetDeviceMode = deviceLockMode || 'none';
    let targetLockMode = lockMode || this.lockMode || 'none';
    if (lockModeRank(targetDeviceMode) > lockModeRank(targetLockMode)) {
      targetLockMode = targetDeviceMode;
    }

    let currentVault = {
      format: 'Lan2FA',
      version: 1,
      lockMode: targetLockMode,
      lockEnabled: targetLockMode !== 'none',
      accounts: Array.isArray(vaultObj.accounts) ? vaultObj.accounts : [],
      tombstones: Array.isArray(vaultObj.tombstones) ? vaultObj.tombstones : [],
    };

    try {
      for (let attempt = 0; attempt < 3; attempt++) {
        currentVault.lockMode = targetLockMode;
        currentVault.lockEnabled = targetLockMode !== 'none';

        const encRes = await encryptLanp(currentVault, keyMaterial);
        const checksum = await sha256Hex(encRes.bytes);

        try {
          const res = await apiRequest('/api/v1/vault', {
            method: 'PUT',
            body: {
              base_revision: this.revision,
              device_id: getOrCreateDeviceId(),
              device_lock_mode: targetDeviceMode,
              lock_mode: targetLockMode,
              lock_enabled: targetLockMode !== 'none',
              checksum_sha256: checksum,
              payload_b64: bytesToBase64(encRes.bytes),
            },
          });

          this.revision = Number(res.revision);
          this.lastSyncedAt = Number(res.updated_at);
          this.lockMode = res.lock_mode || targetLockMode;
          this.otherDevicesLockMode = res.other_devices_lock_mode || 'none';
          this.lockRequired = this.lockMode !== 'none';
          if (this.lockMode !== 'none') this.vaultKey = null;

          this.unlockedKey = {
            pbkdf2Key: encRes.pbkdf2Key || this.unlockedKey?.pbkdf2Key || null,
            aesKey: encRes.aesKey,
            salt: encRes.salt,
            iterations: encRes.iterations,
          };
          if (this.lockMode !== 'none' && !skipIdbCache) {
            await saveCachedKey(this.keyScope(), this.unlockedKey);
          }

          return { vault: currentVault, revision: this.revision, updatedAt: this.lastSyncedAt };
        } catch (err) {
          if (err instanceof ApiError && err.status === 409 && err.data) {
            this.revision = Number(err.data.revision || 0);
            const srvMode = err.data.lock_mode || 'none';
            const srvOther = err.data.other_devices_lock_mode || 'none';
            this.lockMode = srvMode;
            this.otherDevicesLockMode = srvOther;
            this.lockRequired = srvMode !== 'none';

            // Escalate target lockMode if server/other device requires higher mode
            const minReq = lockModeRank(srvOther) >= lockModeRank(targetDeviceMode) ? srvOther : targetDeviceMode;
            if (lockModeRank(minReq) > lockModeRank(targetLockMode)) {
              targetLockMode = minReq;
            }
            if (lockModeRank(srvMode) > lockModeRank(targetLockMode)) {
              targetLockMode = srvMode;
            }

            if (err.data.payload_b64) {
              try {
                const dec = await decryptLanp(base64ToBytes(err.data.payload_b64), this.unlockedKey || keyMaterial);
                currentVault = mergeVaults(currentVault, dec.vault);
              } catch {
                // Cloud was upgraded to a password we haven't verified on this device yet
                this.unlockedKey = null;
                throw new Error('NEED_UNLOCK');
              }
            }
            continue;
          }
          throw err;
        }
      }
      throw new Error('同步版本冲突，请重试');
    } finally {
      this.syncing = false;
    }
  }

  /**
   * Pulls latest remote vault, merges with local state, and pushes if local had newer edits.
   */
  async syncNow(localVault, deviceLockMode = 'none', { skipIdbCache = false } = {}) {
    if (!this.isLoggedIn()) throw new Error('尚未登录');
    if (!this.isUnlocked()) throw new Error('NEED_UNLOCK');

    this.syncing = true;
    try {
      const remote = await this.fetchRemoteVault();
      const remoteRev = Number(remote.revision || 0);
      this.lockMode = remote.lock_mode || (remote.lock_required ? 'sync_password' : 'none');
      this.otherDevicesLockMode = remote.other_devices_lock_mode || 'none';
      this.lockRequired = this.lockMode !== 'none';
      this.lastSyncedAt = Number(remote.updated_at || 0);
      if (remote.vault_key && this.lockMode === 'none') this.vaultKey = remote.vault_key;

      const remoteResetAt = Number(remote.lock_reset_at || 0);
      let effDeviceLockMode = deviceLockMode;
      let lockResetToNone = false;
      if (this.lockMode === 'none' && remoteResetAt > 0) {
        if (deviceLockMode !== 'none' && isUnacknowledgedLockReset(remoteResetAt)) {
          effDeviceLockMode = 'none';
          lockResetToNone = true;
          if (this.vaultKey) {
            const pbkdf2Key = await importPbkdf2Key(this.vaultKey);
            this.unlockedKey = { pbkdf2Key, aesKey: null, salt: null, iterations: 300000 };
            await clearCachedKey(this.keyScope());
          }
          markLockResetHandled(remoteResetAt);
        } else if (deviceLockMode === 'none') {
          markLockResetHandled(remoteResetAt);
        }
      }

      const targetLockMode = lockModeRank(effDeviceLockMode) > lockModeRank(this.lockMode) ? effDeviceLockMode : this.lockMode;

      if (!remote.payload_b64 || remoteRev === 0) {
        this.revision = 0;
        const pushed = await this.pushVault(localVault, {
          deviceLockMode,
          lockMode: targetLockMode,
          skipIdbCache,
        });
        return { vault: pushed.vault, changed: true };
      }

      let dec;
      try {
        const keyToUse = (this.lockMode === 'none' && this.vaultKey) ? this.vaultKey : this.unlockedKey;
        dec = await decryptLanp(base64ToBytes(remote.payload_b64), keyToUse);
      } catch {
        this.unlockedKey = null;
        throw new Error('NEED_UNLOCK');
      }
      this.revision = remoteRev;

      const merged = mergeVaults(localVault, dec.vault);
      const remoteStr = JSON.stringify(dec.vault.accounts || []) + JSON.stringify(dec.vault.tombstones || []);
      const mergedStr = JSON.stringify(merged.accounts || []) + JSON.stringify(merged.tombstones || []);

      if (remoteStr !== mergedStr || targetLockMode !== this.lockMode) {
        const pushed = await this.pushVault(merged, {
          deviceLockMode: effDeviceLockMode,
          lockMode: targetLockMode,
          skipIdbCache,
        });
        return { vault: pushed.vault, changed: true, lockResetToNone };
      }
      return { vault: merged, changed: false, lockResetToNone };
    } finally {
      this.syncing = false;
    }
  }
}
