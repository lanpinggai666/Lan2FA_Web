/**
 * Lan2FA Web Authenticator & Cloud Sync Controller
 * Pure Vanilla ES2022, Zero innerHTML interpolation of user data, Custom FluentSelect dropdowns.
 */
import { apiRequest, CaptchaWidget, setCsrfToken } from './api.js';
import {
  base64ToBytes,
  clearCachedKey,
  decryptLanp,
  deriveAesKeyFromPbkdf2,
  encryptLanp,
  importPbkdf2Key,
  isLanpBinary,
  loadCachedKey,
} from './crypto-lanp.js';
import { closeAllDropdowns, createFluentSelect } from './dropdown.js';
import { iconSvg } from './icons.js';
import {
  buildOtpAuthUri,
  createAccountObject,
  formatCodeDisplay,
  generateOtpCode,
  normalizeBase32,
  parseImportText,
  renderQrSvg,
} from './otp.js';
import {
  getProviderById,
  getProviderIconUrl,
  matchProvider,
  PROVIDERS,
} from './providers.js';
import { decodeQrFromImageBlob, decodeQrFromVideo } from './qr-decoder.js';
import {
  clearGuestCookies,
  decryptGuestCookieVault,
  emptyVault,
  getGuestCookieMeta,
  hasGuestCookieData,
  isGuestCookieEncrypted,
  loadUiPrefs,
  mergeVaults,
  readGuestCookieRaw,
  saveUiPrefs,
  writeGuestCookieVault,
} from './storage.js';
import { CloudSyncEngine } from './sync.js';

/* ==================== Application State ==================== */

const bootstrap = JSON.parse(document.getElementById('lan2fa-bootstrap').textContent);
setCsrfToken(bootstrap.csrf_token);

const syncEngine = new CloudSyncEngine();
syncEngine.setUser(bootstrap.user);

const state = {
  route: location.hash === '#sync' ? 'sync' : 'all',
  search: '',
  selectedGroup: '全部',
  prefs: loadUiPrefs(),
  authConfig: bootstrap.auth || {},
  siteUrl: bootstrap.site_url || location.origin,
  vault: emptyVault('none'),
  guestKey: null,
  guestLocked: false,
  appLocked: false,
  syncPasswordFails: 0,
  promptedAccountPassword: false,
  revealedUntil: new Map(),
  liveCodes: new Map(),
  apiKeys: [],
  sessions: [],
  activeCameraStream: null,
  activeCameraTimer: null,
  lastActivityAt: Date.now(),
};

const GUEST_KEY_SCOPE = 'guest_local_lock';
const RING_CIRCUMFERENCE = 2 * Math.PI * 15;

function currentDeviceLockMode() {
  return state.prefs.appLockEnabled ? 'password' : 'none';
}

/* ==================== Theme & Icon Hydrator ==================== */

const darkMedia = window.matchMedia('(prefers-color-scheme: dark)');

function isDarkTheme() {
  if (state.prefs.theme === 'dark') return true;
  if (state.prefs.theme === 'light') return false;
  return darkMedia.matches;
}

function applyTheme() {
  const dark = isDarkTheme();
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) metaTheme.setAttribute('content', dark ? '#202020' : '#0067C0');
}

darkMedia.addEventListener('change', () => {
  if (state.prefs.theme === 'system') {
    applyTheme();
    renderCurrentView();
  }
});

function hydrateStaticIcons(root = document) {
  root.querySelectorAll('[data-icon]').forEach(node => {
    const name = node.getAttribute('data-icon');
    node.innerHTML = iconSvg(name);
  });
}

/* ==================== Safe DOM Helpers ==================== */

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') node.className = String(v);
    else if (k === 'text') node.textContent = String(v);
    else if (k === 'icon') node.innerHTML = iconSvg(v);
    else if (k === 'dataset' && typeof v === 'object') {
      for (const [dk, dv] of Object.entries(v)) node.dataset[dk] = String(dv);
    } else if (k.startsWith('on') && typeof v === 'function') {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (k === 'style' && typeof v === 'object') {
      Object.assign(node.style, v);
    } else if (v === true) {
      node.setAttribute(k, '');
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === 'string' || typeof child === 'number'
      ? document.createTextNode(String(child))
      : child);
  }
  return node;
}

function showToast(message, type = 'info') {
  const root = document.getElementById('toastRoot');
  const t = el('div', { class: `toast ${type}` },
    el('span', { icon: type === 'error' ? 'error' : (type === 'success' ? 'success' : 'info') }),
    el('span', { text: message })
  );
  root.appendChild(t);
  setTimeout(() => {
    t.style.opacity = '0';
    t.style.transition = 'opacity 180ms ease';
    setTimeout(() => t.remove(), 200);
  }, 2600);
}

function formatTime(unixSec) {
  if (!unixSec) return '从未';
  return new Date(unixSec * 1000).toLocaleString('zh-CN', { hour12: false });
}

/* ==================== Privacy Auto-Hide Engine ==================== */

function clearAllReveals(rerender = true) {
  if (state.revealedUntil.size === 0) return;
  state.revealedUntil.clear();
  if (rerender && (state.route === 'all' || state.route === 'favorites')) {
    refreshDisplayedCodesOnly();
  }
}

window.addEventListener('blur', () => clearAllReveals(true));
document.addEventListener('visibilitychange', () => {
  if (document.hidden) clearAllReveals(true);
});

/* ==================== Persistence (Guest Cookie vs Cloud Vault) ==================== */

async function applySyncResult(res, { silentToast = false } = {}) {
  state.vault = res.vault;
  if (res.lockResetToNone) {
    state.prefs.appLockEnabled = false;
    state.prefs.appLockSetAt = 0;
    saveUiPrefs(state.prefs);
    state.appLocked = false;
    await clearCachedKey(GUEST_KEY_SCOPE);
  }
  await recomputeAllCodes();
  updateChromeStatus();
  renderCurrentView();
  if (res.lockResetToNone) {
    showToast('已在其他端重置应用锁，全平台已关闭应用锁', 'success');
  } else if (!silentToast) {
    showToast(res.changed ? '同步完成' : '已是最新', 'success');
  }
}

async function persistVault({ forcePush = false } = {}) {
  if (syncEngine.isLoggedIn()) {
    if (!forcePush && !state.prefs.autoSync) {
      updateChromeStatus();
      return;
    }
    if (!syncEngine.isUnlocked()) {
      openSyncPasswordModal({ pendingSave: true });
      return;
    }
    try {
      updateChromeStatus();
      const devMode = currentDeviceLockMode();
      const res = await syncEngine.pushVault(state.vault, {
        deviceLockMode: devMode,
        lockMode: syncEngine.lockMode,
        skipIdbCache: Boolean(state.prefs.appLockEnabled),
      });
      state.vault = res.vault;
      updateChromeStatus();
      renderTopBanner();
    } catch (err) {
      if (err.message === 'NEED_UNLOCK') {
        openSyncPasswordModal({ pendingSave: true });
      } else if (err.status === 409 || err.code === 'conflict') {
        try {
          const synced = await syncEngine.syncNow(state.vault, currentDeviceLockMode(), {
            skipIdbCache: Boolean(state.prefs.appLockEnabled),
          });
          await applySyncResult(synced, { silentToast: true });
        } catch (syncErr) {
          showToast('同步冲突处理失败：' + syncErr.message, 'error');
        }
      } else {
        showToast('同步失败：' + err.message, 'error');
      }
    }
  } else {
    try {
      const keyOrNull = state.prefs.appLockEnabled ? state.guestKey : null;
      await writeGuestCookieVault(state.vault, keyOrNull);
      updateChromeStatus();
      renderTopBanner();
    } catch (err) {
      if (err.message === 'LOCAL_STORAGE_QUOTA_EXCEEDED' || err.message === 'COOKIE_QUOTA_EXCEEDED') {
        showToast('本地存储空间已满，请登录账号后同步保存', 'error');
      } else {
        showToast('本地保存失败：' + err.message, 'error');
      }
    }
  }
}

async function addAccounts(newAccounts) {
  if (!Array.isArray(newAccounts) || newAccounts.length === 0) {
    showToast('未识别到有效的验证码账户', 'error');
    return 0;
  }
  const incomingVault = {
    format: 'Lan2FA',
    version: 1,
    lockMode: state.vault.lockMode || 'none',
    lockEnabled: (state.vault.lockMode || 'none') !== 'none',
    accounts: newAccounts,
    tombstones: [],
  };
  const beforeCount = state.vault.accounts.length;
  state.vault = mergeVaults(state.vault, incomingVault);
  const added = Math.max(0, state.vault.accounts.length - beforeCount);
  await persistVault();
  await recomputeAllCodes();
  renderCurrentView();
  updateChromeStatus();
  showToast(added > 0 ? `已导入 ${added} 个账户` : `已合并 ${newAccounts.length} 个已有账户`, 'success');
  return added;
}

async function deleteAccount(accountId) {
  const now = Math.floor(Date.now() / 1000);
  state.vault.accounts = state.vault.accounts.filter(a => a.id !== accountId);
  state.vault.tombstones = (state.vault.tombstones || []).filter(t => t.id !== accountId);
  state.vault.tombstones.push({ id: accountId, deletedAt: now });
  state.revealedUntil.delete(accountId);
  state.liveCodes.delete(accountId);
  await persistVault();
  renderCurrentView();
  updateChromeStatus();
  showToast('已删除账户', 'success');
}

/* ==================== Live OTP Ticker ==================== */

let lastTickEpochSec = 0;

async function recomputeAllCodes() {
  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  let periodRolled = false;

  for (const acc of state.vault.accounts) {
    try {
      const period = Math.max(5, Number(acc.period) || 30);
      const step = acc.type === 'hotp' ? Number(acc.counter || 0) : Math.floor(nowSec / period);
      const prev = state.liveCodes.get(acc.id);
      if (prev && prev.step !== step && acc.type !== 'hotp') {
        periodRolled = true;
      }
      const cur = await generateOtpCode(acc, nowMs, 0);
      let nextCode = '';
      if (acc.type !== 'hotp' && state.prefs.previewNext && cur.remaining <= 5) {
        const nxt = await generateOtpCode(acc, nowMs, 1);
        nextCode = nxt.code;
      }
      state.liveCodes.set(acc.id, {
        code: cur.code,
        nextCode,
        remaining: cur.remaining,
        period: cur.period,
        step,
      });
    } catch {
      state.liveCodes.set(acc.id, { code: 'ERROR', nextCode: '', remaining: 0, period: 30, step: 0 });
    }
  }

  if (periodRolled) {
    state.revealedUntil.clear();
  } else {
    for (const [id, exp] of state.revealedUntil.entries()) {
      if (nowMs >= exp) state.revealedUntil.delete(id);
    }
  }
}

function refreshDisplayedCodesOnly() {
  const nowMs = Date.now();
  document.querySelectorAll('.otp-card[data-id]').forEach(card => {
    const id = card.dataset.id;
    const acc = state.vault.accounts.find(a => a.id === id);
    const live = state.liveCodes.get(id);
    if (!acc || !live) return;

    const isRevealed = !state.prefs.hideCodes || (state.revealedUntil.get(id) || 0) > nowMs;
    const digitsEl = card.querySelector('.otp-digits');
    if (digitsEl) {
      if (isRevealed) {
        digitsEl.textContent = formatCodeDisplay(live.code, acc.isSteam);
        digitsEl.classList.remove('masked');
      } else {
        digitsEl.textContent = acc.isSteam ? '•••••' : (acc.digits === 8 ? '•••• ••••' : '••• •••');
        digitsEl.classList.add('masked');
      }
    }

    const nextEl = card.querySelector('.otp-next-preview');
    if (nextEl) {
      if (acc.type !== 'hotp' && state.prefs.previewNext && live.remaining <= 5 && live.nextCode) {
        nextEl.textContent = isRevealed
          ? `下一组 ${formatCodeDisplay(live.nextCode, acc.isSteam)}`
          : '下一组 ••• •••';
      } else {
        nextEl.textContent = '';
      }
    }

    const ringEl = card.querySelector('.countdown-ring');
    if (ringEl && acc.type !== 'hotp') {
      const ratio = Math.max(0, Math.min(1, live.remaining / live.period));
      const offset = RING_CIRCUMFERENCE * (1 - ratio);
      const fg = ringEl.querySelector('.ring-fg');
      const sec = ringEl.querySelector('.countdown-sec');
      if (fg) fg.style.strokeDashoffset = offset.toFixed(2);
      if (sec) sec.textContent = String(live.remaining);
      ringEl.classList.toggle('danger', live.remaining <= 3);
      ringEl.classList.toggle('warn', live.remaining > 3 && live.remaining <= 7);
    }
  });
}

setInterval(async () => {
  if (state.prefs.appLockEnabled && state.prefs.autoLockMinutes > 0 && !state.appLocked) {
    const idleMs = Date.now() - state.lastActivityAt;
    if (idleMs >= state.prefs.autoLockMinutes * 60 * 1000) {
      engageAppLock();
      return;
    }
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (nowSec === lastTickEpochSec) {
    const nowMs = Date.now();
    let changed = false;
    for (const [id, exp] of state.revealedUntil.entries()) {
      if (nowMs >= exp) { state.revealedUntil.delete(id); changed = true; }
    }
    if (changed) refreshDisplayedCodesOnly();
    return;
  }
  lastTickEpochSec = nowSec;
  if (!state.appLocked && state.vault.accounts.length > 0) {
    await recomputeAllCodes();
    if (state.route === 'all' || state.route === 'favorites') {
      refreshDisplayedCodesOnly();
    }
  }
}, 250);

['pointerdown', 'keydown'].forEach(evt => {
  window.addEventListener(evt, () => { state.lastActivityAt = Date.now(); }, { passive: true });
});

/* ==================== Navigation & Shell Chrome ==================== */

function updateChromeStatus() {
  const count = state.vault.accounts.length;
  const navAllCount = document.getElementById('navAllCount');
  const mobCount = document.getElementById('mobileAllCount');
  if (navAllCount) navAllCount.textContent = String(count);
  if (mobCount) {
    mobCount.textContent = String(count);
    mobCount.hidden = count === 0;
  }

  const dot = document.getElementById('headerStatusDot');
  const text = document.getElementById('headerAccountText');
  const pill = document.getElementById('navSyncPill');
  const lockBtn = document.getElementById('btnQuickLock');

  if (lockBtn) lockBtn.hidden = !state.prefs.appLockEnabled;

  if (syncEngine.isLoggedIn()) {
    const label = syncEngine.user.display_name || syncEngine.user.email.split('@')[0];
    text.textContent = label;
    if (syncEngine.syncing) {
      dot.className = 'status-dot syncing';
      pill.textContent = '同步中';
      pill.className = 'nav-status-pill';
    } else if (!syncEngine.isUnlocked()) {
      dot.className = 'status-dot locked';
      pill.textContent = '待验证';
      pill.className = 'nav-status-pill warn';
    } else {
      dot.className = 'status-dot online';
      pill.textContent = '已同步';
      pill.className = 'nav-status-pill ok';
    }
  } else {
    text.textContent = '未登录';
    dot.className = 'status-dot';
    pill.textContent = '本地';
    pill.className = 'nav-status-pill';
  }
}

function renderTopBanner() {
  const mount = document.getElementById('topBannerMount');
  mount.innerHTML = '';

  if (syncEngine.isLoggedIn() && !syncEngine.isUnlocked()) {
    const pwLabel = syncEngine.passwordLabel();
    mount.appendChild(el('div', { class: 'banner-bar warn' },
      el('div', { class: 'banner-bar-text' },
        el('span', { icon: 'shield_lock' }),
        el('span', { text: `需要验证${pwLabel}以加载同步数据。` })
      ),
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        text: `验证${pwLabel}`,
        onClick: () => openSyncPasswordModal(),
      })
    ));
    return;
  }

  if (!syncEngine.isLoggedIn()) {
    const meta = getGuestCookieMeta();
    const count = state.vault.accounts.length;
    if (count > 0 && meta && meta.enc === 0 && !state.prefs.appLockEnabled) {
      mount.appendChild(el('div', { class: 'banner-bar info' },
        el('div', { class: 'banner-bar-text' },
          el('span', { icon: 'info' }),
          el('span', { text: '当前为访客模式，建议开启「应用锁」加密本地数据或登录账号开启端到端加密云同步。' })
        ),
        el('button', {
          type: 'button',
          class: 'btn btn-primary',
          text: state.authConfig.registration_enabled === false ? '登录' : '登录 / 注册',
          onClick: () => openLoginModal(),
        })
      ));
    }
  }
}

function navigate(route) {
  clearAllReveals(false);
  closeFlyout();
  closeAllDropdowns();
  state.route = route;
  document.querySelectorAll('.nav-item[data-route], .tab-btn[data-route]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.route === route);
  });
  renderCurrentView();
}

function renderCurrentView() {
  closeAllDropdowns();
  const mount = document.getElementById('viewMount');
  mount.innerHTML = '';
  mount.classList.remove('view-pane');
  void mount.offsetWidth;
  mount.classList.add('view-pane');

  renderTopBanner();

  if (state.route === 'all') renderCodesView(mount, false);
  else if (state.route === 'favorites') renderCodesView(mount, true);
  else if (state.route === 'import') renderImportView(mount);
  else if (state.route === 'sync') renderSyncView(mount);
  else if (state.route === 'settings') renderSettingsView(mount);
}

/* ==================== View 1 & 2: All Codes / Favorites ==================== */

function renderCodesView(mount, onlyFavorites) {
  const title = onlyFavorites ? '已收藏' : '全部验证码';

  const header = el('div', { class: 'page-header' },
    el('h1', { class: 'page-title', text: title }),
    el('div', { class: 'toolbar' },
      el('button', {
        type: 'button',
        class: 'btn',
        onClick: () => openCameraScanModal(),
      }, el('span', { icon: 'qr' }), el('span', { text: '扫码' })),
      el('button', {
        type: 'button',
        class: 'btn',
        onClick: () => document.getElementById('fileBatchImages').click(),
      }, el('span', { icon: 'images' }), el('span', { text: '图片导入' })),
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        onClick: () => openAccountModal(null),
      }, el('span', { icon: 'add' }), el('span', { text: '添加' })),
      el('button', {
        type: 'button',
        class: `btn btn-icon btn-privacy ${state.prefs.hideCodes ? 'active' : ''}`,
        title: state.prefs.hideCodes ? '隐藏验证码已开启' : '隐藏验证码已关闭',
        'aria-label': '切换隐藏验证码',
        onClick: () => {
          state.prefs.hideCodes = !state.prefs.hideCodes;
          saveUiPrefs(state.prefs);
          clearAllReveals(false);
          renderCurrentView();
        },
      }, el('span', { icon: state.prefs.hideCodes ? 'eye_off' : 'eye' }))
    )
  );
  mount.appendChild(header);

  const q = state.search.trim().toLowerCase();
  let list = state.vault.accounts.filter(acc => {
    if (onlyFavorites && !acc.isFavorite) return false;
    if (q) {
      const hay = `${acc.issuer} ${acc.account} ${acc.group}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const groups = ['全部', ...new Set(list.map(a => a.group || '默认'))];
  if (groups.length > 2) {
    if (!groups.includes(state.selectedGroup)) state.selectedGroup = '全部';
    mount.appendChild(el('div', { class: 'filter-chips' },
      ...groups.map(g => el('button', {
        type: 'button',
        class: `chip ${state.selectedGroup === g ? 'active' : ''}`,
        text: g,
        onClick: () => { state.selectedGroup = g; renderCurrentView(); },
      }))
    ));
    if (state.selectedGroup !== '全部') {
      list = list.filter(a => (a.group || '默认') === state.selectedGroup);
    }
  } else {
    state.selectedGroup = '全部';
  }

  if (list.length === 0) {
    mount.appendChild(el('div', { class: 'empty-state' },
      el('div', { class: 'empty-icon-box' }, el('span', { icon: 'lock' })),
      el('h2', {
        class: 'empty-title',
        text: q ? '无匹配结果' : (onlyFavorites ? '暂无收藏' : '暂无验证码'),
      }),
      el('p', {
        class: 'empty-desc',
        text: q ? '请更换关键词重试。' : (onlyFavorites ? '点击卡片星标可加入收藏。' : '点击上方按钮添加或导入验证码。'),
      }),
      !q ? el('button', {
        type: 'button',
        class: 'btn',
        text: onlyFavorites ? '返回全部验证码' : '去导入',
        onClick: () => navigate(onlyFavorites && state.vault.accounts.length > 0 ? 'all' : 'import'),
      }) : null
    ));
    return;
  }

  const grid = el('div', { class: 'cards-grid' });
  const dark = isDarkTheme();
  const nowMs = Date.now();

  for (const acc of list) {
    const live = state.liveCodes.get(acc.id) || { code: '------', nextCode: '', remaining: 30, period: 30 };
    const isRevealed = !state.prefs.hideCodes || (state.revealedUntil.get(acc.id) || 0) > nowMs;

    const tile = el('div', { class: 'provider-tile' });
    const iconUrl = getProviderIconUrl(acc.iconType, acc.iconValue, dark);
    if (iconUrl) {
      const img = el('img', { src: iconUrl, alt: '', loading: 'lazy' });
      img.addEventListener('error', () => {
        tile.innerHTML = '';
        tile.appendChild(el('div', {
          class: 'provider-fallback',
          style: { background: acc.colorHex || '#0067C0' },
          text: (acc.issuer || '?').slice(0, 2).toUpperCase(),
        }));
      });
      tile.appendChild(img);
    } else {
      tile.appendChild(el('div', {
        class: 'provider-fallback',
        style: { background: acc.colorHex || '#0067C0' },
        text: (acc.issuer || '?').slice(0, 2).toUpperCase(),
      }));
    }

    const digitsText = isRevealed
      ? formatCodeDisplay(live.code, acc.isSteam)
      : (acc.isSteam ? '•••••' : (acc.digits === 8 ? '•••• ••••' : '••• •••'));

    const nextText = (acc.type !== 'hotp' && state.prefs.previewNext && live.remaining <= 5 && live.nextCode)
      ? (isRevealed ? `下一组 ${formatCodeDisplay(live.nextCode, acc.isSteam)}` : '下一组 ••• •••')
      : '';

    const rightControls = el('div', { class: 'otp-right-controls' },
      el('button', {
        type: 'button',
        class: 'card-icon-btn',
        title: '复制',
        'aria-label': '复制验证码',
        onClick: (e) => {
          e.stopPropagation();
          copyAccountCode(acc);
        },
      }, el('span', { icon: 'copy' }))
    );

    if (acc.type === 'hotp') {
      rightControls.appendChild(el('button', {
        type: 'button',
        class: 'hotp-badge',
        title: '生成下一组',
        onClick: async (e) => {
          e.stopPropagation();
          acc.counter = (Number(acc.counter) || 0) + 1;
          acc.updatedAt = Math.floor(Date.now() / 1000);
          await recomputeAllCodes();
          refreshDisplayedCodesOnly();
          await persistVault();
          showToast('已更新计数', 'success');
        },
      }, el('span', { icon: 'refresh' }), el('span', { text: `#${acc.counter || 0}` })));
    } else {
      const ratio = Math.max(0, Math.min(1, live.remaining / live.period));
      const offset = RING_CIRCUMFERENCE * (1 - ratio);
      const ringClass = `countdown-ring${live.remaining <= 3 ? ' danger' : (live.remaining <= 7 ? ' warn' : '')}`;
      const ringWrap = el('div', { class: ringClass, title: `剩余 ${live.remaining} 秒` });
      ringWrap.innerHTML = `<svg viewBox="0 0 36 36" aria-hidden="true"><circle class="ring-bg" cx="18" cy="18" r="15"></circle><circle class="ring-fg" cx="18" cy="18" r="15" stroke-dasharray="${RING_CIRCUMFERENCE.toFixed(2)}" stroke-dashoffset="${offset.toFixed(2)}"></circle></svg>`;
      ringWrap.appendChild(el('span', { class: 'countdown-sec', text: String(live.remaining) }));
      rightControls.appendChild(ringWrap);
    }

    const card = el('article', { class: 'otp-card', dataset: { id: acc.id } },
      el('div', { class: 'otp-card-top' },
        tile,
        el('div', { class: 'otp-meta' },
          el('div', { class: 'otp-issuer', text: acc.issuer || '未命名' }),
          el('div', { class: 'otp-account', text: acc.account || (acc.isSteam ? 'Steam Guard' : acc.type.toUpperCase()) })
        ),
        el('div', { class: 'otp-card-actions' },
          el('button', {
            type: 'button',
            class: `card-icon-btn ${acc.isFavorite ? 'fav-active' : ''}`,
            title: acc.isFavorite ? '取消收藏' : '收藏',
            'aria-label': acc.isFavorite ? '取消收藏' : '收藏',
            onClick: async (e) => {
              e.stopPropagation();
              acc.isFavorite = !acc.isFavorite;
              acc.updatedAt = Math.floor(Date.now() / 1000);
              await persistVault();
              renderCurrentView();
            },
          }, el('span', { icon: acc.isFavorite ? 'star_filled' : 'star' })),
          el('button', {
            type: 'button',
            class: 'card-icon-btn',
            title: '更多',
            'aria-label': '更多',
            onClick: (e) => {
              e.stopPropagation();
              openCardFlyout(e.currentTarget, acc);
            },
          }, el('span', { icon: 'more' }))
        )
      ),
      el('div', { class: 'otp-card-bottom' },
        el('div', { class: 'otp-code-block' },
          el('button', {
            type: 'button',
            class: 'otp-code-btn',
            title: state.prefs.hideCodes ? '点击显示 5 秒' : '点击复制',
            onClick: () => {
              if (state.prefs.hideCodes) {
                const currentlyRevealed = (state.revealedUntil.get(acc.id) || 0) > Date.now();
                if (!currentlyRevealed) {
                  state.revealedUntil.set(acc.id, Date.now() + 5000);
                  refreshDisplayedCodesOnly();
                } else {
                  copyAccountCode(acc);
                }
              } else {
                copyAccountCode(acc);
              }
            },
          }, el('span', { class: `otp-digits${isRevealed ? '' : ' masked'}`, text: digitsText })),
          el('div', { class: 'otp-next-preview', text: nextText })
        ),
        rightControls
      )
    );

    grid.appendChild(card);
  }
  mount.appendChild(grid);
}

async function copyAccountCode(acc) {
  const live = state.liveCodes.get(acc.id);
  if (!live || !live.code || live.code === 'ERROR') return;
  const text = state.prefs.copyNoSpace ? live.code : formatCodeDisplay(live.code, acc.isSteam);
  try {
    await navigator.clipboard.writeText(text);
    showToast(`已复制「${acc.issuer}」验证码`, 'success');
  } catch {
    const ta = el('textarea', { style: { position: 'fixed', opacity: '0' } });
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    showToast(`已复制「${acc.issuer}」验证码`, 'success');
  }
}

/* ==================== Card Flyout Menu ==================== */

function closeFlyout() {
  document.getElementById('flyoutRoot').innerHTML = '';
}

function openCardFlyout(anchorEl, acc) {
  closeFlyout();
  closeAllDropdowns();
  const rect = anchorEl.getBoundingClientRect();
  const menu = el('div', { class: 'flyout-menu' },
    el('button', {
      type: 'button', class: 'flyout-item',
      onClick: () => { closeFlyout(); openAccountModal(acc); },
    }, el('span', { icon: 'edit' }), el('span', { text: '编辑' })),
    el('button', {
      type: 'button', class: 'flyout-item',
      onClick: () => { closeFlyout(); openQrDisplayModal(acc); },
    }, el('span', { icon: 'qr' }), el('span', { text: '显示二维码' })),
    el('button', {
      type: 'button', class: 'flyout-item',
      onClick: async () => {
        closeFlyout();
        try {
          await navigator.clipboard.writeText(buildOtpAuthUri(acc));
          showToast('已复制链接', 'success');
        } catch {
          showToast('复制失败', 'error');
        }
      },
    }, el('span', { icon: 'copy' }), el('span', { text: '复制 otpauth 链接' })),
    el('div', { class: 'flyout-sep' }),
    el('button', {
      type: 'button', class: 'flyout-item danger',
      onClick: () => { closeFlyout(); confirmDeleteAccount(acc); },
    }, el('span', { icon: 'delete' }), el('span', { text: '删除' }))
  );

  const root = document.getElementById('flyoutRoot');
  root.appendChild(menu);

  const mw = menu.offsetWidth || 180;
  const mh = menu.offsetHeight || 160;
  let left = rect.right - mw;
  let top = rect.bottom + 6;
  if (left < 10) left = 10;
  if (top + mh > window.innerHeight - 10) top = rect.top - mh - 6;
  menu.style.left = `${left}px`;
  menu.style.top = `${top}px`;
}

document.addEventListener('click', (e) => {
  if (!e.target.closest('.flyout-menu')) closeFlyout();
});

/* ==================== View 3: Import ==================== */

function renderImportView(mount) {
  mount.appendChild(el('div', { class: 'page-header' },
    el('h1', { class: 'page-title', text: '导入' }),
    el('div', { class: 'toolbar' },
      el('button', {
        type: 'button',
        class: 'btn',
        onClick: () => importFromClipboard(),
      }, el('span', { icon: 'paste' }), el('span', { text: '从剪贴板导入 (Ctrl+V)' }))
    )
  ));

  const stack = el('div', { class: 'setting-stack', style: { marginBottom: '16px' } },
    el('div', {
      class: 'setting-card clickable',
      onClick: () => openCameraScanModal(),
    },
      el('div', { class: 'setting-card-left' },
        el('div', { class: 'setting-icon' }, el('span', { icon: 'qr' })),
        el('div', { class: 'setting-text' },
          el('div', { class: 'setting-title', text: '摄像头扫码' }),
          el('div', { class: 'setting-desc', text: '扫描 otpauth 二维码或迁移码' })
        )
      ),
      el('span', { class: 'setting-hint', icon: 'chevron_right' })
    ),

    el('div', {
      class: 'setting-card clickable',
      onClick: () => document.getElementById('fileBatchImages').click(),
    },
      el('div', { class: 'setting-card-left' },
        el('div', { class: 'setting-icon' }, el('span', { icon: 'images' })),
        el('div', { class: 'setting-text' },
          el('div', { class: 'setting-title', text: '批量选择图片' }),
          el('div', { class: 'setting-desc', text: '选择或拖放包含二维码的图片' })
        )
      ),
      el('span', { class: 'setting-hint', text: '多选 / 拖放' })
    ),

    el('div', {
      class: 'setting-card clickable',
      onClick: () => document.getElementById('fileBackupImport').click(),
    },
      el('div', { class: 'setting-card-left' },
        el('div', { class: 'setting-icon' }, el('span', { icon: 'doc_up' })),
        el('div', { class: 'setting-text' },
          el('div', { class: 'setting-title', text: '导入备份文件' }),
          el('div', { class: 'setting-desc', text: '支持 .lanp、JSON、TXT 格式' })
        )
      ),
      el('span', { class: 'setting-hint', text: '.lanp / JSON / TXT' })
    )
  );
  mount.appendChild(stack);

  const ta = el('textarea', {
    class: 'fluent-textarea',
    id: 'importTextArea',
    placeholder: 'otpauth:// · otpauth-migration:// · JSON',
  });

  const pasteCard = el('div', { class: 'import-box-card' },
    el('div', { class: 'section-group-title', text: '粘贴链接 / 迁移码 / JSON' }),
    ta,
    el('div', { class: 'import-box-footer' },
      el('button', {
        type: 'button',
        class: 'btn',
        text: '手动添加',
        onClick: () => openAccountModal(null),
      }),
      el('div', { class: 'toolbar' },
        el('button', {
          type: 'button',
          class: 'btn',
          text: '清空',
          onClick: () => { ta.value = ''; },
        }),
        el('button', {
          type: 'button',
          class: 'btn btn-primary',
          text: '导入',
          onClick: async () => {
            try {
              const items = parseImportText(ta.value);
              const added = await addAccounts(items);
              if (added > 0 || items.length > 0) {
                ta.value = '';
                navigate('all');
              }
            } catch (err) {
              showToast('解析失败：' + err.message, 'error');
            }
          },
        })
      )
    )
  );
  mount.appendChild(pasteCard);

  [stack, pasteCard].forEach(zone => {
    zone.addEventListener('dragover', (e) => {
      e.preventDefault();
      pasteCard.classList.add('dragover');
    });
    zone.addEventListener('dragleave', () => pasteCard.classList.remove('dragover'));
    zone.addEventListener('drop', async (e) => {
      e.preventDefault();
      pasteCard.classList.remove('dragover');
      const files = [...(e.dataTransfer?.files || [])];
      if (!files.length) return;
      const imgs = files.filter(f => f.type.startsWith('image/'));
      const backups = files.filter(f => !f.type.startsWith('image/'));
      if (imgs.length) await processImageFiles(imgs);
      if (backups.length) await processBackupFile(backups[0]);
    });
  });
}

async function importFromClipboard() {
  try {
    if (navigator.clipboard?.read) {
      const items = await navigator.clipboard.read();
      for (const item of items) {
        const imgType = item.types.find(t => t.startsWith('image/'));
        if (imgType) {
          const blob = await item.getType(imgType);
          await processImageFiles([blob]);
          return;
        }
      }
    }
    const text = await navigator.clipboard.readText();
    if (!text.trim()) {
      showToast('剪贴板为空', 'error');
      return;
    }
    const accounts = parseImportText(text);
    if (accounts.length > 0) {
      await addAccounts(accounts);
      navigate('all');
    } else {
      const ta = document.getElementById('importTextArea');
      if (ta) ta.value = text;
      showToast('剪贴板中未找到有效内容', 'error');
    }
  } catch {
    showToast('请直接按 Ctrl+V 粘贴', 'error');
  }
}

document.addEventListener('paste', async (e) => {
  if (state.route !== 'import') return;
  if (document.activeElement?.tagName === 'TEXTAREA' || document.activeElement?.tagName === 'INPUT') {
    const items = [...(e.clipboardData?.items || [])];
    const imgItem = items.find(i => i.type.startsWith('image/'));
    if (!imgItem) return;
  }
  const items = [...(e.clipboardData?.items || [])];
  const imgItem = items.find(i => i.type.startsWith('image/'));
  if (imgItem) {
    e.preventDefault();
    const blob = imgItem.getAsFile();
    if (blob) await processImageFiles([blob]);
    return;
  }
  const text = e.clipboardData?.getData('text/plain') || '';
  if (text.trim() && document.activeElement?.tagName !== 'TEXTAREA') {
    const accs = parseImportText(text);
    if (accs.length > 0) {
      e.preventDefault();
      await addAccounts(accs);
      navigate('all');
    }
  }
});

async function processImageFiles(files) {
  let foundAccounts = [];
  for (const f of files) {
    try {
      const texts = await decodeQrFromImageBlob(f);
      for (const t of texts) {
        foundAccounts.push(...parseImportText(t));
      }
    } catch {
      // continue
    }
  }
  if (foundAccounts.length > 0) {
    await addAccounts(foundAccounts);
    navigate('all');
  } else {
    showToast('未识别到有效二维码', 'error');
  }
}

async function processBackupFile(file) {
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  if (isLanpBinary(bytes)) {
    openLanpImportPasswordModal(bytes, file.name);
    return;
  }
  try {
    const text = new TextDecoder().decode(bytes);
    const accs = parseImportText(text);
    if (accs.length > 0) {
      await addAccounts(accs);
      navigate('all');
    } else {
      showToast('文件中未找到有效数据', 'error');
    }
  } catch (err) {
    showToast('读取失败：' + err.message, 'error');
  }
}

/* ==================== View 4: Standalone Sync Page ==================== */

function renderSyncView(mount) {
  mount.appendChild(el('div', { class: 'page-header' },
    el('h1', { class: 'page-title', text: '同步' })
  ));

  if (!syncEngine.isLoggedIn()) {
    const count = state.vault.accounts.length;
    mount.appendChild(el('div', { class: 'sync-hero' },
      el('div', { class: 'sync-user-meta' },
        el('div', { class: 'avatar-circle' }, el('span', { icon: 'cloud' })),
        el('div', {},
          el('div', { style: { fontSize: '16px', fontWeight: '600' }, text: '未登录' }),
          el('div', { class: 'setting-desc', text: `当前本地保存 ${count} 个账户，登录后可在多设备间同步。` })
        )
      ),
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        text: state.authConfig.registration_enabled === false ? '登录' : '登录 / 注册',
        onClick: () => openLoginModal(),
      })
    ));
    return;
  }

  const user = syncEngine.user;
  const unlocked = syncEngine.isUnlocked();
  const initial = (user.display_name || user.email || 'U').slice(0, 1).toUpperCase();
  const pwLabel = syncEngine.passwordLabel();

  const heroActions = el('div', { class: 'toolbar' });
  if (!unlocked) {
    heroActions.appendChild(el('button', {
      type: 'button',
      class: 'btn btn-primary',
      text: `验证${pwLabel}`,
      onClick: () => openSyncPasswordModal(),
    }));
  } else {
    heroActions.appendChild(el('button', {
      type: 'button',
      class: 'btn btn-primary',
      onClick: async () => {
        try {
          const res = await syncEngine.syncNow(state.vault, currentDeviceLockMode(), {
            skipIdbCache: Boolean(state.prefs.appLockEnabled),
          });
          await applySyncResult(res);
        } catch (err) {
          if (err.message === 'NEED_UNLOCK') openSyncPasswordModal();
          else showToast('同步失败：' + err.message, 'error');
        }
      },
    }, el('span', { icon: 'sync' }), el('span', { text: '立即同步' })));
  }
  heroActions.appendChild(el('button', {
    type: 'button',
    class: 'btn btn-danger',
    onClick: () => performLogout(),
  }, el('span', { icon: 'sign_out' }), el('span', { text: '退出登录' })));

  mount.appendChild(el('div', { class: 'sync-hero' },
    el('div', { class: 'sync-user-meta' },
      el('div', { class: 'avatar-circle', text: initial }),
      el('div', {},
        el('div', { style: { fontSize: '16px', fontWeight: '600' }, text: user.display_name || user.email }),
        el('div', { class: 'setting-desc', text: user.email })
      )
    ),
    heroActions
  ));

  const modeText = syncEngine.lockMode === 'none'
    ? '免密加密同步'
    : (syncEngine.lockMode === 'password' ? '应用锁密码保护' : '同步密码保护（Windows Hello）');

  const deviceStatusText = syncEngine.lockMode === 'none'
    ? '已连接'
    : (unlocked ? '已验证' : '待验证');

  mount.appendChild(el('div', { class: 'sync-kv-grid' },
    el('div', { class: 'kv-card' },
      el('div', { class: 'kv-label', text: '同步版本' }),
      el('div', { class: 'kv-value', text: `v${syncEngine.revision}` })
    ),
    el('div', { class: 'kv-card' },
      el('div', { class: 'kv-label', text: '最近同步' }),
      el('div', { class: 'kv-value', style: { fontSize: '13.5px' }, text: formatTime(syncEngine.lastSyncedAt) })
    ),
    el('div', { class: 'kv-card' },
      el('div', { class: 'kv-label', text: '保护状态' }),
      el('div', { class: 'kv-value', style: { fontSize: '13.5px' }, text: modeText })
    ),
    el('div', { class: 'kv-card' },
      el('div', { class: 'kv-label', text: '当前设备' }),
      el('div', { class: 'kv-value', style: { fontSize: '14px' }, text: deviceStatusText })
    )
  ));

  // Sync Options
  const swAutoSync = createSwitch(state.prefs.autoSync, (v) => {
    state.prefs.autoSync = v;
    saveUiPrefs(state.prefs);
  });

  const syncStack = el('div', { class: 'setting-stack' },
    el('div', { class: 'setting-card' },
      el('div', { class: 'setting-card-left' },
        el('div', { class: 'setting-icon plain' }, el('span', { icon: 'cloud_sync' })),
        el('div', { class: 'setting-text' },
          el('div', { class: 'setting-title', text: '自动同步' }),
          el('div', { class: 'setting-desc', text: '新增、编辑或删除账户后自动上传' })
        )
      ),
      el('div', { class: 'setting-right' }, swAutoSync.el)
    )
  );

  // Strict rule: ONLY display "修改同步密码" card when lock_mode === 'sync_password'
  if (unlocked && syncEngine.lockMode === 'sync_password') {
    syncStack.appendChild(el('div', { class: 'setting-card' },
      el('div', { class: 'setting-card-left' },
        el('div', { class: 'setting-icon plain' }, el('span', { icon: 'key' })),
        el('div', { class: 'setting-text' },
          el('div', { class: 'setting-title', text: '修改同步密码' }),
          el('div', { class: 'setting-desc', text: '更改同步密码并重新加密云端数据' })
        )
      ),
      el('button', {
        type: 'button',
        class: 'btn',
        text: '修改',
        onClick: () => openChangeSyncPasswordModal(),
      })
    ));
  }

  if (unlocked && syncEngine.lockMode !== 'none') {
    syncStack.appendChild(el('div', { class: 'setting-card' },
      el('div', { class: 'setting-card-left' },
        el('div', { class: 'setting-icon plain' }, el('span', { icon: 'shield_lock' })),
        el('div', { class: 'setting-text' },
          el('div', { class: 'setting-title', text: '清除本设备密钥缓存' }),
          el('div', { class: 'setting-desc', text: `清除后下次访问需重新输入${pwLabel}` })
        )
      ),
      el('button', {
        type: 'button',
        class: 'btn',
        text: '清除',
        onClick: async () => {
          await syncEngine.lockLocalCache();
          state.vault = emptyVault('none');
          state.liveCodes.clear();
          updateChromeStatus();
          renderCurrentView();
          showToast('已清除本设备缓存', 'success');
        },
      })
    ));
  }

  mount.appendChild(el('div', { class: 'section-group' },
    el('div', { class: 'section-group-title', text: '同步设置' }),
    syncStack
  ));

  // Account Password & Third-party OAuth Binding Section
  const identities = Array.isArray(user.identities) ? user.identities : [];
  const googleBound = identities.find(i => i.provider === 'google');
  const msBound = identities.find(i => i.provider === 'microsoft');

  const accountStack = el('div', { class: 'setting-stack' },
    el('div', { class: 'setting-card' },
      el('div', { class: 'setting-card-left' },
        el('div', { class: 'setting-icon plain' }, el('span', { icon: 'key' })),
        el('div', { class: 'setting-text' },
          el('div', { class: 'setting-title', text: '账号密码' }),
          el('div', { class: 'setting-desc', text: user.has_password ? '已设置登录密码' : '未设置，请设置账号登录密码' })
        )
      ),
      el('button', {
        type: 'button',
        class: user.has_password ? 'btn' : 'btn btn-primary',
        text: user.has_password ? '修改密码' : '设置密码',
        onClick: () => openAccountPasswordModal(Boolean(user.has_password)),
      })
    )
  );

  if (state.authConfig.google_enabled || googleBound) {
    accountStack.appendChild(el('div', { class: 'setting-card' },
      el('div', { class: 'setting-card-left' },
        el('img', { src: '/assets/providers/google.svg', width: '20', height: '20', alt: '' }),
        el('div', { class: 'setting-text' },
          el('div', { class: 'setting-title', text: 'Google 账号' }),
          el('div', { class: 'setting-desc', text: googleBound ? `已绑定：${googleBound.email}` : '未绑定' })
        )
      ),
      googleBound
        ? el('button', {
          type: 'button',
          class: 'btn btn-danger',
          text: '解绑',
          onClick: () => unbindProvider('google'),
        })
        : el('a', {
          class: 'btn',
          href: '/auth/google?mode=bind&return_to=/%23sync',
          text: '绑定',
        })
    ));
  }

  if (state.authConfig.microsoft_enabled || msBound) {
    accountStack.appendChild(el('div', { class: 'setting-card' },
      el('div', { class: 'setting-card-left' },
        el('img', { src: '/assets/providers/microsoft.svg', width: '20', height: '20', alt: '' }),
        el('div', { class: 'setting-text' },
          el('div', { class: 'setting-title', text: 'Microsoft 账号' }),
          el('div', { class: 'setting-desc', text: msBound ? `已绑定：${msBound.email}` : '未绑定' })
        )
      ),
      msBound
        ? el('button', {
          type: 'button',
          class: 'btn btn-danger',
          text: '解绑',
          onClick: () => unbindProvider('microsoft'),
        })
        : el('a', {
          class: 'btn',
          href: '/auth/microsoft?mode=bind&return_to=/%23sync',
          text: '绑定',
        })
    ));
  }

  mount.appendChild(el('div', { class: 'section-group' },
    el('div', { class: 'section-group-title', text: '账号与登录方式' }),
    accountStack
  ));

  // Self-hosted API Keys section (only when enabled by admin)
  if (state.authConfig.api_key_enabled !== false) {
    const apiKeysContainer = el('div', { class: 'list-table-card', id: 'apiKeysList' },
      el('div', { class: 'list-row' }, el('span', { class: 'setting-desc', text: '加载中...' }))
    );
    const newKeyInput = el('input', {
      type: 'text',
      class: 'fluent-input',
      placeholder: '密钥名称（如：办公电脑）',
      style: { maxWidth: '280px' },
    });

    mount.appendChild(el('div', { class: 'section-group' },
      el('div', { class: 'section-group-title', text: 'API 密钥' }),
      el('div', { class: 'setting-card stack-mobile', style: { marginBottom: '10px' } },
        el('div', { class: 'setting-card-left' },
          el('div', { class: 'setting-icon plain' }, el('span', { icon: 'globe' })),
          el('div', { class: 'setting-text' },
            el('div', { class: 'setting-title', text: '服务器地址' }),
            el('div', { class: 'setting-desc' }, el('span', { class: 'mono-code', text: state.siteUrl }))
          )
        ),
        el('div', { class: 'setting-right' },
          el('button', {
            type: 'button',
            class: 'btn',
            text: '复制地址',
            onClick: async () => {
              await navigator.clipboard.writeText(state.siteUrl);
              showToast('已复制地址', 'success');
            },
          })
        )
      ),
      el('div', { class: 'setting-card stack-mobile', style: { marginBottom: '10px' } },
        newKeyInput,
        el('button', {
          type: 'button',
          class: 'btn btn-primary',
          onClick: async () => {
            try {
              const res = await apiRequest('/api/web/api-keys', {
                method: 'POST',
                body: { name: newKeyInput.value.trim() || 'Windows 客户端' },
              });
              newKeyInput.value = '';
              openOneTimeApiKeyModal(res);
              loadAccountSecurityLists();
            } catch (err) {
              showToast(err.message, 'error');
            }
          },
        }, el('span', { icon: 'add' }), el('span', { text: '创建密钥' }))
      ),
      apiKeysContainer
    ));
  }

  // OAuth Connected Devices
  const sessionsContainer = el('div', { class: 'list-table-card', id: 'sessionsList' },
    el('div', { class: 'list-row' }, el('span', { class: 'setting-desc', text: '加载中...' }))
  );
  mount.appendChild(el('div', { class: 'section-group' },
    el('div', { class: 'section-group-title', text: '已授权设备' }),
    sessionsContainer
  ));

  loadAccountSecurityLists();
}

async function unbindProvider(provider) {
  try {
    const res = await apiRequest(`/api/web/account/identities/${provider}`, { method: 'DELETE' });
    if (syncEngine.user) syncEngine.user.identities = res.identities || [];
    renderCurrentView();
    showToast('已解除绑定', 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function loadAccountSecurityLists() {
  try {
    const reqs = [apiRequest('/api/web/sessions')];
    const loadKeys = state.authConfig.api_key_enabled !== false;
    if (loadKeys) reqs.unshift(apiRequest('/api/web/api-keys'));
    const results = await Promise.all(reqs);
    if (loadKeys) {
      state.apiKeys = results[0].keys || [];
      state.sessions = results[1].sessions || [];
      renderApiKeysList();
    } else {
      state.sessions = results[0].sessions || [];
    }
    renderSessionsList();
  } catch {
    // ignore
  }
}

function renderApiKeysList() {
  const box = document.getElementById('apiKeysList');
  if (!box) return;
  box.innerHTML = '';
  if (state.apiKeys.length === 0) {
    box.appendChild(el('div', { class: 'list-row' },
      el('span', { class: 'setting-desc', text: '暂无 API 密钥。' })
    ));
    return;
  }
  for (const k of state.apiKeys) {
    box.appendChild(el('div', { class: 'list-row' },
      el('div', {},
        el('div', { style: { fontWeight: '500' }, text: k.name }),
        el('div', { class: 'setting-desc' },
          el('span', { class: 'mono-code', text: k.key_prefix }),
          ` · 最近使用：${k.last_used_at ? formatTime(k.last_used_at) : '未使用'}`
        )
      ),
      el('button', {
        type: 'button',
        class: 'btn btn-danger',
        text: '吊销',
        onClick: async () => {
          try {
            await apiRequest(`/api/web/api-keys/${k.id}`, { method: 'DELETE' });
            showToast('已吊销密钥', 'success');
            loadAccountSecurityLists();
          } catch (err) {
            showToast(err.message, 'error');
          }
        },
      })
    ));
  }
}

function renderSessionsList() {
  const box = document.getElementById('sessionsList');
  if (!box) return;
  box.innerHTML = '';
  if (state.sessions.length === 0) {
    box.appendChild(el('div', { class: 'list-row' },
      el('span', { class: 'setting-desc', text: '暂无已授权客户端会话。' })
    ));
    return;
  }
  for (const s of state.sessions) {
    box.appendChild(el('div', { class: 'list-row' },
      el('div', {},
        el('div', { style: { fontWeight: '500' }, text: `${s.device_name || '客户端'} (${s.client_id})` }),
        el('div', { class: 'setting-desc', text: `最近活动：${formatTime(s.last_used_at || s.created_at)} · IP: ${s.last_ip || '-'}` })
      ),
      el('button', {
        type: 'button',
        class: 'btn btn-danger',
        text: '吊销',
        onClick: async () => {
          try {
            await apiRequest(`/api/web/sessions/${s.id}`, { method: 'DELETE' });
            showToast('已吊销设备会话', 'success');
            loadAccountSecurityLists();
          } catch (err) {
            showToast(err.message, 'error');
          }
        },
      })
    ));
  }
}

/* ==================== View 5: Settings (Local Settings Only) ==================== */

function createSwitch(checked, onChange) {
  const input = el('input', { type: 'checkbox' });
  input.checked = Boolean(checked);
  const labelSpan = el('span', { class: 'switch-label', text: input.checked ? '开' : '关' });
  input.addEventListener('change', () => {
    labelSpan.textContent = input.checked ? '开' : '关';
    onChange(input.checked);
  });
  const wrap = el('label', { class: 'fluent-switch' },
    input,
    el('span', { class: 'switch-track' }),
    labelSpan
  );
  return { el: wrap, input, labelSpan };
}

function renderSettingsView(mount) {
  mount.appendChild(el('div', { class: 'page-header' },
    el('h1', { class: 'page-title', text: '设置' })
  ));

  // 1. 外观 (Custom FluentSelect)
  const themeDrop = createFluentSelect({
    ariaLabel: '选择主题',
    value: state.prefs.theme,
    options: [
      { value: 'system', label: '跟随系统' },
      { value: 'light', label: '浅色' },
      { value: 'dark', label: '深色' },
    ],
    onChange: (val) => {
      state.prefs.theme = val;
      saveUiPrefs(state.prefs);
      applyTheme();
    },
  });

  mount.appendChild(el('div', { class: 'section-group' },
    el('div', { class: 'section-group-title', text: '外观' }),
    el('div', { class: 'setting-stack' },
      el('div', { class: 'setting-card stack-mobile' },
        el('div', { class: 'setting-card-left' },
          el('div', { class: 'setting-icon plain' }, el('span', { icon: 'color' })),
          el('div', { class: 'setting-text' },
            el('div', { class: 'setting-title', text: '主题' }),
            el('div', { class: 'setting-desc', text: '浅色、深色或跟随系统' })
          )
        ),
        el('div', { class: 'setting-right' }, themeDrop.el)
      )
    )
  ));

  // 2. 行为
  const swHide = createSwitch(state.prefs.hideCodes, (v) => {
    state.prefs.hideCodes = v;
    saveUiPrefs(state.prefs);
    clearAllReveals(false);
  });
  const swPreview = createSwitch(state.prefs.previewNext, (v) => {
    state.prefs.previewNext = v;
    saveUiPrefs(state.prefs);
  });
  const swNoSpace = createSwitch(state.prefs.copyNoSpace, (v) => {
    state.prefs.copyNoSpace = v;
    saveUiPrefs(state.prefs);
  });

  mount.appendChild(el('div', { class: 'section-group' },
    el('div', { class: 'section-group-title', text: '行为' }),
    el('div', { class: 'setting-stack' },
      el('div', { class: 'setting-card' },
        el('div', { class: 'setting-card-left' },
          el('div', { class: 'setting-icon plain' }, el('span', { icon: 'eye_off' })),
          el('div', { class: 'setting-text' },
            el('div', { class: 'setting-title', text: '默认隐藏验证码' }),
            el('div', { class: 'setting-desc', text: '点复制静默复制，点掩码临时显示 5 秒' })
          )
        ),
        el('div', { class: 'setting-right' }, swHide.el)
      ),
      el('div', { class: 'setting-card' },
        el('div', { class: 'setting-card-left' },
          el('div', { class: 'setting-icon plain' }, el('span', { icon: 'clock' })),
          el('div', { class: 'setting-text' },
            el('div', { class: 'setting-title', text: '预览下一组验证码' }),
            el('div', { class: 'setting-desc', text: '剩余 ≤5 秒时提前显示下一组' })
          )
        ),
        el('div', { class: 'setting-right' }, swPreview.el)
      ),
      el('div', { class: 'setting-card' },
        el('div', { class: 'setting-card-left' },
          el('div', { class: 'setting-icon plain' }, el('span', { icon: 'copy' })),
          el('div', { class: 'setting-text' },
            el('div', { class: 'setting-title', text: '复制去除空格' }),
            el('div', { class: 'setting-desc', text: '复制为连续数字' })
          )
        ),
        el('div', { class: 'setting-right' }, swNoSpace.el)
      )
    )
  ));

  // 3. 安全保护 (Linked with 3-state cloud sync)
  const swLock = createSwitch(state.prefs.appLockEnabled, async (checked) => {
    const revertSwitch = () => {
      swLock.input.checked = state.prefs.appLockEnabled;
      swLock.labelSpan.textContent = state.prefs.appLockEnabled ? '开' : '关';
    };
    if (checked) {
      if (syncEngine.isLoggedIn()) {
        if (!syncEngine.isUnlocked()) {
          revertSwitch();
          showToast(`请先验证${syncEngine.passwordLabel()}`, 'error');
          return;
        }
        openWebAppPasswordModal({ isEdit: false, onCancel: revertSwitch });
      } else {
        openGuestLockSetupModal(revertSwitch);
      }
    } else {
      if (syncEngine.isLoggedIn()) {
        openDisableWebAppLockModal(revertSwitch);
      } else {
        openDisableGuestAppLockModal(revertSwitch);
      }
    }
  });

  const autoLockDrop = createFluentSelect({
    ariaLabel: '自动锁定时间',
    disabled: !state.prefs.appLockEnabled,
    value: String(state.prefs.autoLockMinutes || 0),
    options: [
      { value: '0', label: '仅启动时' },
      { value: '1', label: '1 分钟无操作' },
      { value: '5', label: '5 分钟无操作' },
      { value: '15', label: '15 分钟无操作' },
      { value: '30', label: '30 分钟无操作' },
    ],
    onChange: (val) => {
      state.prefs.autoLockMinutes = Number(val);
      saveUiPrefs(state.prefs);
    },
  });

  mount.appendChild(el('div', { class: 'section-group' },
    el('div', { class: 'section-group-title', text: '安全保护' }),
    el('div', { class: 'setting-stack' },
      el('div', { class: 'setting-card' },
        el('div', { class: 'setting-card-left' },
          el('div', { class: 'setting-icon plain' }, el('span', { icon: 'lock' })),
          el('div', { class: 'setting-text' },
            el('div', { class: 'setting-title', text: '应用锁' }),
            el('div', { class: 'setting-desc', text: '开启后启动或超时将锁定验证码' })
          )
        ),
        el('div', { class: 'setting-right' }, swLock.el)
      ),
      el('div', { class: 'setting-card' },
        el('div', { class: 'setting-card-left' },
          el('div', { class: 'setting-icon plain' }, el('span', { icon: 'key' })),
          el('div', { class: 'setting-text' },
            el('div', { class: 'setting-title', text: '应用密码' }),
            el('div', { class: 'setting-desc', text: state.prefs.appLockEnabled ? '已启用' : '未设置' })
          )
        ),
        el('button', {
          type: 'button',
          class: 'btn',
          text: state.prefs.appLockEnabled ? '修改密码' : '设置密码',
          onClick: () => {
            if (syncEngine.isLoggedIn()) {
              if (!syncEngine.isUnlocked()) {
                openSyncPasswordModal();
                return;
              }
              openWebAppPasswordModal({ isEdit: state.prefs.appLockEnabled });
            } else {
              openGuestLockSetupModal();
            }
          },
        })
      ),
      el('div', { class: 'setting-card stack-mobile' },
        el('div', { class: 'setting-card-left' },
          el('div', { class: 'setting-icon plain' }, el('span', { icon: 'clock' })),
          el('div', { class: 'setting-text' },
            el('div', { class: 'setting-title', text: '自动锁定' }),
            el('div', { class: 'setting-desc', text: '无操作超时后自动锁定' })
          )
        ),
        el('div', { class: 'setting-right' }, autoLockDrop.el)
      )
    )
  ));

  // 4. 备份
  mount.appendChild(el('div', { class: 'section-group' },
    el('div', { class: 'section-group-title', text: '备份' }),
    el('div', { class: 'setting-stack' },
      el('div', { class: 'setting-card' },
        el('div', { class: 'setting-card-left' },
          el('div', { class: 'setting-icon plain', style: { color: 'var(--status-ok)' } }, el('span', { icon: 'shield_check' })),
          el('div', { class: 'setting-text' },
            el('div', { class: 'setting-title', text: '导出加密备份 (.lanp)' }),
            el('div', { class: 'setting-desc', text: '设置密码后导出备份文件' })
          )
        ),
        el('button', {
          type: 'button',
          class: 'btn btn-primary',
          text: '导出备份',
          onClick: () => openExportLanpModal(),
        })
      )
    )
  ));

  if (syncEngine.user?.role === 'admin') {
    mount.appendChild(el('div', { class: 'section-group' },
      el('div', { class: 'section-group-title', text: '管理' }),
      el('div', { class: 'setting-stack' },
        el('div', { class: 'setting-card' },
          el('div', { class: 'setting-card-left' },
            el('div', { class: 'setting-icon plain' }, el('span', { icon: 'shield_lock' })),
            el('div', { class: 'setting-text' },
              el('div', { class: 'setting-title', text: '管理后台' }),
              el('div', { class: 'setting-desc', text: '站点配置与审计日志' })
            )
          ),
          el('a', { href: '/admin', class: 'btn', text: '打开' })
        )
      )
    ));
  }
}

/* ==================== Modal Infrastructure ==================== */

function closeModal() {
  stopCameraScanner();
  closeAllDropdowns();
  document.getElementById('modalRoot').innerHTML = '';
}

function showModal({ title, body, footer, onClose = null }) {
  closeModal();
  const backdrop = el('div', {
    class: 'modal-backdrop',
    onClick: (e) => {
      if (e.target === backdrop) {
        closeModal();
        if (onClose) onClose();
      }
    },
  },
    el('div', { class: 'modal-dialog', role: 'dialog', 'aria-modal': 'true' },
      el('div', { class: 'modal-header' },
        el('h2', { class: 'modal-title', text: title }),
        el('button', {
          type: 'button',
          class: 'btn btn-icon btn-ghost',
          'aria-label': '关闭',
          onClick: () => { closeModal(); if (onClose) onClose(); },
        }, el('span', { icon: 'dismiss' }))
      ),
      el('div', { class: 'modal-body' }, ...(Array.isArray(body) ? body : [body])),
      footer ? el('div', { class: 'modal-footer' }, ...(Array.isArray(footer) ? footer : [footer])) : null
    )
  );
  document.getElementById('modalRoot').appendChild(backdrop);
  return backdrop;
}

/* ==================== Add / Edit 2FA Account Modal (All Custom FluentSelect) ==================== */

function openAccountModal(existingAcc) {
  const isEdit = Boolean(existingAcc);
  const acc = existingAcc ? { ...existingAcc } : createAccountObject({});

  const issuerInput = el('input', { type: 'text', class: 'fluent-input', value: isEdit ? acc.issuer : '', placeholder: '例如：GitHub、Google' });
  const accountInput = el('input', { type: 'text', class: 'fluent-input', value: isEdit ? acc.account : '', placeholder: '例如：alice@example.com' });
  const secretInput = el('input', { type: 'text', class: 'fluent-input', value: isEdit ? acc.secret : '', placeholder: 'Base32 密钥', autocomplete: 'off' });
  const groupInput = el('input', { type: 'text', class: 'fluent-input', value: isEdit ? (acc.group || '默认') : '默认', placeholder: '分组名称' });

  const typeDrop = createFluentSelect({
    fullWidth: true,
    ariaLabel: '类型',
    value: acc.isSteam ? 'steam' : (acc.type === 'hotp' ? 'hotp' : 'totp'),
    options: [
      { value: 'totp', label: 'TOTP (基于时间)' },
      { value: 'hotp', label: 'HOTP (基于计数器)' },
      { value: 'steam', label: 'Steam Guard' },
    ],
  });

  const providerDrop = createFluentSelect({
    fullWidth: true,
    searchable: true,
    ariaLabel: '服务商模板',
    value: (acc.iconType === 'builtin' && getProviderById(acc.iconValue)) ? acc.iconValue : '',
    options: [
      { value: '', label: '自动匹配 / 自定义' },
      ...PROVIDERS.map(p => ({ value: p.id, label: `${p.name} (${p.group})` })),
    ],
    onChange: (val) => {
      const p = getProviderById(val);
      if (p) {
        if (!issuerInput.value.trim()) issuerInput.value = p.name;
        groupInput.value = p.group;
        if (p.id === 'steam') typeDrop.setValue('steam');
      }
    },
  });

  const algDrop = createFluentSelect({
    fullWidth: true,
    ariaLabel: '哈希算法',
    value: acc.algorithm || 'SHA1',
    options: [
      { value: 'SHA1', label: 'SHA-1' },
      { value: 'SHA256', label: 'SHA-256' },
      { value: 'SHA512', label: 'SHA-512' },
    ],
  });

  const digitsDrop = createFluentSelect({
    fullWidth: true,
    ariaLabel: '位数',
    value: String(acc.digits === 8 ? 8 : 6),
    options: [
      { value: '6', label: '6 位' },
      { value: '8', label: '8 位' },
    ],
  });

  const periodInput = el('input', { type: 'number', class: 'fluent-input', value: String(acc.period || 30), min: '5', max: '300' });
  const counterInput = el('input', { type: 'number', class: 'fluent-input', value: String(acc.counter || 0), min: '0' });

  const customLogoUrl = el('input', {
    type: 'url',
    class: 'fluent-input',
    value: acc.iconType === 'url' ? acc.iconValue : '',
    placeholder: 'HTTPS 图标链接或点击右侧上传',
  });
  let uploadedLogoData = acc.iconType === 'data' ? acc.iconValue : '';

  const logoUploadBtn = el('button', {
    type: 'button',
    class: 'btn',
    text: '上传图标',
    onClick: () => {
      const inp = document.getElementById('fileCustomLogo');
      inp.onchange = () => {
        const f = inp.files?.[0];
        if (!f) return;
        if (!['image/png', 'image/jpeg', 'image/webp'].includes(f.type)) {
          showToast('仅支持 PNG、JPEG、WebP 格式图标', 'error');
          inp.value = '';
          return;
        }
        if (f.size > 60 * 1024) {
          showToast('图标文件需小于 60KB', 'error');
          inp.value = '';
          return;
        }
        const reader = new FileReader();
        reader.onload = () => {
          uploadedLogoData = String(reader.result || '');
          customLogoUrl.value = '[已选择本地图片]';
          showToast('已加载图标', 'success');
        };
        reader.readAsDataURL(f);
        inp.value = '';
      };
      inp.click();
    },
  });

  const alertEl = el('div', { class: 'inline-alert alert-error', hidden: true });

  showModal({
    title: isEdit ? '编辑账户' : '添加验证码',
    body: [
      alertEl,
      el('div', { class: 'form-field' }, el('label', { text: '服务商模板' }), providerDrop.el),
      el('div', { class: 'form-row-2' },
        el('div', { class: 'form-field' }, el('label', { text: '服务名称 *' }), issuerInput),
        el('div', { class: 'form-field' }, el('label', { text: '账号' }), accountInput)
      ),
      el('div', { class: 'form-field' }, el('label', { text: '密钥 (Base32) *' }), secretInput),
      el('div', { class: 'form-row-2' },
        el('div', { class: 'form-field' }, el('label', { text: '类型' }), typeDrop.el),
        el('div', { class: 'form-field' }, el('label', { text: '分组' }), groupInput)
      ),
      el('div', { class: 'form-row-2' },
        el('div', { class: 'form-field' }, el('label', { text: '算法' }), algDrop.el),
        el('div', { class: 'form-field' }, el('label', { text: '位数' }), digitsDrop.el)
      ),
      el('div', { class: 'form-row-2' },
        el('div', { class: 'form-field' }, el('label', { text: '周期 (秒)' }), periodInput),
        el('div', { class: 'form-field' }, el('label', { text: 'HOTP 计数' }), counterInput)
      ),
      el('div', { class: 'form-field' },
        el('label', { text: '自定义图标（可选）' }),
        el('div', { class: 'otp-send-row' }, customLogoUrl, logoUploadBtn)
      ),
    ],
    footer: [
      el('button', { type: 'button', class: 'btn', text: '取消', onClick: closeModal }),
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        text: isEdit ? '保存' : '添加',
        onClick: async () => {
          const cleanSecret = normalizeBase32(secretInput.value);
          if (!issuerInput.value.trim()) {
            alertEl.textContent = '请填写服务名称';
            alertEl.hidden = false;
            return;
          }
          if (!cleanSecret || cleanSecret.length < 8) {
            alertEl.textContent = '请填写有效的 Base32 密钥';
            alertEl.hidden = false;
            return;
          }

          const tVal = typeDrop.getValue();
          const isSteam = tVal === 'steam';
          const selectedProvider = getProviderById(providerDrop.getValue()) || matchProvider(issuerInput.value, accountInput.value);
          let iconType = 'auto';
          let iconValue = '';
          const urlVal = customLogoUrl.value.trim();
          if (uploadedLogoData && urlVal === '[已选择本地图片]') {
            iconType = 'data';
            iconValue = uploadedLogoData;
          } else if (/^https:\/\//i.test(urlVal)) {
            iconType = 'url';
            iconValue = urlVal;
          } else if (selectedProvider) {
            iconType = 'builtin';
            iconValue = selectedProvider.id;
          }

          const now = Math.floor(Date.now() / 1000);
          const updated = createAccountObject({
            id: isEdit ? acc.id : undefined,
            issuer: issuerInput.value.trim(),
            account: accountInput.value.trim(),
            secret: cleanSecret,
            type: tVal === 'hotp' ? 'hotp' : 'totp',
            algorithm: algDrop.getValue(),
            digits: isSteam ? 5 : Number(digitsDrop.getValue()),
            period: Number(periodInput.value) || 30,
            counter: Number(counterInput.value) || 0,
            isSteam,
            isFavorite: isEdit ? acc.isFavorite : false,
            group: groupInput.value.trim() || '默认',
            colorHex: selectedProvider?.colorHex || acc.colorHex || '#0067C0',
            iconType,
            iconValue,
            createdAt: isEdit ? acc.createdAt : now,
            updatedAt: now,
          });

          if (isEdit) {
            const idx = state.vault.accounts.findIndex(a => a.id === acc.id);
            if (idx >= 0) state.vault.accounts[idx] = updated;
          } else {
            state.vault.accounts.push(updated);
          }

          closeModal();
          await persistVault();
          await recomputeAllCodes();
          updateChromeStatus();
          renderCurrentView();
          showToast(isEdit ? '已保存' : '已添加', 'success');
        },
      }),
    ],
  });
}

function openQrDisplayModal(acc) {
  const uri = buildOtpAuthUri(acc);
  const qrBox = el('div', { class: 'qr-preview-box' });
  try {
    qrBox.innerHTML = renderQrSvg(uri);
  } catch {
    qrBox.textContent = '无法生成二维码';
  }
  showModal({
    title: `${acc.issuer} 二维码`,
    body: [
      qrBox,
      el('div', { class: 'field-hint', style: { textAlign: 'center' }, text: acc.account || acc.issuer }),
      el('div', { class: 'inline-alert alert-info', text: '二维码包含密钥明文，请勿泄露给他人。' }),
    ],
    footer: [
      el('button', { type: 'button', class: 'btn btn-primary', text: '关闭', onClick: closeModal }),
    ],
  });
}

function confirmDeleteAccount(acc) {
  showModal({
    title: '删除账户',
    body: el('p', {
      style: { margin: 0 },
      text: `确定删除「${acc.issuer}${acc.account ? ' - ' + acc.account : ''}」吗？`,
    }),
    footer: [
      el('button', { type: 'button', class: 'btn', text: '取消', onClick: closeModal }),
      el('button', {
        type: 'button',
        class: 'btn btn-danger',
        text: '删除',
        onClick: async () => {
          closeModal();
          await deleteAccount(acc.id);
        },
      }),
    ],
  });
}

/* ==================== Camera QR Scanner Modal ==================== */

function stopCameraScanner() {
  if (state.activeCameraTimer) {
    clearInterval(state.activeCameraTimer);
    state.activeCameraTimer = null;
  }
  if (state.activeCameraStream) {
    state.activeCameraStream.getTracks().forEach(t => t.stop());
    state.activeCameraStream = null;
  }
}

async function openCameraScanModal() {
  const video = el('video', { autoplay: true, playsinline: true, muted: true });
  const statusEl = el('div', { class: 'field-hint', style: { textAlign: 'center' }, text: '正在打开摄像头...' });

  showModal({
    title: '扫码导入',
    body: [
      el('div', { class: 'camera-stage' }, video, el('div', { class: 'camera-reticle' })),
      statusEl,
    ],
    footer: [
      el('button', { type: 'button', class: 'btn', text: '选择图片', onClick: () => { closeModal(); document.getElementById('fileBatchImages').click(); } }),
      el('button', { type: 'button', class: 'btn btn-primary', text: '关闭', onClick: closeModal }),
    ],
  });

  if (!navigator.mediaDevices?.getUserMedia) {
    statusEl.textContent = '当前环境不支持摄像头，请使用图片导入。';
    return;
  }

  try {
    const stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: { ideal: 'environment' } },
      audio: false,
    });
    state.activeCameraStream = stream;
    video.srcObject = stream;
    await video.play();
    statusEl.textContent = '请将二维码对准取景框';

    let busy = false;
    state.activeCameraTimer = setInterval(async () => {
      if (busy) return;
      busy = true;
      try {
        const codes = await decodeQrFromVideo(video);
        for (const raw of codes) {
          const parsed = parseImportText(raw);
          if (parsed.length > 0) {
            closeModal();
            await addAccounts(parsed);
            navigate('all');
            return;
          }
        }
      } catch {
        // continue
      } finally {
        busy = false;
      }
    }, 350);
  } catch (err) {
    statusEl.textContent = '无法打开摄像头：' + err.message;
  }
}

/* ==================== .lanp Export & Import Modals ==================== */

function openExportLanpModal() {
  if (state.vault.accounts.length === 0) {
    showToast('当前没有可导出的账户', 'error');
    return;
  }
  const pw1 = el('input', { type: 'password', class: 'fluent-input', placeholder: '设置备份密码（至少 6 位）', autocomplete: 'new-password' });
  const pw2 = el('input', { type: 'password', class: 'fluent-input', placeholder: '确认备份密码', autocomplete: 'new-password' });
  const alertEl = el('div', { class: 'inline-alert alert-error', hidden: true });

  showModal({
    title: '导出加密备份 (.lanp)',
    body: [
      alertEl,
      el('div', { class: 'form-field' }, el('label', { text: '备份密码' }), pw1),
      el('div', { class: 'form-field' }, el('label', { text: '确认密码' }), pw2),
    ],
    footer: [
      el('button', { type: 'button', class: 'btn', text: '取消', onClick: closeModal }),
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        text: '导出',
        onClick: async (e) => {
          const btn = e.currentTarget;
          if (pw1.value.length < 6) { alertEl.textContent = '密码至少 6 位'; alertEl.hidden = false; return; }
          if (pw1.value !== pw2.value) { alertEl.textContent = '两次输入的密码不一致'; alertEl.hidden = false; return; }
          btn.disabled = true;
          btn.textContent = '加密中...';
          try {
            const { bytes } = await encryptLanp(state.vault, pw1.value);
            const blob = new Blob([bytes], { type: 'application/octet-stream' });
            const url = URL.createObjectURL(blob);
            const a = el('a', { href: url, download: `lan2fa-backup-${new Date().toISOString().slice(0, 10)}.lanp` });
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 3000);
            closeModal();
            showToast('备份已导出', 'success');
          } catch (err) {
            alertEl.textContent = '导出失败：' + err.message;
            alertEl.hidden = false;
            btn.disabled = false;
            btn.textContent = '导出';
          }
        },
      }),
    ],
  });
}

function openLanpImportPasswordModal(bytes, fileName) {
  const pw = el('input', { type: 'password', class: 'fluent-input', placeholder: '输入备份密码', autocomplete: 'current-password' });
  const alertEl = el('div', { class: 'inline-alert alert-error', hidden: true });

  showModal({
    title: '导入备份文件',
    body: [
      el('p', { style: { margin: 0 }, text: `请输入「${fileName}」的解密密码：` }),
      alertEl,
      el('div', { class: 'form-field' }, el('label', { text: '密码' }), pw),
    ],
    footer: [
      el('button', { type: 'button', class: 'btn', text: '取消', onClick: closeModal }),
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        text: '解密导入',
        onClick: async (e) => {
          const btn = e.currentTarget;
          if (!pw.value) { alertEl.textContent = '请输入密码'; alertEl.hidden = false; return; }
          btn.disabled = true;
          btn.textContent = '解密中...';
          try {
            const { vault } = await decryptLanp(bytes, pw.value);
            closeModal();
            await addAccounts(vault.accounts || []);
            navigate('all');
          } catch {
            alertEl.textContent = '密码错误或文件已损坏';
            alertEl.hidden = false;
            btn.disabled = false;
            btn.textContent = '解密导入';
          }
        },
      }),
    ],
  });
}

/* ==================== Auth (Login / Register) & Account Password Modals ==================== */

function openLoginModal() {
  const auth = state.authConfig || {};
  const alertEl = el('div', { class: 'inline-alert alert-error', hidden: true });
  const captchaContainer = el('div', { class: 'captcha-box', hidden: true });
  const captcha = new CaptchaWidget(captchaContainer, auth.captcha);

  const oauthStack = el('div', { class: 'oauth-stack' });
  if (auth.google_enabled) {
    oauthStack.appendChild(el('a', { class: 'btn btn-oauth', href: '/auth/google?return_to=/' },
      el('img', { src: '/assets/providers/google.svg', width: '18', height: '18', alt: '' }),
      el('span', { text: '使用 Google 账号登录' })
    ));
  }
  if (auth.microsoft_enabled) {
    oauthStack.appendChild(el('a', { class: 'btn btn-oauth', href: '/auth/microsoft?return_to=/' },
      el('img', { src: '/assets/providers/microsoft.svg', width: '18', height: '18', alt: '' }),
      el('span', { text: '使用 Microsoft 账号登录' })
    ));
  }

  const emailInp = el('input', { type: 'email', class: 'fluent-input', placeholder: 'name@example.com' });
  const otpInp = el('input', { type: 'text', class: 'fluent-input', inputmode: 'numeric', maxlength: '6', placeholder: '6 位验证码' });
  const sendBtn = el('button', { type: 'button', class: 'btn', text: '获取验证码' });

  sendBtn.addEventListener('click', async () => {
    alertEl.hidden = true;
    if (!emailInp.value.trim()) { alertEl.textContent = '请输入邮箱'; alertEl.hidden = false; return; }
    if (!captcha.isVerified()) { alertEl.textContent = '请完成人机验证'; alertEl.hidden = false; return; }
    sendBtn.disabled = true;
    try {
      await apiRequest('/api/web/auth/email/send', {
        method: 'POST',
        body: { email: emailInp.value.trim(), captcha: captcha.getPayload() },
      });
      showToast('验证码已发送', 'success');
      let left = 60;
      const timer = setInterval(() => {
        sendBtn.textContent = `${left--}s`;
        if (left < 0) { clearInterval(timer); sendBtn.disabled = false; sendBtn.textContent = '重新发送'; }
      }, 1000);
    } catch (err) {
      alertEl.textContent = err.message;
      alertEl.hidden = false;
      captcha.reset();
      sendBtn.disabled = false;
    }
  });

  const paneOtp = el('div', { style: { display: 'flex', flexDirection: 'column', gap: '12px' } },
    el('div', { class: 'form-field' },
      el('label', { text: '电子邮箱' }),
      el('div', { class: 'otp-send-row' }, emailInp, sendBtn)
    ),
    el('div', { class: 'form-field' }, el('label', { text: '邮箱验证码' }), otpInp),
    el('button', {
      type: 'button',
      class: 'btn btn-primary',
      style: { width: '100%', height: '38px' },
      text: auth.registration_enabled === false ? '登录' : '登录 / 注册',
      onClick: async (e) => {
        const btn = e.currentTarget;
        alertEl.hidden = true;
        btn.disabled = true;
        try {
          const res = await apiRequest('/api/web/auth/email/verify', {
            method: 'POST',
            body: { email: emailInp.value.trim(), code: otpInp.value.trim() },
          });
          closeModal();
          await onLoginSucceeded(res.bootstrap);
        } catch (err) {
          alertEl.textContent = err.message;
          alertEl.hidden = false;
          btn.disabled = false;
        }
      },
    })
  );

  const pwEmail = el('input', { type: 'email', class: 'fluent-input', placeholder: 'name@example.com' });
  const pwPass = el('input', { type: 'password', class: 'fluent-input', placeholder: '账号密码', autocomplete: 'current-password' });
  const panePw = el('div', { hidden: true, style: { display: 'flex', flexDirection: 'column', gap: '12px' } },
    el('div', { class: 'form-field' }, el('label', { text: '电子邮箱' }), pwEmail),
    el('div', { class: 'form-field' }, el('label', { text: '密码' }), pwPass),
    el('div', { class: 'forget-link-row' },
      el('a', { class: 'forget-link', href: '/forget?focus=account', text: '忘记密码？' })
    ),
    el('button', {
      type: 'button',
      class: 'btn btn-primary',
      style: { width: '100%', height: '38px' },
      text: '登录',
      onClick: async (e) => {
        const btn = e.currentTarget;
        alertEl.hidden = true;
        if (!captcha.isVerified()) { alertEl.textContent = '请完成人机验证'; alertEl.hidden = false; return; }
        btn.disabled = true;
        try {
          const res = await apiRequest('/api/web/auth/password', {
            method: 'POST',
            body: { email: pwEmail.value.trim(), password: pwPass.value, captcha: captcha.getPayload() },
          });
          closeModal();
          await onLoginSucceeded(res.bootstrap);
        } catch (err) {
          alertEl.textContent = err.message;
          alertEl.hidden = false;
          captcha.reset();
          btn.disabled = false;
        }
      },
    })
  );

  const tabOtp = el('button', { type: 'button', class: 'auth-tab active', text: '邮箱验证码' });
  const tabPw = el('button', { type: 'button', class: 'auth-tab', text: '密码登录' });
  const switchTab = (mode) => {
    tabOtp.classList.toggle('active', mode === 'otp');
    tabPw.classList.toggle('active', mode === 'pw');
    paneOtp.hidden = mode !== 'otp';
    panePw.hidden = mode !== 'pw';
    alertEl.hidden = true;
  };
  tabOtp.addEventListener('click', () => switchTab('otp'));
  tabPw.addEventListener('click', () => switchTab('pw'));
  if (!auth.email_otp_enabled) switchTab('pw');

  showModal({
    title: auth.registration_enabled === false ? '登录' : '登录 / 注册',
    body: [
      alertEl,
      oauthStack.children.length > 0 ? oauthStack : null,
      oauthStack.children.length > 0 ? el('div', { class: 'or-divider', text: '或使用邮箱' }) : null,
      el('div', { class: 'auth-tabs' }, tabOtp, tabPw),
      captchaContainer,
      paneOtp,
      panePw,
    ],
  });

  captcha.mount();
}

function openAccountPasswordModal(hasExisting) {
  const curPw = hasExisting
    ? el('input', { type: 'password', class: 'fluent-input', placeholder: '输入当前账号密码', autocomplete: 'current-password' })
    : null;
  const newPw = el('input', { type: 'password', class: 'fluent-input', placeholder: '设置登录密码（至少 8 位）', autocomplete: 'new-password' });
  const confirmPw = el('input', { type: 'password', class: 'fluent-input', placeholder: '再次确认密码', autocomplete: 'new-password' });
  const revokeCheck = hasExisting ? el('input', { type: 'checkbox' }) : null;
  const alertEl = el('div', { class: 'inline-alert alert-error', hidden: true });

  const bindLinks = [];
  if (!hasExisting && (state.authConfig.google_enabled || state.authConfig.microsoft_enabled)) {
    bindLinks.push(el('div', { class: 'field-hint', text: '设置密码后，您也可在「同步」页选择绑定 Google 或 Microsoft 账号。' }));
  }

  showModal({
    title: hasExisting ? '修改账号密码' : '设置账号密码',
    body: [
      !hasExisting ? el('div', { class: 'inline-alert alert-info', text: '请为新注册账号设置登录密码，后续可直接使用邮箱和密码登录。' }) : null,
      alertEl,
      curPw ? el('div', { class: 'form-field' }, el('label', { text: '当前密码' }), curPw) : null,
      el('div', { class: 'form-field' }, el('label', { text: hasExisting ? '新密码' : '账号密码' }), newPw),
      el('div', { class: 'form-field' }, el('label', { text: '确认密码' }), confirmPw),
      revokeCheck ? el('label', { style: { display: 'flex', alignItems: 'center', gap: '8px', fontSize: '13px', color: 'var(--text-secondary)', cursor: 'pointer' } },
        revokeCheck,
        el('span', { text: '同时吊销其他已授权客户端会话（需重新授权）' })
      ) : null,
      ...bindLinks,
    ],
    footer: [
      el('button', { type: 'button', class: 'btn', text: '稍后', onClick: closeModal }),
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        text: '保存',
        onClick: async (e) => {
          const btn = e.currentTarget;
          alertEl.hidden = true;
          if (newPw.value.length < 8) { alertEl.textContent = '密码长度至少为 8 位'; alertEl.hidden = false; return; }
          if (newPw.value !== confirmPw.value) { alertEl.textContent = '两次输入的密码不一致'; alertEl.hidden = false; return; }
          btn.disabled = true;
          try {
            await apiRequest('/api/web/account/password', {
              method: 'POST',
              body: {
                current_password: curPw ? curPw.value : '',
                new_password: newPw.value,
                confirm_password: confirmPw.value,
                revoke_other_sessions: Boolean(revokeCheck?.checked),
              },
            });
            if (syncEngine.user) syncEngine.user.has_password = true;
            closeModal();
            renderCurrentView();
            showToast(hasExisting ? '账号密码已更新' : '账号密码已设置', 'success');
          } catch (err) {
            alertEl.textContent = err.message;
            alertEl.hidden = false;
            btn.disabled = false;
          }
        },
      }),
    ],
  });
}

function maybePromptPostRegisterPassword() {
  if (!syncEngine.isLoggedIn() || !syncEngine.user) return;
  if (syncEngine.user.has_password) return;
  if (state.promptedAccountPassword) return;
  if (document.getElementById('modalRoot').children.length > 0) return;
  state.promptedAccountPassword = true;
  openAccountPasswordModal(false);
}

async function onLoginSucceeded(newBootstrap) {
  if (newBootstrap?.csrf_token) setCsrfToken(newBootstrap.csrf_token);
  if (newBootstrap?.auth) state.authConfig = newBootstrap.auth;
  syncEngine.setUser(newBootstrap.user);
  if (newBootstrap.user?.role === 'admin' && !document.getElementById('navAdminLink')) {
    const bottom = document.querySelector('.sidebar-bottom');
    if (bottom) {
      const link = el('a', { class: 'nav-item', href: '/admin', id: 'navAdminLink' },
        el('span', { icon: 'shield_lock' }),
        el('span', { class: 'nav-label', text: '管理后台' })
      );
      bottom.insertBefore(link, bottom.firstChild);
    }
  }
  showToast(`已登录：${syncEngine.user.display_name || syncEngine.user.email}`, 'success');
  await initializeCloudSessionAfterLogin();
}

async function performLogout() {
  try {
    await syncEngine.lockLocalCache();
    const res = await apiRequest('/api/web/auth/logout', { method: 'POST' });
    syncEngine.setUser(null);
    state.vault = emptyVault('none');
    state.liveCodes.clear();
    state.apiKeys = [];
    state.sessions = [];
    state.promptedAccountPassword = false;
    state.prefs.appLockEnabled = false;
    state.prefs.appLockSetAt = 0;
    saveUiPrefs(state.prefs);
    if (res?.bootstrap?.csrf_token) setCsrfToken(res.bootstrap.csrf_token);
    document.getElementById('navAdminLink')?.remove();
    updateChromeStatus();
    renderCurrentView();
    showToast('已退出登录', 'success');
  } catch (err) {
    showToast('退出失败：' + err.message, 'error');
  }
}

/* ==================== 3-State Sync Password & App Lock Modals ==================== */

function openSyncPasswordModal({ migratingGuest = false, guestVaultSnapshot = null, pendingSave = false } = {}) {
  const isSyncPw = syncEngine.lockMode === 'sync_password';
  const pwLabel = isSyncPw ? '同步密码' : '应用锁密码';
  const pw1 = el('input', { type: 'password', class: 'fluent-input', placeholder: `输入${pwLabel}`, autocomplete: 'current-password' });
  const alertEl = el('div', { class: 'inline-alert alert-error', hidden: true });
  const captchaContainer = el('div', { class: 'captcha-box', hidden: true });
  const captcha = new CaptchaWidget(captchaContainer, state.authConfig?.captcha);

  const needCaptchaGate = () => state.syncPasswordFails >= 3 && captcha.isEnabled();

  const descText = isSyncPw
    ? '请输入同步密码以解锁并同步数据，本设备验证一次即可。'
    : '请输入应用锁密码以解锁并同步数据，本设备验证一次即可。';

  showModal({
    title: `验证${pwLabel}`,
    body: [
      el('p', { style: { margin: 0, color: 'var(--text-secondary)' }, text: descText }),
      alertEl,
      el('div', { class: 'form-field' }, el('label', { text: pwLabel }), pw1),
      el('div', { class: 'forget-link-row' },
        el('a', { class: 'forget-link', href: '/forget?focus=sync', text: `忘记${pwLabel}？前往重置并关闭应用锁` })
      ),
      captchaContainer,
    ],
    footer: [
      el('button', { type: 'button', class: 'btn', text: '取消', onClick: closeModal }),
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        text: '验证',
        onClick: async (e) => {
          const btn = e.currentTarget;
          alertEl.hidden = true;
          if (pw1.value.length < 6) {
            alertEl.textContent = `${pwLabel}长度至少为 6 位`;
            alertEl.hidden = false;
            return;
          }

          if (needCaptchaGate()) {
            if (!captcha.isVerified()) {
              alertEl.textContent = '请先完成人机验证';
              alertEl.hidden = false;
              return;
            }
            try {
              await apiRequest('/api/web/auth/captcha-verify', {
                method: 'POST',
                body: { captcha: captcha.getPayload() },
              });
            } catch (err) {
              alertEl.textContent = err.message;
              alertEl.hidden = false;
              captcha.reset();
              return;
            }
          }

          btn.disabled = true;
          btn.textContent = '验证中...';
          try {
            const mergeSource = migratingGuest ? guestVaultSnapshot : (pendingSave ? state.vault : null);
            const res = await syncEngine.unlockWithPassword(pw1.value, {
              mergeSourceVault: mergeSource,
              clearGuestAfter: migratingGuest,
              deviceLockMode: currentDeviceLockMode(),
              skipIdbCache: Boolean(state.prefs.appLockEnabled),
            });
            state.syncPasswordFails = 0;
            state.vault = res.vault;
            await recomputeAllCodes();
            closeModal();
            updateChromeStatus();
            renderCurrentView();
            showToast(res.migrated ? '已合并本地数据并同步' : '验证成功', 'success');
            maybePromptPostRegisterPassword();
          } catch (err) {
            state.syncPasswordFails++;
            alertEl.textContent = err.message === 'DECRYPT_FAILED'
              ? `${pwLabel}不正确`
              : ('操作失败：' + err.message);
            alertEl.hidden = false;
            if (needCaptchaGate()) await captcha.mount();
            btn.disabled = false;
            btn.textContent = '验证';
          }
        },
      }),
    ],
  });

  if (needCaptchaGate()) captcha.mount();
}

function openGuestUpgradeToPasswordModal(guestEncBytes, remoteVault) {
  const pw = el('input', { type: 'password', class: 'fluent-input', placeholder: '输入本地应用锁密码', autocomplete: 'current-password' });
  const alertEl = el('div', { class: 'inline-alert alert-error', hidden: true });

  showModal({
    title: '验证应用锁密码',
    body: [
      el('p', { style: { margin: 0, color: 'var(--text-secondary)' }, text: '检测到本地已开启应用锁，验证应用密码后将合并并同步至云端。' }),
      alertEl,
      el('div', { class: 'form-field' }, el('label', { text: '应用锁密码' }), pw),
    ],
    footer: [
      el('button', { type: 'button', class: 'btn', text: '取消', onClick: closeModal }),
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        text: '验证并同步',
        onClick: async (e) => {
          const btn = e.currentTarget;
          alertEl.hidden = true;
          btn.disabled = true;
          btn.textContent = '同步中...';
          try {
            const dec = await decryptLanp(guestEncBytes, pw.value);
            const merged = mergeVaults(dec.vault, remoteVault);
            const pushed = await syncEngine.pushVault(merged, {
              deviceLockMode: 'password',
              lockMode: 'password',
              newPassword: pw.value,
              skipIdbCache: true,
            });
            clearGuestCookies();
            await clearCachedKey(GUEST_KEY_SCOPE);
            state.vault = pushed.vault;
            state.prefs.appLockEnabled = true;
            state.prefs.appLockSetAt = Math.floor(Date.now() / 1000);
            saveUiPrefs(state.prefs);
            await recomputeAllCodes();
            closeModal();
            updateChromeStatus();
            renderCurrentView();
            showToast('已完成同步', 'success');
            maybePromptPostRegisterPassword();
          } catch {
            alertEl.textContent = '应用锁密码不正确';
            alertEl.hidden = false;
            btn.disabled = false;
            btn.textContent = '验证并同步';
          }
        },
      }),
    ],
  });
}

function openWebAppPasswordModal({ isEdit = false, onCancel = null } = {}) {
  const curPw = isEdit
    ? el('input', { type: 'password', class: 'fluent-input', placeholder: `输入当前${syncEngine.passwordLabel()}`, autocomplete: 'current-password' })
    : null;
  const pw1 = el('input', { type: 'password', class: 'fluent-input', placeholder: '输入新应用密码（至少 6 位）', autocomplete: 'new-password' });
  const pw2 = el('input', { type: 'password', class: 'fluent-input', placeholder: '确认新应用密码', autocomplete: 'new-password' });
  const alertEl = el('div', { class: 'inline-alert alert-error', hidden: true });

  showModal({
    title: isEdit ? '修改应用密码' : '设置应用密码',
    onClose: onCancel,
    body: [
      alertEl,
      curPw ? el('div', { class: 'form-field' }, el('label', { text: `当前${syncEngine.passwordLabel()}` }), curPw) : null,
      el('div', { class: 'form-field' }, el('label', { text: isEdit ? '新应用密码' : '应用密码' }), pw1),
      el('div', { class: 'form-field' }, el('label', { text: '确认密码' }), pw2),
    ],
    footer: [
      el('button', { type: 'button', class: 'btn', text: '取消', onClick: () => { closeModal(); onCancel?.(); } }),
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        text: '确定',
        onClick: async (e) => {
          const btn = e.currentTarget;
          alertEl.hidden = true;
          if (curPw && !curPw.value) { alertEl.textContent = `请输入当前${syncEngine.passwordLabel()}`; alertEl.hidden = false; return; }
          if (pw1.value.length < 6) { alertEl.textContent = '密码长度至少为 6 位'; alertEl.hidden = false; return; }
          if (pw1.value !== pw2.value) { alertEl.textContent = '两次输入的密码不一致'; alertEl.hidden = false; return; }
          btn.disabled = true;
          btn.textContent = '保存中...';
          try {
            if (curPw && syncEngine.lockMode !== 'none') {
              const remote = await syncEngine.fetchRemoteVault();
              if (remote.payload_b64 && Number(remote.revision || 0) > 0) {
                try {
                  await decryptLanp(base64ToBytes(remote.payload_b64), curPw.value);
                } catch {
                  throw new Error(`当前${syncEngine.passwordLabel()}不正确`);
                }
              }
            }
            const res = await syncEngine.enableOrChangeAppPassword(pw1.value, state.vault);
            state.vault = res.vault;
            state.prefs.appLockEnabled = true;
            state.prefs.appLockSetAt = Math.floor(Date.now() / 1000);
            saveUiPrefs(state.prefs);
            closeModal();
            updateChromeStatus();
            renderCurrentView();
            showToast(isEdit ? '应用密码已更新' : '应用锁已开启', 'success');
          } catch (err) {
            alertEl.textContent = err.message;
            alertEl.hidden = false;
            btn.disabled = false;
            btn.textContent = '确定';
          }
        },
      }),
    ],
  });
}

function openDisableWebAppLockModal(onCancel) {
  const pwLabel = syncEngine.passwordLabel();
  const pw = el('input', { type: 'password', class: 'fluent-input', placeholder: `输入当前${pwLabel}`, autocomplete: 'current-password' });
  const alertEl = el('div', { class: 'inline-alert alert-error', hidden: true });

  showModal({
    title: '关闭应用锁',
    onClose: onCancel,
    body: [
      el('p', { style: { margin: 0, color: 'var(--text-secondary)' }, text: `请输入当前${pwLabel}以确认关闭应用锁。` }),
      alertEl,
      el('div', { class: 'form-field' }, el('label', { text: pwLabel }), pw),
      el('div', { class: 'forget-link-row' },
        el('a', { class: 'forget-link', href: '/forget?focus=sync', text: `忘记${pwLabel}？前往重置` })
      ),
    ],
    footer: [
      el('button', { type: 'button', class: 'btn', text: '取消', onClick: () => { closeModal(); onCancel?.(); } }),
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        text: '确认关闭',
        onClick: async (e) => {
          const btn = e.currentTarget;
          alertEl.hidden = true;
          btn.disabled = true;
          btn.textContent = '处理中...';
          try {
            const res = await syncEngine.disableWebAppLock(pw.value, state.vault);
            state.vault = res.vault;
            state.prefs.appLockEnabled = false;
            state.prefs.appLockSetAt = 0;
            saveUiPrefs(state.prefs);
            closeModal();
            updateChromeStatus();
            renderCurrentView();
            showToast(res.downgradedToNone ? '已关闭应用锁并恢复免密同步' : '已关闭本设备应用锁', 'success');
          } catch {
            alertEl.textContent = `${pwLabel}不正确`;
            alertEl.hidden = false;
            btn.disabled = false;
            btn.textContent = '确认关闭';
          }
        },
      }),
    ],
  });
}

function openChangeSyncPasswordModal() {
  if (!syncEngine.isUnlocked()) {
    openSyncPasswordModal();
    return;
  }
  const curPw = el('input', { type: 'password', class: 'fluent-input', placeholder: '输入当前同步密码', autocomplete: 'current-password' });
  const pw1 = el('input', { type: 'password', class: 'fluent-input', placeholder: '输入新同步密码（至少 6 位）', autocomplete: 'new-password' });
  const pw2 = el('input', { type: 'password', class: 'fluent-input', placeholder: '确认新同步密码', autocomplete: 'new-password' });
  const alertEl = el('div', { class: 'inline-alert alert-error', hidden: true });

  showModal({
    title: '修改同步密码',
    body: [
      alertEl,
      el('div', { class: 'form-field' }, el('label', { text: '当前同步密码' }), curPw),
      el('div', { class: 'forget-link-row' },
        el('a', { class: 'forget-link', href: '/forget?focus=sync', text: '忘记同步密码？前往重置并关闭全平台应用锁' })
      ),
      el('div', { class: 'form-field' }, el('label', { text: '新同步密码' }), pw1),
      el('div', { class: 'form-field' }, el('label', { text: '确认密码' }), pw2),
    ],
    footer: [
      el('button', { type: 'button', class: 'btn', text: '取消', onClick: closeModal }),
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        text: '保存',
        onClick: async (e) => {
          const btn = e.currentTarget;
          alertEl.hidden = true;
          if (!curPw.value) { alertEl.textContent = '请输入当前同步密码'; alertEl.hidden = false; return; }
          if (pw1.value.length < 6) { alertEl.textContent = '密码长度至少为 6 位'; alertEl.hidden = false; return; }
          if (pw1.value !== pw2.value) { alertEl.textContent = '两次输入的密码不一致'; alertEl.hidden = false; return; }
          btn.disabled = true;
          btn.textContent = '保存中...';
          try {
            const remote = await syncEngine.fetchRemoteVault();
            if (remote.payload_b64 && Number(remote.revision || 0) > 0) {
              try {
                await decryptLanp(base64ToBytes(remote.payload_b64), curPw.value);
              } catch {
                throw new Error('当前同步密码不正确');
              }
            }
            await syncEngine.pushVault(state.vault, {
              deviceLockMode: currentDeviceLockMode(),
              lockMode: 'sync_password',
              newPassword: pw1.value,
              skipIdbCache: Boolean(state.prefs.appLockEnabled),
            });
            closeModal();
            renderCurrentView();
            showToast('同步密码已更新', 'success');
          } catch (err) {
            alertEl.textContent = err.message;
            alertEl.hidden = false;
            btn.disabled = false;
            btn.textContent = '保存';
          }
        },
      }),
    ],
  });
}

function openOneTimeApiKeyModal(keyData) {
  showModal({
    title: 'API 密钥已创建',
    body: [
      el('div', { class: 'inline-alert alert-info', text: '完整密钥仅显示一次，请立即复制保存。' }),
      el('div', { class: 'mono-code', style: { padding: '12px', fontSize: '13.5px', userSelect: 'all' }, text: keyData.api_key }),
    ],
    footer: [
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        text: '复制并关闭',
        onClick: async () => {
          await navigator.clipboard.writeText(keyData.api_key);
          closeModal();
          showToast('已复制密钥', 'success');
        },
      }),
    ],
  });
}

/* ==================== Guest Local App Lock & Web Lock Screen ==================== */

function openDisableGuestAppLockModal(onCancel) {
  const pw = el('input', { type: 'password', class: 'fluent-input', placeholder: '输入当前应用密码', autocomplete: 'current-password' });
  const alertEl = el('div', { class: 'inline-alert alert-error', hidden: true });

  showModal({
    title: '关闭应用锁',
    onClose: onCancel,
    body: [
      el('p', { style: { margin: 0, color: 'var(--text-secondary)' }, text: '请输入当前应用密码以确认关闭应用锁。' }),
      alertEl,
      el('div', { class: 'form-field' }, el('label', { text: '应用密码' }), pw),
    ],
    footer: [
      el('button', { type: 'button', class: 'btn', text: '取消', onClick: () => { closeModal(); onCancel?.(); } }),
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        text: '确认关闭',
        onClick: async (e) => {
          const btn = e.currentTarget;
          alertEl.hidden = true;
          if (!pw.value) { alertEl.textContent = '请输入当前应用密码'; alertEl.hidden = false; return; }
          btn.disabled = true;
          btn.textContent = '验证中...';
          try {
            if (isGuestCookieEncrypted()) {
              await decryptGuestCookieVault(pw.value);
            }
            state.prefs.appLockEnabled = false;
            saveUiPrefs(state.prefs);
            state.guestKey = null;
            await clearCachedKey(GUEST_KEY_SCOPE);
            await writeGuestCookieVault(state.vault, null);
            closeModal();
            updateChromeStatus();
            renderCurrentView();
            showToast('已关闭应用锁', 'success');
          } catch {
            alertEl.textContent = '应用密码不正确';
            alertEl.hidden = false;
            btn.disabled = false;
            btn.textContent = '确认关闭';
          }
        },
      }),
    ],
  });
}

function openGuestLockSetupModal(onCancel = null) {
  const isEdit = Boolean(state.prefs.appLockEnabled && isGuestCookieEncrypted());
  const curPw = isEdit
    ? el('input', { type: 'password', class: 'fluent-input', placeholder: '输入当前应用密码', autocomplete: 'current-password' })
    : null;
  const pw1 = el('input', { type: 'password', class: 'fluent-input', placeholder: isEdit ? '输入新应用密码（至少 6 位）' : '设置应用密码（至少 6 位）', autocomplete: 'new-password' });
  const pw2 = el('input', { type: 'password', class: 'fluent-input', placeholder: '确认应用密码', autocomplete: 'new-password' });
  const alertEl = el('div', { class: 'inline-alert alert-error', hidden: true });

  showModal({
    title: isEdit ? '修改应用密码' : '设置应用密码',
    onClose: onCancel,
    body: [
      alertEl,
      curPw ? el('div', { class: 'form-field' }, el('label', { text: '当前应用密码' }), curPw) : null,
      el('div', { class: 'form-field' }, el('label', { text: isEdit ? '新应用密码' : '应用密码' }), pw1),
      el('div', { class: 'form-field' }, el('label', { text: '确认密码' }), pw2),
    ],
    footer: [
      el('button', { type: 'button', class: 'btn', text: '取消', onClick: () => { closeModal(); onCancel?.(); } }),
      el('button', {
        type: 'button',
        class: 'btn btn-primary',
        text: isEdit ? '保存' : '启用',
        onClick: async (e) => {
          const btn = e.currentTarget;
          alertEl.hidden = true;
          if (curPw && !curPw.value) { alertEl.textContent = '请输入当前应用密码'; alertEl.hidden = false; return; }
          if (pw1.value.length < 6) { alertEl.textContent = '密码长度至少为 6 位'; alertEl.hidden = false; return; }
          if (pw1.value !== pw2.value) { alertEl.textContent = '两次输入的密码不一致'; alertEl.hidden = false; return; }
          btn.disabled = true;
          btn.textContent = '保存中...';
          try {
            if (curPw) {
              try {
                await decryptGuestCookieVault(curPw.value);
              } catch {
                throw new Error('当前应用密码不正确');
              }
            }
            const salt = crypto.getRandomValues(new Uint8Array(16));
            const pbkdf2Key = await importPbkdf2Key(pw1.value);
            const aesKey = await deriveAesKeyFromPbkdf2(pbkdf2Key, salt);
            state.guestKey = { pbkdf2Key, aesKey, salt, iterations: 300000 };
            state.prefs.appLockEnabled = true;
            saveUiPrefs(state.prefs);
            await writeGuestCookieVault(state.vault, state.guestKey);
            await clearCachedKey(GUEST_KEY_SCOPE);
            closeModal();
            updateChromeStatus();
            renderCurrentView();
            showToast(isEdit ? '应用密码已更新' : '应用锁已开启', 'success');
          } catch (err) {
            alertEl.textContent = err.message;
            alertEl.hidden = false;
            btn.disabled = false;
            btn.textContent = isEdit ? '保存' : '启用';
          }
        },
      }),
    ],
  });
}

function engageAppLock() {
  state.appLocked = true;
  clearAllReveals(false);
  closeModal();
  closeFlyout();
  closeAllDropdowns();

  // Security: purge decrypted vault, live codes, DOM cards, and cached keys so lock cannot be bypassed via DevTools/localStorage
  state.vault = emptyVault(syncEngine.isLoggedIn() ? syncEngine.lockMode : 'none');
  state.liveCodes.clear();
  state.guestKey = null;
  if (syncEngine.isLoggedIn()) {
    syncEngine.lockLocalCache().catch(() => {});
  } else {
    state.guestLocked = true;
    clearCachedKey(GUEST_KEY_SCOPE).catch(() => {});
  }
  const viewMount = document.getElementById('viewMount');
  if (viewMount) viewMount.innerHTML = '';
  const topBanner = document.getElementById('topBannerMount');
  if (topBanner) topBanner.innerHTML = '';
  updateChromeStatus();

  const overlay = document.getElementById('appLockOverlay');
  const desc = document.getElementById('lockScreenDesc');
  const alertEl = document.getElementById('lockScreenAlert');
  const inp = document.getElementById('lockScreenInput');
  alertEl.hidden = true;
  inp.value = '';
  desc.textContent = syncEngine.isLoggedIn()
    ? `请输入${syncEngine.passwordLabel()}解锁。`
    : '请输入应用密码解锁。';
  overlay.hidden = false;
  inp.focus();
}

async function handleUnlockAppScreen() {
  const inp = document.getElementById('lockScreenInput');
  const alertEl = document.getElementById('lockScreenAlert');
  const btn = document.getElementById('btnUnlockApp');
  alertEl.hidden = true;
  const pw = inp.value;
  if (!pw) {
    alertEl.textContent = '请输入密码';
    alertEl.hidden = false;
    return;
  }
  btn.disabled = true;
  btn.textContent = '验证中...';

  try {
    if (syncEngine.isLoggedIn()) {
      const res = await syncEngine.unlockWithPassword(pw, {
        deviceLockMode: currentDeviceLockMode(),
        skipIdbCache: Boolean(state.prefs.appLockEnabled),
      });
      state.vault = res.vault;
    } else {
      const { vault, keyInfo } = await decryptGuestCookieVault(pw);
      state.vault = vault;
      if (keyInfo) {
        state.guestKey = {
          pbkdf2Key: keyInfo.pbkdf2Key,
          aesKey: keyInfo.aesKey,
          salt: keyInfo.salt,
          iterations: keyInfo.iterations,
        };
      }
      state.guestLocked = false;
    }
    state.appLocked = false;
    state.lastActivityAt = Date.now();
    document.getElementById('appLockOverlay').hidden = true;
    inp.value = '';
    await recomputeAllCodes();
    updateChromeStatus();
    renderCurrentView();
  } catch {
    alertEl.textContent = '密码不正确';
    alertEl.hidden = false;
  } finally {
    btn.disabled = false;
    btn.textContent = '解锁';
  }
}

/* ==================== Startup & 3-State Cloud Session Init ==================== */

async function initializeCloudSessionAfterLogin() {
  let guestVaultToMigrate = null;
  let lockedGuestRawBytes = null;

  if (hasGuestCookieData()) {
    try {
      const raw = readGuestCookieRaw();
      if (!raw.encrypted && (raw.vault?.accounts?.length || 0) > 0) {
        guestVaultToMigrate = raw.vault;
      } else if (raw.encrypted) {
        // Keep raw encrypted bytes so local app password is always verified before upgrading cloud
        lockedGuestRawBytes = raw.lanpBytes;
        const gKey = state.guestKey || await loadCachedKey(GUEST_KEY_SCOPE);
        if (gKey) {
          try {
            const dec = await decryptGuestCookieVault(gKey);
            if ((dec.vault?.accounts?.length || 0) > 0) guestVaultToMigrate = dec.vault;
          } catch {
            // will verify via modal
          }
        }
      } else if (state.vault.accounts.length > 0) {
        guestVaultToMigrate = state.vault;
      }
    } catch {
      if (state.vault.accounts.length > 0) guestVaultToMigrate = state.vault;
    }
  }

  // Security: if App Lock is enabled on a locked cloud vault (and no pending guest migration),
  // lock immediately BEFORE decrypting or rendering any vault secrets to memory/DOM.
  if (state.prefs.appLockEnabled && syncEngine.lockMode !== 'none' && !lockedGuestRawBytes && !guestVaultToMigrate) {
    engageAppLock();
    return;
  }

  const silent = await syncEngine.trySilentUnlock();

  if (silent.status === 'unlocked') {
    if (lockedGuestRawBytes && syncEngine.lockMode === 'none') {
      // Cloud is none while local Guest had App Lock password: verify local app password first, then upgrade cloud to 'password'
      state.vault = silent.vault;
      openGuestUpgradeToPasswordModal(lockedGuestRawBytes, silent.vault);
    } else if (guestVaultToMigrate) {
      const merged = mergeVaults(guestVaultToMigrate, silent.vault);
      const devMode = syncEngine.lockMode === 'none' ? 'none' : currentDeviceLockMode();
      const pushed = await syncEngine.pushVault(merged, {
        deviceLockMode: devMode,
        lockMode: syncEngine.lockMode,
        skipIdbCache: Boolean(state.prefs.appLockEnabled),
      });
      clearGuestCookies();
      await clearCachedKey(GUEST_KEY_SCOPE);
      state.vault = pushed.vault;
      showToast('已合并本地数据并同步', 'success');
    } else {
      state.vault = silent.vault;
    }

    if (syncEngine.lockMode === 'none' && state.prefs.appLockEnabled && !lockedGuestRawBytes) {
      state.prefs.appLockEnabled = false;
      state.prefs.appLockSetAt = 0;
      saveUiPrefs(state.prefs);
    } else if (state.prefs.appLockEnabled && syncEngine.lockMode !== 'none') {
      engageAppLock();
      return;
    }
  } else {
    // Cloud requires 'password' or 'sync_password'
    state.vault = emptyVault('none');
    openSyncPasswordModal({
      migratingGuest: Boolean(guestVaultToMigrate),
      guestVaultSnapshot: guestVaultToMigrate,
    });
  }

  if (!state.appLocked) {
    await recomputeAllCodes();
    updateChromeStatus();
    renderCurrentView();
    maybePromptPostRegisterPassword();
  }
}

async function boot() {
  applyTheme();
  hydrateStaticIcons(document);

  if (state.prefs.sidebarCollapsed) {
    document.getElementById('sidebar')?.classList.add('collapsed');
  }

  document.querySelectorAll('.nav-item[data-route], .tab-btn[data-route]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.route === state.route);
    btn.addEventListener('click', () => navigate(btn.dataset.route));
  });

  document.getElementById('brandHome')?.addEventListener('click', (e) => {
    e.preventDefault();
    navigate('all');
  });

  document.getElementById('btnToggleSidebar')?.addEventListener('click', () => {
    const sb = document.getElementById('sidebar');
    sb.classList.toggle('collapsed');
    state.prefs.sidebarCollapsed = sb.classList.contains('collapsed');
    saveUiPrefs(state.prefs);
  });

  document.getElementById('btnHeaderAccount')?.addEventListener('click', () => {
    if (syncEngine.isLoggedIn()) navigate('sync');
    else openLoginModal();
  });

  document.getElementById('btnQuickLock')?.addEventListener('click', () => engageAppLock());
  document.getElementById('btnUnlockApp')?.addEventListener('click', () => handleUnlockAppScreen());
  document.getElementById('lockScreenInput')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') handleUnlockAppScreen();
  });

  const searchInput = document.getElementById('globalSearch');
  const titlebar = document.getElementById('titlebar');
  searchInput?.addEventListener('input', () => {
    state.search = searchInput.value;
    if (state.route !== 'all' && state.route !== 'favorites') navigate('all');
    else renderCurrentView();
  });
  document.getElementById('btnMobileSearch')?.addEventListener('click', () => {
    titlebar?.classList.add('search-open');
    searchInput?.focus();
  });
  document.getElementById('btnCancelMobileSearch')?.addEventListener('click', () => {
    if (searchInput) searchInput.value = '';
    state.search = '';
    titlebar?.classList.remove('search-open');
    renderCurrentView();
  });
  window.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'f') {
      e.preventDefault();
      titlebar?.classList.add('search-open');
      searchInput?.focus();
      searchInput?.select();
    } else if (e.key === 'Escape') {
      closeFlyout();
      closeAllDropdowns();
      if (document.getElementById('modalRoot').children.length > 0) closeModal();
    }
  });

  document.getElementById('fileBatchImages')?.addEventListener('change', async (e) => {
    const files = [...(e.target.files || [])];
    e.target.value = '';
    if (files.length) await processImageFiles(files);
  });
  document.getElementById('fileBackupImport')?.addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (file) await processBackupFile(file);
  });

  if (bootstrap.flash_error) showToast(bootstrap.flash_error, 'error');
  if (bootstrap.flash_success) showToast(bootstrap.flash_success, 'success');

  if (syncEngine.isLoggedIn()) {
    await initializeCloudSessionAfterLogin();
  } else {
    try {
      if (isGuestCookieEncrypted()) {
        state.prefs.appLockEnabled = true;
        saveUiPrefs(state.prefs);
        state.guestLocked = true;
        engageAppLock();
        return;
      } else {
        const raw = readGuestCookieRaw();
        state.vault = raw.vault || emptyVault('none');
      }
    } catch (err) {
      showToast(err.message, 'error');
      state.vault = emptyVault('none');
    }

    if (!state.appLocked) {
      await recomputeAllCodes();
      updateChromeStatus();
      renderCurrentView();
    }
  }
}

boot();
