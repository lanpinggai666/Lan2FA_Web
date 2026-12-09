import { apiRequest, CaptchaWidget, setCsrfToken } from './api.js';
import {
  base64ToBytes,
  bytesToBase64,
  clearCachedKey,
  decryptLanp,
  encryptLanp,
  loadCachedKey,
  sha256Hex,
} from './crypto-lanp.js';
import { iconSvg } from './icons.js';
import { emptyVault } from './storage.js';

const cfg = JSON.parse(document.getElementById('forget-page-data').textContent);
setCsrfToken(cfg.csrf_token);

const PREFS_KEY = 'lan2fa_ui_prefs_v1';
const SYNC_META_KEY = 'lan2fa_sync_meta_v1';

function applyStoredTheme() {
  let theme = 'system';
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    if (raw) theme = JSON.parse(raw).theme || 'system';
  } catch {
    theme = 'system';
  }
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const dark = theme === 'dark' || (theme === 'system' && prefersDark);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) metaTheme.setAttribute('content', dark ? '#202020' : '#0067C0');
}

applyStoredTheme();
window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyStoredTheme);

document.querySelectorAll('[data-icon]').forEach((node) => {
  node.innerHTML = iconSvg(node.getAttribute('data-icon'));
});

const alertEl = document.getElementById('forgetAlert');
const stepPill1 = document.getElementById('stepPill1');
const stepPill2 = document.getElementById('stepPill2');
const stepPill3 = document.getElementById('stepPill3');
const step1El = document.getElementById('forgetStep1');
const step2El = document.getElementById('forgetStep2');
const step3El = document.getElementById('forgetStep3');

const modeTabsWrap = document.getElementById('fgModeTabsWrap');
const tabVerifyOtp = document.getElementById('tabVerifyOtp');
const tabVerifyPw = document.getElementById('tabVerifyPw');
const smtpMissingBox = document.getElementById('fgSmtpMissingBox');
const emailInput = document.getElementById('fgEmail');
const codeInput = document.getElementById('fgCode');
const curPwInput = document.getElementById('fgCurPw');
const paneOtp = document.getElementById('fgPaneOtp');
const paneCurPw = document.getElementById('fgPaneCurPw');
const captchaBox = document.getElementById('fgCaptchaBox');
const captchaWrap = document.getElementById('fgCaptchaWrap');
const btnSendOtp = document.getElementById('btnSendResetOtp');
const btnVerify = document.getElementById('btnVerifyIdentity');

const verifiedEmailEl = document.getElementById('fgVerifiedEmail');
const lockBadgeEl = document.getElementById('fgLockModeBadge');
const chkResetSyncLock = document.getElementById('chkResetSyncLock');
const cardResetSyncLock = document.getElementById('cardResetSyncLock');
const syncLockDetails = document.getElementById('fgSyncLockDetails');
const vaultStatusAlert = document.getElementById('fgVaultStatusAlert');
const confirmWipeRow = document.getElementById('fgConfirmWipeRow');
const chkConfirmWipe = document.getElementById('chkConfirmWipe');

const chkResetAccountPw = document.getElementById('chkResetAccountPw');
const cardResetAccountPw = document.getElementById('cardResetAccountPw');
const accountPwDetails = document.getElementById('fgAccountPwDetails');
const newPwInput = document.getElementById('fgNewPw');
const newPw2Input = document.getElementById('fgNewPw2');
const chkRevokeOthers = document.getElementById('chkRevokeOthers');
const btnBackStep1 = document.getElementById('btnBackStep1');
const btnSubmitReset = document.getElementById('btnSubmitReset');
const doneSummaryEl = document.getElementById('fgDoneSummary');
const btnDoneHome = document.getElementById('btnDoneHome');

const state = {
  step: 1,
  verifyMode: 'email_otp',
  grant: cfg.reset_grant || null,
  prep: null,
  prepError: '',
  canPreserveVault: false,
  decryptedVault: null,
  needsWipeConfirm: false,
  cooldownTimer: null,
};

function showAlert(msg, type = 'error') {
  if (!msg) {
    alertEl.hidden = true;
    alertEl.textContent = '';
    return;
  }
  alertEl.className = `inline-alert alert-${type}`;
  alertEl.textContent = msg;
  alertEl.hidden = false;
}

function setStep(num) {
  state.step = num;
  step1El.hidden = num !== 1;
  step2El.hidden = num !== 2;
  step3El.hidden = num !== 3;

  stepPill1.classList.toggle('active', num === 1);
  stepPill1.classList.toggle('done', num > 1);
  stepPill2.classList.toggle('active', num === 2);
  stepPill2.classList.toggle('done', num > 2);
  stepPill3.classList.toggle('active', num === 3);
  stepPill3.classList.toggle('done', num === 3);
}

const captcha = new CaptchaWidget(captchaBox, cfg.captcha);
if (cfg.smtp_configured || (cfg.logged_in_user && cfg.logged_in_user.has_password)) {
  captcha.mount();
}

function setVerifyMode(mode) {
  state.verifyMode = mode;
  tabVerifyOtp.classList.toggle('active', mode === 'email_otp');
  tabVerifyPw.classList.toggle('active', mode === 'current_password');
  paneOtp.hidden = mode !== 'email_otp';
  paneCurPw.hidden = mode !== 'current_password';

  if (mode === 'current_password' && cfg.logged_in_user?.email) {
    emailInput.value = cfg.logged_in_user.email;
    emailInput.readOnly = true;
  } else {
    emailInput.readOnly = false;
  }
  showAlert('');
}

function initStep1() {
  if (cfg.logged_in_user?.email) {
    emailInput.value = cfg.logged_in_user.email;
  }

  const canCurPw = Boolean(cfg.logged_in_user && cfg.logged_in_user.has_password);
  if (cfg.smtp_configured && canCurPw) {
    modeTabsWrap.hidden = false;
    setVerifyMode('email_otp');
  } else if (!cfg.smtp_configured && canCurPw) {
    modeTabsWrap.hidden = true;
    smtpMissingBox.textContent = '站点未配置 SMTP 邮件服务，可直接使用当前已登录账号的登录密码完成验证，并重置同步与应用锁。';
    smtpMissingBox.hidden = false;
    setVerifyMode('current_password');
  } else if (!cfg.smtp_configured) {
    modeTabsWrap.hidden = true;
    smtpMissingBox.hidden = false;
    paneOtp.hidden = true;
    paneCurPw.hidden = true;
    captchaWrap.hidden = true;
    emailInput.closest('.form-field').hidden = true;
    btnVerify.hidden = true;
  } else {
    modeTabsWrap.hidden = true;
    setVerifyMode('email_otp');
  }
}

tabVerifyOtp?.addEventListener('click', () => setVerifyMode('email_otp'));
tabVerifyPw?.addEventListener('click', () => setVerifyMode('current_password'));

function startSendCooldown(seconds = 60) {
  if (state.cooldownTimer) clearInterval(state.cooldownTimer);
  let left = seconds;
  btnSendOtp.disabled = true;
  btnSendOtp.textContent = `${left}s`;
  state.cooldownTimer = setInterval(() => {
    left--;
    if (left <= 0) {
      clearInterval(state.cooldownTimer);
      state.cooldownTimer = null;
      btnSendOtp.disabled = false;
      btnSendOtp.textContent = '重新发送';
    } else {
      btnSendOtp.textContent = `${left}s`;
    }
  }, 1000);
}

btnSendOtp?.addEventListener('click', async () => {
  showAlert('');
  const email = emailInput.value.trim();
  if (!email) {
    showAlert('请输入电子邮箱');
    return;
  }
  if (!captcha.isVerified()) {
    showAlert('请先完成人机验证');
    return;
  }
  btnSendOtp.disabled = true;
  btnSendOtp.textContent = '发送中...';
  try {
    const res = await apiRequest('/api/web/auth/forget/send', {
      method: 'POST',
      body: { email, captcha: captcha.getPayload() },
    });
    showAlert(res.message || '如果该邮箱已注册且状态正常，重置验证码已发送（5 分钟内有效）。', 'info');
    startSendCooldown(60);
    captcha.reset();
    codeInput.focus();
  } catch (err) {
    showAlert(err.message || '验证码发送失败');
    captcha.reset();
    if (err.status === 429 && Number(err.data?.retry_after) > 0) {
      startSendCooldown(Number(err.data.retry_after));
    } else {
      btnSendOtp.disabled = false;
      btnSendOtp.textContent = '发送验证码';
    }
  }
});

btnVerify?.addEventListener('click', async () => {
  showAlert('');
  const payload = state.verifyMode === 'current_password'
    ? {
        mode: 'current_password',
        current_password: curPwInput.value,
        captcha: captcha.getPayload(),
      }
    : {
        mode: 'email_otp',
        email: emailInput.value.trim(),
        code: codeInput.value.trim(),
      };

  if (state.verifyMode === 'current_password') {
    if (!curPwInput.value) {
      showAlert('请输入当前账号密码');
      return;
    }
    if (!captcha.isVerified()) {
      showAlert('请先完成人机验证');
      return;
    }
  } else {
    if (!payload.email) {
      showAlert('请输入电子邮箱');
      return;
    }
    if (!/^\d{6}$/.test(payload.code)) {
      showAlert('请输入 6 位数字验证码');
      return;
    }
  }

  btnVerify.disabled = true;
  btnVerify.textContent = '验证中...';
  try {
    const grant = await apiRequest('/api/web/auth/forget/verify', {
      method: 'POST',
      body: payload,
    });
    state.grant = grant;
    state.prep = null;
    await enterStep2();
  } catch (err) {
    showAlert(err.message || '身份验证失败');
    if (state.verifyMode === 'current_password') captcha.reset();
  } finally {
    btnVerify.disabled = false;
    btnVerify.textContent = '验证并继续';
  }
});

function lockModeLabel(mode) {
  if (mode === 'sync_password') return '同步密码保护';
  if (mode === 'password') return '应用锁密码保护';
  return '免密加密同步';
}

function syncOptionCards() {
  const syncChecked = chkResetSyncLock.checked;
  const pwChecked = chkResetAccountPw.checked;

  cardResetSyncLock.classList.toggle('selected', syncChecked);
  syncLockDetails.hidden = !syncChecked;

  cardResetAccountPw.classList.toggle('selected', pwChecked);
  accountPwDetails.hidden = !pwChecked;
}

async function prepareSyncResetState() {
  if (!state.grant) return;
  state.prep = null;
  state.prepError = '';
  state.decryptedVault = null;
  state.canPreserveVault = false;
  state.needsWipeConfirm = false;
  confirmWipeRow.hidden = true;
  chkConfirmWipe.checked = false;

  vaultStatusAlert.className = 'inline-alert alert-info';
  vaultStatusAlert.textContent = '正在检查本地与云端密钥状态...';

  try {
    const prep = await apiRequest('/api/web/auth/forget/prepare-vault', {
      method: 'POST',
      body: {},
    });
    state.prep = prep;

    if (!prep.has_vault || !prep.payload_b64) {
      state.canPreserveVault = true;
      state.decryptedVault = emptyVault('none');
      vaultStatusAlert.className = 'inline-alert alert-info';
      vaultStatusAlert.textContent = '云端暂无加密数据。提交后将初始化免密加密同步，并关闭全平台应用锁。';
      return;
    }

    const bytes = base64ToBytes(prep.payload_b64);

    // 1) If lock_mode === 'none', server returns current_vault_key for seamless key rotation
    if (prep.lock_mode === 'none' && prep.current_vault_key) {
      try {
        const dec = await decryptLanp(bytes, prep.current_vault_key);
        state.canPreserveVault = true;
        state.decryptedVault = dec.vault;
        const count = Array.isArray(dec.vault.accounts) ? dec.vault.accounts.length : 0;
        vaultStatusAlert.className = 'inline-alert alert-success';
        vaultStatusAlert.textContent = `已解锁云端数据（共 ${count} 个验证码）。提交后将保留全部验证码并重置全平台同步锁状态。`;
        return;
      } catch {
        // Fall through to cached key / wipe confirmation
      }
    }

    // 2) Try current browser IndexedDB cached CryptoKey for this user
    const cachedKey = await loadCachedKey(`cloud_user_${prep.user_id}`);
    if (cachedKey) {
      try {
        const dec = await decryptLanp(bytes, cachedKey);
        state.canPreserveVault = true;
        state.decryptedVault = dec.vault;
        const count = Array.isArray(dec.vault.accounts) ? dec.vault.accounts.length : 0;
        vaultStatusAlert.className = 'inline-alert alert-success';
        vaultStatusAlert.textContent = `检测到本设备已缓存解密密钥，已本地解开全部 ${count} 个验证码。重置后将完整保留数据并关闭全平台应用锁。`;
        return;
      } catch {
        // Cached key did not match current remote revision
      }
    }

    // 3) Locked vault with no available decryption key (true zero-knowledge E2EE)
    state.needsWipeConfirm = true;
    confirmWipeRow.hidden = false;
    vaultStatusAlert.className = 'inline-alert alert-error';
    vaultStatusAlert.textContent = '云端密文已受 E2EE 密码保护，且本浏览器无可用解密密钥。由于服务端无法解密您的数据，重置后将清空云端密文并关闭全平台应用锁。';
  } catch (err) {
    state.prepError = err.message || '无法准备同步重置密钥';
    vaultStatusAlert.className = 'inline-alert alert-error';
    vaultStatusAlert.textContent = state.prepError;
  }
}

async function enterStep2() {
  showAlert('');
  setStep(2);
  verifiedEmailEl.textContent = state.grant.email || '';
  lockBadgeEl.textContent = lockModeLabel(state.grant.lock_mode);
  lockBadgeEl.classList.toggle('warn', state.grant.lock_mode !== 'none');

  const focusSync = cfg.focus === 'sync'
    || state.grant.via === 'current_password'
    || state.grant.lock_mode !== 'none';

  chkResetSyncLock.checked = focusSync;
  chkResetAccountPw.checked = cfg.focus !== 'sync' && state.grant.via !== 'current_password';
  if (!chkResetSyncLock.checked && !chkResetAccountPw.checked) {
    chkResetSyncLock.checked = true;
  }

  newPwInput.value = '';
  newPw2Input.value = '';
  chkRevokeOthers.checked = false;
  syncOptionCards();

  if (chkResetSyncLock.checked) {
    await prepareSyncResetState();
  }
}

chkResetSyncLock?.addEventListener('change', async () => {
  syncOptionCards();
  if (chkResetSyncLock.checked && !state.prep) {
    await prepareSyncResetState();
  }
});

chkResetAccountPw?.addEventListener('change', syncOptionCards);

btnBackStep1?.addEventListener('click', () => {
  state.grant = null;
  state.prep = null;
  codeInput.value = '';
  curPwInput.value = '';
  showAlert('');
  setStep(1);
});

function clearWebAppLockLocally(userId, lockResetAt) {
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    const prefs = raw ? JSON.parse(raw) : {};
    prefs.appLockEnabled = false;
    prefs.appLockSetAt = 0;
    localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
  } catch {
    // ignore storage failures
  }
  try {
    const rawMeta = localStorage.getItem(SYNC_META_KEY);
    const meta = rawMeta ? JSON.parse(rawMeta) : {};
    if (lockResetAt) {
      meta.lastHandledResetAt = Number(lockResetAt);
    }
    meta.lastServerLockMode = 'none';
    localStorage.setItem(SYNC_META_KEY, JSON.stringify(meta));
  } catch {
    // ignore
  }
  return clearCachedKey(`cloud_user_${userId}`);
}

btnSubmitReset?.addEventListener('click', async () => {
  showAlert('');
  const resetSyncLock = chkResetSyncLock.checked;
  const resetAccountPw = chkResetAccountPw.checked;

  if (!resetSyncLock && !resetAccountPw) {
    showAlert('请至少勾选一项要重置的内容');
    return;
  }

  if (resetAccountPw) {
    if (newPwInput.value.length < 8 || newPwInput.value.length > 128) {
      showAlert('新账号密码长度需在 8 至 128 个字符之间');
      return;
    }
    if (newPwInput.value !== newPw2Input.value) {
      showAlert('两次输入的新账号密码不一致');
      return;
    }
  }

  const body = {
    reset_account_password: resetAccountPw,
    new_password: resetAccountPw ? newPwInput.value : '',
    reset_sync_lock: resetSyncLock,
    revoke_other_sessions: chkRevokeOthers.checked,
  };

  if (resetSyncLock) {
    if (!state.prep || !state.prep.new_vault_key) {
      showAlert(state.prepError || '密钥准备尚未完成，请稍后重试');
      return;
    }
    if (state.needsWipeConfirm && !chkConfirmWipe.checked) {
      showAlert('请先勾选确认清空无法解密的云端密文');
      return;
    }

    const baseVault = state.canPreserveVault && state.decryptedVault
      ? {
          format: 'Lan2FA',
          version: 1,
          lockMode: 'none',
          lockEnabled: false,
          accounts: Array.isArray(state.decryptedVault.accounts) ? state.decryptedVault.accounts : [],
          tombstones: Array.isArray(state.decryptedVault.tombstones) ? state.decryptedVault.tombstones : [],
        }
      : emptyVault('none');

    btnSubmitReset.disabled = true;
    btnSubmitReset.textContent = '正在加密并重置...';
    try {
      const enc = await encryptLanp(baseVault, state.prep.new_vault_key);
      body.payload_b64 = bytesToBase64(enc.bytes);
      body.checksum_sha256 = await sha256Hex(enc.bytes);
    } catch (err) {
      showAlert('本地加密重置数据时出错：' + err.message);
      btnSubmitReset.disabled = false;
      btnSubmitReset.textContent = '确认重置';
      return;
    }
  }

  btnSubmitReset.disabled = true;
  btnSubmitReset.textContent = '提交中...';
  try {
    const res = await apiRequest('/api/web/auth/forget/reset', {
      method: 'POST',
      body,
    });

    if (res.reset_sync_lock) {
      await clearWebAppLockLocally(res.user_id, res.vault?.lock_reset_at);
    }

    const parts = [];
    if (res.reset_sync_lock) {
      parts.push('已重置同步与应用锁设置，并关闭 Web、Windows、Android 与浏览器扩展全平台应用锁，下次同步将自动恢复免密加密同步。');
    }
    if (res.reset_account_pw) {
      parts.push('您的账号登录密码已更新。');
    }
    if (res.revoked_sessions) {
      parts.push('其他客户端授权令牌已注销。');
    }
    doneSummaryEl.textContent = parts.join(' ');
    btnDoneHome.href = cfg.return_to || '/';
    setStep(3);
  } catch (err) {
    showAlert(err.message || '重置失败，请重试');
  } finally {
    btnSubmitReset.disabled = false;
    btnSubmitReset.textContent = '确认重置';
  }
});

initStep1();
if (state.grant) {
  enterStep2();
} else {
  setStep(1);
}
