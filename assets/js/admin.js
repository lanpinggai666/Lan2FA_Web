import { apiRequest, setCsrfToken } from './api.js';
import { createFluentSelect } from './dropdown.js';

const data = JSON.parse(document.getElementById('admin-page-data').textContent);
setCsrfToken(data.csrf_token);

const alertBox = document.getElementById('adminAlert');
const upgradeAlert = document.getElementById('upgradeAlert');
const upgradeChecklist = document.getElementById('upgradeChecklist');
const upgradeLogsList = document.getElementById('upgradeLogsList');
const upgradePill = document.getElementById('upgradeSummaryPill');
const upgradeCard = document.getElementById('adminUpgradeCard');
const btnRunUpgrade = document.getElementById('btnRunUpgrade');
const apiKeySwitch = document.getElementById('api_key_enabled');
const apiKeyLabel = document.getElementById('apiKeySwitchLabel');
const regSwitch = document.getElementById('registration_enabled');
const regLabel = document.getElementById('registrationSwitchLabel');
const smtpEncInput = document.getElementById('smtp_encryption');
const capInput = document.getElementById('captcha_provider');

function showAlert(msg, ok = true) {
  alertBox.textContent = msg;
  alertBox.className = 'inline-alert ' + (ok ? 'alert-success' : 'alert-error');
  alertBox.hidden = false;
  alertBox.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

apiKeySwitch?.addEventListener('change', () => {
  if (apiKeyLabel) apiKeyLabel.textContent = apiKeySwitch.checked ? '开' : '关';
});
regSwitch?.addEventListener('change', () => {
  if (regLabel) regLabel.textContent = regSwitch.checked ? '开' : '关';
});

function toggleCaptchaFields(val) {
  document.querySelectorAll('.captcha-fields').forEach(el => {
    el.hidden = el.dataset.provider !== val;
  });
}

// Mount custom Fluent dropdowns (no native browser <select>)
const smtpSelect = createFluentSelect({
  fullWidth: true,
  ariaLabel: 'SMTP 加密方式',
  value: data.smtp_encryption || 'ssl',
  options: [
    { value: 'ssl', label: 'SSL / TLS (465)' },
    { value: 'tls', label: 'STARTTLS (587)' },
    { value: 'none', label: '不加密 (25)' },
  ],
  onChange: (val) => { smtpEncInput.value = val; },
});
document.getElementById('mountSmtpEnc')?.appendChild(smtpSelect.el);

const captchaSelect = createFluentSelect({
  fullWidth: true,
  ariaLabel: '人机验证提供商',
  value: data.captcha_provider || 'none',
  options: [
    { value: 'none', label: '关闭' },
    { value: 'turnstile', label: 'Cloudflare Turnstile' },
    { value: 'geetest', label: '极验 Geetest v4' },
    { value: 'hcaptcha', label: 'hCaptcha' },
  ],
  onChange: (val) => {
    capInput.value = val;
    toggleCaptchaFields(val);
  },
});
document.getElementById('mountCaptchaProvider')?.appendChild(captchaSelect.el);
toggleCaptchaFields(capInput.value);

const fieldIds = [
  'site_name', 'google_client_id', 'google_client_secret',
  'microsoft_client_id', 'microsoft_client_secret', 'microsoft_tenant',
  'smtp_host', 'smtp_port', 'smtp_encryption', 'smtp_user', 'smtp_pass',
  'smtp_from_email', 'smtp_from_name', 'captcha_provider',
  'turnstile_site_key', 'turnstile_secret_key',
  'geetest_captcha_id', 'geetest_captcha_key',
  'hcaptcha_site_key', 'hcaptcha_secret_key',
];

document.getElementById('adminSettingsForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = document.getElementById('btnSaveAdmin');
  btn.disabled = true;
  btn.textContent = '保存中...';
  const payload = {
    api_key_enabled: apiKeySwitch?.checked ? '1' : '0',
    registration_enabled: regSwitch?.checked ? '1' : '0',
  };
  for (const id of fieldIds) {
    const el = document.getElementById(id);
    if (el) payload[id] = el.value;
  }
  try {
    const res = await apiRequest('/api/admin/settings', { method: 'POST', body: payload });
    showAlert(res.message || '保存成功', true);
  } catch (err) {
    showAlert(err.message || '保存失败', false);
  } finally {
    btn.disabled = false;
    btn.textContent = '保存配置';
  }
});

document.getElementById('btnTestSmtp').addEventListener('click', async () => {
  const btn = document.getElementById('btnTestSmtp');
  btn.disabled = true;
  btn.textContent = '发送中...';
  try {
    const res = await apiRequest('/api/admin/smtp/test', {
      method: 'POST',
      body: {
        test_email: document.getElementById('test_email').value,
        smtp_host: document.getElementById('smtp_host').value,
        smtp_port: document.getElementById('smtp_port').value,
        smtp_encryption: smtpEncInput.value,
        smtp_user: document.getElementById('smtp_user').value,
        smtp_pass: document.getElementById('smtp_pass').value,
        smtp_from_email: document.getElementById('smtp_from_email').value,
        smtp_from_name: document.getElementById('smtp_from_name').value,
      },
    });
    showAlert(res.message || '测试邮件发送成功', true);
  } catch (err) {
    showAlert(err.message || 'SMTP 测试失败', false);
  } finally {
    btn.disabled = false;
    btn.textContent = '发送测试邮件';
  }
});

function renderUpgradeStatus(status) {
  if (!status || !upgradeChecklist) return;
  const items = Array.isArray(status.items) ? status.items : [];
  upgradeChecklist.innerHTML = '';
  for (const item of items) {
    const row = document.createElement('div');
    row.className = 'check-row';
    row.dataset.upgradeId = String(item.id || '');

    const label = document.createElement('div');
    label.className = 'check-label';
    label.textContent = String(item.label || '');

    const st = document.createElement('div');
    st.className = 'check-status' + (item.done ? ' status-ok' : '');
    if (!item.done) st.style.color = 'var(--status-warn)';
    st.textContent = item.done ? '✓ 已完成' : '待更新';

    row.appendChild(label);
    row.appendChild(st);
    upgradeChecklist.appendChild(row);
  }

  const pending = Number(status.pending || 0);
  if (upgradePill) {
    upgradePill.textContent = pending > 0 ? `待更新 (${pending} 项)` : '已是最新';
    upgradePill.className = 'nav-status-pill ' + (pending > 0 ? 'warn' : 'ok');
  }
  if (upgradeCard) {
    upgradeCard.style.borderColor = pending > 0 ? 'var(--status-warn)' : '';
  }
  if (btnRunUpgrade) {
    btnRunUpgrade.className = 'btn' + (pending > 0 ? ' btn-primary' : '');
    btnRunUpgrade.textContent = pending > 0 ? '立即执行更新' : '重新检查并更新';
  }
}

btnRunUpgrade?.addEventListener('click', async () => {
  if (upgradeAlert) upgradeAlert.hidden = true;
  if (upgradeLogsList) {
    upgradeLogsList.innerHTML = '';
    upgradeLogsList.hidden = true;
  }
  btnRunUpgrade.disabled = true;
  btnRunUpgrade.textContent = '更新中...';

  try {
    const res = await apiRequest('/api/admin/upgrade', { method: 'POST', body: {} });
    if (res.status) {
      renderUpgradeStatus(res.status);
    }
    if (Array.isArray(res.logs) && res.logs.length > 0 && upgradeLogsList) {
      for (const line of res.logs) {
        const row = document.createElement('div');
        row.className = 'check-row';
        const txt = document.createElement('span');
        txt.textContent = String(line);
        const ok = document.createElement('span');
        ok.className = 'check-status status-ok';
        ok.textContent = '✓';
        row.appendChild(txt);
        row.appendChild(ok);
        upgradeLogsList.appendChild(row);
      }
      upgradeLogsList.hidden = false;
    }
    if (upgradeAlert) {
      upgradeAlert.textContent = res.message || '系统与数据库更新完成。';
      upgradeAlert.className = 'inline-alert alert-success';
      upgradeAlert.hidden = false;
    }
    const statClients = document.getElementById('statOAuthClients');
    if (statClients) {
      statClients.textContent = 'lan2fa-windows / lan2fa-android / lan2fa-extension';
    }
  } catch (err) {
    if (upgradeAlert) {
      upgradeAlert.textContent = err.message || '更新失败';
      upgradeAlert.className = 'inline-alert alert-error';
      upgradeAlert.hidden = false;
    }
    btnRunUpgrade.disabled = false;
    btnRunUpgrade.textContent = '立即执行更新';
    return;
  }
  btnRunUpgrade.disabled = false;
});
