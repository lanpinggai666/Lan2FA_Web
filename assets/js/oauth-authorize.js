import { apiRequest, CaptchaWidget, setCsrfToken } from './api.js';

const cfg = JSON.parse(document.getElementById('oauth-page-data').textContent);
setCsrfToken(cfg.csrf_token);

// Captcha is ONLY mounted for login when user is not signed in.
// OAuth authorization consent requires NO captcha.
if (!cfg.logged_in) {
  const captchaBox = document.getElementById('oauthCaptchaBox');
  const captcha = new CaptchaWidget(captchaBox, cfg.auth?.captcha);
  captcha.mount();

  const alertEl = document.getElementById('oauthLoginAlert');
  const showErr = (m) => { alertEl.textContent = m; alertEl.hidden = false; };

  document.querySelectorAll('.auth-tab').forEach(tab => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.auth-tab').forEach(t => t.classList.toggle('active', t === tab));
      document.getElementById('paneOtp').hidden = tab.dataset.tab !== 'otp';
      document.getElementById('panePw').hidden = tab.dataset.tab !== 'pw';
      alertEl.hidden = true;
    });
  });

  if (!cfg.auth?.email_otp_enabled) {
    document.querySelector('.auth-tab[data-tab="pw"]')?.click();
  }

  document.getElementById('btnSendOaOtp')?.addEventListener('click', async () => {
    alertEl.hidden = true;
    const email = document.getElementById('oaEmail').value.trim();
    if (!email) { showErr('请输入电子邮箱'); return; }
    if (!captcha.isVerified()) { showErr('请先完成人机验证'); return; }
    const btn = document.getElementById('btnSendOaOtp');
    btn.disabled = true;
    try {
      await apiRequest('/api/web/auth/email/send', {
        method: 'POST',
        body: { email, captcha: captcha.getPayload() },
      });
      let sec = 60;
      const timer = setInterval(() => {
        btn.textContent = `${sec--}s`;
        if (sec < 0) { clearInterval(timer); btn.disabled = false; btn.textContent = '重新发送'; }
      }, 1000);
    } catch (err) {
      showErr(err.message);
      captcha.reset();
      btn.disabled = false;
    }
  });

  document.getElementById('btnVerifyOaOtp')?.addEventListener('click', async () => {
    alertEl.hidden = true;
    const email = document.getElementById('oaEmail').value.trim();
    const code = document.getElementById('oaCode').value.trim();
    try {
      await apiRequest('/api/web/auth/email/verify', { method: 'POST', body: { email, code } });
      location.href = cfg.return_url;
    } catch (err) {
      showErr(err.message);
    }
  });

  document.getElementById('btnOaPwLogin')?.addEventListener('click', async () => {
    alertEl.hidden = true;
    const email = document.getElementById('oaPwEmail').value.trim();
    const password = document.getElementById('oaPwPass').value;
    if (!captcha.isVerified()) { showErr('请先完成人机验证'); return; }
    try {
      await apiRequest('/api/web/auth/password', {
        method: 'POST',
        body: { email, password, captcha: captcha.getPayload() },
      });
      location.href = cfg.return_url;
    } catch (err) {
      showErr(err.message);
      captcha.reset();
    }
  });
}
