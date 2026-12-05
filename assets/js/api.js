/**
 * API Client + Pluggable Captcha Controller (Cloudflare Turnstile / Geetest v4 / hCaptcha / none)
 */
import { getOrCreateDeviceId } from './storage.js';

let csrfToken = '';

export function setCsrfToken(token) {
  if (token) csrfToken = String(token);
}

export function getCsrfToken() {
  return csrfToken;
}

export class ApiError extends Error {
  constructor(message, status, code, data = null) {
    super(message);
    this.status = status;
    this.code = code;
    this.data = data;
  }
}

export async function apiRequest(url, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = {
    Accept: 'application/json',
    'X-Device-Id': getOrCreateDeviceId(),
    ...(options.headers || {}),
  };

  if (method !== 'GET' && method !== 'HEAD') {
    if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
    if (options.body !== undefined && typeof options.body !== 'string') {
      headers['Content-Type'] = 'application/json';
    }
  }

  const res = await fetch(url, {
    method,
    credentials: 'same-origin',
    headers,
    body: options.body === undefined
      ? undefined
      : (typeof options.body === 'string' ? options.body : JSON.stringify(options.body)),
  });

  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }

  if (data?.bootstrap?.csrf_token) {
    setCsrfToken(data.bootstrap.csrf_token);
  } else if (data?.csrf_token) {
    setCsrfToken(data.csrf_token);
  }

  if (!res.ok) {
    throw new ApiError(
      data?.message || data?.error_description || `请求失败 (${res.status})`,
      res.status,
      data?.error || 'http_error',
      data
    );
  }
  return data;
}

/* ==================== Pluggable Captcha Manager ==================== */

const loadedScripts = new Set();

function loadExternalScript(src) {
  if (loadedScripts.has(src)) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = src;
    s.async = true;
    s.defer = true;
    s.onload = () => { loadedScripts.add(src); resolve(); };
    s.onerror = () => reject(new Error('无法加载人机验证脚本'));
    document.head.appendChild(s);
  });
}

export class CaptchaWidget {
  constructor(containerEl, config) {
    this.container = containerEl;
    this.provider = config?.provider || 'none';
    this.siteKey = config?.site_key || '';
    this.payload = {};
    this.widgetId = null;
    this.geetestObj = null;
  }

  isEnabled() {
    return this.provider !== 'none' && Boolean(this.siteKey);
  }

  async mount() {
    this.container.innerHTML = '';
    this.payload = {};
    if (!this.isEnabled()) {
      this.container.hidden = true;
      return;
    }
    this.container.hidden = false;

    const host = document.createElement('div');
    host.className = 'captcha-inner';
    this.container.appendChild(host);

    if (this.provider === 'turnstile') {
      await loadExternalScript('https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit');
      if (window.turnstile) {
        this.widgetId = window.turnstile.render(host, {
          sitekey: this.siteKey,
          theme: document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light',
          callback: (token) => { this.payload = { token }; },
          'expired-callback': () => { this.payload = {}; },
        });
      }
    } else if (this.provider === 'hcaptcha') {
      await loadExternalScript('https://js.hcaptcha.com/1/api.js?render=explicit');
      if (window.hcaptcha) {
        this.widgetId = window.hcaptcha.render(host, {
          sitekey: this.siteKey,
          theme: document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light',
          callback: (token) => { this.payload = { token }; },
          'expired-callback': () => { this.payload = {}; },
        });
      }
    } else if (this.provider === 'geetest') {
      await loadExternalScript('https://static.geetest.com/v4/gt4.js');
      if (window.initGeetest4) {
        await new Promise((resolve) => {
          window.initGeetest4({ captchaId: this.siteKey, product: 'float' }, (captchaObj) => {
            this.geetestObj = captchaObj;
            captchaObj.appendTo(host);
            captchaObj.onSuccess(() => {
              const res = captchaObj.getValidate();
              if (res) {
                this.payload = {
                  lot_number: res.lot_number,
                  captcha_output: res.captcha_output,
                  pass_token: res.pass_token,
                  gen_time: res.gen_time,
                };
              }
            });
            resolve();
          });
        });
      }
    }
  }

  getPayload() {
    return { ...this.payload };
  }

  isVerified() {
    if (!this.isEnabled()) return true;
    if (this.provider === 'geetest') {
      return Boolean(this.payload.lot_number && this.payload.pass_token);
    }
    return Boolean(this.payload.token);
  }

  reset() {
    this.payload = {};
    try {
      if (this.provider === 'turnstile' && window.turnstile && this.widgetId !== null) {
        window.turnstile.reset(this.widgetId);
      } else if (this.provider === 'hcaptcha' && window.hcaptcha && this.widgetId !== null) {
        window.hcaptcha.reset(this.widgetId);
      } else if (this.provider === 'geetest' && this.geetestObj) {
        this.geetestObj.reset();
      }
    } catch {
      // ignore
    }
  }
}
