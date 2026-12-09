<?php
declare(strict_types=1);

use Lan2FA\Core\Security;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

$bootstrapJson = json_encode(
    $bootstrap,
    JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT
);
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
  <meta name="theme-color" content="#0067C0">
  <title><?= Security::e($siteName) ?> - 找回密码与重置应用锁</title>
  <link rel="icon" type="image/svg+xml" href="/assets/icons/brand.svg">
  <link rel="stylesheet" href="/assets/css/fluent.css">
</head>
<body>
  <div class="forget-shell">
    <main class="forget-card">
      <div class="forget-topbar">
        <a class="forget-brand" href="/">
          <img src="/assets/icons/brand.svg" alt="Lan2FA" width="26" height="26">
          <span><?= Security::e($siteName) ?></span>
        </a>
        <a class="btn btn-ghost" href="/">返回首页</a>
      </div>

      <div class="forget-header">
        <h1>找回密码与重置安全锁</h1>
        <p>完成身份验证后，可重置账号登录密码，或重置同步与应用锁密码并在全平台自动关闭应用锁。</p>
      </div>

      <div class="forget-steps" aria-label="重置进度">
        <div class="forget-step active" id="stepPill1">1. 身份验证</div>
        <div class="forget-step" id="stepPill2">2. 重置选项</div>
        <div class="forget-step" id="stepPill3">3. 完成</div>
      </div>

      <div id="forgetAlert" class="inline-alert alert-error" hidden></div>

      <!-- Step 1: Identity Verification -->
      <section class="forget-pane" id="forgetStep1">
        <div id="fgModeTabsWrap" hidden>
          <div class="auth-tabs" style="margin-bottom: 4px;">
            <button type="button" class="auth-tab active" data-verify-mode="email_otp" id="tabVerifyOtp">邮箱验证码</button>
            <button type="button" class="auth-tab" data-verify-mode="current_password" id="tabVerifyPw">当前账号密码</button>
          </div>
        </div>

        <div id="fgSmtpMissingBox" class="inline-alert alert-info" hidden>
          当前站点尚未配置邮件发送服务（SMTP）。若您记得当前账号密码且需要重置同步与应用锁，请先登录后返回此页面使用当前账号密码验证；否则请联系管理员处理。
        </div>

        <div class="form-field">
          <label for="fgEmail">电子邮箱</label>
          <input type="email" class="fluent-input" id="fgEmail" placeholder="name@example.com" autocomplete="email">
        </div>

        <div id="fgCaptchaWrap">
          <div id="fgCaptchaBox" class="captcha-box"></div>
        </div>

        <div id="fgPaneOtp">
          <div class="form-field">
            <label for="fgCode">邮箱重置验证码</label>
            <div class="otp-send-row">
              <input type="text" class="fluent-input" id="fgCode" inputmode="numeric" maxlength="6" placeholder="输入 6 位验证码" autocomplete="one-time-code">
              <button type="button" class="btn" id="btnSendResetOtp">发送验证码</button>
            </div>
            <div class="field-hint">重置验证码 5 分钟内有效。</div>
          </div>
        </div>

        <div id="fgPaneCurPw" hidden>
          <div class="form-field">
            <label for="fgCurPw">当前账号登录密码</label>
            <input type="password" class="fluent-input" id="fgCurPw" placeholder="输入当前登录密码" autocomplete="current-password">
          </div>
        </div>

        <button type="button" class="btn btn-primary" id="btnVerifyIdentity" style="width:100%;height:38px;">验证并继续</button>
      </section>

      <!-- Step 2: Reset Choices -->
      <section class="forget-pane" id="forgetStep2" hidden>
        <div class="forget-verified-pill">
          <span>已验证账号：<strong id="fgVerifiedEmail"></strong></span>
          <span class="forget-badge" id="fgLockModeBadge"></span>
        </div>

        <div class="forget-option-card" id="cardResetSyncLock">
          <label class="forget-check-row">
            <input type="checkbox" id="chkResetSyncLock">
            <div>
              <div class="forget-check-title">重置同步与应用锁密码</div>
              <div class="forget-check-desc">重置后将关闭 Web、Windows、Android 与浏览器扩展全平台应用锁，并切换为免密加密同步。</div>
            </div>
          </label>
          <div class="forget-subfields" id="fgSyncLockDetails" hidden>
            <div class="inline-alert alert-info" id="fgVaultStatusAlert">正在检测本地与云端密钥状态...</div>
            <label class="forget-check-row" id="fgConfirmWipeRow" hidden>
              <input type="checkbox" id="chkConfirmWipe">
              <div class="forget-check-desc" style="color:var(--status-danger);margin-top:0;">
                我已了解：当前浏览器无法解密已锁定密文，继续操作将重置云端密文并关闭全平台应用锁。
              </div>
            </label>
          </div>
        </div>

        <div class="forget-option-card" id="cardResetAccountPw">
          <label class="forget-check-row">
            <input type="checkbox" id="chkResetAccountPw">
            <div>
              <div class="forget-check-title">重置账号登录密码</div>
              <div class="forget-check-desc">设置新的网页与客户端账号登录密码（8 至 128 个字符）。</div>
            </div>
          </label>
          <div class="forget-subfields" id="fgAccountPwDetails" hidden>
            <div class="form-field">
              <label for="fgNewPw">新账号密码</label>
              <input type="password" class="fluent-input" id="fgNewPw" placeholder="至少 8 位密码" autocomplete="new-password">
            </div>
            <div class="form-field">
              <label for="fgNewPw2">确认新密码</label>
              <input type="password" class="fluent-input" id="fgNewPw2" placeholder="再次输入新密码" autocomplete="new-password">
            </div>
          </div>
        </div>

        <label class="forget-check-row" style="padding:2px 2px;">
          <input type="checkbox" id="chkRevokeOthers">
          <div>
            <div class="forget-check-desc" style="color:var(--text-primary);margin-top:0;">同时下线其他已登录的客户端与扩展授权</div>
            <div class="forget-check-desc">不勾选时，其他设备将在下次自动同步时直接收到关闭应用锁状态，无需重新授权。</div>
          </div>
        </label>

        <div class="forget-actions">
          <button type="button" class="btn" id="btnBackStep1">切换账号</button>
          <button type="button" class="btn btn-primary" id="btnSubmitReset">确认重置</button>
        </div>
      </section>

      <!-- Step 3: Done -->
      <section class="forget-pane" id="forgetStep3" hidden>
        <div class="forget-done-box">
          <div class="forget-done-icon" data-icon="shield_check"></div>
          <h2 style="margin:0;font-size:20px;color:var(--text-primary);">安全重置已完成</h2>
          <p id="fgDoneSummary" style="margin:0;font-size:13.5px;line-height:1.6;color:var(--text-secondary);"></p>
          <div class="forget-actions" style="width:100%;margin-top:6px;">
            <a class="btn btn-primary" href="/" id="btnDoneHome" style="width:100%;height:38px;">进入 Lan2FA（已登录）</a>
          </div>
        </div>
      </section>
    </main>
  </div>

  <script type="application/json" id="forget-page-data"><?= $bootstrapJson ?></script>
  <script type="module" src="/assets/js/forget.js"></script>
</body>
</html>
