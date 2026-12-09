<?php
declare(strict_types=1);

use Lan2FA\Core\Security;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

$pageData = json_encode([
    'csrf_token' => $csrfToken,
    'auth'       => $authConfig,
    'logged_in'  => $user !== null,
    'return_url' => $returnUrl,
], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP);
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>客户端授权 - <?= Security::e($siteName) ?></title>
  <link rel="icon" type="image/svg+xml" href="/assets/icons/brand.svg">
  <link rel="stylesheet" href="/assets/css/fluent.css">
  <link rel="stylesheet" href="/assets/css/auth-admin.css">
</head>
<body class="auth-body">
  <div class="auth-card">
    <div class="auth-brand">
      <img src="/assets/icons/brand.svg" width="32" height="32" alt="Lan2FA">
      <div>
        <div class="brand-title"><?= Security::e($siteName) ?></div>
        <div class="brand-sub">客户端授权</div>
      </div>
    </div>

    <?php if ($user === null): ?>
      <h1 class="auth-title">登录以继续</h1>
      <p class="auth-desc">
        <strong><?= Security::e((string)$client['name']) ?></strong>（<?= Security::e($oauth['device_name']) ?>）请求连接您的同步库。
      </p>

      <div id="oauthLoginAlert" class="inline-alert alert-error" hidden></div>

      <div class="oauth-stack" style="margin-bottom:14px;">
        <?php if (!empty($authConfig['google_enabled'])): ?>
          <a class="btn btn-oauth" href="/auth/google?return_to=<?= rawurlencode($returnUrl) ?>">
            <img src="/assets/providers/google.svg" width="18" height="18" alt="">使用 Google 账号登录
          </a>
        <?php endif; ?>
        <?php if (!empty($authConfig['microsoft_enabled'])): ?>
          <a class="btn btn-oauth" href="/auth/microsoft?return_to=<?= rawurlencode($returnUrl) ?>">
            <img src="/assets/providers/microsoft.svg" width="18" height="18" alt="">使用 Microsoft 账号登录
          </a>
        <?php endif; ?>
      </div>

      <?php if (!empty($authConfig['google_enabled']) || !empty($authConfig['microsoft_enabled'])): ?>
        <div class="or-divider" style="margin:12px 0;">或使用邮箱登录</div>
      <?php endif; ?>

      <div class="auth-tabs" style="margin-bottom:12px;">
        <button type="button" class="auth-tab active" data-tab="otp">邮箱验证码</button>
        <button type="button" class="auth-tab" data-tab="pw">密码登录</button>
      </div>

      <div id="oauthCaptchaBox" class="captcha-box" hidden></div>

      <div id="paneOtp">
        <div class="form-field" style="margin-bottom:10px;">
          <label for="oaEmail">电子邮箱</label>
          <div class="otp-send-row">
            <input type="email" class="fluent-input" id="oaEmail" placeholder="name@example.com" required>
            <button type="button" class="btn" id="btnSendOaOtp">发送验证码</button>
          </div>
        </div>
        <div class="form-field" style="margin-bottom:14px;">
          <label for="oaCode">邮箱验证码</label>
          <input type="text" class="fluent-input" id="oaCode" inputmode="numeric" maxlength="6" placeholder="输入 6 位数字">
        </div>
        <button type="button" class="btn btn-primary" id="btnVerifyOaOtp" style="width:100%;height:38px;">登录</button>
      </div>

      <div id="panePw" hidden>
        <div class="form-field" style="margin-bottom:10px;">
          <label for="oaPwEmail">电子邮箱</label>
          <input type="email" class="fluent-input" id="oaPwEmail" placeholder="name@example.com">
        </div>
        <div class="form-field" style="margin-bottom:8px;">
          <label for="oaPwPass">密码</label>
          <input type="password" class="fluent-input" id="oaPwPass" autocomplete="current-password">
        </div>
        <div class="forget-link-row" style="margin-bottom:12px;">
          <a class="forget-link" href="/forget?focus=account">忘记密码？</a>
        </div>
        <button type="button" class="btn btn-primary" id="btnOaPwLogin" style="width:100%;height:38px;">登录</button>
      </div>

    <?php else: ?>
      <h1 class="auth-title">授权设备连接</h1>
      <p class="auth-desc">
        当前账号：<strong><?= Security::e((string)$user['email']) ?></strong>
      </p>

      <div class="consent-box">
        <div class="consent-row"><span>应用</span><strong><?= Security::e((string)$client['name']) ?></strong></div>
        <div class="consent-row"><span>客户端 ID</span><code><?= Security::e($oauth['client_id']) ?></code></div>
        <div class="consent-row"><span>设备</span><span><?= Security::e($oauth['device_name']) ?></span></div>
        <div class="consent-row"><span>权限</span><code><?= Security::e($oauth['scope']) ?></code></div>
      </div>

      <form method="post" action="/oauth/authorize" id="oauthConsentForm">
        <input type="hidden" name="_csrf" value="<?= Security::e($csrfToken) ?>">
        <input type="hidden" name="response_type" value="code">
        <input type="hidden" name="client_id" value="<?= Security::e($oauth['client_id']) ?>">
        <input type="hidden" name="redirect_uri" value="<?= Security::e($oauth['redirect_uri']) ?>">
        <input type="hidden" name="code_challenge" value="<?= Security::e($oauth['code_challenge']) ?>">
        <input type="hidden" name="code_challenge_method" value="S256">
        <input type="hidden" name="state" value="<?= Security::e($oauth['state']) ?>">
        <input type="hidden" name="scope" value="<?= Security::e($oauth['scope']) ?>">
        <input type="hidden" name="device_id" value="<?= Security::e($oauth['device_id']) ?>">
        <input type="hidden" name="device_name" value="<?= Security::e($oauth['device_name']) ?>">

        <div class="auth-actions" style="justify-content:flex-end;">
          <button type="submit" name="decision" value="deny" class="btn">拒绝</button>
          <button type="submit" name="decision" value="approve" class="btn btn-primary" id="btnApproveOAuth">允许连接</button>
        </div>
      </form>
    <?php endif; ?>
  </div>

  <script type="application/json" id="oauth-page-data"><?= $pageData ?></script>
  <script type="module" src="/assets/js/oauth-authorize.js"></script>
</body>
</html>
