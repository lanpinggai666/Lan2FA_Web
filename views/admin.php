<?php
declare(strict_types=1);

use Lan2FA\Core\Security;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

$s = static fn (string $k, string $def = ''): string => Security::e((string)($settings[$k] ?? $def));
$has = static fn (string $k): bool => !empty($settings[$k]);
$cap = (string)($settings['captcha_provider'] ?? 'none');
$enc = strtolower((string)($settings['smtp_encryption'] ?? 'ssl'));
$apiKeyEnabled = ((string)($settings['api_key_enabled'] ?? '1')) !== '0';
$registrationEnabled = ((string)($settings['registration_enabled'] ?? '1')) !== '0';

$adminData = json_encode([
    'csrf_token'           => $csrfToken,
    'admin_email'          => $admin['email'],
    'api_key_enabled'      => $apiKeyEnabled ? '1' : '0',
    'registration_enabled' => $registrationEnabled ? '1' : '0',
    'smtp_encryption'      => $enc,
    'captcha_provider'     => $cap,
], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP);
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>管理后台 - <?= Security::e($siteName) ?></title>
  <link rel="icon" type="image/svg+xml" href="/assets/icons/brand.svg">
  <link rel="stylesheet" href="/assets/css/fluent.css">
  <link rel="stylesheet" href="/assets/css/auth-admin.css">
</head>
<body class="auth-body">
  <div class="admin-shell">
    <div class="admin-topbar">
      <div class="auth-brand" style="margin:0;">
        <img src="/assets/icons/brand.svg" width="32" height="32" alt="Lan2FA">
        <div>
          <div class="brand-title"><?= Security::e($siteName) ?> 管理后台</div>
          <div class="brand-sub">当前管理员：<?= Security::e((string)$admin['email']) ?></div>
        </div>
      </div>
      <div class="btn-group">
        <a href="/" class="btn">返回验证器</a>
      </div>
    </div>

    <div class="admin-stats">
      <div class="kv-card"><div class="kv-label">注册用户</div><div class="kv-value"><?= (int)$stats['users'] ?></div></div>
      <div class="kv-card"><div class="kv-label">同步库数量</div><div class="kv-value"><?= (int)$stats['vaults'] ?></div></div>
      <div class="kv-card"><div class="kv-label">站点地址</div><div class="kv-value" style="font-size:13.5px;word-break:break-all;"><?= Security::e($siteUrl) ?></div></div>
      <div class="kv-card"><div class="kv-label">OAuth 客户端</div><div class="kv-value" id="statOAuthClients" style="font-size:13px;word-break:break-word;"><?= Security::e(implode(' / ', array_column($oauthClients, 'client_id')) ?: 'lan2fa-windows') ?></div></div>
    </div>

    <?php $pendingCount = (int)($upgradeStatus['pending'] ?? 0); ?>
    <div class="install-card" id="adminUpgradeCard" style="margin-bottom:18px;<?= $pendingCount > 0 ? 'border-color:var(--status-warn);' : '' ?>">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:8px;">
        <div>
          <h2 class="section-heading" style="margin-bottom:4px;">系统与数据库更新</h2>
          <p class="section-sub" style="margin-bottom:0;">
            数据库：<code><?= Security::e((string)($upgradeStatus['db_name'] ?? '')) ?></code> ·
            表前缀：<code><?= Security::e((string)($upgradeStatus['table_prefix'] ?? 'lan2fa_')) ?></code>
          </p>
        </div>
        <span class="nav-status-pill <?= $pendingCount > 0 ? 'warn' : 'ok' ?>" id="upgradeSummaryPill">
          <?= $pendingCount > 0 ? "待更新 ({$pendingCount} 项)" : '已是最新' ?>
        </span>
      </div>

      <div id="upgradeAlert" class="inline-alert <?= $pendingCount > 0 ? 'alert-info' : '' ?>" <?= $pendingCount > 0 ? '' : 'hidden' ?> style="margin:12px 0;">
        <?php if ($pendingCount > 0): ?>
          检测到有 <?= $pendingCount ?> 项数据库结构或客户端配置尚未更新，请点击下方按钮执行更新（幂等操作，不会丢失现有数据）。
        <?php endif; ?>
      </div>

      <div class="check-list" id="upgradeChecklist" style="margin-top:12px;">
        <?php foreach (($upgradeStatus['items'] ?? []) as $item): ?>
          <div class="check-row" data-upgrade-id="<?= Security::e((string)$item['id']) ?>">
            <div class="check-label"><?= Security::e((string)$item['label']) ?></div>
            <div class="check-status <?= !empty($item['done']) ? 'status-ok' : '' ?>" style="<?= !empty($item['done']) ? '' : 'color:var(--status-warn);' ?>">
              <?= !empty($item['done']) ? '✓ 已完成' : '待更新' ?>
            </div>
          </div>
        <?php endforeach; ?>
      </div>

      <div class="check-list" id="upgradeLogsList" hidden style="margin-top:12px;"></div>

      <div class="wizard-footer" style="margin-top:12px;">
        <span class="muted-note">可安全重复执行，自动跳过已完成项。</span>
        <button type="button" class="btn <?= $pendingCount > 0 ? 'btn-primary' : '' ?>" id="btnRunUpgrade">
          <?= $pendingCount > 0 ? '立即执行更新' : '重新检查并更新' ?>
        </button>
      </div>
    </div>

    <div class="install-card" style="margin-bottom:18px;">
      <h2 class="section-heading">系统配置</h2>
      <p class="section-sub">密钥字段留空时保持原有配置不变。</p>
      <div id="adminAlert" class="inline-alert" hidden></div>

      <form id="adminSettingsForm">
        <div class="opt-group">
          <h3>基本与连接方式</h3>
          <div class="form-grid-2">
            <div class="field">
              <label for="site_name">站点名称</label>
              <input type="text" id="site_name" value="<?= $s('site_name', $siteName) ?>">
            </div>
            <div class="field">
              <label>API Key 连接</label>
              <div style="display:flex;align-items:center;height:36px;">
                <label class="fluent-switch">
                  <input type="checkbox" id="api_key_enabled" <?= $apiKeyEnabled ? 'checked' : '' ?>>
                  <span class="switch-track"></span>
                  <span class="switch-label" id="apiKeySwitchLabel"><?= $apiKeyEnabled ? '开' : '关' ?></span>
                </label>
              </div>
              <span class="field-hint">关闭后将禁止创建及使用 API Key 访问同步接口。</span>
            </div>
            <div class="field">
              <label>允许新用户注册</label>
              <div style="display:flex;align-items:center;height:36px;">
                <label class="fluent-switch">
                  <input type="checkbox" id="registration_enabled" <?= $registrationEnabled ? 'checked' : '' ?>>
                  <span class="switch-track"></span>
                  <span class="switch-label" id="registrationSwitchLabel"><?= $registrationEnabled ? '开' : '关' ?></span>
                </label>
              </div>
              <span class="field-hint">自部署私人站点建议关闭，关闭后仅允许已有账号登录。</span>
            </div>
          </div>
          <div class="field">
            <label>第三方 OAuth 回调地址</label>
            <div class="mono-code"><?= Security::e($siteUrl) ?>/auth/google/callback<br><?= Security::e($siteUrl) ?>/auth/microsoft/callback</div>
          </div>
        </div>

        <div class="opt-group">
          <h3>第三方登录（Google / Microsoft）</h3>
          <div class="form-grid-2">
            <div class="field">
              <label for="google_client_id">Google Client ID</label>
              <input type="text" id="google_client_id" value="<?= $s('google_client_id') ?>">
            </div>
            <div class="field">
              <label for="google_client_secret">Google Client Secret <?= $has('google_client_secret') ? '(已配置)' : '' ?></label>
              <input type="password" id="google_client_secret" placeholder="<?= $has('google_client_secret') ? '留空保持不变' : '填写 Secret' ?>" autocomplete="new-password">
            </div>
            <div class="field">
              <label for="microsoft_client_id">Microsoft Client ID</label>
              <input type="text" id="microsoft_client_id" value="<?= $s('microsoft_client_id') ?>">
            </div>
            <div class="field">
              <label for="microsoft_client_secret">Microsoft Client Secret <?= $has('microsoft_client_secret') ? '(已配置)' : '' ?></label>
              <input type="password" id="microsoft_client_secret" placeholder="<?= $has('microsoft_client_secret') ? '留空保持不变' : '填写 Secret' ?>" autocomplete="new-password">
            </div>
            <div class="field">
              <label for="microsoft_tenant">Microsoft Tenant</label>
              <input type="text" id="microsoft_tenant" value="<?= $s('microsoft_tenant', 'common') ?>">
            </div>
          </div>
        </div>

        <div class="opt-group">
          <h3>SMTP 发信</h3>
          <div class="form-grid-3">
            <div class="field"><label for="smtp_host">SMTP 服务器</label><input type="text" id="smtp_host" value="<?= $s('smtp_host') ?>"></div>
            <div class="field"><label for="smtp_port">端口</label><input type="number" id="smtp_port" value="<?= $s('smtp_port', '465') ?>"></div>
            <div class="field">
              <label>加密方式</label>
              <input type="hidden" id="smtp_encryption" value="<?= Security::e($enc) ?>">
              <div id="mountSmtpEnc"></div>
            </div>
            <div class="field"><label for="smtp_user">SMTP 用户名</label><input type="text" id="smtp_user" value="<?= $s('smtp_user') ?>"></div>
            <div class="field">
              <label for="smtp_pass">SMTP 密码 <?= $has('smtp_pass') ? '(已配置)' : '' ?></label>
              <input type="password" id="smtp_pass" placeholder="<?= $has('smtp_pass') ? '留空保持不变' : '填写密码或授权码' ?>" autocomplete="new-password">
            </div>
            <div class="field"><label for="smtp_from_email">发件人邮箱</label><input type="email" id="smtp_from_email" value="<?= $s('smtp_from_email') ?>"></div>
            <div class="field"><label for="smtp_from_name">发件人名称</label><input type="text" id="smtp_from_name" value="<?= $s('smtp_from_name', $siteName) ?>"></div>
            <div class="field"><label for="test_email">测试收件邮箱</label><input type="email" id="test_email" value="<?= Security::e((string)$admin['email']) ?>"></div>
            <div class="field" style="justify-content:flex-end;">
              <button type="button" class="btn" id="btnTestSmtp" style="height:36px;">发送测试邮件</button>
            </div>
          </div>
        </div>

        <div class="opt-group">
          <h3>人机验证（Captcha）</h3>
          <div class="field" style="margin-bottom:12px;">
            <label>验证提供商</label>
            <input type="hidden" id="captcha_provider" value="<?= Security::e($cap) ?>">
            <div id="mountCaptchaProvider"></div>
          </div>
          <div class="form-grid-2 captcha-fields" data-provider="turnstile" <?= $cap === 'turnstile' ? '' : 'hidden' ?>>
            <div class="field"><label for="turnstile_site_key">Turnstile Site Key</label><input type="text" id="turnstile_site_key" value="<?= $s('turnstile_site_key') ?>"></div>
            <div class="field"><label for="turnstile_secret_key">Turnstile Secret Key <?= $has('turnstile_secret_key') ? '(已配置)' : '' ?></label><input type="password" id="turnstile_secret_key" placeholder="留空保持不变"></div>
          </div>
          <div class="form-grid-2 captcha-fields" data-provider="geetest" <?= $cap === 'geetest' ? '' : 'hidden' ?>>
            <div class="field"><label for="geetest_captcha_id">Geetest v4 Captcha ID</label><input type="text" id="geetest_captcha_id" value="<?= $s('geetest_captcha_id') ?>"></div>
            <div class="field"><label for="geetest_captcha_key">Geetest v4 Captcha Key <?= $has('geetest_captcha_key') ? '(已配置)' : '' ?></label><input type="password" id="geetest_captcha_key" placeholder="留空保持不变"></div>
          </div>
          <div class="form-grid-2 captcha-fields" data-provider="hcaptcha" <?= $cap === 'hcaptcha' ? '' : 'hidden' ?>>
            <div class="field"><label for="hcaptcha_site_key">hCaptcha Site Key</label><input type="text" id="hcaptcha_site_key" value="<?= $s('hcaptcha_site_key') ?>"></div>
            <div class="field"><label for="hcaptcha_secret_key">hCaptcha Secret Key <?= $has('hcaptcha_secret_key') ? '(已配置)' : '' ?></label><input type="password" id="hcaptcha_secret_key" placeholder="留空保持不变"></div>
          </div>
        </div>

        <div class="wizard-footer" style="margin-top:12px;">
          <span class="muted-note">保存后即时生效。</span>
          <button type="submit" class="btn btn-primary" id="btnSaveAdmin">保存配置</button>
        </div>
      </form>
    </div>

    <div class="install-card">
      <h2 class="section-heading">审计日志</h2>
      <div style="overflow-x:auto;margin-top:12px;">
        <table class="admin-table">
          <thead>
            <tr><th>时间</th><th>事件</th><th>用户</th><th>设备 ID</th><th>IP</th></tr>
          </thead>
          <tbody>
            <?php foreach ($recentLogs as $log): ?>
              <tr>
                <td><?= Security::e(date('Y-m-d H:i:s', (int)$log['created_at'])) ?></td>
                <td><code><?= Security::e((string)$log['action']) ?></code></td>
                <td><?= Security::e((string)($log['email'] ?? '-')) ?></td>
                <td><?= Security::e((string)($log['device_id'] ?: '-')) ?></td>
                <td><?= Security::e((string)$log['ip']) ?></td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <script type="application/json" id="admin-page-data"><?= $adminData ?></script>
  <script type="module" src="/assets/js/admin.js"></script>
</body>
</html>
