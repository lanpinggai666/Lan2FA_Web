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
$isAdmin = (($bootstrap['user']['role'] ?? '') === 'admin');
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
  <meta name="theme-color" content="#0067C0">
  <meta name="apple-mobile-web-app-capable" content="yes">
  <meta name="apple-mobile-web-app-status-bar-style" content="default">
  <title><?= Security::e($siteName) ?> - Lan2FA 验证器</title>
  <link rel="manifest" href="/manifest.json">
  <link rel="icon" type="image/svg+xml" href="/assets/icons/brand.svg">
  <link rel="apple-touch-icon" href="/assets/icons/icon-192.png">
  <link rel="stylesheet" href="/assets/css/fluent.css">
</head>
<body>
  <div class="app-shell" id="appShell">
    <!-- Top Fluent Title Bar -->
    <header class="titlebar" id="titlebar">
      <a class="titlebar-brand" href="/" id="brandHome">
        <img src="/assets/icons/brand.svg" alt="Lan2FA" width="26" height="26">
        <span>Lan2FA</span>
      </a>

      <div class="titlebar-search-wrap">
        <div class="search-box">
          <input type="search" id="globalSearch" placeholder="搜索 (Ctrl+F)" autocomplete="off" spellcheck="false" aria-label="搜索验证码">
          <span class="search-icon" data-icon="search"></span>
        </div>
        <button type="button" class="btn btn-ghost mobile-search-cancel" id="btnCancelMobileSearch">取消</button>
      </div>

      <div class="titlebar-right">
        <button type="button" class="btn btn-icon btn-ghost mobile-search-toggle" id="btnMobileSearch" title="搜索" aria-label="展开搜索">
          <span data-icon="search"></span>
        </button>
        <button type="button" class="btn btn-icon btn-ghost" id="btnQuickLock" title="立即锁定应用" aria-label="立即锁定" hidden>
          <span data-icon="lock"></span>
        </button>
        <button type="button" class="account-pill" id="btnHeaderAccount" title="同步与账号">
          <span class="status-dot" id="headerStatusDot"></span>
          <span id="headerAccountText">未登录</span>
        </button>
      </div>
    </header>

    <div class="app-body">
      <!-- Left Collapsible NavigationView -->
      <aside class="sidebar" id="sidebar" aria-label="主导航">
        <div class="sidebar-top">
          <button type="button" class="nav-hamburger" id="btnToggleSidebar" title="展开/收起导航" aria-label="切换侧边栏">
            <span data-icon="nav"></span>
          </button>

          <button type="button" class="nav-item active" data-route="all">
            <span data-icon="lock"></span>
            <span class="nav-label">全部验证码</span>
            <span class="nav-badge" id="navAllCount">0</span>
          </button>

          <button type="button" class="nav-item" data-route="favorites">
            <span data-icon="star"></span>
            <span class="nav-label">已收藏</span>
          </button>

          <div class="sidebar-divider"></div>

          <button type="button" class="nav-item" data-route="import">
            <span data-icon="import"></span>
            <span class="nav-label">导入</span>
          </button>

          <button type="button" class="nav-item" data-route="sync">
            <span data-icon="cloud"></span>
            <span class="nav-label">同步</span>
            <span class="nav-status-pill" id="navSyncPill">本地</span>
          </button>
        </div>

        <div class="sidebar-bottom">
          <?php if ($isAdmin): ?>
            <a class="nav-item" href="/admin" id="navAdminLink">
              <span data-icon="shield_lock"></span>
              <span class="nav-label">管理后台</span>
            </a>
          <?php endif; ?>
          <button type="button" class="nav-item" data-route="settings">
            <span data-icon="settings"></span>
            <span class="nav-label">设置</span>
          </button>
        </div>
      </aside>

      <!-- Main Fluent Canvas -->
      <main class="main-canvas" id="mainCanvas">
        <div id="topBannerMount"></div>
        <div id="viewMount" class="view-pane"></div>
      </main>
    </div>

    <!-- Mobile Bottom Tab Bar (< 768px) -->
    <nav class="mobile-tabbar" id="mobileTabbar" aria-label="底部导航">
      <button type="button" class="tab-btn active" data-route="all">
        <span data-icon="lock"></span>
        <span>全部</span>
        <span class="tab-badge" id="mobileAllCount" hidden>0</span>
      </button>
      <button type="button" class="tab-btn" data-route="favorites">
        <span data-icon="star"></span>
        <span>收藏</span>
      </button>
      <button type="button" class="tab-btn" data-route="import">
        <span data-icon="import"></span>
        <span>导入</span>
      </button>
      <button type="button" class="tab-btn" data-route="sync">
        <span data-icon="cloud"></span>
        <span>同步</span>
      </button>
      <button type="button" class="tab-btn" data-route="settings">
        <span data-icon="settings"></span>
        <span>设置</span>
      </button>
    </nav>
  </div>

  <!-- Hidden File Inputs -->
  <input type="file" id="fileBatchImages" accept="image/*" multiple hidden>
  <input type="file" id="fileBackupImport" accept=".lanp,.json,.txt" hidden>
  <input type="file" id="fileCustomLogo" accept="image/png,image/jpeg,image/webp" hidden>

  <!-- App Lock Overlay -->
  <div class="lock-screen" id="appLockOverlay" hidden>
    <div class="lock-card">
      <img src="/assets/icons/brand.svg" alt="Lan2FA">
      <h2 style="margin:0;font-size:20px;">Lan2FA 已锁定</h2>
      <p style="margin:0;color:var(--text-secondary);font-size:13.5px;" id="lockScreenDesc">请输入解锁密码以查看您的 2FA 验证码。</p>
      <div id="lockScreenAlert" class="inline-alert alert-error" hidden></div>
      <div class="form-field" style="text-align:left;">
        <input type="password" class="fluent-input" id="lockScreenInput" placeholder="输入密码" autocomplete="current-password">
      </div>
      <div id="lockScreenCaptcha" class="captcha-box" hidden></div>
      <button type="button" class="btn btn-primary" id="btnUnlockApp" style="width:100%;height:38px;">解锁</button>
      <div>
        <a class="forget-link" href="/forget?focus=sync">忘记密码 / 重置全平台应用锁？</a>
      </div>
    </div>
  </div>

  <!-- Modal & Flyout Mounts -->
  <div id="modalRoot"></div>
  <div id="flyoutRoot"></div>
  <div class="toast-container" id="toastRoot" aria-live="polite"></div>

  <!-- Server Bootstrap Data Island (Non-Executable JSON, 100% CSP Safe) -->
  <script type="application/json" id="lan2fa-bootstrap"><?= $bootstrapJson ?></script>
  <script type="module" src="/assets/js/app.js"></script>
</body>
</html>
