<?php
declare(strict_types=1);

use Lan2FA\Core\Security;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title><?= (int)$status ?> - <?= Security::e($title) ?></title>
  <link rel="icon" type="image/svg+xml" href="/assets/icons/brand.svg">
  <link rel="stylesheet" href="/assets/css/fluent.css">
  <link rel="stylesheet" href="/assets/css/auth-admin.css">
</head>
<body class="auth-body">
  <div class="auth-card">
    <div class="auth-brand">
      <img src="/assets/icons/brand.svg" width="30" height="30" alt="Lan2FA">
      <span>Lan2FA</span>
    </div>
    <h1 class="auth-title"><?= (int)$status ?> · <?= Security::e($title) ?></h1>
    <p class="auth-desc"><?= Security::e($message) ?></p>
    <div class="auth-actions">
      <a class="btn btn-primary" href="/">返回首页</a>
    </div>
  </div>
</body>
</html>
