<?php
declare(strict_types=1);

define('LAN2FA_ROOT', __DIR__);

// STRICT LOCK CHECK: Once upgrade_v2.lock exists, immediately return 403 Forbidden.
$upgradeLock = LAN2FA_ROOT . '/storage/upgrade_v2.lock';
if (is_file($upgradeLock)) {
    http_response_code(403);
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Content-Type: text/html; charset=utf-8');
    echo '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>403 Forbidden - Lan2FA</title><link rel="stylesheet" href="/assets/css/fluent.css"><link rel="stylesheet" href="/assets/css/auth-admin.css"></head><body class="auth-body"><div class="auth-card"><div class="auth-brand"><img src="/assets/icons/brand.svg" width="32" height="32" alt=""><span>Lan2FA</span></div><h1 class="auth-title">升级已完成</h1><p class="auth-desc">数据库已完成 v2 升级（<code>storage/upgrade_v2.lock</code> 已锁定）。建议删除 <code>update.php</code> 文件。</p><div class="auth-actions"><a class="btn btn-primary" href="/">返回 Lan2FA</a><a class="btn" href="/admin">管理后台</a></div></div></body></html>';
    exit;
}

require_once LAN2FA_ROOT . '/app/bootstrap.php';

use Lan2FA\Core\Config;
use Lan2FA\Core\Database;
use Lan2FA\Core\Request;
use Lan2FA\Core\Response;
use Lan2FA\Core\Security;
use Lan2FA\Core\Session;

Response::applySecurityHeaders('none');
Session::start();

$pdo    = Database::pdo();
$dbName = (string)Config::get('db.database', '');
$prefix = (string)Config::get('db.prefix', 'lan2fa_');
if (!preg_match('/^[a-zA-Z0-9_]{0,32}$/', $prefix)) {
    Response::errorPage(500, '配置错误', '数据表前缀格式非法。');
}

function lan2fa_column_exists(PDO $pdo, string $dbName, string $tableName, string $columnName): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
         WHERE TABLE_SCHEMA = :db AND TABLE_NAME = :tbl AND COLUMN_NAME = :col'
    );
    $stmt->execute(['db' => $dbName, 'tbl' => $tableName, 'col' => $columnName]);
    return (int)$stmt->fetchColumn() > 0;
}

function lan2fa_table_exists(PDO $pdo, string $dbName, string $tableName): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES
         WHERE TABLE_SCHEMA = :db AND TABLE_NAME = :tbl'
    );
    $stmt->execute(['db' => $dbName, 'tbl' => $tableName]);
    return (int)$stmt->fetchColumn() > 0;
}

function lan2fa_check_upgrade_status(PDO $pdo, string $dbName, string $prefix): array
{
    $tUsers  = $prefix . 'users';
    $tVaults = $prefix . 'vaults';
    $tDev    = $prefix . 'device_sync_states';

    $hasWrappedKey = lan2fa_column_exists($pdo, $dbName, $tUsers, 'wrapped_vault_key');
    $hasLockMode   = lan2fa_column_exists($pdo, $dbName, $tVaults, 'lock_mode');
    $hasDevTable   = lan2fa_table_exists($pdo, $dbName, $tDev);

    $tSettings = '`' . $prefix . 'settings`';
    $stmtApi = $pdo->prepare("SELECT COUNT(*) FROM {$tSettings} WHERE setting_key = 'api_key_enabled'");
    $stmtApi->execute();
    $hasApiKeySetting = (int)$stmtApi->fetchColumn() > 0;

    $tClients = '`' . $prefix . 'oauth_clients`';
    $stmtAndroid = $pdo->prepare("SELECT COUNT(*) FROM {$tClients} WHERE client_id = 'lan2fa-android' AND is_active = 1");
    $stmtAndroid->execute();
    $hasAndroidClient = (int)$stmtAndroid->fetchColumn() > 0;

    return [
        [
            'id'    => 'wrapped_vault_key',
            'label' => "{$tUsers}.wrapped_vault_key 字段",
            'done'  => $hasWrappedKey,
        ],
        [
            'id'    => 'vault_lock_mode',
            'label' => "{$tVaults}.lock_mode 字段及旧数据迁移",
            'done'  => $hasLockMode,
        ],
        [
            'id'    => 'device_sync_states',
            'label' => "{$tDev} 设备锁状态表",
            'done'  => $hasDevTable,
        ],
        [
            'id'    => 'api_key_setting',
            'label' => 'API Key 连接开关配置与旧临时键清理',
            'done'  => $hasApiKeySetting,
        ],
        [
            'id'    => 'android_oauth_client',
            'label' => '注册 lan2fa-android OAuth 客户端',
            'done'  => $hasAndroidClient,
        ],
    ];
}

// Determine whether current session is already verified as admin
$isAdminVerified = false;
$adminEmailDisplay = '';
$uid = Session::userId();
if ($uid !== null) {
    $uTbl = '`' . $prefix . 'users`';
    $uRow = Database::fetchOne(
        "SELECT id, email, role, is_active FROM {$uTbl} WHERE id = :id",
        ['id' => $uid]
    );
    if ($uRow !== null && $uRow['role'] === 'admin' && (int)$uRow['is_active'] === 1) {
        $isAdminVerified = true;
        $adminEmailDisplay = (string)$uRow['email'];
    }
}

$errorMsg = '';
$logs = [];
$finished = false;

if (Request::method() === 'POST') {
    if (!Session::verifyCsrf()) {
        $errorMsg = 'CSRF 令牌无效，请刷新页面后重试。';
    } else {
        // Verify admin credentials if not already logged in as admin
        if (!$isAdminVerified) {
            $email = Security::normalizeEmail((string)($_POST['admin_email'] ?? ''));
            $pass  = (string)($_POST['admin_password'] ?? '');
            if ($email === null || $pass === '') {
                $errorMsg = '请输入管理员邮箱和密码以授权执行数据库升级。';
            } else {
                $uTbl = '`' . $prefix . 'users`';
                $row = Database::fetchOne(
                    "SELECT id, email, password_hash, role, is_active FROM {$uTbl} WHERE email = :email",
                    ['email' => $email]
                );
                if (
                    $row === null
                    || $row['role'] !== 'admin'
                    || (int)$row['is_active'] !== 1
                    || empty($row['password_hash'])
                    || !Security::verifyPassword($pass, (string)$row['password_hash'])
                ) {
                    $errorMsg = '管理员邮箱或密码不正确。';
                } else {
                    Session::loginUser((int)$row['id'], 'admin');
                    $isAdminVerified = true;
                    $adminEmailDisplay = (string)$row['email'];
                }
            }
        }

        // Execute idempotent v2 database upgrade
        if ($isAdminVerified && $errorMsg === '' && ($_POST['action'] ?? '') === 'run_upgrade') {
            try {
                $tUsers    = $prefix . 'users';
                $tVaults   = $prefix . 'vaults';
                $tDev      = $prefix . 'device_sync_states';
                $tSettings = $prefix . 'settings';

                // 1. users.wrapped_vault_key
                if (!lan2fa_column_exists($pdo, $dbName, $tUsers, 'wrapped_vault_key')) {
                    $pdo->exec("ALTER TABLE `{$tUsers}` ADD COLUMN `wrapped_vault_key` VARCHAR(512) DEFAULT NULL AFTER `password_hash`");
                    $logs[] = "已添加字段 `{$tUsers}`.`wrapped_vault_key`";
                } else {
                    $logs[] = "跳过：`{$tUsers}`.`wrapped_vault_key` 已存在";
                }

                // 2. vaults.lock_mode + migrate old lock_required = 1
                if (!lan2fa_column_exists($pdo, $dbName, $tVaults, 'lock_mode')) {
                    $pdo->exec("ALTER TABLE `{$tVaults}` ADD COLUMN `lock_mode` ENUM('none', 'password', 'sync_password') NOT NULL DEFAULT 'none' AFTER `revision`");
                    $logs[] = "已添加字段 `{$tVaults}`.`lock_mode`";
                } else {
                    $logs[] = "跳过：`{$tVaults}`.`lock_mode` 已存在";
                }
                $migrated = $pdo->exec("UPDATE `{$tVaults}` SET `lock_mode` = 'sync_password' WHERE `lock_required` = 1 AND `lock_mode` = 'none'");
                $logs[] = "已平滑迁移历史锁定金库记录：{$migrated} 条";

                // 3. device_sync_states table
                if (!lan2fa_table_exists($pdo, $dbName, $tDev)) {
                    $fkName = 'fk_' . $prefix . 'device_sync_user';
                    $pdo->exec(
                        "CREATE TABLE IF NOT EXISTS `{$tDev}` (
                            `user_id` BIGINT UNSIGNED NOT NULL,
                            `device_id` VARCHAR(128) NOT NULL,
                            `device_lock_mode` ENUM('none', 'password', 'sync_password') NOT NULL DEFAULT 'none',
                            `updated_at` BIGINT UNSIGNED NOT NULL,
                            PRIMARY KEY (`user_id`, `device_id`),
                            KEY `idx_device_sync_user` (`user_id`),
                            CONSTRAINT `{$fkName}` FOREIGN KEY (`user_id`) REFERENCES `{$tUsers}` (`id`) ON DELETE CASCADE
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
                    );
                    $logs[] = "已创建数据表 `{$tDev}`";
                } else {
                    $logs[] = "跳过：数据表 `{$tDev}` 已存在";
                }

                // 4. Initialize api_key_enabled & cleanup legacy temporary keys
                $stmtInit = $pdo->prepare(
                    "INSERT IGNORE INTO `{$tSettings}` (`setting_key`, `setting_value`, `is_encrypted`, `updated_at`)
                     VALUES ('api_key_enabled', '1', 0, :ts)"
                );
                $stmtInit->execute(['ts' => time()]);
                $logs[] = '已初始化 API Key 连接开关配置（默认开启）';

                $cleaned = $pdo->exec(
                    "DELETE FROM `{$tSettings}`
                     WHERE `setting_key` LIKE '\\_auto\\_key\\_u:%' OR `setting_key` LIKE '\\_lock\\_mode\\_u:%'"
                );
                $logs[] = "已清理旧版临时设置键：{$cleaned} 条";

                // 4.5 Register lan2fa-android OAuth client
                $tClients = $prefix . 'oauth_clients';
                $stmtAndroid = $pdo->prepare(
                    "INSERT INTO `{$tClients}` (`client_id`, `name`, `redirect_uris`, `allow_loopback`, `allowed_scopes`, `is_active`, `created_at`)
                     VALUES ('lan2fa-android', 'Lan2FA Android 客户端', '[\"lan2fa://oauth/callback\",\"lan2fa://callback\"]', 1, 'vault:sync', 1, :ts)
                     ON DUPLICATE KEY UPDATE `redirect_uris` = VALUES(`redirect_uris`), `allow_loopback` = 1, `is_active` = 1"
                );
                $stmtAndroid->execute(['ts' => time()]);
                $logs[] = '已注册 OAuth 客户端 `lan2fa-android`';

                // 5. Write storage/upgrade_v2.lock
                if (file_put_contents($upgradeLock, 'Upgraded to v2 at ' . gmdate('c') . "\n", LOCK_EX) === false) {
                    throw new \RuntimeException('数据库升级成功，但无法写入 storage/upgrade_v2.lock，请手动删除 update.php。');
                }
                $logs[] = '已写入锁定文件 storage/upgrade_v2.lock';
                $finished = true;
            } catch (\Throwable $e) {
                $errorMsg = '升级过程中发生错误：' . $e->getMessage();
            }
        }
    }
}

$statusItems = lan2fa_check_upgrade_status($pdo, $dbName, $prefix);
$csrf = Session::csrfToken();
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>数据库升级 (v2) - Lan2FA</title>
  <link rel="icon" type="image/svg+xml" href="/assets/icons/brand.svg">
  <link rel="stylesheet" href="/assets/css/fluent.css">
  <link rel="stylesheet" href="/assets/css/auth-admin.css">
</head>
<body class="auth-body">
  <div class="install-shell" style="max-width:620px;">
    <div class="install-card">
      <div class="auth-brand">
        <img src="/assets/icons/brand.svg" width="32" height="32" alt="Lan2FA">
        <div>
          <div class="brand-title">Lan2FA 数据库升级 (v2)</div>
          <div class="brand-sub">表前缀：<code><?= Security::e($prefix) ?></code> · 数据库：<code><?= Security::e($dbName) ?></code></div>
        </div>
      </div>

      <?php if ($errorMsg !== ''): ?>
        <div class="inline-alert alert-error" style="margin-bottom:14px;"><?= Security::e($errorMsg) ?></div>
      <?php endif; ?>

      <?php if ($finished): ?>
        <div class="done-box">
          <div class="done-badge">✓</div>
          <h2>数据库升级完成</h2>
          <p class="muted-note"><code>update.php</code> 已自动锁定（后续访问将返回 403），建议从服务器删除 <code>update.php</code> 文件。</p>
          <div class="check-list" style="text-align:left;margin-top:16px;">
            <?php foreach ($logs as $line): ?>
              <div class="check-row">
                <span><?= Security::e($line) ?></span>
                <span class="check-status status-ok">✓</span>
              </div>
            <?php endforeach; ?>
          </div>
          <div class="btn-group center">
            <a href="/" class="btn btn-primary">打开 Lan2FA</a>
            <a href="/admin" class="btn">进入管理后台</a>
          </div>
        </div>
      <?php else: ?>
        <p class="section-sub">本次升级将补充三态应用锁（<code>lock_mode</code>）、<code>wrapped_vault_key</code> 与设备状态表，不会删除现有用户及验证码数据。</p>

        <div class="check-list">
          <?php foreach ($statusItems as $item): ?>
            <div class="check-row">
              <div class="check-label"><?= Security::e($item['label']) ?></div>
              <div class="check-status <?= $item['done'] ? 'status-ok' : '' ?>" style="<?= $item['done'] ? '' : 'color:var(--status-warn);' ?>">
                <?= $item['done'] ? '✓ 已存在' : '待执行' ?>
              </div>
            </div>
          <?php endforeach; ?>
        </div>

        <form method="post" action="/update.php">
          <input type="hidden" name="_csrf" value="<?= Security::e($csrf) ?>">
          <input type="hidden" name="action" value="run_upgrade">

          <?php if (!$isAdminVerified): ?>
            <div class="opt-group">
              <h3>管理员身份验证</h3>
              <div class="form-grid-2" style="margin-bottom:0;">
                <div class="field">
                  <label for="admin_email">管理员邮箱</label>
                  <input type="email" id="admin_email" name="admin_email" required placeholder="admin@example.com">
                </div>
                <div class="field">
                  <label for="admin_password">管理员密码</label>
                  <input type="password" id="admin_password" name="admin_password" required autocomplete="current-password">
                </div>
              </div>
            </div>
          <?php else: ?>
            <div class="inline-alert alert-info" style="margin-bottom:14px;">
              已验证管理员身份：<strong><?= Security::e($adminEmailDisplay) ?></strong>
            </div>
          <?php endif; ?>

          <div class="wizard-footer">
            <a href="/" class="btn">返回首页</a>
            <button type="submit" class="btn btn-primary">立即执行升级</button>
          </div>
        </form>
      <?php endif; ?>
    </div>
  </div>
</body>
</html>
