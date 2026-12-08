<?php
declare(strict_types=1);

define('LAN2FA_ROOT', __DIR__);

// STRICT LOCK CHECK: If install.lock exists, immediately return 403 Forbidden and refuse all requests.
$lockFile = LAN2FA_ROOT . '/storage/install.lock';
if (is_file($lockFile)) {
    http_response_code(403);
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    if (($_SERVER['HTTP_ACCEPT'] ?? '') !== '' && str_contains($_SERVER['HTTP_ACCEPT'], 'application/json')) {
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['error' => 'already_installed', 'message' => 'Lan2FA 已完成安装，安装程序已永久锁定。']);
    } else {
        header('Content-Type: text/html; charset=utf-8');
        echo '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>403 Forbidden - Lan2FA</title><link rel="stylesheet" href="/assets/css/fluent.css"><link rel="stylesheet" href="/assets/css/auth-admin.css"></head><body class="auth-body"><div class="auth-card"><div class="auth-brand"><img src="/assets/icons/brand.svg" width="32" height="32" alt=""><span>Lan2FA</span></div><h1 class="auth-title">403 Forbidden</h1><p class="auth-desc">系统已完成安装（<code>storage/install.lock</code> 已存在）。出于安全原因，安装向导已被拒绝访问。</p><div class="auth-actions"><a class="btn btn-primary" href="/">返回 Lan2FA</a></div></div></body></html>';
    }
    exit;
}

// Basic security headers for installer (with per-request CSP nonce)
$cspNonce = base64_encode(random_bytes(16));
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store, no-cache, must-revalidate');
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{$cspNonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'");

$isHttps = (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off')
    || (int)($_SERVER['SERVER_PORT'] ?? 0) === 443
    || strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https';

session_name('LAN2FA_INSTALL_SID');
session_set_cookie_params([
    'lifetime' => 3600,
    'path'     => '/',
    'secure'   => $isHttps,
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();
if (empty($_SESSION['install_csrf'])) {
    $_SESSION['install_csrf'] = bin2hex(random_bytes(32));
}
$installCsrf = (string)$_SESSION['install_csrf'];

// Environment checks
function lan2fa_env_checks(): array
{
    $storageDir = LAN2FA_ROOT . '/storage';
    $configDir  = LAN2FA_ROOT . '/config';
    if (!is_dir($storageDir)) {
        @mkdir($storageDir, 0755, true);
    }
    if (!is_dir($configDir)) {
        @mkdir($configDir, 0755, true);
    }

    $checks = [
        [
            'label'    => 'PHP 版本 (要求 ≥ 8.1)',
            'current'  => PHP_VERSION,
            'ok'       => PHP_VERSION_ID >= 80100,
        ],
        [
            'label'    => 'PDO MySQL 扩展 (pdo_mysql)',
            'current'  => extension_loaded('pdo_mysql') ? '已启用' : '未安装',
            'ok'       => extension_loaded('pdo_mysql'),
        ],
        [
            'label'    => 'OpenSSL 扩展 (openssl)',
            'current'  => extension_loaded('openssl') ? '已启用' : '未安装',
            'ok'       => extension_loaded('openssl'),
        ],
        [
            'label'    => 'cURL 扩展 (curl)',
            'current'  => extension_loaded('curl') ? '已启用' : '未安装',
            'ok'       => extension_loaded('curl'),
        ],
        [
            'label'    => 'JSON 扩展 (json)',
            'current'  => extension_loaded('json') ? '已启用' : '未安装',
            'ok'       => extension_loaded('json'),
        ],
        [
            'label'    => 'storage/ 目录写入权限',
            'current'  => is_writable($storageDir) ? '可写' : '不可写',
            'ok'       => is_writable($storageDir),
        ],
        [
            'label'    => 'config/ 目录写入权限',
            'current'  => is_writable($configDir) ? '可写' : '不可写',
            'ok'       => is_writable($configDir),
        ],
    ];
    $allOk = true;
    foreach ($checks as $c) {
        if (!$c['ok']) {
            $allOk = false;
            break;
        }
    }
    return ['checks' => $checks, 'all_ok' => $allOk];
}

function lan2fa_install_json(array $data, int $status = 200): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function lan2fa_encrypt_setting(string $plaintext, string $secretBin): string
{
    $iv = random_bytes(12);
    $tag = '';
    $cipher = openssl_encrypt($plaintext, 'aes-256-gcm', $secretBin, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($cipher === false) {
        throw new \RuntimeException('OpenSSL AES-256-GCM 加密失败');
    }
    return 'enc:v1:' . base64_encode($iv . $tag . $cipher);
}

// Handle AJAX installer actions
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $raw = file_get_contents('php://input');
    $body = json_decode(is_string($raw) ? $raw : '', true);
    if (!is_array($body)) {
        $body = $_POST;
    }

    $token = (string)($_SERVER['HTTP_X_CSRF_TOKEN'] ?? $body['_csrf'] ?? '');
    if ($token === '' || !hash_equals($installCsrf, $token)) {
        lan2fa_install_json(['ok' => false, 'message' => '安装会话 CSRF 令牌无效，请刷新页面重试。'], 403);
    }

    $action = (string)($_GET['action'] ?? $body['action'] ?? '');

    if ($action === 'test_db') {
        $host   = trim((string)($body['db_host'] ?? '127.0.0.1'));
        $port   = (int)($body['db_port'] ?? 3306);
        $dbName = trim((string)($body['db_name'] ?? ''));
        $user   = trim((string)($body['db_user'] ?? ''));
        $pass   = (string)($body['db_pass'] ?? '');
        $prefix = trim((string)($body['db_prefix'] ?? 'lan2fa_'));

        if ($host === '' || $dbName === '' || $user === '') {
            lan2fa_install_json(['ok' => false, 'message' => '请完整填写数据库地址、数据库名和用户名。'], 400);
        }
        if (preg_match('/^[a-zA-Z0-9.\[\]:-]+$/', $host) !== 1 || preg_match('/^[a-zA-Z0-9_$-]{1,64}$/', $dbName) !== 1) {
            lan2fa_install_json(['ok' => false, 'message' => '数据库主机或数据库名包含非法字符。'], 400);
        }
        if ($port < 1 || $port > 65535) {
            lan2fa_install_json(['ok' => false, 'message' => '数据库端口无效。'], 400);
        }
        if (!preg_match('/^[a-zA-Z0-9_]{0,32}$/', $prefix)) {
            lan2fa_install_json(['ok' => false, 'message' => '表前缀仅允许字母、数字与下划线，最长 32 位。'], 400);
        }

        try {
            $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $host, $port, $dbName);
            $pdo = new PDO($dsn, $user, $pass, [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_EMULATE_PREPARES   => false,
                PDO::ATTR_TIMEOUT            => 5,
            ]);
            $ver = (string)$pdo->query('SELECT VERSION()')->fetchColumn();
            lan2fa_install_json(['ok' => true, 'message' => "数据库连接成功！服务器版本：{$ver}"]);
        } catch (\Throwable $e) {
            lan2fa_install_json(['ok' => false, 'message' => '数据库连接失败：' . $e->getMessage()], 400);
        }
    }

    if ($action === 'install') {
        $env = lan2fa_env_checks();
        if (!$env['all_ok']) {
            lan2fa_install_json(['ok' => false, 'message' => '环境检测未全部通过，请先修复缺失的 PHP 扩展或目录写权限。'], 400);
        }

        // Database fields
        $host   = trim((string)($body['db_host'] ?? '127.0.0.1'));
        $port   = (int)($body['db_port'] ?? 3306);
        $dbName = trim((string)($body['db_name'] ?? ''));
        $user   = trim((string)($body['db_user'] ?? ''));
        $pass   = (string)($body['db_pass'] ?? '');
        $prefix = trim((string)($body['db_prefix'] ?? 'lan2fa_'));

        // Site & Admin fields
        $siteName    = trim((string)($body['site_name'] ?? 'Lan2FA Cloud')) ?: 'Lan2FA Cloud';
        $siteUrl     = rtrim(trim((string)($body['site_url'] ?? '')), '/');
        $adminEmail  = strtolower(trim((string)($body['admin_email'] ?? '')));
        $adminName   = trim((string)($body['admin_name'] ?? '')) ?: '管理员';
        $adminPass   = (string)($body['admin_password'] ?? '');
        $adminPass2  = (string)($body['admin_password_confirm'] ?? '');

        if (
            $host === ''
            || $dbName === ''
            || $user === ''
            || preg_match('/^[a-zA-Z0-9.\[\]:-]+$/', $host) !== 1
            || preg_match('/^[a-zA-Z0-9_$-]{1,64}$/', $dbName) !== 1
            || !preg_match('/^[a-zA-Z0-9_]{0,32}$/', $prefix)
        ) {
            lan2fa_install_json(['ok' => false, 'message' => '数据库参数不合法，请返回第 2 步检查。'], 400);
        }
        if ($siteUrl === '' || !preg_match('#^https?://#i', $siteUrl)) {
            lan2fa_install_json(['ok' => false, 'message' => '请填写有效的站点域名（如 https://2fa.example.com）。'], 400);
        }
        if (!filter_var($adminEmail, FILTER_VALIDATE_EMAIL)) {
            lan2fa_install_json(['ok' => false, 'message' => '请输入有效的管理员邮箱。'], 400);
        }
        if (strlen($adminPass) < 8) {
            lan2fa_install_json(['ok' => false, 'message' => '管理员密码长度至少为 8 位，建议包含大小写字母与数字。'], 400);
        }
        if ($adminPass !== $adminPass2) {
            lan2fa_install_json(['ok' => false, 'message' => '两次输入的管理员密码不一致。'], 400);
        }

        try {
            $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $host, $port, $dbName);
            $pdo = new PDO($dsn, $user, $pass, [
                PDO::ATTR_ERRMODE          => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_EMULATE_PREPARES => false,
            ]);

            // 1. Execute schema.sql
            $schemaPath = LAN2FA_ROOT . '/database/schema.sql';
            if (!is_file($schemaPath)) {
                throw new \RuntimeException('未找到 database/schema.sql 文件。');
            }
            $schemaSql = str_replace('{{PREFIX}}', $prefix, (string)file_get_contents($schemaPath));
            // Split on semicolon line endings safely
            $statements = array_filter(array_map('trim', preg_split('/;\s*(\r?\n|$)/', $schemaSql)));
            foreach ($statements as $stmt) {
                $stmtClean = preg_replace('/^\s*--.*$/m', '', $stmt);
                if (trim((string)$stmtClean) !== '') {
                    $pdo->exec((string)$stmtClean);
                }
            }

            // 2. Generate 32-byte random APP_SECRET
            $secretBin = random_bytes(32);
            $appSecretHex = bin2hex($secretBin);
            $now = time();

            // 3. Create / update admin user
            $pwHash = defined('PASSWORD_ARGON2ID')
                ? password_hash($adminPass, PASSWORD_ARGON2ID, ['memory_cost' => 65536, 'time_cost' => 3, 'threads' => 1])
                : password_hash($adminPass, PASSWORD_BCRYPT, ['cost' => 12]);

            $uTable = '`' . $prefix . 'users`';
            $stmtUser = $pdo->prepare(
                "INSERT INTO {$uTable} (email, display_name, password_hash, role, email_verified, is_active, created_at, updated_at)
                 VALUES (:email, :name, :hash, 'admin', 1, 1, :now, :now2)
                 ON DUPLICATE KEY UPDATE display_name = VALUES(display_name), password_hash = VALUES(password_hash), role = 'admin', is_active = 1, updated_at = VALUES(updated_at)"
            );
            $safeAdminName = function_exists('mb_substr')
                ? mb_substr($adminName, 0, 120, 'UTF-8')
                : (preg_replace('/^(.{0,120}).*$/us', '$1', $adminName) ?? substr($adminName, 0, 120));
            $stmtUser->execute([
                'email' => $adminEmail,
                'name'  => $safeAdminName,
                'hash'  => $pwHash,
                'now'   => $now,
                'now2'  => $now,
            ]);

            // 4. Seed default Lan2FA Windows & Android OAuth Clients (RFC 8252)
            $cTable = '`' . $prefix . 'oauth_clients`';
            $stmtClient = $pdo->prepare(
                "INSERT INTO {$cTable} (client_id, name, redirect_uris, allow_loopback, allowed_scopes, is_active, created_at)
                 VALUES (:cid, :name, :uris, 1, 'vault:sync', 1, :now)
                 ON DUPLICATE KEY UPDATE redirect_uris = VALUES(redirect_uris), allow_loopback = 1, is_active = 1"
            );
            $stmtClient->execute([
                'cid'  => 'lan2fa-windows',
                'name' => 'Lan2FA Windows 客户端',
                'uris' => '[]',
                'now'  => $now,
            ]);
            $stmtClient->execute([
                'cid'  => 'lan2fa-android',
                'name' => 'Lan2FA Android 客户端',
                'uris' => '["lan2fa://oauth/callback","lan2fa://callback"]',
                'now'  => $now,
            ]);
            $stmtClient->execute([
                'cid'  => 'lan2fa-extension',
                'name' => 'Lan2FA 浏览器扩展',
                'uris' => '["https://*.chromiumapp.org/*","https://*.extensions.allizom.org/*","chrome-extension://*/*","moz-extension://*/*"]',
                'now'  => $now,
            ]);

            // 5. Save optional settings (encrypting secrets at rest with APP_SECRET)
            $secretKeys = [
                'google_client_secret',
                'microsoft_client_secret',
                'smtp_pass',
                'turnstile_secret_key',
                'geetest_captcha_key',
                'hcaptcha_secret_key',
            ];
            $settingFields = [
                'site_name'               => $siteName,
                'api_key_enabled'         => '1',
                'registration_enabled'    => '1',
                'google_client_id'        => trim((string)($body['google_client_id'] ?? '')),
                'google_client_secret'    => trim((string)($body['google_client_secret'] ?? '')),
                'microsoft_client_id'     => trim((string)($body['microsoft_client_id'] ?? '')),
                'microsoft_client_secret' => trim((string)($body['microsoft_client_secret'] ?? '')),
                'microsoft_tenant'        => trim((string)($body['microsoft_tenant'] ?? 'common')) ?: 'common',
                'smtp_host'               => trim((string)($body['smtp_host'] ?? '')),
                'smtp_port'               => trim((string)($body['smtp_port'] ?? '465')) ?: '465',
                'smtp_encryption'         => in_array(strtolower((string)($body['smtp_encryption'] ?? 'ssl')), ['ssl', 'tls', 'none'], true)
                    ? strtolower((string)($body['smtp_encryption'] ?? 'ssl')) : 'ssl',
                'smtp_user'               => trim((string)($body['smtp_user'] ?? '')),
                'smtp_pass'               => (string)($body['smtp_pass'] ?? ''),
                'smtp_from_email'         => trim((string)($body['smtp_from_email'] ?? '')),
                'smtp_from_name'          => trim((string)($body['smtp_from_name'] ?? $siteName)) ?: $siteName,
                'captcha_provider'        => in_array((string)($body['captcha_provider'] ?? 'none'), ['none', 'turnstile', 'geetest', 'hcaptcha'], true)
                    ? (string)($body['captcha_provider'] ?? 'none') : 'none',
                'turnstile_site_key'      => trim((string)($body['turnstile_site_key'] ?? '')),
                'turnstile_secret_key'    => trim((string)($body['turnstile_secret_key'] ?? '')),
                'geetest_captcha_id'      => trim((string)($body['geetest_captcha_id'] ?? '')),
                'geetest_captcha_key'     => trim((string)($body['geetest_captcha_key'] ?? '')),
                'hcaptcha_site_key'       => trim((string)($body['hcaptcha_site_key'] ?? '')),
                'hcaptcha_secret_key'     => trim((string)($body['hcaptcha_secret_key'] ?? '')),
            ];

            $sTable = '`' . $prefix . 'settings`';
            $stmtSet = $pdo->prepare(
                "INSERT INTO {$sTable} (setting_key, setting_value, is_encrypted, updated_at)
                 VALUES (:k, :v, :enc, :ts)
                 ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), is_encrypted = VALUES(is_encrypted), updated_at = VALUES(updated_at)"
            );
            foreach ($settingFields as $k => $v) {
                $isEnc = in_array($k, $secretKeys, true) && $v !== '';
                $stmtSet->execute([
                    'k'   => $k,
                    'v'   => $isEnc ? lan2fa_encrypt_setting($v, $secretBin) : $v,
                    'enc' => $isEnc ? 1 : 0,
                    'ts'  => $now,
                ]);
            }

            // 6. Write config/config.php
            $configArray = [
                'app' => [
                    'name'               => $siteName,
                    'url'                => $siteUrl,
                    'secret'             => $appSecretHex,
                    'debug'              => false,
                    'trust_proxy'        => false,
                    'trusted_proxies'    => [],
                    'proxy_ip_header'    => '',
                    'allow_private_smtp' => false,
                ],
                'db' => [
                    'host'     => $host,
                    'port'     => $port,
                    'database' => $dbName,
                    'username' => $user,
                    'password' => $pass,
                    'prefix'   => $prefix,
                    'charset'  => 'utf8mb4',
                ],
            ];
            $configPath = LAN2FA_ROOT . '/config/config.php';
            $configPhp = "<?php\ndeclare(strict_types=1);\n\nif (!defined('LAN2FA_ROOT')) {\n    http_response_code(403);\n    exit('Forbidden');\n}\n\nreturn " . var_export($configArray, true) . ";\n";
            if (file_put_contents($configPath, $configPhp, LOCK_EX) === false) {
                throw new \RuntimeException('无法写入 config/config.php，请检查目录权限。');
            }
            @chmod($configPath, 0640);

            // 7. Create storage/install.lock
            $lockContent = 'Installed at ' . gmdate('c') . "\n";
            if (file_put_contents($lockFile, $lockContent, LOCK_EX) === false) {
                @unlink($configPath);
                throw new \RuntimeException('无法写入 storage/install.lock，请检查 storage/ 目录权限。');
            }

            lan2fa_install_json([
                'ok'      => true,
                'message' => '安装成功！install.php 已自动锁定。',
            ]);
        } catch (\Throwable $e) {
            lan2fa_install_json(['ok' => false, 'message' => '安装失败：' . $e->getMessage()], 500);
        }
    }

    lan2fa_install_json(['ok' => false, 'message' => '未知安装动作'], 400);
}

$env = lan2fa_env_checks();
$detectedScheme = $isHttps ? 'https' : 'http';
$detectedUrl = $detectedScheme . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost');
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>安装向导 - Lan2FA Cloud</title>
  <link rel="icon" type="image/svg+xml" href="/assets/icons/brand.svg">
  <link rel="stylesheet" href="/assets/css/fluent.css">
  <link rel="stylesheet" href="/assets/css/auth-admin.css">
</head>
<body class="auth-body">
  <div class="install-shell">
    <div class="install-header">
      <div class="auth-brand">
        <img src="/assets/icons/brand.svg" width="32" height="32" alt="Lan2FA">
        <div>
          <div class="brand-title">Lan2FA Cloud 安装向导</div>
          <div class="brand-sub">端到端加密 2FA 验证器与 Windows 客户端同步服务端</div>
        </div>
      </div>
      <div class="stepper" id="stepper">
        <div class="step-pill active" data-step="1"><span>1</span>环境检测</div>
        <div class="step-pill" data-step="2"><span>2</span>数据库</div>
        <div class="step-pill" data-step="3"><span>3</span>站点与管理员</div>
        <div class="step-pill" data-step="4"><span>4</span>登录与风控</div>
      </div>
    </div>

    <div class="install-card">
      <div id="installAlert" class="inline-alert" hidden></div>

      <!-- Step 1: Environment -->
      <section class="wizard-step active" data-step="1">
        <h2 class="section-heading">步骤 1 / 4：运行环境检测</h2>
        <p class="section-sub">请确保以下 PHP 版本、扩展与目录写权限全部满足要求。</p>
        <div class="check-list">
          <?php foreach ($env['checks'] as $c): ?>
            <div class="check-row">
              <div class="check-label"><?= htmlspecialchars($c['label'], ENT_QUOTES, 'UTF-8') ?></div>
              <div class="check-status <?= $c['ok'] ? 'status-ok' : 'status-fail' ?>">
                <?= $c['ok'] ? '✓ ' : '✕ ' ?><?= htmlspecialchars($c['current'], ENT_QUOTES, 'UTF-8') ?>
              </div>
            </div>
          <?php endforeach; ?>
        </div>
        <div class="wizard-footer">
          <div></div>
          <button type="button" class="btn btn-primary" id="btnStep1Next" <?= $env['all_ok'] ? '' : 'disabled' ?>>
            下一步：配置数据库
          </button>
        </div>
      </section>

      <!-- Step 2: Database -->
      <section class="wizard-step" data-step="2">
        <h2 class="section-heading">步骤 2 / 4：MySQL / MariaDB 数据库配置</h2>
        <p class="section-sub">全站使用 PDO 预处理语句（禁用模拟预处理），请填写已创建的空数据库信息。</p>
        <div class="form-grid-2">
          <div class="field">
            <label for="db_host">数据库主机 (Host)</label>
            <input type="text" id="db_host" value="127.0.0.1" required>
          </div>
          <div class="field">
            <label for="db_port">端口 (Port)</label>
            <input type="number" id="db_port" value="3306" min="1" max="65535" required>
          </div>
          <div class="field">
            <label for="db_name">数据库名 (Database)</label>
            <input type="text" id="db_name" value="lan2fa" placeholder="lan2fa" required>
          </div>
          <div class="field">
            <label for="db_prefix">数据表前缀</label>
            <input type="text" id="db_prefix" value="lan2fa_" pattern="[A-Za-z0-9_]{0,32}">
          </div>
          <div class="field">
            <label for="db_user">数据库用户名</label>
            <input type="text" id="db_user" value="root" autocomplete="off" required>
          </div>
          <div class="field">
            <label for="db_pass">数据库密码</label>
            <input type="password" id="db_pass" autocomplete="new-password">
          </div>
        </div>
        <div id="dbTestResult" class="inline-alert" hidden></div>
        <div class="wizard-footer">
          <button type="button" class="btn btn-secondary" data-goto="1">上一步</button>
          <div class="btn-group">
            <button type="button" class="btn btn-secondary" id="btnTestDb">测试连接</button>
            <button type="button" class="btn btn-primary" id="btnStep2Next">下一步：站点初始化</button>
          </div>
        </div>
      </section>

      <!-- Step 3: Site & Admin -->
      <section class="wizard-step" data-step="3">
        <h2 class="section-heading">步骤 3 / 4：站点信息与管理员初始化</h2>
        <p class="section-sub">安装时会自动生成 256-bit 随机 <code>APP_SECRET</code> 并注册默认 Windows 客户端 OAuth（<code>lan2fa-windows</code>）。</p>
        <div class="form-grid-2">
          <div class="field">
            <label for="site_name">站点名称</label>
            <input type="text" id="site_name" value="Lan2FA Cloud" required>
          </div>
          <div class="field">
            <label for="site_url">站点访问域名 (推荐 HTTPS)</label>
            <input type="url" id="site_url" value="<?= htmlspecialchars($detectedUrl, ENT_QUOTES, 'UTF-8') ?>" placeholder="https://2fa.example.com" required>
          </div>
          <div class="field">
            <label for="admin_email">管理员邮箱</label>
            <input type="email" id="admin_email" placeholder="admin@example.com" required>
          </div>
          <div class="field">
            <label for="admin_name">管理员昵称</label>
            <input type="text" id="admin_name" value="管理员">
          </div>
          <div class="field">
            <label for="admin_password">管理员登录密码（≥8位）</label>
            <input type="password" id="admin_password" minlength="8" autocomplete="new-password" required>
          </div>
          <div class="field">
            <label for="admin_password_confirm">确认管理员密码</label>
            <input type="password" id="admin_password_confirm" minlength="8" autocomplete="new-password" required>
          </div>
        </div>
        <div class="wizard-footer">
          <button type="button" class="btn btn-secondary" data-goto="2">上一步</button>
          <button type="button" class="btn btn-primary" id="btnStep3Next">下一步：可选集成配置</button>
        </div>
      </section>

      <!-- Step 4: Optional OAuth / SMTP / Captcha -->
      <section class="wizard-step" data-step="4">
        <h2 class="section-heading">步骤 4 / 4：第三方登录、邮件与人机验证（可选）</h2>
        <p class="section-sub">以下配置均可直接跳过，安装完成后随时可在管理员后台 <code>/admin</code> 修改（敏感密钥自动加密落库）。</p>

        <div class="opt-group">
          <h3>Google &amp; Microsoft OAuth 2.0 登录</h3>
          <div class="form-grid-2">
            <div class="field">
              <label for="google_client_id">Google Client ID</label>
              <input type="text" id="google_client_id" placeholder="留空跳过">
            </div>
            <div class="field">
              <label for="google_client_secret">Google Client Secret</label>
              <input type="password" id="google_client_secret" autocomplete="new-password">
            </div>
            <div class="field">
              <label for="microsoft_client_id">Microsoft Client ID</label>
              <input type="text" id="microsoft_client_id" placeholder="留空跳过">
            </div>
            <div class="field">
              <label for="microsoft_client_secret">Microsoft Client Secret</label>
              <input type="password" id="microsoft_client_secret" autocomplete="new-password">
            </div>
          </div>
        </div>

        <div class="opt-group">
          <h3>SMTP 发信服务（用于邮箱验证码登录）</h3>
          <div class="form-grid-3">
            <div class="field">
              <label for="smtp_host">SMTP 服务器</label>
              <input type="text" id="smtp_host" placeholder="smtp.example.com">
            </div>
            <div class="field">
              <label for="smtp_port">端口</label>
              <input type="number" id="smtp_port" value="465">
            </div>
            <div class="field">
              <label>加密方式</label>
              <input type="hidden" id="smtp_encryption" value="ssl">
              <div id="mountInstallSmtpEnc"></div>
            </div>
            <div class="field">
              <label for="smtp_user">SMTP 账号</label>
              <input type="text" id="smtp_user" autocomplete="off">
            </div>
            <div class="field">
              <label for="smtp_pass">SMTP 密码 / 授权码</label>
              <input type="password" id="smtp_pass" autocomplete="new-password">
            </div>
            <div class="field">
              <label for="smtp_from_email">发件人邮箱</label>
              <input type="email" id="smtp_from_email" placeholder="noreply@example.com">
            </div>
          </div>
        </div>

        <div class="opt-group">
          <h3>人机验证（Captcha）</h3>
          <div class="field">
            <label>验证提供商</label>
            <input type="hidden" id="captcha_provider" value="none">
            <div id="mountInstallCaptcha"></div>
          </div>
          <div class="form-grid-2 captcha-fields" data-provider="turnstile" hidden>
            <div class="field"><label for="turnstile_site_key">Turnstile Site Key</label><input type="text" id="turnstile_site_key"></div>
            <div class="field"><label for="turnstile_secret_key">Turnstile Secret Key</label><input type="password" id="turnstile_secret_key"></div>
          </div>
          <div class="form-grid-2 captcha-fields" data-provider="geetest" hidden>
            <div class="field"><label for="geetest_captcha_id">Geetest v4 Captcha ID</label><input type="text" id="geetest_captcha_id"></div>
            <div class="field"><label for="geetest_captcha_key">Geetest v4 Captcha Key</label><input type="password" id="geetest_captcha_key"></div>
          </div>
          <div class="form-grid-2 captcha-fields" data-provider="hcaptcha" hidden>
            <div class="field"><label for="hcaptcha_site_key">hCaptcha Site Key</label><input type="text" id="hcaptcha_site_key"></div>
            <div class="field"><label for="hcaptcha_secret_key">hCaptcha Secret Key</label><input type="password" id="hcaptcha_secret_key"></div>
          </div>
        </div>

        <div class="wizard-footer">
          <button type="button" class="btn btn-secondary" data-goto="3">上一步</button>
          <button type="button" class="btn btn-primary" id="btnFinishInstall">立即执行安装</button>
        </div>
      </section>

      <!-- Step 5: Done -->
      <section class="wizard-step" data-step="done">
        <div class="done-box">
          <div class="done-badge">✓</div>
          <h2>Lan2FA Cloud 安装完成</h2>
          <p>数据库表已初始化，<code>config/config.php</code> 与 <code>storage/install.lock</code> 已写入，<code>install.php</code> 已永久锁定（返回 403）。</p>
          <p class="muted-note">Windows 客户端默认 OAuth Client ID：<code>lan2fa-windows</code>（已启用 RFC 8252 本地回环回调）。</p>
          <div class="btn-group center">
            <a href="/" class="btn btn-primary">打开 Lan2FA 验证器</a>
            <a href="/admin" class="btn btn-secondary">前往管理后台</a>
          </div>
        </div>
      </section>
    </div>
  </div>

  <script type="module" nonce="<?= htmlspecialchars($cspNonce, ENT_QUOTES, 'UTF-8') ?>">
    import { createFluentSelect } from '/assets/js/dropdown.js';
    const CSRF = <?= json_encode($installCsrf, JSON_UNESCAPED_SLASHES) ?>;
    const steps = document.querySelectorAll('.wizard-step');
    const pills = document.querySelectorAll('.step-pill');
    const alertBox = document.getElementById('installAlert');

    const smtpEncInput = document.getElementById('smtp_encryption');
    const captchaInput = document.getElementById('captcha_provider');

    const smtpDrop = createFluentSelect({
      fullWidth: true,
      ariaLabel: 'SMTP 加密方式',
      value: 'ssl',
      options: [
        { value: 'ssl', label: 'SSL / TLS (465)' },
        { value: 'tls', label: 'STARTTLS (587)' },
        { value: 'none', label: '不加密 (25)' },
      ],
      onChange: (v) => { smtpEncInput.value = v; },
    });
    document.getElementById('mountInstallSmtpEnc')?.appendChild(smtpDrop.el);

    function updateCaptchaFields(val) {
      document.querySelectorAll('.captcha-fields').forEach(el => {
        el.hidden = el.dataset.provider !== val;
      });
    }
    const capDrop = createFluentSelect({
      fullWidth: true,
      ariaLabel: '人机验证提供商',
      value: 'none',
      options: [
        { value: 'none', label: '关闭' },
        { value: 'turnstile', label: 'Cloudflare Turnstile' },
        { value: 'geetest', label: '极验 Geetest v4' },
        { value: 'hcaptcha', label: 'hCaptcha' },
      ],
      onChange: (v) => { captchaInput.value = v; updateCaptchaFields(v); },
    });
    document.getElementById('mountInstallCaptcha')?.appendChild(capDrop.el);
    updateCaptchaFields('none');

    function showAlert(msg, type = 'error') {
      alertBox.textContent = msg;
      alertBox.className = 'inline-alert ' + (type === 'success' ? 'alert-success' : 'alert-error');
      alertBox.hidden = false;
    }
    function hideAlert() { alertBox.hidden = true; }

    function gotoStep(num) {
      hideAlert();
      steps.forEach(s => s.classList.toggle('active', s.dataset.step === String(num)));
      pills.forEach(p => {
        const ps = Number(p.dataset.step);
        p.classList.toggle('active', String(num) === String(ps));
        p.classList.toggle('done', num === 'done' || (Number(num) > ps));
      });
    }

    document.querySelectorAll('[data-goto]').forEach(btn => {
      btn.addEventListener('click', () => gotoStep(btn.dataset.goto));
    });

    document.getElementById('btnStep1Next').addEventListener('click', () => gotoStep(2));

    document.getElementById('btnTestDb').addEventListener('click', async () => {
      const box = document.getElementById('dbTestResult');
      box.hidden = true;
      const btn = document.getElementById('btnTestDb');
      btn.disabled = true;
      btn.textContent = '连接中...';
      try {
        const res = await fetch('/install.php?action=test_db', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
          body: JSON.stringify({
            db_host: document.getElementById('db_host').value,
            db_port: document.getElementById('db_port').value,
            db_name: document.getElementById('db_name').value,
            db_user: document.getElementById('db_user').value,
            db_pass: document.getElementById('db_pass').value,
            db_prefix: document.getElementById('db_prefix').value,
          }),
        });
        const data = await res.json();
        box.textContent = data.message || (data.ok ? '连接成功' : '连接失败');
        box.className = 'inline-alert ' + (data.ok ? 'alert-success' : 'alert-error');
        box.hidden = false;
      } catch (e) {
        box.textContent = '网络请求失败：' + e.message;
        box.className = 'inline-alert alert-error';
        box.hidden = false;
      } finally {
        btn.disabled = false;
        btn.textContent = '测试连接';
      }
    });

    document.getElementById('btnStep2Next').addEventListener('click', () => {
      if (!document.getElementById('db_host').value.trim() || !document.getElementById('db_name').value.trim() || !document.getElementById('db_user').value.trim()) {
        showAlert('请完整填写数据库主机、数据库名与用户名。');
        return;
      }
      gotoStep(3);
    });

    document.getElementById('btnStep3Next').addEventListener('click', () => {
      const email = document.getElementById('admin_email').value.trim();
      const pw = document.getElementById('admin_password').value;
      const pw2 = document.getElementById('admin_password_confirm').value;
      const url = document.getElementById('site_url').value.trim();
      if (!url || !/^https?:\/\//i.test(url)) { showAlert('请填写有效的站点域名（包含 https:// 或 http://）。'); return; }
      if (!email || !email.includes('@')) { showAlert('请输入有效的管理员邮箱。'); return; }
      if (pw.length < 8) { showAlert('管理员密码至少需要 8 位字符。'); return; }
      if (pw !== pw2) { showAlert('两次输入的管理员密码不一致。'); return; }
      gotoStep(4);
    });

    document.getElementById('btnFinishInstall').addEventListener('click', async () => {
      hideAlert();
      const btn = document.getElementById('btnFinishInstall');
      btn.disabled = true;
      btn.textContent = '正在建表并初始化...';
      const ids = [
        'db_host','db_port','db_name','db_prefix','db_user','db_pass',
        'site_name','site_url','admin_email','admin_name','admin_password','admin_password_confirm',
        'google_client_id','google_client_secret','microsoft_client_id','microsoft_client_secret',
        'smtp_host','smtp_port','smtp_encryption','smtp_user','smtp_pass','smtp_from_email',
        'captcha_provider','turnstile_site_key','turnstile_secret_key',
        'geetest_captcha_id','geetest_captcha_key','hcaptcha_site_key','hcaptcha_secret_key'
      ];
      const payload = {};
      ids.forEach(id => { const el = document.getElementById(id); if (el) payload[id] = el.value; });

      try {
        const res = await fetch('/install.php?action=install', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (!data.ok) {
          showAlert(data.message || '安装失败');
          btn.disabled = false;
          btn.textContent = '立即执行安装';
          return;
        }
        gotoStep('done');
      } catch (e) {
        showAlert('安装请求异常：' + e.message);
        btn.disabled = false;
        btn.textContent = '立即执行安装';
      }
    });
  </script>
</body>
</html>
