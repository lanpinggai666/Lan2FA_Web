<?php
declare(strict_types=1);

namespace Lan2FA\Controllers;

use Lan2FA\Core\AuditLogger;
use Lan2FA\Core\Config;
use Lan2FA\Core\Database;
use Lan2FA\Core\RateLimiter;
use Lan2FA\Core\Request;
use Lan2FA\Core\Response;
use Lan2FA\Core\Security;
use Lan2FA\Core\Session;
use Lan2FA\Services\AuthService;
use Lan2FA\Services\CaptchaVerifier;
use Lan2FA\Services\Mailer;
use Lan2FA\Services\SettingsService;
use Lan2FA\Services\UpgradeService;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

final class AdminController
{
    public static function index(): void
    {
        $admin = AuthService::requireAdmin(false);

        $tu = Database::table('users');
        $tv = Database::table('vaults');
        $ta = Database::table('audit_logs');
        $tc = Database::table('oauth_clients');

        $stats = [
            'users'  => (int)(Database::fetchOne("SELECT COUNT(*) AS c FROM {$tu}")['c'] ?? 0),
            'vaults' => (int)(Database::fetchOne("SELECT COUNT(*) AS c FROM {$tv}")['c'] ?? 0),
        ];

        $recentLogs = Database::fetchAll(
            "SELECT a.id, a.action, a.device_id, a.ip, a.created_at, u.email
             FROM {$ta} a
             LEFT JOIN {$tu} u ON u.id = a.user_id
             ORDER BY a.id DESC LIMIT 30"
        );

        $oauthClients = Database::fetchAll(
            "SELECT client_id, name, allow_loopback, is_active, created_at FROM {$tc} ORDER BY created_at ASC"
        );

        Response::view('admin', [
            'admin'         => $admin,
            'siteName'      => SettingsService::get('site_name', 'Lan2FA Cloud'),
            'siteUrl'       => Config::siteUrl(),
            'settings'      => SettingsService::all(),
            'stats'         => $stats,
            'recentLogs'    => $recentLogs,
            'oauthClients'  => $oauthClients,
            'upgradeStatus' => UpgradeService::checkStatus(),
            'csrfToken'     => Session::csrfToken(),
        ], 200, CaptchaVerifier::activeProvider());
    }

    public static function runUpgrade(): void
    {
        Session::requireCsrf(true);
        $admin = AuthService::requireAdmin(true);
        RateLimiter::enforce('admin_upgrade', (string)$admin['id'], 10, 300);

        try {
            $result = UpgradeService::run((int)$admin['id']);
            Response::json([
                'ok'      => true,
                'message' => '系统与数据库更新完成。',
                'logs'    => $result['logs'],
                'status'  => $result['status'],
            ]);
        } catch (\Throwable $e) {
            Response::json([
                'error'   => 'upgrade_failed',
                'message' => '更新失败：' . $e->getMessage(),
            ], 500);
        }
    }

    public static function saveSettings(): void
    {
        Session::requireCsrf(true);
        $admin = AuthService::requireAdmin(true);
        $body = Request::input();

        $allowed = [
            'site_name',
            'api_key_enabled',
            'registration_enabled',
            'google_client_id',
            'google_client_secret',
            'microsoft_client_id',
            'microsoft_client_secret',
            'microsoft_tenant',
            'smtp_host',
            'smtp_port',
            'smtp_user',
            'smtp_pass',
            'smtp_encryption',
            'smtp_from_email',
            'smtp_from_name',
            'captcha_provider',
            'turnstile_site_key',
            'turnstile_secret_key',
            'geetest_captcha_id',
            'geetest_captcha_key',
            'hcaptcha_site_key',
            'hcaptcha_secret_key',
        ];

        $toSave = [];
        foreach ($allowed as $key) {
            if (array_key_exists($key, $body)) {
                $toSave[$key] = (string)$body[$key];
            }
        }

        if (isset($toSave['api_key_enabled'])) {
            $toSave['api_key_enabled'] = ($toSave['api_key_enabled'] === '0' || strtolower($toSave['api_key_enabled']) === 'false') ? '0' : '1';
        }
        if (isset($toSave['registration_enabled'])) {
            $toSave['registration_enabled'] = ($toSave['registration_enabled'] === '0' || strtolower($toSave['registration_enabled']) === 'false') ? '0' : '1';
        }

        if (isset($toSave['captcha_provider']) && !in_array($toSave['captcha_provider'], ['none', 'turnstile', 'geetest', 'hcaptcha'], true)) {
            $toSave['captcha_provider'] = 'none';
        }
        if (isset($toSave['smtp_encryption']) && !in_array(strtolower($toSave['smtp_encryption']), ['ssl', 'tls', 'none'], true)) {
            $toSave['smtp_encryption'] = 'ssl';
        }

        SettingsService::setMany($toSave, true);
        AuditLogger::log('admin_settings_updated', (int)$admin['id'], ['keys' => implode(',', array_keys($toSave))]);

        Response::json(['ok' => true, 'message' => '系统配置已加密保存。']);
    }

    public static function testSmtp(): void
    {
        Session::requireCsrf(true);
        $admin = AuthService::requireAdmin(true);
        RateLimiter::enforce('admin_smtp_test', (string)$admin['id'], 10, 300);

        $body = Request::input();
        $to = Security::normalizeEmail((string)($body['test_email'] ?? $admin['email']));
        if ($to === null) {
            Response::json(['error' => 'invalid_email', 'message' => '测试收件邮箱格式不正确。'], 400);
        }

        $savedHost = trim(SettingsService::get('smtp_host'));
        $savedPort = trim(SettingsService::get('smtp_port', '465'));
        $savedUser = trim(SettingsService::get('smtp_user'));
        $savedEnc  = strtolower(trim(SettingsService::get('smtp_encryption', 'ssl')));

        $reqHost = trim((string)($body['smtp_host'] ?? $savedHost));
        $reqPort = trim((string)($body['smtp_port'] ?? $savedPort));
        $reqUser = trim((string)($body['smtp_user'] ?? $savedUser));
        $reqEnc  = strtolower(trim((string)($body['smtp_encryption'] ?? $savedEnc)));
        if (!in_array($reqEnc, ['ssl', 'tls', 'none'], true)) {
            $reqEnc = 'ssl';
        }

        $reqFrom = Security::normalizeEmail((string)($body['smtp_from_email'] ?? SettingsService::get('smtp_from_email')));
        if ($reqFrom === null) {
            Response::json(['error' => 'invalid_from_email', 'message' => '发件人邮箱格式不正确。'], 400);
        }

        $submittedPass = (string)($body['smtp_pass'] ?? '');
        $connectionChanged = (
            strcasecmp($reqHost, $savedHost) !== 0
            || $reqPort !== $savedPort
            || $reqUser !== $savedUser
            || $reqEnc !== $savedEnc
        );

        // Security: NEVER send stored decrypted smtp_pass to a modified host/port/user/encryption target
        if ($submittedPass === '' && $connectionChanged) {
            if ($reqUser !== '') {
                Response::json([
                    'error'   => 'password_required',
                    'message' => '修改 SMTP 服务器、端口、加密方式或账号后，请重新输入 SMTP 密码再进行测试。',
                ], 400);
            }
            $effectivePass = '';
        } else {
            $effectivePass = $submittedPass !== '' ? $submittedPass : SettingsService::get('smtp_pass');
        }

        $override = [
            'smtp_host'       => $reqHost,
            'smtp_port'       => $reqPort,
            'smtp_user'       => $reqUser,
            'smtp_pass'       => $effectivePass,
            'smtp_encryption' => $reqEnc,
            'smtp_from_email' => $reqFrom,
            'smtp_from_name'  => (string)($body['smtp_from_name'] ?? SettingsService::get('smtp_from_name', 'Lan2FA Cloud')),
        ];

        try {
            $site = SettingsService::get('site_name', 'Lan2FA Cloud');
            Mailer::send(
                $to,
                "[{$site}] SMTP 发信配置测试",
                '<p style="font-family:Segoe UI,sans-serif;">恭喜！您的 Lan2FA Cloud SMTP 发信参数配置成功，可以正常发送邮箱登录验证码。</p>',
                $override
            );
            AuditLogger::log('admin_smtp_tested', (int)$admin['id']);
            Response::json(['ok' => true, 'message' => "测试邮件已发送至 {$to}，请查收。"]);
        } catch (\Throwable $e) {
            Response::json(['error' => 'smtp_error', 'message' => $e->getMessage()], 400);
        }
    }
}
