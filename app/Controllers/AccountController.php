<?php
declare(strict_types=1);

namespace Lan2FA\Controllers;

use Lan2FA\Core\AuditLogger;
use Lan2FA\Core\Database;
use Lan2FA\Core\RateLimiter;
use Lan2FA\Core\Request;
use Lan2FA\Core\Response;
use Lan2FA\Core\Security;
use Lan2FA\Core\Session;
use Lan2FA\Services\AuthService;
use Lan2FA\Services\SettingsService;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

/**
 * Web-authenticated account resources: Self-hosted API Keys, OAuth Devices/Sessions, Password & OAuth Binding.
 * Strictly isolated by WHERE user_id = :uid (zero IDOR).
 */
final class AccountController
{
    public static function listApiKeys(): void
    {
        $user = AuthService::requireWebSession(true);
        $enabled = SettingsService::isApiKeyEnabled();
        $tk = Database::table('api_keys');
        $rows = Database::fetchAll(
            "SELECT id, name, key_prefix, last_used_at, last_ip, created_at
             FROM {$tk}
             WHERE user_id = :uid AND revoked_at IS NULL
             ORDER BY id DESC",
            ['uid' => (int)$user['id']]
        );
        Response::json(['enabled' => $enabled, 'keys' => $rows]);
    }

    public static function createApiKey(): void
    {
        Session::requireCsrf(true);
        if (!SettingsService::isApiKeyEnabled()) {
            Response::json(['error' => 'api_key_disabled', 'message' => '管理员已关闭 API Key 连接'], 403);
        }

        $user = AuthService::requireWebSession(true);
        $body = Request::input();
        $name = Security::truncate(trim((string)($body['name'] ?? '')), 80);
        if ($name === '') {
            $name = 'Windows 客户端';
        }

        $tk = Database::table('api_keys');
        $countRow = Database::fetchOne(
            "SELECT COUNT(*) AS cnt FROM {$tk} WHERE user_id = :uid AND revoked_at IS NULL",
            ['uid' => (int)$user['id']]
        );
        if ((int)($countRow['cnt'] ?? 0) >= 20) {
            Response::json(['error' => 'limit_reached', 'message' => '每个账号最多同时保留 20 个有效 API 密钥。'], 400);
        }

        $rawKey = 'lan2fa_live_' . bin2hex(random_bytes(24));
        $prefix = substr($rawKey, 0, 20) . '••••';
        $hash   = Security::sha256($rawKey);
        $now    = time();

        Database::execute(
            "INSERT INTO {$tk} (user_id, name, key_prefix, key_hash, created_at)
             VALUES (:uid, :name, :prefix, :hash, :now)",
            [
                'uid'    => (int)$user['id'],
                'name'   => $name,
                'prefix' => $prefix,
                'hash'   => $hash,
                'now'    => $now,
            ]
        );
        $id = Database::lastInsertId();
        AuditLogger::log('api_key_created', (int)$user['id'], ['key_id' => $id, 'name' => $name]);

        Response::json([
            'id'         => $id,
            'name'       => $name,
            'key_prefix' => $prefix,
            'api_key'    => $rawKey,
            'created_at' => $now,
        ], 201);
    }

    public static function revokeApiKey(array $params): void
    {
        Session::requireCsrf(true);
        $user = AuthService::requireWebSession(true);
        $keyId = (int)($params['id'] ?? 0);
        if ($keyId <= 0) {
            Response::json(['error' => 'invalid_id', 'message' => '无效的密钥 ID'], 400);
        }

        $tk = Database::table('api_keys');
        $affected = Database::execute(
            "UPDATE {$tk} SET revoked_at = :now WHERE id = :id AND user_id = :uid AND revoked_at IS NULL",
            ['now' => time(), 'id' => $keyId, 'uid' => (int)$user['id']]
        );
        if ($affected === 0) {
            Response::json(['error' => 'not_found', 'message' => 'API 密钥不存在或已吊销'], 404);
        }

        AuditLogger::log('api_key_revoked', (int)$user['id'], ['key_id' => $keyId]);
        Response::json(['ok' => true]);
    }

    public static function listSessions(): void
    {
        $user = AuthService::requireWebSession(true);
        $tt = Database::table('oauth_tokens');
        $now = time();
        $rows = Database::fetchAll(
            "SELECT id, family_id, client_id, device_id, device_name, last_used_at, last_ip, created_at, refresh_expires_at
             FROM {$tt}
             WHERE user_id = :uid AND revoked_at IS NULL AND refresh_expires_at > :now
             ORDER BY COALESCE(last_used_at, created_at) DESC",
            ['uid' => (int)$user['id'], 'now' => $now]
        );
        Response::json(['sessions' => $rows]);
    }

    public static function revokeSession(array $params): void
    {
        Session::requireCsrf(true);
        $user = AuthService::requireWebSession(true);
        $sessionId = (int)($params['id'] ?? 0);
        if ($sessionId <= 0) {
            Response::json(['error' => 'invalid_id', 'message' => '无效的会话 ID'], 400);
        }

        $tt = Database::table('oauth_tokens');
        $row = Database::fetchOne(
            "SELECT family_id, device_id FROM {$tt} WHERE id = :id AND user_id = :uid",
            ['id' => $sessionId, 'uid' => (int)$user['id']]
        );
        if ($row === null) {
            Response::json(['error' => 'not_found', 'message' => '设备会话不存在'], 404);
        }

        Database::execute(
            "UPDATE {$tt} SET revoked_at = :now WHERE family_id = :fam AND user_id = :uid AND revoked_at IS NULL",
            ['now' => time(), 'fam' => (string)$row['family_id'], 'uid' => (int)$user['id']]
        );
        AuditLogger::log('oauth_device_revoked', (int)$user['id'], ['family_id' => (string)$row['family_id']], (string)$row['device_id']);
        Response::json(['ok' => true]);
    }

    /**
     * Sets initial account login password after registration, or updates existing login password.
     */
    public static function setOrChangePassword(): void
    {
        Session::requireCsrf(true);
        $user = AuthService::requireWebSession(true);
        RateLimiter::enforce('account_pw_change_ip', Request::ip(), 20, 600);
        RateLimiter::enforce('account_pw_change_user', (string)$user['id'], 10, 600);

        $body = Request::input();

        $currentPw = (string)($body['current_password'] ?? '');
        $newPw     = (string)($body['new_password'] ?? '');
        $confirmPw = (string)($body['confirm_password'] ?? '');
        $revokeOtherSessions = !empty($body['revoke_other_sessions']);

        if (strlen($newPw) < 8) {
            Response::json(['error' => 'weak_password', 'message' => '账号密码长度至少为 8 位。'], 400);
        }
        if ($newPw !== $confirmPw) {
            Response::json(['error' => 'password_mismatch', 'message' => '两次输入的密码不一致。'], 400);
        }

        $hasExisting = !empty($user['password_hash']);
        if ($hasExisting) {
            if ($currentPw === '' || !Security::verifyPassword($currentPw, (string)$user['password_hash'])) {
                AuditLogger::log('account_password_change_failed', (int)$user['id']);
                Response::json(['error' => 'invalid_current_password', 'message' => '当前账号密码不正确。'], 400);
            }
        }

        $hash = Security::hashPassword($newPw);
        $tu = Database::table('users');
        $now = time();
        Database::execute(
            "UPDATE {$tu} SET password_hash = :hash, updated_at = :now WHERE id = :id",
            ['hash' => $hash, 'now' => $now, 'id' => (int)$user['id']]
        );

        if ($revokeOtherSessions) {
            $tt = Database::table('oauth_tokens');
            Database::execute(
                "UPDATE {$tt} SET revoked_at = :now WHERE user_id = :uid AND revoked_at IS NULL",
                ['now' => $now, 'uid' => (int)$user['id']]
            );
        }

        // Rotate session ID and CSRF token after credential update
        Session::loginUser((int)$user['id'], (string)$user['role']);
        AuditLogger::log($hasExisting ? 'account_password_changed' : 'account_password_set', (int)$user['id'], [
            'revoked_other_sessions' => $revokeOtherSessions ? 1 : 0,
        ]);
        Response::json([
            'ok'           => true,
            'has_password' => true,
            'csrf_token'   => Session::csrfToken(),
            'message'      => $hasExisting ? '账号密码已更新。' : '账号密码设置成功。',
        ]);
    }

    public static function unbindIdentity(array $params): void
    {
        Session::requireCsrf(true);
        $user = AuthService::requireWebSession(true);
        $provider = strtolower(trim((string)($params['provider'] ?? '')));
        AuthService::unbindOAuthIdentity((int)$user['id'], $provider);
        Response::json([
            'ok'         => true,
            'identities' => AuthService::listUserIdentities((int)$user['id']),
        ]);
    }
}
