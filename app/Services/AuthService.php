<?php
declare(strict_types=1);

namespace Lan2FA\Services;

use Lan2FA\Core\AuditLogger;
use Lan2FA\Core\Database;
use Lan2FA\Core\RateLimiter;
use Lan2FA\Core\Request;
use Lan2FA\Core\Response;
use Lan2FA\Core\Security;
use Lan2FA\Core\Session;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

final class AuthService
{
    public const ACCESS_TOKEN_TTL  = 3600;       // 1 hour
    public const REFRESH_TOKEN_TTL = 86400 * 30; // 30 days
    public const EMAIL_OTP_TTL     = 300;        // 5 minutes
    public const EMAIL_OTP_MAX_TRY = 5;
    public const EMAIL_COOLDOWN    = 60;         // 60 seconds

    public static function findUserById(int $userId): ?array
    {
        $t = Database::table('users');
        return Database::fetchOne(
            "SELECT id, email, display_name, password_hash, role, email_verified, is_active, last_login_at, created_at
             FROM {$t} WHERE id = :id AND is_active = 1",
            ['id' => $userId]
        );
    }

    public static function listUserIdentities(int $userId): array
    {
        $ti = Database::table('user_identities');
        return Database::fetchAll(
            "SELECT provider, email, created_at FROM {$ti} WHERE user_id = :uid ORDER BY created_at ASC",
            ['uid' => $userId]
        );
    }

    public static function bindOAuthIdentity(int $userId, string $provider, string $sub, string $email): void
    {
        if (!in_array($provider, ['google', 'microsoft'], true)) {
            throw new \InvalidArgumentException('不支持的第三方登录提供商。');
        }
        $ti = Database::table('user_identities');
        $existing = Database::fetchOne(
            "SELECT user_id FROM {$ti} WHERE provider = :p AND provider_sub = :s",
            ['p' => $provider, 's' => $sub]
        );
        if ($existing !== null && (int)$existing['user_id'] !== $userId) {
            throw new \RuntimeException('该第三方账号已绑定其他用户。');
        }
        // Replace existing binding for same provider on this user or insert new
        Database::execute(
            "DELETE FROM {$ti} WHERE user_id = :uid AND provider = :p",
            ['uid' => $userId, 'p' => $provider]
        );
        Database::execute(
            "INSERT INTO {$ti} (user_id, provider, provider_sub, email, created_at)
             VALUES (:uid, :p, :s, :email, :ts)",
            [
                'uid'   => $userId,
                'p'     => $provider,
                's'     => $sub,
                'email' => $email,
                'ts'    => time(),
            ]
        );
        AuditLogger::log('oauth_identity_bound', $userId, ['provider' => $provider]);
    }

    public static function unbindOAuthIdentity(int $userId, string $provider): void
    {
        if (!in_array($provider, ['google', 'microsoft'], true)) {
            Response::json(['error' => 'invalid_provider', 'message' => '不支持的第三方登录类型'], 400);
        }
        $user = self::findUserById($userId);
        if ($user === null) {
            Response::json(['error' => 'unauthorized', 'message' => '用户不存在'], 401);
        }
        $identities = self::listUserIdentities($userId);
        $hasPassword = !empty($user['password_hash']);
        $otherIdentities = array_filter($identities, static fn (array $r): bool => $r['provider'] !== $provider);
        if (!$hasPassword && count($otherIdentities) === 0 && !Mailer::isConfigured()) {
            Response::json(['error' => 'cannot_unbind_last', 'message' => '请先设置账号密码后再解绑最后一个第三方登录。'], 400);
        }
        $ti = Database::table('user_identities');
        Database::execute(
            "DELETE FROM {$ti} WHERE user_id = :uid AND provider = :p",
            ['uid' => $userId, 'p' => $provider]
        );
        AuditLogger::log('oauth_identity_unbound', $userId, ['provider' => $provider]);
    }

    public static function findOrCreateByEmail(string $email, string $displayName = ''): array
    {
        $t = Database::table('users');
        $user = Database::fetchOne("SELECT * FROM {$t} WHERE email = :email", ['email' => $email]);
        $now = time();

        if ($user !== null) {
            if ((int)$user['is_active'] !== 1) {
                throw new \RuntimeException('该账号已被停用，请联系管理员。');
            }
            Database::execute(
                "UPDATE {$t} SET last_login_at = :now, updated_at = :now2 WHERE id = :id",
                ['now' => $now, 'now2' => $now, 'id' => (int)$user['id']]
            );
            return $user;
        }

        if (!SettingsService::isRegistrationEnabled()) {
            throw new \RuntimeException('站点已关闭新用户注册，请联系管理员。');
        }

        $name = $displayName !== '' ? Security::truncate($displayName, 120) : explode('@', $email)[0];
        Database::execute(
            "INSERT INTO {$t} (email, display_name, role, email_verified, is_active, last_login_at, created_at, updated_at)
             VALUES (:email, :name, 'user', 1, 1, :now, :now2, :now3)",
            ['email' => $email, 'name' => $name, 'now' => $now, 'now2' => $now, 'now3' => $now]
        );
        $id = Database::lastInsertId();
        AuditLogger::log('user_registered', $id, ['method' => 'email_or_oauth']);
        return Database::fetchOne("SELECT * FROM {$t} WHERE id = :id", ['id' => $id]);
    }

    public static function findOrCreateByOAuthIdentity(
        string $provider,
        string $sub,
        string $email,
        string $displayName,
        bool $emailVerified = true
    ): array {
        $ti = Database::table('user_identities');
        $tu = Database::table('users');
        $now = time();

        $identity = Database::fetchOne(
            "SELECT user_id FROM {$ti} WHERE provider = :p AND provider_sub = :s",
            ['p' => $provider, 's' => $sub]
        );

        if ($identity !== null) {
            $user = Database::fetchOne("SELECT * FROM {$tu} WHERE id = :id", ['id' => (int)$identity['user_id']]);
            if ($user !== null) {
                if ((int)$user['is_active'] !== 1) {
                    throw new \RuntimeException('该账号已被停用，请联系管理员。');
                }
                Database::execute(
                    "UPDATE {$tu} SET last_login_at = :now, updated_at = :now2 WHERE id = :id",
                    ['now' => $now, 'now2' => $now, 'id' => (int)$user['id']]
                );
                return $user;
            }
        }

        // Security: NEVER silently auto-link an unbound OAuth identity to an existing account by email
        // (prevents nOAuth / cross-provider account takeover, including admin takeover).
        $existingUser = Database::fetchOne("SELECT id FROM {$tu} WHERE email = :email", ['email' => $email]);
        if ($existingUser !== null) {
            AuditLogger::log('oauth_autolink_blocked', (int)$existingUser['id'], ['provider' => $provider]);
            throw new \RuntimeException('该邮箱已存在注册账号。为保障账号安全，请先使用原方式登录后，在「同步 → 账号与登录方式」中手动绑定该第三方账号。');
        }

        if (!$emailVerified) {
            AuditLogger::log('oauth_unverified_email_blocked', null, ['provider' => $provider]);
            throw new \RuntimeException('第三方账户未通过邮箱归属验证，无法自动注册。请先使用邮箱验证码注册并登录后手动绑定。');
        }

        // Register a brand-new user and bind this OAuth identity
        $user = self::findOrCreateByEmail($email, $displayName);
        Database::execute(
            "INSERT INTO {$ti} (user_id, provider, provider_sub, email, created_at)
             VALUES (:uid, :p, :s, :email, :ts)
             ON DUPLICATE KEY UPDATE email = VALUES(email)",
            [
                'uid'   => (int)$user['id'],
                'p'     => $provider,
                's'     => $sub,
                'email' => $email,
                'ts'    => $now,
            ]
        );
        return $user;
    }

    public static function sendEmailOtp(string $email): void
    {
        $ip = Request::ip();
        RateLimiter::enforce('email_otp_send_ip', $ip, 15, 600);
        RateLimiter::enforce('email_otp_send_email', $email, 5, 600);

        if (!SettingsService::isRegistrationEnabled()) {
            $tu = Database::table('users');
            $exists = Database::fetchOne("SELECT id, is_active FROM {$tu} WHERE email = :email", ['email' => $email]);
            if ($exists === null) {
                Response::json(['error' => 'registration_disabled', 'message' => '站点已关闭新用户注册，仅限已有账号登录。'], 403);
            }
            if ((int)$exists['is_active'] !== 1) {
                Response::json(['error' => 'account_disabled', 'message' => '该账号已被停用，请联系管理员。'], 403);
            }
        }

        $table = Database::table('email_otps');
        $lockName = 'lan2fa_otp_send_' . substr(Security::sha256($email), 0, 32);
        $locked = false;
        $code = '';

        // Serialize per-email OTP creation to prevent concurrent cooldown bypass & email flooding
        $lockRow = Database::fetchOne('SELECT GET_LOCK(:lk, 5) AS acquired', ['lk' => $lockName]);
        $locked = (int)($lockRow['acquired'] ?? 0) === 1;
        if (!$locked) {
            Response::json(['error' => 'busy', 'message' => '请求处理中，请稍后重试。'], 429);
        }

        $cooldownWait = 0;
        try {
            $now = time();
            $recent = Database::fetchOne(
                "SELECT created_at FROM {$table} WHERE email = :email ORDER BY id DESC LIMIT 1",
                ['email' => $email]
            );
            if ($recent !== null && ($now - (int)$recent['created_at']) < self::EMAIL_COOLDOWN) {
                $cooldownWait = self::EMAIL_COOLDOWN - ($now - (int)$recent['created_at']);
            } else {
                $code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
                $codeHash = Security::sha256($email . '|' . $code);

                Database::beginTransaction();
                try {
                    // Invalidate previous unconsumed codes for this email
                    Database::execute(
                        "UPDATE {$table} SET consumed_at = :now WHERE email = :email AND consumed_at IS NULL",
                        ['now' => $now, 'email' => $email]
                    );

                    Database::execute(
                        "INSERT INTO {$table} (email, code_hash, attempts, expires_at, ip, created_at)
                         VALUES (:email, :hash, 0, :exp, :ip, :now)",
                        [
                            'email' => $email,
                            'hash'  => $codeHash,
                            'exp'   => $now + self::EMAIL_OTP_TTL,
                            'ip'    => $ip,
                            'now'   => $now,
                        ]
                    );
                    Database::commit();
                } catch (\Throwable $e) {
                    Database::rollBack();
                    throw $e;
                }
            }
        } finally {
            if ($locked) {
                try {
                    Database::fetchOne('SELECT RELEASE_LOCK(:lk)', ['lk' => $lockName]);
                } catch (\Throwable) {
                    // ignore unlock failure
                }
            }
        }

        if ($cooldownWait > 0) {
            Response::json([
                'error'       => 'cooldown',
                'message'     => "发送过于频繁，请在 {$cooldownWait} 秒后再试。",
                'retry_after' => $cooldownWait,
            ], 429, ['Retry-After' => (string)$cooldownWait]);
        }

        Mailer::sendOtpEmail($email, $code);
        AuditLogger::log('email_otp_sent', null, ['email_hash' => substr(Security::sha256($email), 0, 16)]);
    }

    public static function verifyEmailOtp(string $email, string $code): array
    {
        $ip = Request::ip();
        RateLimiter::enforce('email_otp_verify_ip', $ip, 20, 600);
        RateLimiter::enforce('email_otp_verify_email', $email, 10, 600);

        $code = preg_replace('/\s+/', '', $code) ?? '';
        if (!preg_match('/^\d{6}$/', $code)) {
            Response::json(['error' => 'invalid_code', 'message' => '请输入 6 位数字验证码。'], 400);
        }

        $table = Database::table('email_otps');
        $now = time();

        // Transactional row lock prevents TOCTOU race conditions from bypassing the 5-attempt limit
        Database::beginTransaction();
        try {
            $row = Database::fetchOne(
                "SELECT * FROM {$table} WHERE email = :email AND consumed_at IS NULL ORDER BY id DESC LIMIT 1 FOR UPDATE",
                ['email' => $email]
            );

            if ($row === null || (int)$row['expires_at'] < $now) {
                Database::rollBack();
                Response::json(['error' => 'expired_code', 'message' => '验证码已过期或不存在，请重新获取。'], 400);
            }

            if ((int)$row['attempts'] >= self::EMAIL_OTP_MAX_TRY) {
                Database::execute(
                    "UPDATE {$table} SET consumed_at = :now WHERE id = :id AND consumed_at IS NULL",
                    ['now' => $now, 'id' => (int)$row['id']]
                );
                Database::commit();
                Response::json(['error' => 'too_many_attempts', 'message' => '尝试次数过多，请重新获取验证码。'], 429);
            }

            $expectedHash = (string)$row['code_hash'];
            $actualHash   = Security::sha256($email . '|' . $code);

            if (!hash_equals($expectedHash, $actualHash)) {
                $newAttempts = (int)$row['attempts'] + 1;
                $consume = $newAttempts >= self::EMAIL_OTP_MAX_TRY ? $now : null;
                Database::execute(
                    "UPDATE {$table} SET attempts = attempts + 1, consumed_at = :cons WHERE id = :id AND consumed_at IS NULL",
                    ['cons' => $consume, 'id' => (int)$row['id']]
                );
                Database::commit();
                $left = max(0, self::EMAIL_OTP_MAX_TRY - $newAttempts);
                Response::json([
                    'error'   => 'invalid_code',
                    'message' => $left > 0 ? "验证码错误，还可尝试 {$left} 次。" : '验证码已失效，请重新获取。',
                ], 400);
            }

            $consumed = Database::execute(
                "UPDATE {$table} SET consumed_at = :now WHERE id = :id AND consumed_at IS NULL",
                ['now' => $now, 'id' => (int)$row['id']]
            );
            if ($consumed !== 1) {
                Database::rollBack();
                Response::json(['error' => 'expired_code', 'message' => '验证码已被使用，请重新获取。'], 400);
            }
            Database::commit();
        } catch (\Throwable $e) {
            Database::rollBack();
            throw $e;
        }

        try {
            $user = self::findOrCreateByEmail($email);
        } catch (\RuntimeException $e) {
            Response::json(['error' => 'auth_denied', 'message' => $e->getMessage()], 403);
        }
        AuditLogger::log('email_otp_login', (int)$user['id']);
        return $user;
    }

    /**
     * Sends a 6-digit email OTP specifically scoped for password / lock recovery.
     * Uses purpose-prefixed SHA-256 hash ('reset|...') and does not reveal user existence.
     */
    public static function sendResetOtp(string $email): void
    {
        $email = strtolower(trim($email));
        if ($email === '' || strlen($email) > 255 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            Response::json(['error' => 'invalid_email', 'message' => '请输入有效的电子邮箱地址。'], 400);
        }

        if (!Mailer::isConfigured()) {
            Response::json(['error' => 'smtp_not_configured', 'message' => '管理员尚未配置邮件服务，无法发送重置验证码。'], 503);
        }

        $ip = Request::ip();
        RateLimiter::enforce('reset_otp_ip', $ip, 15, 600);
        RateLimiter::enforce('reset_otp_email', Security::sha256($email), 8, 600);

        $tu = Database::table('users');
        $user = Database::fetchOne(
            "SELECT id, email, is_active FROM {$tu} WHERE email = :email LIMIT 1",
            ['email' => $email]
        );
        if ($user === null || (int)$user['is_active'] !== 1) {
            // Silent return to prevent user enumeration and avoid auto-registering accounts
            return;
        }

        $lockName = 'lan2fa_reset_' . Security::sha256($email);
        $lockRow = Database::fetchOne('SELECT GET_LOCK(:lname, 5) AS acquired', ['lname' => $lockName]);
        if ((int)($lockRow['acquired'] ?? 0) !== 1) {
            Response::json(['error' => 'busy', 'message' => '请求正在处理，请稍后再试。'], 429);
        }

        try {
            $now = time();
            $to = Database::table('email_otps');
            $recent = Database::fetchOne(
                "SELECT id, created_at FROM {$to} WHERE email = :email ORDER BY id DESC LIMIT 1",
                ['email' => $email]
            );
            if ($recent !== null && ($now - (int)$recent['created_at']) < self::EMAIL_COOLDOWN) {
                $wait = self::EMAIL_COOLDOWN - ($now - (int)$recent['created_at']);
                Response::json([
                    'error'       => 'cooldown',
                    'message'     => "发送过于频繁，请 {$wait} 秒后再试。",
                    'retry_after' => $wait,
                ], 429);
            }

            $code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
            $codeHash = Security::sha256('reset|' . $email . '|' . $code);

            Database::execute(
                "UPDATE {$to} SET consumed_at = :now WHERE email = :email AND consumed_at IS NULL",
                ['now' => $now, 'email' => $email]
            );

            Database::execute(
                "INSERT INTO {$to} (email, code_hash, attempts, expires_at, ip, created_at)
                 VALUES (:email, :hash, 0, :exp, :ip, :now)",
                [
                    'email' => $email,
                    'hash'  => $codeHash,
                    'exp'   => $now + self::EMAIL_OTP_TTL,
                    'ip'    => $ip,
                    'now'   => $now,
                ]
            );
        } finally {
            Database::fetchOne('SELECT RELEASE_LOCK(:lname)', ['lname' => $lockName]);
        }

        Mailer::sendResetOtpEmail($email, $code);
        AuditLogger::log('reset_otp_sent', (int)$user['id']);
    }

    /**
     * Verifies a password/lock recovery OTP code with transactional row lock and max-attempt enforcement.
     */
    public static function verifyResetOtp(string $email, string $code): array
    {
        $email = strtolower(trim($email));
        $code  = preg_replace('/\D+/', '', trim($code)) ?? '';
        if ($email === '' || strlen($email) > 255 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            Response::json(['error' => 'invalid_email', 'message' => '请输入有效的电子邮箱地址。'], 400);
        }
        if (strlen($code) !== 6) {
            Response::json(['error' => 'invalid_code', 'message' => '请输入 6 位数字验证码。'], 400);
        }

        $ip = Request::ip();
        RateLimiter::enforce('reset_verify_ip', $ip, 25, 600);
        RateLimiter::enforce('reset_verify_email', Security::sha256($email), 10, 600);

        $now = time();
        $to  = Database::table('email_otps');
        $tu  = Database::table('users');

        Database::beginTransaction();
        try {
            $row = Database::fetchOne(
                "SELECT id, code_hash, attempts, expires_at
                 FROM {$to}
                 WHERE email = :email AND consumed_at IS NULL
                 ORDER BY id DESC LIMIT 1 FOR UPDATE",
                ['email' => $email]
            );

            if ($row === null || (int)$row['expires_at'] < $now || (int)$row['attempts'] >= self::EMAIL_OTP_MAX_TRY) {
                Database::commit();
                Response::json(['error' => 'otp_invalid', 'message' => '验证码无效、已过期或尝试次数过多，请重新获取。'], 400);
            }

            $expectedHash = Security::sha256('reset|' . $email . '|' . $code);
            if (!hash_equals((string)$row['code_hash'], $expectedHash)) {
                $newAttempts = (int)$row['attempts'] + 1;
                if ($newAttempts >= self::EMAIL_OTP_MAX_TRY) {
                    Database::execute(
                        "UPDATE {$to} SET attempts = :att, consumed_at = :now WHERE id = :id",
                        ['att' => $newAttempts, 'now' => $now, 'id' => (int)$row['id']]
                    );
                } else {
                    Database::execute(
                        "UPDATE {$to} SET attempts = :att WHERE id = :id",
                        ['att' => $newAttempts, 'id' => (int)$row['id']]
                    );
                }
                Database::commit();
                $left = max(0, self::EMAIL_OTP_MAX_TRY - $newAttempts);
                Response::json([
                    'error'   => 'otp_mismatch',
                    'message' => $left > 0 ? "验证码错误，还可尝试 {$left} 次。" : '验证码错误次数过多，请重新获取。',
                ], 400);
            }

            Database::execute(
                "UPDATE {$to} SET consumed_at = :now WHERE id = :id",
                ['now' => $now, 'id' => (int)$row['id']]
            );

            $user = Database::fetchOne(
                "SELECT id, email, display_name, password_hash, role, email_verified, is_active, last_login_at, created_at
                 FROM {$tu} WHERE email = :email LIMIT 1",
                ['email' => $email]
            );
            if ($user === null || (int)$user['is_active'] !== 1) {
                Database::commit();
                Response::json(['error' => 'otp_invalid', 'message' => '验证码无效或账号不可用。'], 400);
            }

            Database::commit();
        } catch (\Throwable $e) {
            Database::rollBack();
            throw $e;
        }

        AuditLogger::log('reset_otp_verified', (int)$user['id']);
        return $user;
    }

    /**
     * Authenticates an API request via:
     * 1. Authorization: Bearer <access_token>
     * 2. X-API-Key: <api_key>
     * 3. Logged-in Web Session (with CSRF enforcement on mutating methods)
     */
    public static function authenticateApiRequest(
        bool $allowSession = true,
        bool $requireCsrfForSessionWrite = true,
        ?string $requiredScope = null
    ): array {
        $now = time();
        $ip  = Request::ip();
        $bearer = Request::bearerToken();

        if ($bearer !== null) {
            RateLimiter::enforce('bearer_auth_ip', $ip, 240, 60);
            $hash = Security::sha256($bearer);
            $tt = Database::table('oauth_tokens');
            $tu = Database::table('users');
            $row = Database::fetchOne(
                "SELECT t.*, u.email, u.display_name, u.role, u.is_active
                 FROM {$tt} t
                 INNER JOIN {$tu} u ON u.id = t.user_id
                 WHERE t.access_token_hash = :h",
                ['h' => $hash]
            );
            if ($row === null || $row['revoked_at'] !== null || (int)$row['access_expires_at'] <= $now || (int)$row['is_active'] !== 1) {
                Response::json(['error' => 'unauthorized', 'message' => 'Invalid or expired access token'], 401);
            }
            if ($requiredScope !== null && $requiredScope !== '') {
                $grantedScopes = preg_split('/\s+/', trim((string)($row['scope'] ?? ''))) ?: [];
                if (!in_array($requiredScope, $grantedScopes, true)) {
                    Response::json(['error' => 'insufficient_scope', 'message' => 'Token lacks required scope'], 403);
                }
            }
            Database::execute(
                "UPDATE {$tt} SET last_used_at = :now, last_ip = :ip WHERE id = :id",
                ['now' => $now, 'ip' => $ip, 'id' => (int)$row['id']]
            );
            // Enforce token-bound device_id so a client cannot spoof another device's device_id
            $boundDeviceId = trim((string)($row['device_id'] ?? ''));
            return [
                'auth_type'    => 'bearer',
                'user_id'      => (int)$row['user_id'],
                'email'        => (string)$row['email'],
                'display_name' => (string)$row['display_name'],
                'role'         => (string)$row['role'],
                'device_id'    => $boundDeviceId !== '' ? $boundDeviceId : ('oauth-' . (int)$row['id']),
                'token_id'     => (int)$row['id'],
                'family_id'    => (string)$row['family_id'],
            ];
        }

        $apiKey = Request::apiKey();
        if ($apiKey !== null) {
            if (!SettingsService::isApiKeyEnabled()) {
                Response::json(['error' => 'api_key_disabled', 'message' => '管理员已关闭 API Key 连接'], 403);
            }
            RateLimiter::enforce('api_key_auth_ip', $ip, 120, 60);
            $hash = Security::sha256($apiKey);
            $tk = Database::table('api_keys');
            $tu = Database::table('users');
            $row = Database::fetchOne(
                "SELECT k.*, u.email, u.display_name, u.role, u.is_active
                 FROM {$tk} k
                 INNER JOIN {$tu} u ON u.id = k.user_id
                 WHERE k.key_hash = :h",
                ['h' => $hash]
            );
            if ($row === null || $row['revoked_at'] !== null || (int)$row['is_active'] !== 1) {
                Response::json(['error' => 'unauthorized', 'message' => 'Invalid or revoked API key'], 401);
            }
            Database::execute(
                "UPDATE {$tk} SET last_used_at = :now, last_ip = :ip WHERE id = :id",
                ['now' => $now, 'ip' => $ip, 'id' => (int)$row['id']]
            );
            return [
                'auth_type'    => 'api_key',
                'user_id'      => (int)$row['user_id'],
                'email'        => (string)$row['email'],
                'display_name' => (string)$row['display_name'],
                'role'         => (string)$row['role'],
                // Bind device_id strictly to this API key to prevent spoofing OAuth/Web devices
                'device_id'    => 'apikey-' . (int)$row['id'],
                'api_key_id'   => (int)$row['id'],
            ];
        }

        if ($allowSession) {
            $uid = Session::userId();
            if ($uid !== null) {
                if ($requireCsrfForSessionWrite && !in_array(Request::method(), ['GET', 'HEAD', 'OPTIONS'], true)) {
                    Session::requireCsrf(true);
                }
                $user = self::findUserById($uid);
                if ($user !== null) {
                    $reqDev = Request::deviceId();
                    // Namespace web session device IDs under web- so they cannot impersonate native OAuth devices
                    $sessionDev = str_starts_with($reqDev, 'web-')
                        ? $reqDev
                        : ($reqDev !== '' ? 'web-' . substr($reqDev, 0, 124) : 'web-browser');
                    return [
                        'auth_type'    => 'session',
                        'user_id'      => (int)$user['id'],
                        'email'        => (string)$user['email'],
                        'display_name' => (string)$user['display_name'],
                        'role'         => (string)$user['role'],
                        'device_id'    => $sessionDev,
                    ];
                }
            }
        }

        Response::json(['error' => 'unauthorized', 'message' => 'Authentication required'], 401);
    }

    public static function requireWebSession(bool $asJson = true): array
    {
        $uid = Session::userId();
        if ($uid === null) {
            if ($asJson) {
                Response::json(['error' => 'unauthorized', 'message' => '请先登录'], 401);
            }
            Response::redirect('/');
        }
        $user = self::findUserById($uid);
        if ($user === null) {
            Session::logout();
            if ($asJson) {
                Response::json(['error' => 'unauthorized', 'message' => '会话已失效，请重新登录'], 401);
            }
            Response::redirect('/');
        }
        return $user;
    }

    public static function requireAdmin(bool $asJson = false): array
    {
        $user = self::requireWebSession($asJson);
        if (($user['role'] ?? 'user') !== 'admin') {
            if ($asJson) {
                Response::json(['error' => 'forbidden', 'message' => '仅管理员可访问此接口'], 403);
            }
            Response::errorPage(403, '无权访问', '只有站点管理员才能访问管理后台。');
        }
        return $user;
    }

    public static function issueOAuthTokens(
        int $userId,
        string $clientId,
        string $scope,
        string $deviceId,
        string $deviceName,
        ?string $familyId = null
    ): array {
        $now = time();
        $family = $familyId ?: Security::uuidv4();
        $accessToken  = 'l2a_at_' . Security::randomToken(32);
        $refreshToken = 'l2a_rt_' . Security::randomToken(32);

        $tt = Database::table('oauth_tokens');
        Database::execute(
            "INSERT INTO {$tt}
             (family_id, user_id, client_id, device_id, device_name, scope, access_token_hash, refresh_token_hash, access_expires_at, refresh_expires_at, last_used_at, last_ip, created_at)
             VALUES (:fam, :uid, :cid, :did, :dname, :scope, :ah, :rh, :aexp, :rexp, :now, :ip, :now2)",
            [
                'fam'   => $family,
                'uid'   => $userId,
                'cid'   => $clientId,
                'did'   => substr($deviceId, 0, 128),
                'dname' => substr($deviceName, 0, 128),
                'scope' => substr($scope, 0, 255),
                'ah'    => Security::sha256($accessToken),
                'rh'    => Security::sha256($refreshToken),
                'aexp'  => $now + self::ACCESS_TOKEN_TTL,
                'rexp'  => $now + self::REFRESH_TOKEN_TTL,
                'now'   => $now,
                'ip'    => Request::ip(),
                'now2'  => $now,
            ]
        );

        return [
            'access_token'  => $accessToken,
            'refresh_token' => $refreshToken,
            'token_type'    => 'Bearer',
            'expires_in'    => self::ACCESS_TOKEN_TTL,
        ];
    }
}
