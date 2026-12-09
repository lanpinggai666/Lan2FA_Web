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
use Lan2FA\Services\CaptchaVerifier;
use Lan2FA\Services\Mailer;
use Lan2FA\Services\OAuthProviderService;
use Lan2FA\Services\SettingsService;
use Lan2FA\Services\VaultService;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

final class AuthController
{
    public static function sendEmailOtp(): void
    {
        Session::requireCsrf(true);
        if (!Mailer::isConfigured()) {
            Response::json(['error' => 'smtp_disabled', 'message' => '站点尚未配置邮件发信服务，请使用其他登录方式或联系管理员。'], 400);
        }

        $body = Request::input();
        $email = Security::normalizeEmail((string)($body['email'] ?? ''));
        if ($email === null) {
            Response::json(['error' => 'invalid_email', 'message' => '请输入有效的电子邮箱地址。'], 400);
        }

        $captcha = is_array($body['captcha'] ?? null) ? $body['captcha'] : [];
        if (!CaptchaVerifier::verify($captcha)) {
            Response::json(['error' => 'captcha_failed', 'message' => '人机验证未通过，请重新完成验证。'], 400);
        }

        try {
            AuthService::sendEmailOtp($email);
            Response::json(['ok' => true, 'message' => '验证码已发送至您的邮箱，5 分钟内有效。']);
        } catch (\Throwable $e) {
            error_log('[Lan2FA Mailer] ' . $e->getMessage());
            Response::json(['error' => 'mail_failed', 'message' => '邮件发送失败，请稍后重试或检查 SMTP 配置。'], 500);
        }
    }

    public static function verifyEmailOtp(): void
    {
        Session::requireCsrf(true);
        $body = Request::input();
        $email = Security::normalizeEmail((string)($body['email'] ?? ''));
        $code  = (string)($body['code'] ?? '');

        if ($email === null) {
            Response::json(['error' => 'invalid_email', 'message' => '邮箱格式无效。'], 400);
        }

        $user = AuthService::verifyEmailOtp($email, $code);
        Session::loginUser((int)$user['id'], (string)$user['role']);
        Session::remove('auth_flash_error');

        Response::json([
            'ok'        => true,
            'bootstrap' => WebController::buildBootstrapData(),
        ]);
    }

    public static function passwordLogin(): void
    {
        Session::requireCsrf(true);
        $body = Request::input();
        $email = Security::normalizeEmail((string)($body['email'] ?? ''));
        $password = (string)($body['password'] ?? '');

        if ($email === null || $password === '') {
            Response::json(['error' => 'invalid_credentials', 'message' => '请输入邮箱和密码。'], 400);
        }

        $ip = Request::ip();
        RateLimiter::enforce('pw_login_ip', $ip, 20, 600);
        RateLimiter::enforce('pw_login_email', $email, 8, 600);

        $captcha = is_array($body['captcha'] ?? null) ? $body['captcha'] : [];
        if (!CaptchaVerifier::verify($captcha)) {
            Response::json(['error' => 'captcha_failed', 'message' => '人机验证未通过，请重新验证。'], 400);
        }

        $t = Database::table('users');
        $user = Database::fetchOne("SELECT * FROM {$t} WHERE email = :email", ['email' => $email]);
        if ($user === null || empty($user['password_hash'])) {
            Security::verifyDummyPassword($password);
            AuditLogger::log('password_login_failed', $user ? (int)$user['id'] : null);
            Response::json(['error' => 'invalid_credentials', 'message' => '邮箱或密码不正确。'], 401);
        }
        if (!Security::verifyPassword($password, (string)$user['password_hash'])) {
            AuditLogger::log('password_login_failed', (int)$user['id']);
            Response::json(['error' => 'invalid_credentials', 'message' => '邮箱或密码不正确。'], 401);
        }
        if ((int)$user['is_active'] !== 1) {
            Response::json(['error' => 'account_disabled', 'message' => '账号已被停用。'], 403);
        }

        Database::execute(
            "UPDATE {$t} SET last_login_at = :now, updated_at = :now2 WHERE id = :id",
            ['now' => time(), 'now2' => time(), 'id' => (int)$user['id']]
        );
        Session::loginUser((int)$user['id'], (string)$user['role']);
        AuditLogger::log('password_login_success', (int)$user['id']);

        Response::json([
            'ok'        => true,
            'bootstrap' => WebController::buildBootstrapData(),
        ]);
    }

    /**
     * Server-side Captcha verification gate when client reports repeated sync password unlock failures.
     */
    public static function verifyCaptchaGate(): void
    {
        Session::requireCsrf(true);
        $ip = Request::ip();
        RateLimiter::enforce('sync_unlock_gate_ip', $ip, 30, 600);

        $body = Request::input();
        $captcha = is_array($body['captcha'] ?? null) ? $body['captcha'] : [];
        if (!CaptchaVerifier::verify($captcha)) {
            Response::json(['error' => 'captcha_failed', 'message' => '人机验证未通过，请重试。'], 400);
        }
        AuditLogger::log('sync_password_captcha_passed', Session::userId());
        Response::json(['ok' => true]);
    }

    public static function logout(): void
    {
        Session::requireCsrf(true);
        $uid = Session::userId();
        AuditLogger::log('web_logout', $uid);
        Session::logout();
        Session::start();
        Response::json([
            'ok'        => true,
            'bootstrap' => WebController::buildBootstrapData(),
        ]);
    }

    public static function oauthRedirect(string $provider): void
    {
        Session::start();
        $returnTo = Request::query('return_to', '/') ?? '/';
        $mode = Request::query('mode', 'login') === 'bind' ? 'bind' : 'login';
        $bindUserId = null;

        if ($mode === 'bind') {
            $uid = Session::userId();
            if ($uid === null) {
                Session::set('auth_flash_error', '请先登录后再绑定第三方账号。');
                Response::redirect('/');
            }
            $bindUserId = $uid;
        }

        try {
            $url = OAuthProviderService::buildAuthUrl($provider, $returnTo, $mode, $bindUserId);
            Response::redirect($url);
        } catch (\Throwable $e) {
            Session::set('auth_flash_error', $e->getMessage());
            Response::redirect('/');
        }
    }

    public static function oauthCallback(string $provider): void
    {
        Session::start();
        $error = Request::query('error');
        if ($error !== null && $error !== '') {
            Session::set('auth_flash_error', '第三方登录已取消或失败：' . $error);
            Response::redirect('/');
        }
        $code  = Request::query('code', '') ?? '';
        $state = Request::query('state', '') ?? '';
        if ($code === '' || $state === '') {
            Session::set('auth_flash_error', '第三方 OAuth 回调参数缺失。');
            Response::redirect('/');
        }

        try {
            $profile = OAuthProviderService::handleCallback($provider, $code, $state);
            if (($profile['mode'] ?? 'login') === 'bind') {
                $currentUid = Session::userId();
                if ($currentUid === null || $currentUid !== (int)($profile['bind_user_id'] ?? 0)) {
                    throw new \RuntimeException('登录状态已变化，绑定已取消，请重试。');
                }
                AuthService::bindOAuthIdentity(
                    $currentUid,
                    $profile['provider'],
                    $profile['sub'],
                    $profile['email']
                );
                $label = $provider === 'google' ? 'Google' : 'Microsoft';
                Session::set('auth_flash_success', "已绑定 {$label} 账号（{$profile['email']}）");
                Response::redirect(Security::sanitizeReturnTo((string)$profile['return_to']));
            }

            $user = AuthService::findOrCreateByOAuthIdentity(
                $profile['provider'],
                $profile['sub'],
                $profile['email'],
                $profile['display_name'],
                (bool)($profile['email_verified'] ?? false)
            );
            Session::loginUser((int)$user['id'], (string)$user['role']);
            AuditLogger::log('oauth_social_login', (int)$user['id'], ['provider' => $provider]);
            Response::redirect(Security::sanitizeReturnTo((string)$profile['return_to']));
        } catch (\Throwable $e) {
            error_log('[Lan2FA OAuthCallback] ' . $e->getMessage());
            Session::set('auth_flash_error', $e->getMessage());
            Response::redirect('/');
        }
    }

    public static function forgetPage(): void
    {
        Session::start();
        $siteName = SettingsService::get('site_name', 'Lan2FA Cloud');
        $smtpConfigured = Mailer::isConfigured();
        $uid = Session::userId();
        $loggedInUser = null;
        if ($uid !== null) {
            $u = AuthService::findUserById($uid);
            if ($u !== null) {
                $loggedInUser = [
                    'user_id'      => (int)$u['id'],
                    'email'        => (string)$u['email'],
                    'has_password' => !empty($u['password_hash']),
                ];
            }
        }

        $grant = Session::get('pw_reset_grant');
        $resetGrant = null;
        if (is_array($grant) && (int)($grant['expires_at'] ?? 0) >= time()) {
            $gid = (int)($grant['user_id'] ?? 0);
            $gu = $gid > 0 ? AuthService::findUserById($gid) : null;
            if ($gu !== null) {
                $meta = VaultService::getMetadata($gid, '');
                $resetGrant = [
                    'user_id'      => $gid,
                    'email'        => (string)$gu['email'],
                    'has_password' => !empty($gu['password_hash']),
                    'lock_mode'    => $meta['lock_mode'],
                    'has_vault'    => $meta['has_vault'],
                    'via'          => (string)($grant['via'] ?? 'email_otp'),
                ];
            } else {
                Session::remove('pw_reset_grant');
            }
        } elseif ($grant !== null) {
            Session::remove('pw_reset_grant');
        }

        $rawFocus = (string)Request::query('focus', '');
        $focus = in_array($rawFocus, ['sync', 'account'], true) ? $rawFocus : 'account';
        $returnTo = Security::sanitizeReturnTo((string)Request::query('return_to', '/'));

        Response::view('forget', [
            'siteName'  => $siteName,
            'bootstrap' => [
                'csrf_token'      => Session::csrfToken(),
                'site_name'       => $siteName,
                'captcha'         => CaptchaVerifier::publicClientConfig(),
                'smtp_configured' => $smtpConfigured,
                'logged_in_user'  => $loggedInUser,
                'reset_grant'     => $resetGrant,
                'focus'           => $focus,
                'return_to'       => $returnTo,
            ],
        ], 200, CaptchaVerifier::activeProvider());
    }

    public static function forgetSendOtp(): void
    {
        Session::requireCsrf(true);
        $body = Request::json();
        $captcha = is_array($body['captcha'] ?? null) ? $body['captcha'] : [];
        if (!CaptchaVerifier::verify($captcha)) {
            Response::json(['error' => 'captcha_failed', 'message' => '人机验证未通过，请重试。'], 400);
        }

        $email = strtolower(trim((string)($body['email'] ?? '')));
        AuthService::sendResetOtp($email);

        Response::json([
            'ok'      => true,
            'message' => '如果该邮箱已注册且状态正常，重置验证码已发送（5 分钟内有效）。',
        ]);
    }

    public static function forgetVerifyOtp(): void
    {
        Session::requireCsrf(true);
        $body = Request::json();
        $mode = (string)($body['mode'] ?? 'email_otp');

        if ($mode === 'current_password') {
            RateLimiter::enforce('reset_curpw_ip', Request::ip(), 12, 600);
            $captcha = is_array($body['captcha'] ?? null) ? $body['captcha'] : [];
            if (!CaptchaVerifier::verify($captcha)) {
                Response::json(['error' => 'captcha_failed', 'message' => '人机验证未通过，请重试。'], 400);
            }
            $uid = Session::userId();
            if ($uid === null) {
                Response::json(['error' => 'unauthorized', 'message' => '请先登录后再使用当前密码验证。'], 401);
            }
            $user = AuthService::findUserById($uid);
            if ($user === null || empty($user['password_hash'])) {
                Response::json(['error' => 'no_password', 'message' => '当前账号尚未设置登录密码，请使用邮箱验证码验证。'], 400);
            }
            $curPw = (string)($body['current_password'] ?? '');
            if ($curPw === '' || !Security::verifyPassword($curPw, (string)$user['password_hash'])) {
                Response::json(['error' => 'invalid_password', 'message' => '当前账号密码错误。'], 400);
            }
        } else {
            $email = strtolower(trim((string)($body['email'] ?? '')));
            $code  = (string)($body['code'] ?? '');
            $user  = AuthService::verifyResetOtp($email, $code);
        }

        $uid = (int)$user['id'];
        $meta = VaultService::getMetadata($uid, '');
        $now = time();

        Session::set('pw_reset_grant', [
            'user_id'           => $uid,
            'email'             => (string)$user['email'],
            'verified_at'       => $now,
            'expires_at'        => $now + 900,
            'via'               => $mode === 'current_password' ? 'current_password' : 'email_otp',
            'pending_vault_key' => null,
        ]);

        Response::json([
            'ok'           => true,
            'user_id'      => $uid,
            'email'        => (string)$user['email'],
            'has_password' => !empty($user['password_hash']),
            'lock_mode'    => $meta['lock_mode'],
            'has_vault'    => $meta['has_vault'],
            'revision'     => $meta['revision'],
            'via'          => $mode === 'current_password' ? 'current_password' : 'email_otp',
        ]);
    }

    private static function requireResetGrant(): array
    {
        $grant = Session::get('pw_reset_grant');
        if (!is_array($grant) || (int)($grant['expires_at'] ?? 0) < time()) {
            Session::remove('pw_reset_grant');
            Response::json(['error' => 'reset_grant_expired', 'message' => '身份验证已超时，请重新验证邮箱或密码。'], 403);
        }
        $uid = (int)($grant['user_id'] ?? 0);
        $user = $uid > 0 ? AuthService::findUserById($uid) : null;
        if ($user === null) {
            Session::remove('pw_reset_grant');
            Response::json(['error' => 'reset_grant_invalid', 'message' => '关联账号不存在或已被禁用。'], 403);
        }
        return ['grant' => $grant, 'user' => $user];
    }

    public static function forgetPrepareVault(): void
    {
        Session::requireCsrf(true);
        ['grant' => $grant, 'user' => $user] = self::requireResetGrant();
        $uid = (int)$user['id'];
        RateLimiter::enforce('reset_prep_user', (string)$uid, 20, 600);

        $newVaultKey = Security::generateUserVaultKey();
        $grant['pending_vault_key'] = $newVaultKey;
        Session::set('pw_reset_grant', $grant);

        $vault = VaultService::getVault($uid, '');
        $resp = [
            'ok'              => true,
            'user_id'         => $uid,
            'lock_mode'       => $vault['lock_mode'],
            'has_vault'       => $vault['payload_b64'] !== '',
            'revision'        => $vault['revision'],
            'checksum_sha256' => $vault['checksum_sha256'],
            'payload_b64'     => $vault['payload_b64'],
            'new_vault_key'   => $newVaultKey,
        ];
        if ($vault['lock_mode'] === 'none' && !empty($vault['vault_key'])) {
            $resp['current_vault_key'] = $vault['vault_key'];
        }
        Response::json($resp);
    }

    public static function forgetReset(): void
    {
        Session::requireCsrf(true);
        ['grant' => $grant, 'user' => $user] = self::requireResetGrant();
        $uid = (int)$user['id'];
        RateLimiter::enforce('reset_commit_user', (string)$uid, 10, 600);

        $body = Request::json();
        $resetAccountPw = !empty($body['reset_account_password']);
        $resetSyncLock  = !empty($body['reset_sync_lock']);
        $revokeOthers   = !empty($body['revoke_other_sessions']);

        if (!$resetAccountPw && !$resetSyncLock) {
            Response::json(['error' => 'nothing_selected', 'message' => '请至少选择一项要重置的内容。'], 400);
        }

        $pwHash = null;
        if ($resetAccountPw) {
            $newPw = (string)($body['new_password'] ?? '');
            if (strlen($newPw) < 8 || strlen($newPw) > 128) {
                Response::json(['error' => 'weak_password', 'message' => '新账号密码长度需在 8 到 128 个字符之间。'], 400);
            }
            $pwHash = Security::hashPassword($newPw);
        }

        $vaultResult = null;
        if ($resetSyncLock) {
            $pendingKey = (string)($grant['pending_vault_key'] ?? '');
            if (strlen($pendingKey) < 32) {
                Response::json(['error' => 'vault_not_prepared', 'message' => '密钥会话未准备就绪，请刷新后重试。'], 400);
            }
            $payloadB64 = (string)($body['payload_b64'] ?? '');
            $checksum   = (string)($body['checksum_sha256'] ?? '');
            VaultService::validateLanpPayload($payloadB64, $checksum);

            $reqDev = Request::deviceId();
            $deviceId = $reqDev !== ''
                ? (str_starts_with($reqDev, 'web-') ? $reqDev : 'web-' . substr($reqDev, 0, 124))
                : 'web-forget';
            $vaultResult = VaultService::resetLockAcrossAllDevices($uid, $payloadB64, $checksum, $pendingKey, $deviceId);
        }

        if ($pwHash !== null) {
            $tu = Database::table('users');
            Database::execute(
                "UPDATE {$tu} SET password_hash = :ph, updated_at = :now WHERE id = :uid",
                ['ph' => $pwHash, 'now' => time(), 'uid' => $uid]
            );
            AuditLogger::log('account_password_reset', $uid);
        }

        if ($revokeOthers) {
            $tt = Database::table('oauth_tokens');
            Database::execute(
                "UPDATE {$tt} SET revoked_at = :now WHERE user_id = :uid AND revoked_at IS NULL",
                ['now' => time(), 'uid' => $uid]
            );
            AuditLogger::log('oauth_tokens_revoked_on_reset', $uid);
        }

        Session::remove('pw_reset_grant');
        Session::loginUser($uid, (string)$user['role']);

        $meta = VaultService::getMetadata($uid, '');
        Response::json([
            'ok'               => true,
            'user_id'          => $uid,
            'email'            => (string)$user['email'],
            'reset_account_pw' => $resetAccountPw,
            'reset_sync_lock'  => $resetSyncLock,
            'revoked_sessions' => $revokeOthers,
            'lock_mode'        => $meta['lock_mode'],
            'vault'            => $vaultResult,
            'csrf_token'       => Session::csrfToken(),
        ]);
    }
}
