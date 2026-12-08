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
}
