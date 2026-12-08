<?php
declare(strict_types=1);

namespace Lan2FA\Core;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

final class Session
{
    private static bool $started = false;

    public static function start(): void
    {
        if (self::$started || session_status() === PHP_SESSION_ACTIVE) {
            self::$started = true;
            return;
        }

        $isHttps = Request::isHttps();
        session_name('LAN2FA_SID');
        session_set_cookie_params([
            'lifetime' => 86400 * 14,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $isHttps,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        session_start();
        self::$started = true;

        if (empty($_SESSION['_csrf'])) {
            $_SESSION['_csrf'] = bin2hex(random_bytes(32));
        }
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        self::start();
        return $_SESSION[$key] ?? $default;
    }

    public static function set(string $key, mixed $value): void
    {
        self::start();
        $_SESSION[$key] = $value;
    }

    public static function remove(string $key): void
    {
        self::start();
        unset($_SESSION[$key]);
    }

    public static function userId(): ?int
    {
        $id = self::get('user_id');
        return is_int($id) && $id > 0 ? $id : null;
    }

    public static function loginUser(int $userId, string $role = 'user'): void
    {
        self::start();
        session_regenerate_id(true);
        $_SESSION['user_id'] = $userId;
        $_SESSION['user_role'] = $role;
        $_SESSION['logged_in_at'] = time();
        $_SESSION['_csrf'] = bin2hex(random_bytes(32));
    }

    public static function logout(): void
    {
        self::start();
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', [
                'expires'  => time() - 42000,
                'path'     => $params['path'],
                'domain'   => $params['domain'],
                'secure'   => (bool)$params['secure'],
                'httponly' => (bool)$params['httponly'],
                'samesite' => $params['samesite'] ?: 'Lax',
            ]);
        }
        session_destroy();
        self::$started = false;
    }

    public static function csrfToken(): string
    {
        self::start();
        if (empty($_SESSION['_csrf']) || !is_string($_SESSION['_csrf'])) {
            $_SESSION['_csrf'] = bin2hex(random_bytes(32));
        }
        return $_SESSION['_csrf'];
    }

    public static function verifyCsrf(?string $token = null): bool
    {
        self::start();
        $expected = $_SESSION['_csrf'] ?? '';
        if (!is_string($expected) || $expected === '') {
            return false;
        }
        $jsonData = Request::json();
        $jsonCsrf = isset($jsonData['_csrf']) && is_string($jsonData['_csrf']) ? $jsonData['_csrf'] : '';
        $provided = $token
            ?? Request::header('X-CSRF-Token')
            ?? Request::post('_csrf')
            ?? $jsonCsrf;

        return is_string($provided) && $provided !== '' && hash_equals($expected, $provided);
    }

    public static function requireCsrf(bool $asJson = true): void
    {
        if (!self::verifyCsrf()) {
            if ($asJson) {
                Response::json(['error' => 'invalid_csrf', 'message' => 'CSRF 验证失败，请刷新页面后重试。'], 403);
            }
            Response::errorPage(403, '安全验证失败', '表单 CSRF 令牌无效或已过期，请返回刷新后重试。');
        }
    }
}
