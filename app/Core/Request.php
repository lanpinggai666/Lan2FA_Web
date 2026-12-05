<?php
declare(strict_types=1);

namespace Lan2FA\Core;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

final class Request
{
    private static ?array $jsonCache = null;

    public static function method(): string
    {
        return strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
    }

    public static function path(): string
    {
        if (!empty($_GET['_route']) && is_string($_GET['_route'])) {
            $path = $_GET['_route'];
        } else {
            $uri = $_SERVER['REQUEST_URI'] ?? '/';
            $path = parse_url($uri, PHP_URL_PATH);
            if (!is_string($path) || $path === '') {
                return '/';
            }

            // Strip subdirectory base path when deployed under a subpath
            $scriptDir = str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '')));
            if ($scriptDir !== '/' && $scriptDir !== '.' && str_starts_with($path, $scriptDir)) {
                $path = substr($path, strlen($scriptDir)) ?: '/';
            }

            // Strip leading /index.php (supports /index.php and /index.php/admin PATH_INFO)
            if ($path === '/index.php') {
                $path = '/';
            } elseif (str_starts_with($path, '/index.php/')) {
                $path = substr($path, strlen('/index.php'));
            }
        }

        $normalized = '/' . trim($path, '/');
        return $normalized === '/' ? '/' : rtrim($normalized, '/');
    }

    public static function query(string $key, ?string $default = null): ?string
    {
        if (!isset($_GET[$key]) || !is_scalar($_GET[$key])) {
            return $default;
        }
        return (string)$_GET[$key];
    }

    public static function post(string $key, ?string $default = null): ?string
    {
        if (!isset($_POST[$key]) || !is_scalar($_POST[$key])) {
            return $default;
        }
        return (string)$_POST[$key];
    }

    public static function json(): array
    {
        if (self::$jsonCache !== null) {
            return self::$jsonCache;
        }
        $raw = file_get_contents('php://input');
        if (!is_string($raw) || trim($raw) === '') {
            self::$jsonCache = [];
            return [];
        }
        $decoded = json_decode($raw, true);
        self::$jsonCache = is_array($decoded) ? $decoded : [];
        return self::$jsonCache;
    }

    public static function input(): array
    {
        $ct = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? ''));
        if (str_contains($ct, 'application/json')) {
            return self::json();
        }
        $json = self::json();
        if (!empty($json)) {
            return $json;
        }
        return $_POST;
    }

    public static function header(string $name): ?string
    {
        $key = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
        if (isset($_SERVER[$key]) && is_string($_SERVER[$key])) {
            return trim($_SERVER[$key]);
        }
        if (strcasecmp($name, 'Authorization') === 0) {
            if (isset($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
                return trim((string)$_SERVER['REDIRECT_HTTP_AUTHORIZATION']);
            }
            if (function_exists('apache_request_headers')) {
                $headers = apache_request_headers();
                foreach ($headers as $k => $v) {
                    if (strcasecmp((string)$k, 'Authorization') === 0) {
                        return trim((string)$v);
                    }
                }
            }
        }
        return null;
    }

    public static function bearerToken(): ?string
    {
        $auth = self::header('Authorization');
        if ($auth !== null && preg_match('/^Bearer\s+(\S+)$/i', $auth, $m)) {
            return $m[1];
        }
        return null;
    }

    public static function apiKey(): ?string
    {
        $key = self::header('X-API-Key');
        return ($key !== null && $key !== '') ? $key : null;
    }

    public static function deviceId(): string
    {
        $val = self::header('X-Device-Id') ?? '';
        return substr(preg_replace('/[^a-zA-Z0-9._:-]/', '', $val) ?? '', 0, 128);
    }

    public static function userAgent(): string
    {
        return substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255);
    }

    public static function isHttps(): bool
    {
        if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') {
            return true;
        }
        if ((int)($_SERVER['SERVER_PORT'] ?? 0) === 443) {
            return true;
        }
        $proto = strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? ''));
        if ($proto === 'https') {
            return true;
        }
        return false;
    }

    public static function ip(): string
    {
        $trustProxy = (bool)Config::get('app.trust_proxy', false);
        if ($trustProxy) {
            foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR'] as $hdr) {
                if (!empty($_SERVER[$hdr])) {
                    $first = trim(explode(',', (string)$_SERVER[$hdr])[0]);
                    if (filter_var($first, FILTER_VALIDATE_IP)) {
                        return $first;
                    }
                }
            }
        }
        $remote = (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
        return filter_var($remote, FILTER_VALIDATE_IP) ? $remote : '0.0.0.0';
    }
}
