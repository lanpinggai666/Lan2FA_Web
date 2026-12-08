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
        if (self::isFromTrustedProxy()) {
            $proto = strtolower(trim(explode(',', (string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? ''))[0]));
            if ($proto === 'https') {
                return true;
            }
        }
        return false;
    }

    public static function ip(): string
    {
        $remote = (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
        $remoteValid = filter_var($remote, FILTER_VALIDATE_IP) ? $remote : '0.0.0.0';

        if (!self::isFromTrustedProxy()) {
            return $remoteValid;
        }

        // If operator configured an explicit single proxy header (e.g. CF-Connecting-IP or X-Real-IP), trust ONLY that header
        $configuredHdr = trim((string)Config::get('app.proxy_ip_header', ''));
        if ($configuredHdr !== '') {
            $serverKey = 'HTTP_' . strtoupper(str_replace('-', '_', $configuredHdr));
            if (!empty($_SERVER[$serverKey])) {
                $candidate = trim(explode(',', (string)$_SERVER[$serverKey])[0]);
                if (filter_var($candidate, FILTER_VALIDATE_IP)) {
                    return $candidate;
                }
            }
            return $remoteValid;
        }

        // Default safe reverse-proxy mode: walk X-Forwarded-For right-to-left skipping trusted proxies
        $trustedProxies = Config::get('app.trusted_proxies', []);
        if (!is_array($trustedProxies)) {
            $trustedProxies = [];
        }
        if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
            $parts = array_reverse(array_map('trim', explode(',', (string)$_SERVER['HTTP_X_FORWARDED_FOR'])));
            foreach ($parts as $candidate) {
                if (!filter_var($candidate, FILTER_VALIDATE_IP)) {
                    continue;
                }
                if (!empty($trustedProxies) && self::ipInList($candidate, $trustedProxies)) {
                    continue;
                }
                return $candidate;
            }
        }

        if (!empty($_SERVER['HTTP_X_REAL_IP'])) {
            $candidate = trim((string)$_SERVER['HTTP_X_REAL_IP']);
            if (filter_var($candidate, FILTER_VALIDATE_IP)) {
                return $candidate;
            }
        }

        return $remoteValid;
    }

    public static function isFromTrustedProxy(): bool
    {
        if (!(bool)Config::get('app.trust_proxy', false)) {
            return false;
        }
        $remote = (string)($_SERVER['REMOTE_ADDR'] ?? '');
        if (!filter_var($remote, FILTER_VALIDATE_IP)) {
            return false;
        }
        $trustedProxies = Config::get('app.trusted_proxies', []);
        if (!is_array($trustedProxies) || empty($trustedProxies)) {
            return true;
        }
        return self::ipInList($remote, $trustedProxies);
    }

    private static function ipInList(string $ip, array $cidrs): bool
    {
        foreach ($cidrs as $entry) {
            if (is_string($entry) && $entry !== '' && self::ipMatchesCidr($ip, trim($entry))) {
                return true;
            }
        }
        return false;
    }

    private static function ipMatchesCidr(string $ip, string $cidr): bool
    {
        if (!str_contains($cidr, '/')) {
            return $ip === $cidr;
        }
        [$subnet, $prefixStr] = explode('/', $cidr, 2);
        if (!ctype_digit($prefixStr)) {
            return false;
        }
        $ipBin = @inet_pton($ip);
        $subBin = @inet_pton($subnet);
        if ($ipBin === false || $subBin === false || strlen($ipBin) !== strlen($subBin)) {
            return false;
        }
        $prefixLen = (int)$prefixStr;
        $maxBits = strlen($ipBin) * 8;
        if ($prefixLen < 0 || $prefixLen > $maxBits) {
            return false;
        }
        $fullBytes = intdiv($prefixLen, 8);
        $remBits = $prefixLen % 8;
        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($subBin, 0, $fullBytes)) {
            return false;
        }
        if ($remBits > 0) {
            $mask = (0xFF << (8 - $remBits)) & 0xFF;
            if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($subBin[$fullBytes]) & $mask)) {
                return false;
            }
        }
        return true;
    }
}
