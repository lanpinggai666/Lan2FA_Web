<?php
declare(strict_types=1);

namespace Lan2FA\Core;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

final class Config
{
    private static array $data = [];

    public static function init(array $config): void
    {
        self::$data = $config;
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        $segments = explode('.', $key);
        $current = self::$data;
        foreach ($segments as $seg) {
            if (!is_array($current) || !array_key_exists($seg, $current)) {
                return $default;
            }
            $current = $current[$seg];
        }
        return $current;
    }

    public static function all(): array
    {
        return self::$data;
    }

    public static function appSecretBinary(): string
    {
        $secret = (string)self::get('app.secret', '');
        if (strlen($secret) === 64 && ctype_xdigit($secret)) {
            $bin = hex2bin($secret);
            if ($bin !== false) {
                return $bin;
            }
        }
        return hash('sha256', $secret, true);
    }

    public static function siteUrl(): string
    {
        $url = rtrim((string)self::get('app.url', ''), '/');
        if ($url !== '') {
            return $url;
        }
        $scheme = Request::isHttps() ? 'https' : 'http';
        $rawHost = trim((string)($_SERVER['HTTP_HOST'] ?? 'localhost'));
        $host = (preg_match('/^(?:[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*|\[[0-9a-fA-F:]+\])(?::\d{1,5})?$/', $rawHost) === 1)
            ? $rawHost
            : 'localhost';
        return $scheme . '://' . $host;
    }
}
