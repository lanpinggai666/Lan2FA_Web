<?php
declare(strict_types=1);

namespace Lan2FA\Services;

use Lan2FA\Core\Config;
use Lan2FA\Core\Database;
use Lan2FA\Core\Security;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

final class SettingsService
{
    private const SECRET_KEYS = [
        'google_client_secret',
        'microsoft_client_secret',
        'smtp_pass',
        'turnstile_secret_key',
        'geetest_captcha_key',
        'hcaptcha_secret_key',
    ];

    private static ?array $cache = null;

    public static function all(): array
    {
        if (self::$cache !== null) {
            return self::$cache;
        }
        $table = Database::table('settings');
        $rows = Database::fetchAll("SELECT setting_key, setting_value, is_encrypted FROM {$table} WHERE setting_key NOT LIKE '\_%'");
        $map = [];
        foreach ($rows as $row) {
            $k = (string)$row['setting_key'];
            $v = (string)$row['setting_value'];
            if ((int)$row['is_encrypted'] === 1) {
                $v = Security::decryptAtRest($v);
            }
            $map[$k] = $v;
        }
        self::$cache = $map;
        return $map;
    }

    public static function get(string $key, string $default = ''): string
    {
        $all = self::all();
        if (array_key_exists($key, $all) && $all[$key] !== '') {
            return $all[$key];
        }
        if ($key === 'site_name') {
            return (string)Config::get('app.name', 'Lan2FA Cloud');
        }
        return $default;
    }

    public static function set(string $key, string $value): void
    {
        $isSecret = in_array($key, self::SECRET_KEYS, true);
        $stored = ($isSecret && $value !== '') ? Security::encryptAtRest($value) : $value;
        $table = Database::table('settings');
        Database::execute(
            "INSERT INTO {$table} (setting_key, setting_value, is_encrypted, updated_at)
             VALUES (:k, :v, :enc, :ts)
             ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), is_encrypted = VALUES(is_encrypted), updated_at = VALUES(updated_at)",
            [
                'k'   => $key,
                'v'   => $stored,
                'enc' => ($isSecret && $value !== '') ? 1 : 0,
                'ts'  => time(),
            ]
        );
        self::$cache = null;
    }

    public static function setMany(array $pairs, bool $keepBlankSecrets = true): void
    {
        foreach ($pairs as $k => $v) {
            $val = trim((string)$v);
            if ($keepBlankSecrets && in_array($k, self::SECRET_KEYS, true) && $val === '') {
                continue;
            }
            self::set((string)$k, $val);
        }
    }

    public static function hasSecret(string $key): bool
    {
        return self::get($key, '') !== '';
    }

    public static function isApiKeyEnabled(): bool
    {
        return self::get('api_key_enabled', '1') !== '0';
    }

    public static function isRegistrationEnabled(): bool
    {
        return self::get('registration_enabled', '1') !== '0';
    }

    public static function publicAuthConfig(): array
    {
        $googleEnabled = self::get('google_client_id') !== '' && self::get('google_client_secret') !== '';
        $msEnabled = self::get('microsoft_client_id') !== '' && self::get('microsoft_client_secret') !== '';
        $smtpEnabled = self::get('smtp_host') !== '' && self::get('smtp_from_email') !== '';

        return [
            'site_name'            => self::get('site_name', 'Lan2FA Cloud'),
            'google_enabled'       => $googleEnabled,
            'microsoft_enabled'    => $msEnabled,
            'email_otp_enabled'    => $smtpEnabled,
            'api_key_enabled'      => self::isApiKeyEnabled(),
            'registration_enabled' => self::isRegistrationEnabled(),
            'captcha'              => CaptchaVerifier::publicClientConfig(),
        ];
    }
}
