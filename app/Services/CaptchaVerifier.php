<?php
declare(strict_types=1);

namespace Lan2FA\Services;

use Lan2FA\Core\Request;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

/**
 * Pluggable Server-side Captcha Verifier:
 * Cloudflare Turnstile / Geetest v4 / hCaptcha / none
 */
final class CaptchaVerifier
{
    public static function activeProvider(): string
    {
        $p = strtolower(SettingsService::get('captcha_provider', 'none'));
        return in_array($p, ['turnstile', 'geetest', 'hcaptcha'], true) ? $p : 'none';
    }

    public static function isEnabled(): bool
    {
        $p = self::activeProvider();
        return match ($p) {
            'turnstile' => SettingsService::get('turnstile_site_key') !== '' && SettingsService::get('turnstile_secret_key') !== '',
            'geetest'   => SettingsService::get('geetest_captcha_id') !== '' && SettingsService::get('geetest_captcha_key') !== '',
            'hcaptcha'  => SettingsService::get('hcaptcha_site_key') !== '' && SettingsService::get('hcaptcha_secret_key') !== '',
            default     => false,
        };
    }

    public static function publicClientConfig(): array
    {
        if (!self::isEnabled()) {
            return ['provider' => 'none', 'site_key' => ''];
        }
        $p = self::activeProvider();
        $siteKey = match ($p) {
            'turnstile' => SettingsService::get('turnstile_site_key'),
            'geetest'   => SettingsService::get('geetest_captcha_id'),
            'hcaptcha'  => SettingsService::get('hcaptcha_site_key'),
            default     => '',
        };
        return [
            'provider' => $p,
            'site_key' => $siteKey,
        ];
    }

    /**
     * Strictly verifies captcha response payload on the server side.
     */
    public static function verify(array $payload): bool
    {
        if (!self::isEnabled()) {
            return true;
        }
        $provider = self::activeProvider();
        $ip = Request::ip();

        return match ($provider) {
            'turnstile' => self::verifyTurnstile($payload, $ip),
            'geetest'   => self::verifyGeetestV4($payload),
            'hcaptcha'  => self::verifyHcaptcha($payload, $ip),
            default     => true,
        };
    }

    private static function verifyTurnstile(array $payload, string $ip): bool
    {
        $token = trim((string)($payload['token'] ?? $payload['cf-turnstile-response'] ?? ''));
        if ($token === '') {
            return false;
        }
        $secret = SettingsService::get('turnstile_secret_key');
        $res = self::httpPostForm('https://challenges.cloudflare.com/turnstile/v0/siteverify', [
            'secret'   => $secret,
            'response' => $token,
            'remoteip' => $ip,
        ]);
        return is_array($res) && !empty($res['success']);
    }

    private static function verifyGeetestV4(array $payload): bool
    {
        $lotNumber     = trim((string)($payload['lot_number'] ?? ''));
        $captchaOutput = trim((string)($payload['captcha_output'] ?? ''));
        $passToken     = trim((string)($payload['pass_token'] ?? ''));
        $genTime       = trim((string)($payload['gen_time'] ?? ''));

        if ($lotNumber === '' || $captchaOutput === '' || $passToken === '' || $genTime === '') {
            return false;
        }

        $captchaId  = SettingsService::get('geetest_captcha_id');
        $captchaKey = SettingsService::get('geetest_captcha_key');
        $signToken  = hash_hmac('sha256', $lotNumber, $captchaKey);

        $url = 'https://gcaptcha4.geetest.com/validate?captcha_id=' . rawurlencode($captchaId);
        $res = self::httpPostForm($url, [
            'lot_number'     => $lotNumber,
            'captcha_output' => $captchaOutput,
            'pass_token'     => $passToken,
            'gen_time'       => $genTime,
            'sign_token'     => $signToken,
        ]);

        return is_array($res) && ($res['result'] ?? '') === 'success';
    }

    private static function verifyHcaptcha(array $payload, string $ip): bool
    {
        $token = trim((string)($payload['token'] ?? $payload['h-captcha-response'] ?? ''));
        if ($token === '') {
            return false;
        }
        $secret = SettingsService::get('hcaptcha_secret_key');
        $siteKey = SettingsService::get('hcaptcha_site_key');
        $res = self::httpPostForm('https://api.hcaptcha.com/siteverify', [
            'secret'   => $secret,
            'response' => $token,
            'remoteip' => $ip,
            'sitekey'  => $siteKey,
        ]);
        return is_array($res) && !empty($res['success']);
    }

    private static function httpPostForm(string $url, array $fields): ?array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            return null;
        }
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => http_build_query($fields),
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 8,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HTTPHEADER     => ['Content-Type: application/x-www-form-urlencoded'],
        ]);
        $raw = curl_exec($ch);
        $err = curl_error($ch);

        if (!is_string($raw) || $err !== '') {
            error_log('[Lan2FA Captcha] HTTP error: ' . $err);
            return null;
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : null;
    }
}
