<?php
declare(strict_types=1);

namespace Lan2FA\Services;

use Lan2FA\Core\Config;
use Lan2FA\Core\Security;
use Lan2FA\Core\Session;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

/**
 * Third-party OAuth 2.0 + OIDC login client (Google & Microsoft) with state + nonce + PKCE.
 */
final class OAuthProviderService
{
    private const MS_PERSONAL_TENANT_ID = '9188040d-6c67-4c5b-b112-36a304b66dad';

    public static function buildAuthUrl(string $provider, string $returnTo = '/', string $mode = 'login', ?int $bindUserId = null): string
    {
        if (!in_array($provider, ['google', 'microsoft'], true)) {
            throw new \InvalidArgumentException('Unsupported OAuth provider.');
        }

        $state    = Security::randomToken(24);
        $nonce    = Security::randomToken(24);
        $verifier = Security::randomToken(48);
        $challenge = Security::base64UrlEncode(hash('sha256', $verifier, true));

        Session::set('ext_oauth_' . $provider, [
            'state'        => $state,
            'nonce'        => $nonce,
            'verifier'     => $verifier,
            'return_to'    => self::sanitizeReturnTo($returnTo),
            'mode'         => $mode === 'bind' ? 'bind' : 'login',
            'bind_user_id' => $bindUserId,
            'ts'           => time(),
        ]);

        $callback = Config::siteUrl() . '/auth/' . $provider . '/callback';

        if ($provider === 'google') {
            $clientId = SettingsService::get('google_client_id');
            if ($clientId === '' || SettingsService::get('google_client_secret') === '') {
                throw new \RuntimeException('Google 登录尚未配置。');
            }
            $params = [
                'client_id'             => $clientId,
                'redirect_uri'          => $callback,
                'response_type'         => 'code',
                'scope'                 => 'openid email profile',
                'state'                 => $state,
                'nonce'                 => $nonce,
                'code_challenge'        => $challenge,
                'code_challenge_method' => 'S256',
                'prompt'                => 'select_account',
            ];
            return 'https://accounts.google.com/o/oauth2/v2/auth?' . http_build_query($params);
        }

        // Microsoft (common / Entra ID + personal accounts)
        $clientId = SettingsService::get('microsoft_client_id');
        if ($clientId === '' || SettingsService::get('microsoft_client_secret') === '') {
            throw new \RuntimeException('Microsoft 登录尚未配置。');
        }
        $tenant = self::sanitizeMicrosoftTenant(SettingsService::get('microsoft_tenant', 'common'));
        $params = [
            'client_id'             => $clientId,
            'redirect_uri'          => $callback,
            'response_type'         => 'code',
            'response_mode'         => 'query',
            'scope'                 => 'openid email profile User.Read',
            'state'                 => $state,
            'nonce'                 => $nonce,
            'code_challenge'        => $challenge,
            'code_challenge_method' => 'S256',
            'prompt'                => 'select_account',
        ];
        return "https://login.microsoftonline.com/{$tenant}/oauth2/v2.0/authorize?" . http_build_query($params);
    }

    /**
     * Handles callback, verifies state/nonce/PKCE/ID token claims, verifies email ownership, returns profile + return_to.
     */
    public static function handleCallback(string $provider, string $code, string $state): array
    {
        $sessionKey = 'ext_oauth_' . $provider;
        $saved = Session::get($sessionKey);
        Session::remove($sessionKey);

        if (!is_array($saved) || empty($saved['state']) || !hash_equals((string)$saved['state'], $state)) {
            throw new \RuntimeException('OAuth State 校验失败，请重新发起登录。');
        }
        if (time() - (int)($saved['ts'] ?? 0) > 600) {
            throw new \RuntimeException('OAuth 登录已超时，请重试。');
        }

        $callback     = Config::siteUrl() . '/auth/' . $provider . '/callback';
        $verifier     = (string)($saved['verifier'] ?? '');
        $nonce        = (string)($saved['nonce'] ?? '');
        $returnTo     = self::sanitizeReturnTo((string)($saved['return_to'] ?? '/'));
        $mode         = ($saved['mode'] ?? 'login') === 'bind' ? 'bind' : 'login';
        $bindUserId   = isset($saved['bind_user_id']) ? (int)$saved['bind_user_id'] : null;

        if ($provider === 'google') {
            $googleClientId = SettingsService::get('google_client_id');
            $tokenRes = self::postForm('https://oauth2.googleapis.com/token', [
                'client_id'     => $googleClientId,
                'client_secret' => SettingsService::get('google_client_secret'),
                'code'          => $code,
                'code_verifier' => $verifier,
                'grant_type'    => 'authorization_code',
                'redirect_uri'  => $callback,
            ]);
            $accessToken = (string)($tokenRes['access_token'] ?? '');
            $idToken = (string)($tokenRes['id_token'] ?? '');
            if ($accessToken === '' || $idToken === '') {
                throw new \RuntimeException('Google 令牌换取失败。');
            }
            $claims = self::decodeJwtPayload($idToken);
            if ($nonce === '' || !hash_equals($nonce, (string)($claims['nonce'] ?? ''))) {
                throw new \RuntimeException('Google Nonce 校验失败。');
            }
            $aud = (string)($claims['aud'] ?? '');
            $iss = (string)($claims['iss'] ?? '');
            $exp = (int)($claims['exp'] ?? 0);
            if (
                !hash_equals($googleClientId, $aud)
                || !in_array($iss, ['https://accounts.google.com', 'accounts.google.com'], true)
                || $exp <= time() - 60
            ) {
                throw new \RuntimeException('Google ID Token 声明校验失败。');
            }
            // Verify userinfo directly with Google over TLS using access_token
            $profile = self::getJson('https://openidconnect.googleapis.com/v1/userinfo', $accessToken);
            $emailVerified = !empty($profile['email_verified']);
            $email = Security::normalizeEmail((string)($profile['email'] ?? ''));
            $sub   = trim((string)($profile['sub'] ?? ''));
            if (!$emailVerified || $email === null || $sub === '') {
                throw new \RuntimeException('您的 Google 账户未提供已验证邮箱，无法登录。');
            }
            return [
                'provider'       => 'google',
                'sub'            => $sub,
                'email'          => $email,
                'email_verified' => true,
                'display_name'   => trim((string)($profile['name'] ?? explode('@', $email)[0])),
                'return_to'      => $returnTo,
                'mode'           => $mode,
                'bind_user_id'   => $bindUserId,
            ];
        }

        // Microsoft callback
        $msClientId = SettingsService::get('microsoft_client_id');
        $tenant = self::sanitizeMicrosoftTenant(SettingsService::get('microsoft_tenant', 'common'));
        $tokenRes = self::postForm("https://login.microsoftonline.com/{$tenant}/oauth2/v2.0/token", [
            'client_id'     => $msClientId,
            'client_secret' => SettingsService::get('microsoft_client_secret'),
            'code'          => $code,
            'code_verifier' => $verifier,
            'grant_type'    => 'authorization_code',
            'redirect_uri'  => $callback,
            'scope'         => 'openid email profile User.Read',
        ]);
        $accessToken = (string)($tokenRes['access_token'] ?? '');
        $idToken = (string)($tokenRes['id_token'] ?? '');
        if ($accessToken === '' || $idToken === '') {
            throw new \RuntimeException('Microsoft 令牌换取失败。');
        }
        $claims = self::decodeJwtPayload($idToken);
        if ($nonce === '' || !hash_equals($nonce, (string)($claims['nonce'] ?? ''))) {
            throw new \RuntimeException('Microsoft Nonce 校验失败。');
        }
        $aud = (string)($claims['aud'] ?? '');
        $tid = trim((string)($claims['tid'] ?? ''));
        $iss = (string)($claims['iss'] ?? '');
        $exp = (int)($claims['exp'] ?? 0);
        if (
            !hash_equals($msClientId, $aud)
            || $tid === ''
            || $exp <= time() - 60
            || !hash_equals("https://login.microsoftonline.com/{$tid}/v2.0", $iss)
        ) {
            throw new \RuntimeException('Microsoft ID Token 声明校验失败。');
        }

        $sub = trim((string)($claims['oid'] ?? $claims['sub'] ?? ''));
        $graph = self::getJson('https://graph.microsoft.com/v1.0/me', $accessToken);

        // nOAuth defense: Entra ID Graph `mail` attribute is mutable & unverified in arbitrary multi-tenant directories.
        // Consider email verified ONLY if:
        //  1) Personal Microsoft consumer account (MSA tenant), OR
        //  2) Explicit xms_edov (email domain owner verified) claim is true/1, OR
        //  3) Site admin locked microsoft_tenant to their own specific single tenant.
        $isPersonalMsa = strcasecmp($tid, self::MS_PERSONAL_TENANT_ID) === 0;
        $xmsEdov = $claims['xms_edov'] ?? null;
        $edovVerified = ($xmsEdov === true || $xmsEdov === 1 || $xmsEdov === '1');
        $isSingleTenant = !in_array(strtolower($tenant), ['common', 'organizations', 'consumers'], true);
        $emailVerified = $isPersonalMsa || $edovVerified || $isSingleTenant;

        // When verified, prefer ID token email/preferred_username or Graph mail; otherwise prefer UPN over mutable mail
        $rawEmail = $emailVerified
            ? (string)($claims['email'] ?? $graph['mail'] ?? $graph['userPrincipalName'] ?? $claims['preferred_username'] ?? '')
            : (string)($graph['userPrincipalName'] ?? $claims['preferred_username'] ?? $graph['mail'] ?? '');
        $email = Security::normalizeEmail($rawEmail);
        if ($email === null || $sub === '') {
            throw new \RuntimeException('Microsoft 账户未返回有效邮箱，无法登录。');
        }
        return [
            'provider'       => 'microsoft',
            'sub'            => $sub,
            'email'          => $email,
            'email_verified' => $emailVerified,
            'display_name'   => trim((string)($graph['displayName'] ?? $claims['name'] ?? explode('@', $email)[0])),
            'return_to'      => $returnTo,
            'mode'           => $mode,
            'bind_user_id'   => $bindUserId,
        ];
    }

    private static function sanitizeMicrosoftTenant(string $raw): string
    {
        $clean = trim($raw);
        if ($clean === '' || str_contains($clean, '..')) {
            return 'common';
        }
        if (preg_match('/^[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*$/', $clean) !== 1) {
            return 'common';
        }
        return $clean;
    }

    private static function sanitizeReturnTo(string $returnTo): string
    {
        return Security::sanitizeReturnTo($returnTo);
    }

    private static function decodeJwtPayload(string $jwt): array
    {
        $parts = explode('.', $jwt);
        if (count($parts) < 2) {
            return [];
        }
        $raw = Security::base64UrlDecode($parts[1]);
        if ($raw === false) {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : [];
    }

    private static function postForm(string $url, array $fields): array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            throw new \RuntimeException('cURL 初始化失败。');
        }
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => http_build_query($fields),
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 12,
            CURLOPT_CONNECTTIMEOUT => 6,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HTTPHEADER     => ['Content-Type: application/x-www-form-urlencoded', 'Accept: application/json'],
        ]);
        $raw = curl_exec($ch);
        $err = curl_error($ch);
        if (!is_string($raw) || $err !== '') {
            throw new \RuntimeException('OAuth 远程请求失败: ' . $err);
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : [];
    }

    private static function getJson(string $url, string $bearer): array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            throw new \RuntimeException('cURL 初始化失败。');
        }
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 12,
            CURLOPT_CONNECTTIMEOUT => 6,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HTTPHEADER     => [
                'Authorization: Bearer ' . $bearer,
                'Accept: application/json',
            ],
        ]);
        $raw = curl_exec($ch);
        $err = curl_error($ch);
        if (!is_string($raw) || $err !== '') {
            throw new \RuntimeException('获取第三方用户信息失败: ' . $err);
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : [];
    }
}
