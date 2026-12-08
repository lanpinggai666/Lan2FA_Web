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
use Lan2FA\Services\SettingsService;
use Lan2FA\Services\VaultService;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

/**
 * OAuth 2.0 + PKCE (RFC 7636 + RFC 8252) Authorization Server for Lan2FA Windows Client.
 */
final class OAuthServerController
{
    private const CODE_TTL = 60; // 60 seconds single-use code

    public static function authorizeGet(): void
    {
        Session::start();
        $params = self::validateAuthorizeParams($_GET);

        $uid = Session::userId();
        $user = $uid !== null ? AuthService::findUserById($uid) : null;

        Response::view('oauth_authorize', [
            'siteName'   => SettingsService::get('site_name', 'Lan2FA Cloud'),
            'client'     => $params['client'],
            'oauth'      => $params,
            'user'       => $user,
            'csrfToken'  => Session::csrfToken(),
            'authConfig' => SettingsService::publicAuthConfig(),
            'returnUrl'  => '/oauth/authorize?' . http_build_query([
                'response_type'         => 'code',
                'client_id'             => $params['client_id'],
                'redirect_uri'          => $params['redirect_uri'],
                'code_challenge'        => $params['code_challenge'],
                'code_challenge_method' => 'S256',
                'state'                 => $params['state'],
                'scope'                 => $params['scope'],
                'device_id'             => $params['device_id'],
                'device_name'           => $params['device_name'],
            ]),
        ], 200, CaptchaVerifier::activeProvider());
    }

    public static function authorizePost(): void
    {
        Session::requireCsrf(false);
        $user = AuthService::requireWebSession(false);
        $params = self::validateAuthorizeParams($_POST);

        $decision = (string)($_POST['decision'] ?? 'deny');
        $redirectUri = $params['redirect_uri'];
        $state = $params['state'];

        if ($decision !== 'approve') {
            $sep = str_contains($redirectUri, '?') ? '&' : '?';
            Response::redirect($redirectUri . $sep . http_build_query([
                'error'             => 'access_denied',
                'error_description' => 'User denied authorization',
                'state'             => $state,
            ]));
        }

        // OAuth authorization consent does NOT require Captcha verification.
        $now = time();
        $rawCode = Security::randomToken(32);
        $codeHash = Security::sha256($rawCode);

        $tc = Database::table('oauth_codes');
        // Cleanup expired codes occasionally
        Database::execute("DELETE FROM {$tc} WHERE expires_at < :now", ['now' => $now - 300]);

        Database::execute(
            "INSERT INTO {$tc}
             (code_hash, client_id, user_id, redirect_uri, code_challenge, code_challenge_method, scope, device_id, device_name, expires_at, created_at)
             VALUES (:ch, :cid, :uid, :ruri, :cc, 'S256', :scope, :did, :dname, :exp, :now)",
            [
                'ch'    => $codeHash,
                'cid'   => $params['client_id'],
                'uid'   => (int)$user['id'],
                'ruri'  => $redirectUri,
                'cc'    => $params['code_challenge'],
                'scope' => $params['scope'],
                'did'   => $params['device_id'],
                'dname' => $params['device_name'],
                'exp'   => $now + self::CODE_TTL,
                'now'   => $now,
            ]
        );

        AuditLogger::log('oauth_code_issued', (int)$user['id'], [
            'client_id'   => $params['client_id'],
            'device_name' => $params['device_name'],
        ], $params['device_id']);

        $sep = str_contains($redirectUri, '?') ? '&' : '?';
        Response::redirect($redirectUri . $sep . http_build_query([
            'code'  => $rawCode,
            'state' => $state,
        ]));
    }

    public static function token(): void
    {
        RateLimiter::enforce('oauth_token_ip', Request::ip(), 60, 300);

        $body = Request::input();
        $grantType = trim((string)($body['grant_type'] ?? ''));

        if ($grantType === 'authorization_code') {
            self::handleAuthorizationCodeGrant($body);
            return;
        }
        if ($grantType === 'refresh_token') {
            self::handleRefreshTokenGrant($body);
            return;
        }

        Response::json([
            'error'             => 'unsupported_grant_type',
            'error_description' => 'grant_type must be authorization_code or refresh_token',
        ], 400);
    }

    private static function handleAuthorizationCodeGrant(array $body): void
    {
        $code         = trim((string)($body['code'] ?? ''));
        $codeVerifier = trim((string)($body['code_verifier'] ?? ''));
        $redirectUri  = trim((string)($body['redirect_uri'] ?? ''));
        $clientId     = trim((string)($body['client_id'] ?? ''));
        $deviceId     = trim((string)($body['device_id'] ?? Request::deviceId()));

        if ($code === '' || $codeVerifier === '' || $redirectUri === '' || $clientId === '') {
            Response::json(['error' => 'invalid_request', 'error_description' => 'Missing required OAuth parameters'], 400);
        }

        $codeHash = Security::sha256($code);
        $tc = Database::table('oauth_codes');
        $now = time();

        Database::beginTransaction();
        try {
            $row = Database::fetchOne(
                "SELECT * FROM {$tc} WHERE code_hash = :ch FOR UPDATE",
                ['ch' => $codeHash]
            );

            if ($row === null) {
                Database::rollBack();
                Response::json(['error' => 'invalid_grant', 'error_description' => 'Authorization code not found'], 400);
            }

            if ($row['used_at'] !== null || (int)$row['expires_at'] < $now) {
                Database::rollBack();
                AuditLogger::log('oauth_code_replay_or_expired', (int)$row['user_id'], ['client_id' => $clientId]);
                Response::json(['error' => 'invalid_grant', 'error_description' => 'Authorization code already used or expired'], 400);
            }

            // Immediately burn the single-use code regardless of validation outcome
            Database::execute("UPDATE {$tc} SET used_at = :now WHERE code_hash = :ch", ['now' => $now, 'ch' => $codeHash]);

            if (!hash_equals((string)$row['client_id'], $clientId) || !hash_equals((string)$row['redirect_uri'], $redirectUri)) {
                Database::commit();
                Response::json(['error' => 'invalid_grant', 'error_description' => 'client_id or redirect_uri mismatch'], 400);
            }

            if (!Security::verifyPkceS256($codeVerifier, (string)$row['code_challenge'])) {
                Database::commit();
                AuditLogger::log('oauth_pkce_failed', (int)$row['user_id'], ['client_id' => $clientId]);
                Response::json(['error' => 'invalid_grant', 'error_description' => 'PKCE code_verifier verification failed'], 400);
            }

            $user = AuthService::findUserById((int)$row['user_id']);
            if ($user === null) {
                Database::commit();
                Response::json(['error' => 'invalid_grant', 'error_description' => 'User account unavailable'], 400);
            }

            // Bind token strictly to the device_id authorized during user consent (if present)
            $authorizedDeviceId = trim((string)($row['device_id'] ?? ''));
            $sanitizedReqDev = substr(preg_replace('/[^a-zA-Z0-9._:-]/', '', $deviceId) ?? '', 0, 128);
            $finalDeviceId   = $authorizedDeviceId !== '' ? $authorizedDeviceId : $sanitizedReqDev;
            $finalDeviceName = (string)$row['device_name'] ?: 'Lan2FA Windows';

            $tokens = AuthService::issueOAuthTokens(
                (int)$user['id'],
                $clientId,
                (string)$row['scope'],
                $finalDeviceId,
                $finalDeviceName
            );

            Database::commit();

            $meta = VaultService::getMetadata((int)$user['id'], $finalDeviceId);
            AuditLogger::log('oauth_token_issued', (int)$user['id'], ['client_id' => $clientId], $finalDeviceId);

            $resp = [
                'access_token'            => $tokens['access_token'],
                'refresh_token'           => $tokens['refresh_token'],
                'token_type'              => 'Bearer',
                'expires_in'              => $tokens['expires_in'],
                'email'                   => (string)$user['email'],
                'display_name'            => (string)$user['display_name'],
                'lock_mode'               => $meta['lock_mode'],
                'other_devices_lock_mode' => $meta['other_devices_lock_mode'],
                'lock_required'           => $meta['lock_required'],
                'has_vault'               => $meta['has_vault'],
                'revision'                => $meta['revision'],
            ];
            if ($meta['lock_mode'] === 'none') {
                $resp['vault_key'] = VaultService::getOrCreateVaultKey((int)$user['id']);
            }
            Response::json($resp, 200);
        } catch (\Throwable $e) {
            Database::rollBack();
            throw $e;
        }
    }

    private static function handleRefreshTokenGrant(array $body): void
    {
        $refreshToken = trim((string)($body['refresh_token'] ?? ''));
        $clientId     = trim((string)($body['client_id'] ?? ''));
        $deviceId     = trim((string)($body['device_id'] ?? Request::deviceId()));

        if ($refreshToken === '' || $clientId === '') {
            Response::json(['error' => 'invalid_request', 'error_description' => 'refresh_token and client_id are required'], 400);
        }

        $rtHash = Security::sha256($refreshToken);
        $tt = Database::table('oauth_tokens');
        $now = time();

        Database::beginTransaction();
        try {
            $row = Database::fetchOne(
                "SELECT * FROM {$tt} WHERE refresh_token_hash = :rh FOR UPDATE",
                ['rh' => $rtHash]
            );

            if ($row === null) {
                Database::rollBack();
                Response::json(['error' => 'invalid_grant', 'error_description' => 'Invalid refresh token'], 401);
            }

            // Refresh Token Reuse Detection: revoke entire family and device sessions!
            if ($row['revoked_at'] !== null || $row['rotated_at'] !== null) {
                Database::execute(
                    "UPDATE {$tt} SET revoked_at = :now
                     WHERE (family_id = :fam OR (user_id = :uid AND device_id = :did AND device_id <> ''))
                       AND revoked_at IS NULL",
                    [
                        'now' => $now,
                        'fam' => (string)$row['family_id'],
                        'uid' => (int)$row['user_id'],
                        'did' => (string)$row['device_id'],
                    ]
                );
                Database::commit();
                AuditLogger::log('oauth_refresh_reuse_detected', (int)$row['user_id'], [
                    'family_id' => (string)$row['family_id'],
                ], (string)$row['device_id']);
                Response::json(['error' => 'invalid_grant', 'error_description' => 'Refresh token reuse detected; device sessions revoked'], 401);
            }

            if ((int)$row['refresh_expires_at'] <= $now || !hash_equals((string)$row['client_id'], $clientId)) {
                Database::rollBack();
                Response::json(['error' => 'invalid_grant', 'error_description' => 'Refresh token expired or client mismatch'], 401);
            }

            $user = AuthService::findUserById((int)$row['user_id']);
            if ($user === null) {
                Database::rollBack();
                Response::json(['error' => 'invalid_grant', 'error_description' => 'User inactive'], 401);
            }

            // Rotate old refresh token (keep originally bound device_id immutable)
            Database::execute(
                "UPDATE {$tt} SET rotated_at = :now, revoked_at = :now2 WHERE id = :id",
                ['now' => $now, 'now2' => $now, 'id' => (int)$row['id']]
            );

            $boundDeviceId = trim((string)($row['device_id'] ?? ''));
            $sanitizedReqDev = substr(preg_replace('/[^a-zA-Z0-9._:-]/', '', $deviceId) ?? '', 0, 128);
            $finalDeviceId = $boundDeviceId !== '' ? $boundDeviceId : $sanitizedReqDev;
            $tokens = AuthService::issueOAuthTokens(
                (int)$user['id'],
                $clientId,
                (string)$row['scope'],
                $finalDeviceId,
                (string)$row['device_name'],
                (string)$row['family_id']
            );

            Database::commit();

            $meta = VaultService::getMetadata((int)$user['id'], $finalDeviceId);
            AuditLogger::log('oauth_token_rotated', (int)$user['id'], ['client_id' => $clientId], $finalDeviceId);

            $resp = [
                'access_token'            => $tokens['access_token'],
                'refresh_token'           => $tokens['refresh_token'],
                'token_type'              => 'Bearer',
                'expires_in'              => $tokens['expires_in'],
                'email'                   => (string)$user['email'],
                'display_name'            => (string)$user['display_name'],
                'lock_mode'               => $meta['lock_mode'],
                'other_devices_lock_mode' => $meta['other_devices_lock_mode'],
                'lock_required'           => $meta['lock_required'],
                'has_vault'               => $meta['has_vault'],
                'revision'                => $meta['revision'],
            ];
            if ($meta['lock_mode'] === 'none') {
                $resp['vault_key'] = VaultService::getOrCreateVaultKey((int)$user['id']);
            }
            Response::json($resp, 200);
        } catch (\Throwable $e) {
            Database::rollBack();
            throw $e;
        }
    }

    private static function validateAuthorizeParams(array $src): array
    {
        $responseType  = trim((string)($src['response_type'] ?? ''));
        $clientId      = trim((string)($src['client_id'] ?? ''));
        $redirectUri   = trim((string)($src['redirect_uri'] ?? ''));
        $codeChallenge = trim((string)($src['code_challenge'] ?? ''));
        $method        = trim((string)($src['code_challenge_method'] ?? ''));
        $state         = trim((string)($src['state'] ?? ''));
        $scope         = trim((string)($src['scope'] ?? 'vault:sync')) ?: 'vault:sync';
        $deviceId      = substr(preg_replace('/[^a-zA-Z0-9._:-]/', '', (string)($src['device_id'] ?? '')) ?? '', 0, 128);
        $deviceName    = Security::truncate(trim((string)($src['device_name'] ?? 'Windows 客户端')), 120);

        if ($responseType !== 'code') {
            Response::errorPage(400, 'OAuth 参数错误', '不支持的 response_type，仅支持 code。');
        }
        if ($clientId === '' || $state === '') {
            Response::errorPage(400, 'OAuth 参数错误', '缺少必需参数 client_id 或 state。');
        }
        if ($method !== 'S256' || !preg_match('/^[A-Za-z0-9\-_]{43,128}$/', $codeChallenge)) {
            Response::errorPage(400, 'OAuth PKCE 错误', '必须提供合法的 S256 code_challenge。');
        }

        $t = Database::table('oauth_clients');
        $client = Database::fetchOne(
            "SELECT * FROM {$t} WHERE client_id = :cid AND is_active = 1",
            ['cid' => $clientId]
        );
        if ($client === null) {
            Response::errorPage(400, '未知客户端', '该 OAuth client_id 未注册或已被停用。');
        }

        $allowedUris = json_decode((string)$client['redirect_uris'], true);
        if (!is_array($allowedUris)) {
            $allowedUris = [];
        }
        $allowLoopback = (int)$client['allow_loopback'] === 1;

        if (!Security::isValidRedirectUri($redirectUri, $allowedUris, $allowLoopback)) {
            AuditLogger::log('oauth_invalid_redirect_uri', Session::userId(), ['client_id' => $clientId]);
            Response::errorPage(400, '回调地址被拒绝', 'redirect_uri 不在允许的白名单内，已拦截潜在的开放重定向风险。');
        }

        // Enforce client allowed_scopes whitelist
        $allowedScopes = array_values(array_filter(preg_split('/\s+/', trim((string)($client['allowed_scopes'] ?? 'vault:sync'))) ?: []));
        $requestedScopes = array_values(array_unique(array_filter(preg_split('/\s+/', $scope) ?: [])));
        if (empty($requestedScopes)) {
            $requestedScopes = ['vault:sync'];
        }
        foreach ($requestedScopes as $rs) {
            if (!in_array($rs, $allowedScopes, true)) {
                AuditLogger::log('oauth_invalid_scope', Session::userId(), ['client_id' => $clientId]);
                Response::errorPage(400, 'OAuth 权限范围无效', '请求的 scope 不在客户端允许的权限白名单内。');
            }
        }
        $scope = implode(' ', $requestedScopes);

        return [
            'client'         => $client,
            'client_id'      => $clientId,
            'redirect_uri'   => $redirectUri,
            'code_challenge' => $codeChallenge,
            'state'          => $state,
            'scope'          => $scope,
            'device_id'      => $deviceId,
            'device_name'    => $deviceName ?: 'Windows 设备',
        ];
    }
}
