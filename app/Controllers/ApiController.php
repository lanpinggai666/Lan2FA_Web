<?php
declare(strict_types=1);

namespace Lan2FA\Controllers;

use Lan2FA\Core\AuditLogger;
use Lan2FA\Core\Database;
use Lan2FA\Core\RateLimiter;
use Lan2FA\Core\Request;
use Lan2FA\Core\Response;
use Lan2FA\Core\Session;
use Lan2FA\Services\AuthService;
use Lan2FA\Services\SettingsService;
use Lan2FA\Services\VaultService;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

/**
 * Windows-compatible REST API v1 Endpoints.
 * Strict user isolation: always resolves $currentUserId from verified token/API key/session.
 */
final class ApiController
{
    public static function health(): void
    {
        Response::json([
            'ok'            => true,
            'version'       => '1.0',
            'oauth_enabled' => true,
            'api_key_enabled' => SettingsService::isApiKeyEnabled(),
            'official_name' => SettingsService::get('site_name', 'Lan2FA Cloud'),
        ]);
    }

    public static function verify(): void
    {
        $auth = AuthService::authenticateApiRequest(true, false, 'vault:sync');
        $deviceId = (string)$auth['device_id'];
        $meta = VaultService::getMetadata($auth['user_id'], $deviceId);
        $requestVaultKey = Request::query('request_vault_key') === '1';

        $lockResetAt = VaultService::lastLockResetAt((int)$auth['user_id']);
        $resp = [
            'user_id'                 => $auth['user_id'],
            'email'                   => $auth['email'],
            'display_name'            => $auth['display_name'],
            'lock_mode'               => $meta['lock_mode'],
            'other_devices_lock_mode' => $meta['other_devices_lock_mode'],
            'lock_required'           => $meta['lock_required'],
            'has_vault'               => $meta['has_vault'],
            'revision'                => $meta['revision'],
            'updated_at'              => $meta['updated_at'],
            'lock_reset_at'           => $lockResetAt,
        ];

        // Strict security condition: return vault_key ONLY when lock_mode === 'none'
        // OR (request_vault_key=1 AND other_devices_lock_mode === 'none')
        if ($meta['lock_mode'] === 'none' || ($requestVaultKey && $meta['other_devices_lock_mode'] === 'none')) {
            $resp['vault_key'] = VaultService::getOrCreateVaultKey($auth['user_id']);
        }

        Response::json($resp);
    }

    public static function getVault(): void
    {
        $auth = AuthService::authenticateApiRequest(true, false, 'vault:sync');
        RateLimiter::enforce('vault_get_user', (string)$auth['user_id'], 120, 60);

        $deviceId = (string)$auth['device_id'];
        $vault = VaultService::getVault($auth['user_id'], $deviceId);
        $vault['lock_reset_at'] = VaultService::lastLockResetAt((int)$auth['user_id']);
        Response::json($vault, 200);
    }

    public static function putVault(): void
    {
        $auth = AuthService::authenticateApiRequest(true, true, 'vault:sync');
        RateLimiter::enforce('vault_put_user', (string)$auth['user_id'], 60, 60);

        $body = Request::json();
        $baseRevision = isset($body['base_revision']) && is_numeric($body['base_revision'])
            ? (int)$body['base_revision']
            : -1;
        $payloadB64      = (string)($body['payload_b64'] ?? '');
        $checksum        = (string)($body['checksum_sha256'] ?? '');
        // Security: always use authenticated/bound device_id; never allow request body to spoof another device's ID
        $deviceId        = (string)$auth['device_id'];
        $deviceLockMode  = array_key_exists('device_lock_mode', $body) ? trim((string)$body['device_lock_mode']) : null;
        $lockMode        = array_key_exists('lock_mode', $body) ? trim((string)$body['lock_mode']) : null;
        $legacyLock      = array_key_exists('lock_enabled', $body) ? (bool)$body['lock_enabled'] : null;

        $result = VaultService::putVault(
            $auth['user_id'],
            $baseRevision,
            $payloadB64,
            $checksum,
            $deviceLockMode,
            $lockMode,
            $legacyLock,
            $deviceId
        );

        Response::json([
            'revision'                => $result['revision'],
            'updated_at'              => $result['updated_at'],
            'lock_mode'               => $result['lock_mode'],
            'other_devices_lock_mode' => $result['other_devices_lock_mode'],
            'lock_required'           => $result['lock_required'],
        ], 200);
    }

    public static function revoke(): void
    {
        $auth = AuthService::authenticateApiRequest(true, true);
        $now = time();

        if ($auth['auth_type'] === 'bearer' && !empty($auth['family_id'])) {
            $tt = Database::table('oauth_tokens');
            Database::execute(
                "UPDATE {$tt} SET revoked_at = :now WHERE family_id = :fam AND user_id = :uid AND revoked_at IS NULL",
                ['now' => $now, 'fam' => $auth['family_id'], 'uid' => $auth['user_id']]
            );
            AuditLogger::log('oauth_session_revoked', $auth['user_id'], ['family_id' => $auth['family_id']], $auth['device_id']);
        } elseif ($auth['auth_type'] === 'api_key') {
            $body = Request::json();
            if (!empty($body['revoke_api_key']) && !empty($auth['api_key_id'])) {
                $tk = Database::table('api_keys');
                Database::execute(
                    "UPDATE {$tk} SET revoked_at = :now WHERE id = :id AND user_id = :uid",
                    ['now' => $now, 'id' => $auth['api_key_id'], 'uid' => $auth['user_id']]
                );
            }
            AuditLogger::log('api_key_disconnected', $auth['user_id'], [], $auth['device_id']);
        } elseif ($auth['auth_type'] === 'session') {
            AuditLogger::log('web_session_revoked', $auth['user_id']);
            Session::logout();
        }

        Response::json(['ok' => true], 200);
    }
}
