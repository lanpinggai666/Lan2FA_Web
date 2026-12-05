<?php
declare(strict_types=1);

namespace Lan2FA\Controllers;

use Lan2FA\Core\Config;
use Lan2FA\Core\Request;
use Lan2FA\Core\Response;
use Lan2FA\Core\Session;
use Lan2FA\Services\AuthService;
use Lan2FA\Services\CaptchaVerifier;
use Lan2FA\Services\SettingsService;
use Lan2FA\Services\VaultService;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

final class WebController
{
    public static function index(): void
    {
        Session::start();
        $bootstrap = self::buildBootstrapData(true);
        Response::view('app', [
            'bootstrap' => $bootstrap,
            'siteName'  => SettingsService::get('site_name', 'Lan2FA Cloud'),
        ], 200, CaptchaVerifier::activeProvider());
    }

    public static function bootstrap(): void
    {
        Session::start();
        Response::json(self::buildBootstrapData(true));
    }

    public static function buildBootstrapData(bool $consumeFlash = true): array
    {
        $authConfig = SettingsService::publicAuthConfig();
        $uid = Session::userId();
        $userData = null;

        if ($uid !== null) {
            $user = AuthService::findUserById($uid);
            if ($user !== null) {
                $deviceId = Request::deviceId();
                $vaultMeta = VaultService::getMetadata($uid, $deviceId);
                $userData = [
                    'user_id'                 => (int)$user['id'],
                    'email'                   => (string)$user['email'],
                    'display_name'            => (string)$user['display_name'],
                    'role'                    => (string)$user['role'],
                    'has_password'            => !empty($user['password_hash']),
                    'identities'              => AuthService::listUserIdentities($uid),
                    'has_vault'               => $vaultMeta['has_vault'],
                    'revision'                => $vaultMeta['revision'],
                    'lock_mode'               => $vaultMeta['lock_mode'],
                    'other_devices_lock_mode' => $vaultMeta['other_devices_lock_mode'],
                    'lock_required'           => $vaultMeta['lock_required'],
                    'updated_at'              => $vaultMeta['updated_at'],
                ];
                // Strict rule: ONLY include vault_key when lock_mode === 'none'
                if ($vaultMeta['lock_mode'] === 'none') {
                    $userData['vault_key'] = VaultService::getOrCreateVaultKey($uid);
                }
            }
        }

        $flashError = Session::get('auth_flash_error');
        $flashSuccess = Session::get('auth_flash_success');
        if ($consumeFlash) {
            if ($flashError !== null) Session::remove('auth_flash_error');
            if ($flashSuccess !== null) Session::remove('auth_flash_success');
        }

        return [
            'csrf_token'    => Session::csrfToken(),
            'site_url'      => Config::siteUrl(),
            'auth'          => $authConfig,
            'user'          => $userData,
            'flash_error'   => $flashError,
            'flash_success' => $flashSuccess,
        ];
    }
}
