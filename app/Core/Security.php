<?php
declare(strict_types=1);

namespace Lan2FA\Core;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

final class Security
{
    public static function e(?string $str): string
    {
        return htmlspecialchars((string)$str, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public static function hashPassword(string $password): string
    {
        if (defined('PASSWORD_ARGON2ID')) {
            return password_hash($password, PASSWORD_ARGON2ID, [
                'memory_cost' => 65536,
                'time_cost'   => 3,
                'threads'     => 1,
            ]);
        }
        return password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    }

    public static function verifyPassword(string $password, string $hash): bool
    {
        return password_verify($password, $hash);
    }

    /**
     * Constant-cost dummy password verification to mitigate user-existence timing side channels.
     */
    public static function verifyDummyPassword(string $password): void
    {
        // Precomputed valid hash matching hashPassword() parameters so timing aligns with real checks
        $dummyHash = defined('PASSWORD_ARGON2ID')
            ? '$argon2id$v=19$m=65536,t=3,p=1$YWFhYWFhYWFhYWFhYWFhYQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
            : '$2y$12$aaaaaaaaaaaaaaaaaaaaaOaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        @password_verify($password, $dummyHash);
    }

    /**
     * Validates that an IP address is a globally routable public IP (not private, loopback, or reserved).
     */
    public static function isPublicIp(string $ip): bool
    {
        return filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        ) !== false;
    }

    /**
     * Strictly allows same-origin relative URLs and blocks protocol-relative, backslash, and control-char redirects.
     */
    public static function sanitizeReturnTo(string $returnTo): string
    {
        if (
            $returnTo === ''
            || strlen($returnTo) > 1024
            || !str_starts_with($returnTo, '/')
            || str_starts_with($returnTo, '//')
            || str_contains($returnTo, '\\')
            || preg_match('/[\x00-\x20\x7f]/', $returnTo) === 1
        ) {
            return '/';
        }
        return $returnTo;
    }

    public static function sha256(string $raw): string
    {
        return hash('sha256', $raw);
    }

    public static function base64UrlEncode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    public static function base64UrlDecode(string $str): string|false
    {
        $pad = strlen($str) % 4;
        if ($pad > 0) {
            $str .= str_repeat('=', 4 - $pad);
        }
        return base64_decode(strtr($str, '-_', '+/'), true);
    }

    public static function randomToken(int $bytes = 32): string
    {
        return self::base64UrlEncode(random_bytes($bytes));
    }

    public static function uuidv4(): string
    {
        $data = random_bytes(16);
        $data[6] = chr((ord($data[6]) & 0x0f) | 0x40);
        $data[8] = chr((ord($data[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($data), 4));
    }

    public static function encryptAtRest(string $plaintext): string
    {
        $key = Config::appSecretBinary();
        $iv  = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
        if ($cipher === false) {
            throw new \RuntimeException('Failed to encrypt setting.');
        }
        return 'enc:v1:' . base64_encode($iv . $tag . $cipher);
    }

    public static function decryptAtRest(string $stored): string
    {
        if (!str_starts_with($stored, 'enc:v1:')) {
            return $stored;
        }
        $raw = base64_decode(substr($stored, 7), true);
        if ($raw === false || strlen($raw) < 28) {
            return '';
        }
        $key    = Config::appSecretBinary();
        $iv     = substr($raw, 0, 12);
        $tag    = substr($raw, 12, 16);
        $cipher = substr($raw, 28);
        $plain  = openssl_decrypt($cipher, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '');
        return $plain === false ? '' : $plain;
    }

    /**
     * Generates a 256-bit random user vault_key (32 bytes Base64URL = 43 chars).
     */
    public static function generateUserVaultKey(): string
    {
        return self::base64UrlEncode(random_bytes(32));
    }

    /**
     * Wraps a user's vault_key with HKDF-SHA256(APP_SECRET, "lan2fa-user-vault-key|" . $userId) + AES-256-GCM.
     */
    public static function wrapUserVaultKey(int $userId, string $vaultKey): string
    {
        $info = 'lan2fa-user-vault-key|' . $userId;
        $kek  = hash_hkdf('sha256', Config::appSecretBinary(), 32, $info, '');
        $iv   = random_bytes(12);
        $tag  = '';
        $cipher = openssl_encrypt($vaultKey, 'aes-256-gcm', $kek, OPENSSL_RAW_DATA, $iv, $tag, $info, 16);
        if ($cipher === false) {
            throw new \RuntimeException('Failed to wrap user vault_key.');
        }
        return 'vk1:' . base64_encode($iv . $tag . $cipher);
    }

    /**
     * Unwraps a user's wrapped_vault_key stored in users.wrapped_vault_key.
     */
    public static function unwrapUserVaultKey(int $userId, string $wrapped): ?string
    {
        if (!str_starts_with($wrapped, 'vk1:')) {
            return null;
        }
        $raw = base64_decode(substr($wrapped, 4), true);
        if ($raw === false || strlen($raw) < 29) {
            return null;
        }
        $info   = 'lan2fa-user-vault-key|' . $userId;
        $kek    = hash_hkdf('sha256', Config::appSecretBinary(), 32, $info, '');
        $iv     = substr($raw, 0, 12);
        $tag    = substr($raw, 12, 16);
        $cipher = substr($raw, 28);
        $plain  = openssl_decrypt($cipher, 'aes-256-gcm', $kek, OPENSSL_RAW_DATA, $iv, $tag, $info);
        return is_string($plain) && $plain !== '' ? $plain : null;
    }

    /**
     * Strict RFC 8252 loopback or registered HTTPS redirect_uri validation.
     * Prevents Open Redirect vulnerabilities completely.
     */
    public static function isValidRedirectUri(string $redirectUri, array $allowedHttpsUris, bool $allowLoopback): bool
    {
        if ($redirectUri === '' || strlen($redirectUri) > 512) {
            return false;
        }
        if (str_contains($redirectUri, '#') || str_contains($redirectUri, "\r") || str_contains($redirectUri, "\n")) {
            return false;
        }

        if ($allowLoopback) {
            if (preg_match('#^http://127\.0\.0\.1:([1-9][0-9]{1,4})/callback$#', $redirectUri, $m)) {
                $port = (int)$m[1];
                if ($port >= 1 && $port <= 65535) {
                    return true;
                }
            }
        }

        foreach ($allowedHttpsUris as $allowed) {
            if (!is_string($allowed) || $allowed === '') {
                continue;
            }
            // Strict browser extension OAuth redirect patterns (only when explicitly registered on the client)
            if ($allowed === 'https://*.chromiumapp.org/*'
                && preg_match('#^https://[a-p]{32}\.chromiumapp\.org(/[^\s\#]*)?$#', $redirectUri)
            ) {
                return true;
            }
            if ($allowed === 'https://*.extensions.allizom.org/*'
                && preg_match('#^https://[a-f0-9]{40}\.extensions\.allizom\.org(/[^\s\#]*)?$#', $redirectUri)
            ) {
                return true;
            }
            if ($allowed === 'chrome-extension://*/*'
                && preg_match('#^chrome-extension://[a-p]{32}/[^\s\#]*$#', $redirectUri)
            ) {
                return true;
            }
            if ($allowed === 'moz-extension://*/*'
                && preg_match('#^moz-extension://[a-f0-9-]{36}/[^\s\#]*$#', $redirectUri)
            ) {
                return true;
            }

            $isAllowedScheme = str_starts_with($allowed, 'https://')
                || (preg_match('/^[a-z][a-z0-9+.-]*:\/\//i', $allowed) && !preg_match('/^(http|javascript|data|file|vbscript):/i', $allowed));
            if ($isAllowedScheme && hash_equals($allowed, $redirectUri)) {
                return true;
            }
        }
        return false;
    }

    public static function verifyPkceS256(string $verifier, string $challenge): bool
    {
        if (strlen($verifier) < 43 || strlen($verifier) > 128) {
            return false;
        }
        if (!preg_match('/^[A-Za-z0-9\-._~]+$/', $verifier)) {
            return false;
        }
        $computed = self::base64UrlEncode(hash('sha256', $verifier, true));
        return hash_equals($challenge, $computed);
    }

    public static function normalizeEmail(string $email): ?string
    {
        $clean = strtolower(trim($email));
        if (strlen($clean) > 254 || !filter_var($clean, FILTER_VALIDATE_EMAIL)) {
            return null;
        }
        return $clean;
    }

    /**
     * UTF-8 safe string truncation without requiring the mbstring extension.
     */
    public static function truncate(string $str, int $maxChars): string
    {
        if (function_exists('mb_substr')) {
            return mb_substr($str, 0, $maxChars, 'UTF-8');
        }
        $res = preg_replace('/^(.{0,' . $maxChars . '}).*$/us', '$1', $str);
        return is_string($res) ? $res : substr($str, 0, $maxChars);
    }
}
