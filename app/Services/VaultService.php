<?php
declare(strict_types=1);

namespace Lan2FA\Services;

use Lan2FA\Core\AuditLogger;
use Lan2FA\Core\Database;
use Lan2FA\Core\Response;
use Lan2FA\Core\Security;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

/**
 * Zero-Knowledge E2EE Vault Service (.lanp v1 binary validation + 3-state lock_mode + per-device lock aggregation).
 *
 * Lock mode hierarchy: none (0) < password (1) < sync_password (2)
 * - none: passwordless encrypted sync using HKDF-wrapped per-user 256-bit vault_key
 * - password: encrypted with user's App Lock password (true zero-knowledge E2EE)
 * - sync_password: encrypted with dedicated Sync Password (used when any Windows client enables Windows Hello)
 */
final class VaultService
{
    public const MAX_VAULT_BYTES = 4 * 1024 * 1024; // 4 MiB
    public const LANP_MAGIC_V1   = "LANP\x01\x00\x00\x00";
    public const LANP_HEADER_LEN = 60;
    public const LOCK_MODES      = ['none', 'password', 'sync_password'];

    public static function isValidLockMode(string $mode): bool
    {
        return in_array($mode, self::LOCK_MODES, true);
    }

    public static function lockRank(string $mode): int
    {
        return match ($mode) {
            'sync_password' => 2,
            'password'      => 1,
            default         => 0,
        };
    }

    public static function normalizeStoredLockMode(?string $mode, int $lockRequired): string
    {
        if (is_string($mode) && self::isValidLockMode($mode)) {
            if ($mode === 'none' && $lockRequired === 1) {
                return 'sync_password';
            }
            return $mode;
        }
        return $lockRequired === 1 ? 'sync_password' : 'none';
    }

    /**
     * Lazily generates and persists a 256-bit Base64URL (43-char) vault_key wrapped via HKDF-SHA256 + AES-256-GCM.
     */
    public static function getOrCreateVaultKey(int $userId): string
    {
        $tu = Database::table('users');
        $row = Database::fetchOne(
            "SELECT wrapped_vault_key FROM {$tu} WHERE id = :uid",
            ['uid' => $userId]
        );
        if ($row !== null && !empty($row['wrapped_vault_key'])) {
            $unwrapped = Security::unwrapUserVaultKey($userId, (string)$row['wrapped_vault_key']);
            if ($unwrapped !== null) {
                return $unwrapped;
            }
        }

        $vaultKey = Security::generateUserVaultKey();
        $wrapped  = Security::wrapUserVaultKey($userId, $vaultKey);
        Database::execute(
            "UPDATE {$tu} SET wrapped_vault_key = :wvk, updated_at = :now WHERE id = :uid",
            ['wvk' => $wrapped, 'now' => time(), 'uid' => $userId]
        );
        return $vaultKey;
    }

    /**
     * Safe variant for web bootstrap when DB schema upgrade is still pending in /admin.
     */
    public static function tryGetOrCreateVaultKey(int $userId): ?string
    {
        try {
            return self::getOrCreateVaultKey($userId);
        } catch (\PDOException $e) {
            if (in_array((string)$e->getCode(), ['42S02', '42S22'], true)) {
                return null;
            }
            throw $e;
        }
    }

    /**
     * Computes the maximum device_lock_mode among all devices belonging to $userId EXCEPT $currentDeviceId.
     */
    public static function otherDevicesLockMode(int $userId, string $currentDeviceId = ''): string
    {
        $td = Database::table('device_sync_states');
        try {
            if ($currentDeviceId !== '') {
                $rows = Database::fetchAll(
                    "SELECT device_lock_mode FROM {$td} WHERE user_id = :uid AND device_id <> :did",
                    ['uid' => $userId, 'did' => $currentDeviceId]
                );
            } else {
                $rows = Database::fetchAll(
                    "SELECT device_lock_mode FROM {$td} WHERE user_id = :uid",
                    ['uid' => $userId]
                );
            }
        } catch (\PDOException $e) {
            if (in_array((string)$e->getCode(), ['42S02', '42S22'], true)) {
                return 'none';
            }
            throw $e;
        }

        $maxMode = 'none';
        $maxRank = 0;
        foreach ($rows as $r) {
            $m = (string)($r['device_lock_mode'] ?? 'none');
            $rank = self::lockRank($m);
            if ($rank > $maxRank) {
                $maxRank = $rank;
                $maxMode = $m;
            }
        }
        return $maxMode;
    }

    public static function upsertDeviceLockMode(int $userId, string $deviceId, string $deviceLockMode, int $now): void
    {
        if ($deviceId === '') {
            return;
        }
        $td = Database::table('device_sync_states');
        Database::execute(
            "INSERT INTO {$td} (user_id, device_id, device_lock_mode, updated_at)
             VALUES (:uid, :did, :mode, :now)
             ON DUPLICATE KEY UPDATE device_lock_mode = VALUES(device_lock_mode), updated_at = VALUES(updated_at)",
            [
                'uid'  => $userId,
                'did'  => substr($deviceId, 0, 128),
                'mode' => $deviceLockMode,
                'now'  => $now,
            ]
        );
    }

    public static function getMetadata(int $userId, string $currentDeviceId = ''): array
    {
        $tv = Database::table('vaults');
        try {
            $row = Database::fetchOne(
                "SELECT revision, lock_mode, lock_required, updated_at FROM {$tv} WHERE user_id = :uid",
                ['uid' => $userId]
            );
        } catch (\PDOException $e) {
            if (in_array((string)$e->getCode(), ['42S02', '42S22'], true)) {
                $row = Database::fetchOne(
                    "SELECT revision, lock_required, updated_at FROM {$tv} WHERE user_id = :uid",
                    ['uid' => $userId]
                );
            } else {
                throw $e;
            }
        }
        $otherMode = self::otherDevicesLockMode($userId, $currentDeviceId);

        if ($row === null) {
            return [
                'has_vault'               => false,
                'revision'                => 0,
                'lock_mode'               => 'none',
                'other_devices_lock_mode' => $otherMode,
                'lock_required'           => false,
                'updated_at'              => 0,
            ];
        }

        $lockMode = self::normalizeStoredLockMode($row['lock_mode'] ?? null, (int)$row['lock_required']);
        return [
            'has_vault'               => true,
            'revision'                => (int)$row['revision'],
            'lock_mode'               => $lockMode,
            'other_devices_lock_mode' => $otherMode,
            'lock_required'           => $lockMode !== 'none',
            'updated_at'              => (int)$row['updated_at'],
        ];
    }

    public static function getVault(int $userId, string $currentDeviceId = ''): array
    {
        $tv = Database::table('vaults');
        try {
            $row = Database::fetchOne(
                "SELECT revision, lock_mode, lock_required, checksum_sha256, payload_blob, updated_at
                 FROM {$tv} WHERE user_id = :uid",
                ['uid' => $userId]
            );
        } catch (\PDOException $e) {
            if (in_array((string)$e->getCode(), ['42S02', '42S22'], true)) {
                $row = Database::fetchOne(
                    "SELECT revision, lock_required, checksum_sha256, payload_blob, updated_at
                     FROM {$tv} WHERE user_id = :uid",
                    ['uid' => $userId]
                );
            } else {
                throw $e;
            }
        }
        $otherMode = self::otherDevicesLockMode($userId, $currentDeviceId);

        if ($row === null) {
            $resp = [
                'revision'                => 0,
                'updated_at'              => 0,
                'lock_mode'               => 'none',
                'other_devices_lock_mode' => $otherMode,
                'lock_required'           => false,
                'checksum_sha256'         => '',
                'payload_b64'             => '',
            ];
            $vk = self::tryGetOrCreateVaultKey($userId);
            if ($vk !== null) {
                $resp['vault_key'] = $vk;
            }
            return $resp;
        }

        $lockMode = self::normalizeStoredLockMode($row['lock_mode'] ?? null, (int)$row['lock_required']);
        $resp = [
            'revision'                => (int)$row['revision'],
            'updated_at'              => (int)$row['updated_at'],
            'lock_mode'               => $lockMode,
            'other_devices_lock_mode' => $otherMode,
            'lock_required'           => $lockMode !== 'none',
            'checksum_sha256'         => (string)$row['checksum_sha256'],
            'payload_b64'             => base64_encode((string)$row['payload_blob']),
        ];
        // Strict rule: ONLY include vault_key when lock_mode === 'none'
        if ($lockMode === 'none') {
            $vk = self::tryGetOrCreateVaultKey($userId);
            if ($vk !== null) {
                $resp['vault_key'] = $vk;
            }
        }
        return $resp;
    }

    /**
     * Validates .lanp v1 binary header + SHA-256 checksum, enforces lock_mode hierarchy against other devices,
     * and atomically updates vault with FOR UPDATE optimistic locking.
     */
    public static function putVault(
        int $userId,
        int $baseRevision,
        string $payloadB64,
        string $checksumSha256,
        ?string $deviceLockModeInput,
        ?string $lockModeInput,
        ?bool $legacyLockEnabled,
        string $deviceId
    ): array {
        if ($baseRevision < 0) {
            Response::json(['error' => 'invalid_revision', 'message' => 'Invalid base_revision'], 400);
        }

        if ($payloadB64 === '') {
            Response::json(['error' => 'invalid_payload', 'message' => 'payload_b64 is required'], 400);
        }

        if (strlen($payloadB64) > (int)(self::MAX_VAULT_BYTES * 1.4)) {
            Response::json(['error' => 'payload_too_large', 'message' => 'Vault exceeds 4MB limit'], 413);
        }

        ['bytes' => $bytes, 'length' => $len, 'checksum' => $actualChecksum] = self::validateLanpPayload($payloadB64, $checksumSha256);

        // Validate device_lock_mode & lock_mode strictly (with legacy lock_enabled fallback only if both omitted)
        if ($deviceLockModeInput !== null && $deviceLockModeInput !== '') {
            if (!self::isValidLockMode($deviceLockModeInput)) {
                Response::json(['error' => 'invalid_lock_mode', 'message' => 'device_lock_mode must be none, password, or sync_password'], 400);
            }
            $deviceLockMode = $deviceLockModeInput;
        } else {
            $deviceLockMode = ($lockModeInput !== null && self::isValidLockMode($lockModeInput))
                ? $lockModeInput
                : ($legacyLockEnabled ? 'sync_password' : 'none');
        }

        if ($lockModeInput !== null && $lockModeInput !== '') {
            if (!self::isValidLockMode($lockModeInput)) {
                Response::json(['error' => 'invalid_lock_mode', 'message' => 'lock_mode must be none, password, or sync_password'], 400);
            }
            $lockMode = $lockModeInput;
        } else {
            $lockMode = $legacyLockEnabled ? 'sync_password' : $deviceLockMode;
        }

        $tv = Database::table('vaults');
        $now = time();
        $safeDevice = substr(trim($deviceId), 0, 128);

        Database::beginTransaction();
        try {
            $row = Database::fetchOne(
                "SELECT revision, lock_mode, lock_required, checksum_sha256, payload_blob, updated_at
                 FROM {$tv} WHERE user_id = :uid FOR UPDATE",
                ['uid' => $userId]
            );

            $otherMode = self::otherDevicesLockMode($userId, $safeDevice);
            $requiredMinRank = max(self::lockRank($deviceLockMode), self::lockRank($otherMode));
            $requestedRank   = self::lockRank($lockMode);

            if ($row === null) {
                if ($baseRevision !== 0 || $requestedRank < $requiredMinRank) {
                    Database::rollBack();
                    Response::json([
                        'error'                   => 'conflict',
                        'message'                 => 'Vault state conflict',
                        'revision'                => 0,
                        'updated_at'              => 0,
                        'lock_mode'               => $otherMode,
                        'other_devices_lock_mode' => $otherMode,
                        'lock_required'           => $otherMode !== 'none',
                        'checksum_sha256'         => '',
                        'payload_b64'             => '',
                    ], 409);
                }

                self::upsertDeviceLockMode($userId, $safeDevice, $deviceLockMode, $now);

                $newRev = 1;
                $lockRequiredInt = $lockMode !== 'none' ? 1 : 0;
                Database::execute(
                    "INSERT INTO {$tv}
                     (user_id, revision, lock_mode, lock_required, checksum_sha256, payload_blob, updated_by_device, updated_at, created_at)
                     VALUES (:uid, :rev, :lmode, :lreq, :sum, :blob, :dev, :now, :now2)",
                    [
                        'uid'   => $userId,
                        'rev'   => $newRev,
                        'lmode' => $lockMode,
                        'lreq'  => $lockRequiredInt,
                        'sum'   => $actualChecksum,
                        'blob'  => $bytes,
                        'dev'   => $safeDevice,
                        'now'   => $now,
                        'now2'  => $now,
                    ]
                );
                Database::commit();
                AuditLogger::log('vault_created', $userId, [
                    'revision'         => $newRev,
                    'bytes'            => $len,
                    'lock_mode'        => $lockMode,
                    'device_lock_mode' => $deviceLockMode,
                ], $safeDevice);
                return [
                    'revision'                => $newRev,
                    'updated_at'              => $now,
                    'lock_mode'               => $lockMode,
                    'other_devices_lock_mode' => $otherMode,
                    'lock_required'           => $lockRequiredInt === 1,
                ];
            }

            $currentRev = (int)$row['revision'];
            $currentMode = self::normalizeStoredLockMode($row['lock_mode'] ?? null, (int)$row['lock_required']);

            if ($currentRev !== $baseRevision || $requestedRank < $requiredMinRank) {
                Database::rollBack();
                Response::json([
                    'error'                   => 'conflict',
                    'message'                 => $currentRev !== $baseRevision
                        ? 'Vault revision conflict, please merge and retry'
                        : 'Requested lock_mode is lower than active device lock policy',
                    'revision'                => $currentRev,
                    'updated_at'              => (int)$row['updated_at'],
                    'lock_mode'               => $currentMode,
                    'other_devices_lock_mode' => $otherMode,
                    'lock_required'           => $currentMode !== 'none',
                    'checksum_sha256'         => (string)$row['checksum_sha256'],
                    'payload_b64'             => base64_encode((string)$row['payload_blob']),
                ], 409);
            }

            self::upsertDeviceLockMode($userId, $safeDevice, $deviceLockMode, $now);

            $newRev = $currentRev + 1;
            $lockRequiredInt = $lockMode !== 'none' ? 1 : 0;

            Database::execute(
                "UPDATE {$tv}
                 SET revision = :rev,
                     lock_mode = :lmode,
                     lock_required = :lreq,
                     checksum_sha256 = :sum,
                     payload_blob = :blob,
                     updated_by_device = :dev,
                     updated_at = :now
                 WHERE user_id = :uid",
                [
                    'rev'   => $newRev,
                    'lmode' => $lockMode,
                    'lreq'  => $lockRequiredInt,
                    'sum'   => $actualChecksum,
                    'blob'  => $bytes,
                    'dev'   => $safeDevice,
                    'now'   => $now,
                    'uid'   => $userId,
                ]
            );

            // When upgrading from 'none' to password/sync_password E2EE, purge server-held wrapped_vault_key
            // so future downgrades must generate a fresh 256-bit key (prevents historical key reuse).
            if ($currentMode === 'none' && $lockMode !== 'none') {
                $tu = Database::table('users');
                Database::execute(
                    "UPDATE {$tu} SET wrapped_vault_key = NULL, updated_at = :now WHERE id = :uid",
                    ['now' => $now, 'uid' => $userId]
                );
            }

            Database::commit();

            AuditLogger::log('vault_updated', $userId, [
                'revision'         => $newRev,
                'bytes'            => $len,
                'lock_mode'        => $lockMode,
                'device_lock_mode' => $deviceLockMode,
            ], $safeDevice);
            return [
                'revision'                => $newRev,
                'updated_at'              => $now,
                'lock_mode'               => $lockMode,
                'other_devices_lock_mode' => $otherMode,
                'lock_required'           => $lockRequiredInt === 1,
            ];
        } catch (\Throwable $e) {
            Database::rollBack();
            throw $e;
        }
    }

    /**
     * Validates a Base64-encoded .lanp v1 binary payload and SHA-256 checksum.
     * @return array{bytes: string, length: int, checksum: string}
     */
    public static function validateLanpPayload(string $payloadB64, string $checksumSha256): array
    {
        $bytes = base64_decode($payloadB64, true);
        if ($bytes === false) {
            Response::json(['error' => 'invalid_base64', 'message' => 'payload_b64 is not valid Base64'], 400);
        }

        $len = strlen($bytes);
        if ($len < self::LANP_HEADER_LEN || $len > self::MAX_VAULT_BYTES) {
            Response::json(['error' => 'invalid_size', 'message' => 'Vault binary size out of bounds (60B - 4MB)'], 400);
        }

        if (!hash_equals(self::LANP_MAGIC_V1, substr($bytes, 0, 8))) {
            Response::json(['error' => 'invalid_format', 'message' => 'Invalid .lanp v1 magic header'], 400);
        }

        $iterArr = unpack('V', substr($bytes, 8, 4));
        $cipherLenArr = unpack('V', substr($bytes, 56, 4));
        $iterations = (int)($iterArr[1] ?? 0);
        $cipherLen  = (int)($cipherLenArr[1] ?? 0);

        if ($iterations < 100000 || $iterations > 5000000) {
            Response::json(['error' => 'invalid_kdf', 'message' => 'PBKDF2 iterations out of secure bounds'], 400);
        }
        if (self::LANP_HEADER_LEN + $cipherLen !== $len) {
            Response::json(['error' => 'corrupted_header', 'message' => '.lanp ciphertext length header mismatch'], 400);
        }

        $expectedChecksum = strtolower(trim($checksumSha256));
        if (!preg_match('/^[0-9a-f]{64}$/', $expectedChecksum)) {
            Response::json(['error' => 'invalid_checksum', 'message' => 'checksum_sha256 must be 64-char hex'], 400);
        }
        $actualChecksum = hash('sha256', $bytes);
        if (!hash_equals($expectedChecksum, $actualChecksum)) {
            Response::json(['error' => 'checksum_mismatch', 'message' => 'Vault SHA-256 checksum mismatch'], 400);
        }

        return [
            'bytes'    => $bytes,
            'length'   => $len,
            'checksum' => $actualChecksum,
        ];
    }

    public static function lastLockResetAt(int $userId): int
    {
        $ta = Database::table('audit_logs');
        $row = Database::fetchOne(
            "SELECT MAX(created_at) AS ts FROM {$ta} WHERE user_id = :uid AND action = 'vault_lock_reset_all'",
            ['uid' => $userId]
        );
        return (int)($row['ts'] ?? 0);
    }

    /**
     * Resets sync/app lock to 'none' across all devices/platforms for the user,
     * storing the rotated 256-bit vault_key and updated .lanp v1 ciphertext atomically.
     */
    public static function resetLockAcrossAllDevices(
        int $userId,
        string $payloadB64,
        string $checksumSha256,
        string $newVaultKey,
        string $deviceId = 'web-forget'
    ): array {
        ['bytes' => $bytes, 'length' => $len, 'checksum' => $actualChecksum] = self::validateLanpPayload($payloadB64, $checksumSha256);

        $tv = Database::table('vaults');
        $td = Database::table('device_sync_states');
        $tu = Database::table('users');
        $now = time();
        $safeDevice = substr(trim($deviceId) !== '' ? trim($deviceId) : 'web-forget', 0, 128);
        $wrappedKey = Security::wrapUserVaultKey($userId, $newVaultKey);

        Database::beginTransaction();
        try {
            $existing = Database::fetchOne(
                "SELECT revision FROM {$tv} WHERE user_id = :uid FOR UPDATE",
                ['uid' => $userId]
            );

            try {
                Database::execute(
                    "UPDATE {$td} SET device_lock_mode = 'none', updated_at = :now WHERE user_id = :uid",
                    ['now' => $now, 'uid' => $userId]
                );
                if ($safeDevice !== '') {
                    self::upsertDeviceLockMode($userId, $safeDevice, 'none', $now);
                }
            } catch (\PDOException $e) {
                if (!in_array((string)$e->getCode(), ['42S02', '42S22'], true)) {
                    throw $e;
                }
            }

            Database::execute(
                "UPDATE {$tu} SET wrapped_vault_key = :wvk, updated_at = :now WHERE id = :uid",
                ['wvk' => $wrappedKey, 'now' => $now, 'uid' => $userId]
            );

            if ($existing === null) {
                $newRev = 1;
                Database::execute(
                    "INSERT INTO {$tv}
                     (user_id, revision, lock_mode, lock_required, checksum_sha256, payload_blob, updated_by_device, updated_at, created_at)
                     VALUES (:uid, :rev, 'none', 0, :sum, :blob, :dev, :now, :cnow)",
                    [
                        'uid'  => $userId,
                        'rev'  => $newRev,
                        'sum'  => $actualChecksum,
                        'blob' => $bytes,
                        'dev'  => $safeDevice,
                        'now'  => $now,
                        'cnow' => $now,
                    ]
                );
            } else {
                $newRev = (int)$existing['revision'] + 1;
                Database::execute(
                    "UPDATE {$tv}
                     SET revision = :rev,
                         lock_mode = 'none',
                         lock_required = 0,
                         checksum_sha256 = :sum,
                         payload_blob = :blob,
                         updated_by_device = :dev,
                         updated_at = :now
                     WHERE user_id = :uid",
                    [
                        'rev'  => $newRev,
                        'sum'  => $actualChecksum,
                        'blob' => $bytes,
                        'dev'  => $safeDevice,
                        'now'  => $now,
                        'uid'  => $userId,
                    ]
                );
            }

            Database::commit();
        } catch (\Throwable $e) {
            Database::rollBack();
            throw $e;
        }

        AuditLogger::log('vault_lock_reset_all', $userId, [
            'revision' => $newRev,
            'bytes'    => $len,
        ], $safeDevice);

        return [
            'revision'                => $newRev,
            'updated_at'              => $now,
            'lock_mode'               => 'none',
            'other_devices_lock_mode' => 'none',
            'lock_required'           => false,
            'lock_reset_at'           => $now,
        ];
    }
}
