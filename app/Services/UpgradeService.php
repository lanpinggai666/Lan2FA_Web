<?php
declare(strict_types=1);

namespace Lan2FA\Services;

use Lan2FA\Core\AuditLogger;
use Lan2FA\Core\Config;
use Lan2FA\Core\Database;
use PDO;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

/**
 * Idempotent database schema and default OAuth client upgrade service,
 * executed exclusively by authenticated administrators via /admin.
 */
final class UpgradeService
{
    public static function checkStatus(): array
    {
        $pdo    = Database::pdo();
        $dbName = (string)Config::get('db.database', '');
        $prefix = self::validatedPrefix();

        $tUsers  = $prefix . 'users';
        $tVaults = $prefix . 'vaults';
        $tDev    = $prefix . 'device_sync_states';

        $hasWrappedKey = self::columnExists($pdo, $dbName, $tUsers, 'wrapped_vault_key');
        $hasLockMode   = self::columnExists($pdo, $dbName, $tVaults, 'lock_mode');
        $hasDevTable   = self::tableExists($pdo, $dbName, $tDev);

        $tSettings = '`' . $prefix . 'settings`';
        $stmtApi = $pdo->prepare("SELECT COUNT(*) FROM {$tSettings} WHERE setting_key IN ('api_key_enabled', 'registration_enabled')");
        $stmtApi->execute();
        $hasSettings = (int)$stmtApi->fetchColumn() >= 2;

        $tClients = '`' . $prefix . 'oauth_clients`';
        $stmtWin = $pdo->prepare("SELECT COUNT(*) FROM {$tClients} WHERE client_id = 'lan2fa-windows' AND is_active = 1");
        $stmtWin->execute();
        $hasWindowsClient = (int)$stmtWin->fetchColumn() > 0;

        $stmtAndroid = $pdo->prepare("SELECT COUNT(*) FROM {$tClients} WHERE client_id = 'lan2fa-android' AND is_active = 1");
        $stmtAndroid->execute();
        $hasAndroidClient = (int)$stmtAndroid->fetchColumn() > 0;

        $stmtExt = $pdo->prepare("SELECT COUNT(*) FROM {$tClients} WHERE client_id = 'lan2fa-extension' AND is_active = 1");
        $stmtExt->execute();
        $hasExtClient = (int)$stmtExt->fetchColumn() > 0;

        $items = [
            [
                'id'    => 'wrapped_vault_key',
                'label' => "{$tUsers}.wrapped_vault_key 字段",
                'done'  => $hasWrappedKey,
            ],
            [
                'id'    => 'vault_lock_mode',
                'label' => "{$tVaults}.lock_mode 字段及历史数据迁移",
                'done'  => $hasLockMode,
            ],
            [
                'id'    => 'device_sync_states',
                'label' => "{$tDev} 设备锁状态表",
                'done'  => $hasDevTable,
            ],
            [
                'id'    => 'system_settings_defaults',
                'label' => 'API Key / 注册开关默认配置与旧临时键清理',
                'done'  => $hasSettings,
            ],
            [
                'id'    => 'windows_oauth_client',
                'label' => 'OAuth 客户端 lan2fa-windows',
                'done'  => $hasWindowsClient,
            ],
            [
                'id'    => 'android_oauth_client',
                'label' => 'OAuth 客户端 lan2fa-android',
                'done'  => $hasAndroidClient,
            ],
            [
                'id'    => 'extension_oauth_client',
                'label' => 'OAuth 客户端 lan2fa-extension',
                'done'  => $hasExtClient,
            ],
        ];

        $pending = 0;
        foreach ($items as $item) {
            if (!$item['done']) {
                $pending++;
            }
        }

        return [
            'items'        => $items,
            'pending'      => $pending,
            'all_done'     => $pending === 0,
            'db_name'      => $dbName,
            'table_prefix' => $prefix,
        ];
    }

    public static function run(int $adminUserId): array
    {
        $pdo    = Database::pdo();
        $dbName = (string)Config::get('db.database', '');
        $prefix = self::validatedPrefix();

        $tUsers    = $prefix . 'users';
        $tVaults   = $prefix . 'vaults';
        $tDev      = $prefix . 'device_sync_states';
        $tSettings = $prefix . 'settings';
        $tClients  = $prefix . 'oauth_clients';

        $logs = [];

        // 1. users.wrapped_vault_key
        if (!self::columnExists($pdo, $dbName, $tUsers, 'wrapped_vault_key')) {
            $pdo->exec("ALTER TABLE `{$tUsers}` ADD COLUMN `wrapped_vault_key` VARCHAR(512) DEFAULT NULL AFTER `password_hash`");
            $logs[] = "已添加字段 `{$tUsers}`.`wrapped_vault_key`";
        } else {
            $logs[] = "跳过：`{$tUsers}`.`wrapped_vault_key` 已存在";
        }

        // 2. vaults.lock_mode + migrate legacy lock_required = 1
        if (!self::columnExists($pdo, $dbName, $tVaults, 'lock_mode')) {
            $pdo->exec("ALTER TABLE `{$tVaults}` ADD COLUMN `lock_mode` ENUM('none', 'password', 'sync_password') NOT NULL DEFAULT 'none' AFTER `revision`");
            $logs[] = "已添加字段 `{$tVaults}`.`lock_mode`";
        } else {
            $logs[] = "跳过：`{$tVaults}`.`lock_mode` 已存在";
        }
        $migrated = (int)$pdo->exec("UPDATE `{$tVaults}` SET `lock_mode` = 'sync_password' WHERE `lock_required` = 1 AND `lock_mode` = 'none'");
        $logs[] = "历史锁定金库状态迁移：{$migrated} 条";

        // 3. device_sync_states table
        if (!self::tableExists($pdo, $dbName, $tDev)) {
            $fkName = 'fk_' . $prefix . 'device_sync_user';
            $pdo->exec(
                "CREATE TABLE IF NOT EXISTS `{$tDev}` (
                    `user_id` BIGINT UNSIGNED NOT NULL,
                    `device_id` VARCHAR(128) NOT NULL,
                    `device_lock_mode` ENUM('none', 'password', 'sync_password') NOT NULL DEFAULT 'none',
                    `updated_at` BIGINT UNSIGNED NOT NULL,
                    PRIMARY KEY (`user_id`, `device_id`),
                    KEY `idx_device_sync_user` (`user_id`),
                    CONSTRAINT `{$fkName}` FOREIGN KEY (`user_id`) REFERENCES `{$tUsers}` (`id`) ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
            );
            $logs[] = "已创建数据表 `{$tDev}`";
        } else {
            $logs[] = "跳过：数据表 `{$tDev}` 已存在";
        }

        // 4. Initialize default settings & remove legacy temp keys
        $now = time();
        $stmtInit = $pdo->prepare(
            "INSERT IGNORE INTO `{$tSettings}` (`setting_key`, `setting_value`, `is_encrypted`, `updated_at`)
             VALUES (:k, :v, 0, :ts)"
        );
        $stmtInit->execute(['k' => 'api_key_enabled', 'v' => '1', 'ts' => $now]);
        $stmtInit->execute(['k' => 'registration_enabled', 'v' => '1', 'ts' => $now]);
        $logs[] = '已检查默认开关配置（api_key_enabled / registration_enabled）';

        $cleaned = (int)$pdo->exec(
            "DELETE FROM `{$tSettings}`
             WHERE `setting_key` LIKE '\\_auto\\_key\\_u:%' OR `setting_key` LIKE '\\_lock\\_mode\\_u:%'"
        );
        if ($cleaned > 0) {
            $logs[] = "已清理旧版临时设置键：{$cleaned} 条";
        }

        // 5. Ensure all built-in OAuth clients exist and are up to date
        $stmtClient = $pdo->prepare(
            "INSERT INTO `{$tClients}` (`client_id`, `name`, `redirect_uris`, `allow_loopback`, `allowed_scopes`, `is_active`, `created_at`)
             VALUES (:cid, :name, :uris, 1, 'vault:sync', 1, :ts)
             ON DUPLICATE KEY UPDATE `name` = VALUES(`name`), `redirect_uris` = VALUES(`redirect_uris`), `allow_loopback` = 1, `is_active` = 1"
        );
        $clients = [
            ['lan2fa-windows', 'Lan2FA Windows 客户端', '[]'],
            ['lan2fa-android', 'Lan2FA Android 客户端', '["lan2fa://oauth/callback","lan2fa://callback"]'],
            ['lan2fa-extension', 'Lan2FA 浏览器扩展', '["https://*.chromiumapp.org/*","https://*.extensions.allizom.org/*","chrome-extension://*/*","moz-extension://*/*"]'],
        ];
        foreach ($clients as [$cid, $cname, $curis]) {
            $stmtClient->execute([
                'cid'  => $cid,
                'name' => $cname,
                'uris' => $curis,
                'ts'   => $now,
            ]);
            $logs[] = "已同步 OAuth 客户端 `{$cid}`";
        }

        // Remove obsolete standalone update lockfile if left over from earlier deployment
        $oldLock = LAN2FA_ROOT . '/storage/upgrade_v2.lock';
        if (is_file($oldLock)) {
            @unlink($oldLock);
        }

        AuditLogger::log('admin_system_upgraded', $adminUserId, ['steps' => count($logs)]);

        return [
            'logs'   => $logs,
            'status' => self::checkStatus(),
        ];
    }

    private static function validatedPrefix(): string
    {
        $prefix = (string)Config::get('db.prefix', 'lan2fa_');
        if (!preg_match('/^[a-zA-Z0-9_]{0,32}$/', $prefix)) {
            throw new \RuntimeException('数据表前缀格式非法。');
        }
        return $prefix;
    }

    private static function columnExists(PDO $pdo, string $dbName, string $tableName, string $columnName): bool
    {
        $stmt = $pdo->prepare(
            'SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
             WHERE TABLE_SCHEMA = :db AND TABLE_NAME = :tbl AND COLUMN_NAME = :col'
        );
        $stmt->execute(['db' => $dbName, 'tbl' => $tableName, 'col' => $columnName]);
        return (int)$stmt->fetchColumn() > 0;
    }

    private static function tableExists(PDO $pdo, string $dbName, string $tableName): bool
    {
        $stmt = $pdo->prepare(
            'SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES
             WHERE TABLE_SCHEMA = :db AND TABLE_NAME = :tbl'
        );
        $stmt->execute(['db' => $dbName, 'tbl' => $tableName]);
        return (int)$stmt->fetchColumn() > 0;
    }
}
