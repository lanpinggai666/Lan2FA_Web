-- Lan2FA Cloud v2 增量升级 SQL（适配三态 lock_mode、HKDF 封装 vault_key、按设备锁聚合与 API Key 开关）
-- 如您安装时修改过表前缀，请将下方 `lan2fa_` 替换为您的实际表前缀后执行。

-- 1. users 表新增 wrapped_vault_key 列（存 HKDF-SHA256 + AES-256-GCM 封装后的用户 vault_key）
ALTER TABLE `lan2fa_users`
  ADD COLUMN `wrapped_vault_key` VARCHAR(512) DEFAULT NULL AFTER `password_hash`;

-- 2. vaults 表新增 lock_mode 列，并平滑迁移历史 lock_required 数据
ALTER TABLE `lan2fa_vaults`
  ADD COLUMN `lock_mode` ENUM('none', 'password', 'sync_password') NOT NULL DEFAULT 'none' AFTER `revision`;

UPDATE `lan2fa_vaults`
  SET `lock_mode` = 'sync_password'
  WHERE `lock_required` = 1 AND `lock_mode` = 'none';

-- 3. 新增按设备维度记录锁模式的 device_sync_states 表
CREATE TABLE IF NOT EXISTS `lan2fa_device_sync_states` (
  `user_id` BIGINT UNSIGNED NOT NULL,
  `device_id` VARCHAR(128) NOT NULL,
  `device_lock_mode` ENUM('none', 'password', 'sync_password') NOT NULL DEFAULT 'none',
  `updated_at` BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (`user_id`, `device_id`),
  KEY `idx_device_sync_user` (`user_id`),
  CONSTRAINT `fk_lan2fa_device_sync_user` FOREIGN KEY (`user_id`) REFERENCES `lan2fa_users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. 初始化管理员 API Key 连接开关（默认开启）并清理旧版临时键
INSERT IGNORE INTO `lan2fa_settings` (`setting_key`, `setting_value`, `is_encrypted`, `updated_at`)
  VALUES ('api_key_enabled', '1', 0, UNIX_TIMESTAMP());

DELETE FROM `lan2fa_settings`
  WHERE `setting_key` LIKE '\_auto\_key\_u:%' OR `setting_key` LIKE '\_lock\_mode\_u:%';

-- 5. 注册 Lan2FA Android 与浏览器扩展 OAuth Client ID
INSERT INTO `lan2fa_oauth_clients` (`client_id`, `name`, `redirect_uris`, `allow_loopback`, `allowed_scopes`, `is_active`, `created_at`)
  VALUES ('lan2fa-android', 'Lan2FA Android 客户端', '["lan2fa://oauth/callback","lan2fa://callback"]', 1, 'vault:sync', 1, UNIX_TIMESTAMP())
  ON DUPLICATE KEY UPDATE `redirect_uris` = VALUES(`redirect_uris`), `allow_loopback` = 1, `is_active` = 1;

INSERT INTO `lan2fa_oauth_clients` (`client_id`, `name`, `redirect_uris`, `allow_loopback`, `allowed_scopes`, `is_active`, `created_at`)
  VALUES ('lan2fa-extension', 'Lan2FA 浏览器扩展', '["https://*.chromiumapp.org/*","https://*.extensions.allizom.org/*","chrome-extension://*/*","moz-extension://*/*"]', 1, 'vault:sync', 1, UNIX_TIMESTAMP())
  ON DUPLICATE KEY UPDATE `redirect_uris` = VALUES(`redirect_uris`), `allow_loopback` = 1, `is_active` = 1;
