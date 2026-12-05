-- Lan2FA Cloud Sync & Web Authenticator Database Schema
-- Compatible with MySQL 8.0+ / MariaDB 10.5+
-- Table prefix placeholder: {{PREFIX}} (default: lan2fa_)

CREATE TABLE IF NOT EXISTS `{{PREFIX}}users` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `email` VARCHAR(255) NOT NULL,
  `display_name` VARCHAR(120) NOT NULL DEFAULT '',
  `password_hash` VARCHAR(255) DEFAULT NULL,
  `wrapped_vault_key` VARCHAR(512) DEFAULT NULL,
  `role` ENUM('user', 'admin') NOT NULL DEFAULT 'user',
  `email_verified` TINYINT(1) NOT NULL DEFAULT 1,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `last_login_at` BIGINT UNSIGNED DEFAULT NULL,
  `created_at` BIGINT UNSIGNED NOT NULL,
  `updated_at` BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_users_email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `{{PREFIX}}user_identities` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id` BIGINT UNSIGNED NOT NULL,
  `provider` ENUM('google', 'microsoft') NOT NULL,
  `provider_sub` VARCHAR(255) NOT NULL,
  `email` VARCHAR(255) NOT NULL,
  `created_at` BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_identity_provider_sub` (`provider`, `provider_sub`),
  KEY `idx_identity_user_id` (`user_id`),
  CONSTRAINT `fk_{{PREFIX}}identities_user` FOREIGN KEY (`user_id`) REFERENCES `{{PREFIX}}users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `{{PREFIX}}vaults` (
  `user_id` BIGINT UNSIGNED NOT NULL,
  `revision` INT UNSIGNED NOT NULL DEFAULT 0,
  `lock_mode` ENUM('none', 'password', 'sync_password') NOT NULL DEFAULT 'none',
  `lock_required` TINYINT(1) NOT NULL DEFAULT 0,
  `checksum_sha256` CHAR(64) NOT NULL,
  `payload_blob` MEDIUMBLOB NOT NULL,
  `updated_by_device` VARCHAR(128) NOT NULL DEFAULT '',
  `updated_at` BIGINT UNSIGNED NOT NULL,
  `created_at` BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (`user_id`),
  CONSTRAINT `fk_{{PREFIX}}vaults_user` FOREIGN KEY (`user_id`) REFERENCES `{{PREFIX}}users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `{{PREFIX}}device_sync_states` (
  `user_id` BIGINT UNSIGNED NOT NULL,
  `device_id` VARCHAR(128) NOT NULL,
  `device_lock_mode` ENUM('none', 'password', 'sync_password') NOT NULL DEFAULT 'none',
  `updated_at` BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (`user_id`, `device_id`),
  KEY `idx_device_sync_user` (`user_id`),
  CONSTRAINT `fk_{{PREFIX}}device_sync_user` FOREIGN KEY (`user_id`) REFERENCES `{{PREFIX}}users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `{{PREFIX}}oauth_clients` (
  `client_id` VARCHAR(128) NOT NULL,
  `name` VARCHAR(120) NOT NULL,
  `redirect_uris` TEXT NOT NULL,
  `allow_loopback` TINYINT(1) NOT NULL DEFAULT 0,
  `allowed_scopes` VARCHAR(255) NOT NULL DEFAULT 'vault:sync',
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (`client_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `{{PREFIX}}oauth_codes` (
  `code_hash` CHAR(64) NOT NULL,
  `client_id` VARCHAR(128) NOT NULL,
  `user_id` BIGINT UNSIGNED NOT NULL,
  `redirect_uri` VARCHAR(512) NOT NULL,
  `code_challenge` VARCHAR(128) NOT NULL,
  `code_challenge_method` VARCHAR(16) NOT NULL DEFAULT 'S256',
  `scope` VARCHAR(255) NOT NULL DEFAULT 'vault:sync',
  `device_id` VARCHAR(128) NOT NULL DEFAULT '',
  `device_name` VARCHAR(128) NOT NULL DEFAULT '',
  `expires_at` BIGINT UNSIGNED NOT NULL,
  `used_at` BIGINT UNSIGNED DEFAULT NULL,
  `created_at` BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (`code_hash`),
  KEY `idx_oauth_codes_expires` (`expires_at`),
  KEY `idx_oauth_codes_user` (`user_id`),
  CONSTRAINT `fk_{{PREFIX}}codes_user` FOREIGN KEY (`user_id`) REFERENCES `{{PREFIX}}users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `{{PREFIX}}oauth_tokens` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `family_id` CHAR(36) NOT NULL,
  `user_id` BIGINT UNSIGNED NOT NULL,
  `client_id` VARCHAR(128) NOT NULL,
  `device_id` VARCHAR(128) NOT NULL DEFAULT '',
  `device_name` VARCHAR(128) NOT NULL DEFAULT '',
  `scope` VARCHAR(255) NOT NULL DEFAULT 'vault:sync',
  `access_token_hash` CHAR(64) NOT NULL,
  `refresh_token_hash` CHAR(64) NOT NULL,
  `access_expires_at` BIGINT UNSIGNED NOT NULL,
  `refresh_expires_at` BIGINT UNSIGNED NOT NULL,
  `rotated_at` BIGINT UNSIGNED DEFAULT NULL,
  `revoked_at` BIGINT UNSIGNED DEFAULT NULL,
  `last_used_at` BIGINT UNSIGNED DEFAULT NULL,
  `last_ip` VARCHAR(45) NOT NULL DEFAULT '',
  `created_at` BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_oauth_access_hash` (`access_token_hash`),
  UNIQUE KEY `uq_oauth_refresh_hash` (`refresh_token_hash`),
  KEY `idx_oauth_family` (`family_id`),
  KEY `idx_oauth_user_device` (`user_id`, `device_id`),
  CONSTRAINT `fk_{{PREFIX}}tokens_user` FOREIGN KEY (`user_id`) REFERENCES `{{PREFIX}}users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `{{PREFIX}}api_keys` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id` BIGINT UNSIGNED NOT NULL,
  `name` VARCHAR(100) NOT NULL,
  `key_prefix` VARCHAR(24) NOT NULL,
  `key_hash` CHAR(64) NOT NULL,
  `last_used_at` BIGINT UNSIGNED DEFAULT NULL,
  `last_ip` VARCHAR(45) NOT NULL DEFAULT '',
  `revoked_at` BIGINT UNSIGNED DEFAULT NULL,
  `created_at` BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_api_key_hash` (`key_hash`),
  KEY `idx_api_keys_user` (`user_id`),
  CONSTRAINT `fk_{{PREFIX}}apikeys_user` FOREIGN KEY (`user_id`) REFERENCES `{{PREFIX}}users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `{{PREFIX}}email_otps` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `email` VARCHAR(255) NOT NULL,
  `code_hash` CHAR(64) NOT NULL,
  `attempts` TINYINT UNSIGNED NOT NULL DEFAULT 0,
  `expires_at` BIGINT UNSIGNED NOT NULL,
  `consumed_at` BIGINT UNSIGNED DEFAULT NULL,
  `ip` VARCHAR(45) NOT NULL DEFAULT '',
  `created_at` BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_email_otps_email` (`email`, `created_at`),
  KEY `idx_email_otps_expires` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `{{PREFIX}}rate_limits` (
  `bucket_key` CHAR(64) NOT NULL,
  `hits` INT UNSIGNED NOT NULL DEFAULT 1,
  `window_start` BIGINT UNSIGNED NOT NULL,
  `expires_at` BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (`bucket_key`),
  KEY `idx_rate_limits_expires` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `{{PREFIX}}settings` (
  `setting_key` VARCHAR(100) NOT NULL,
  `setting_value` TEXT NOT NULL,
  `is_encrypted` TINYINT(1) NOT NULL DEFAULT 0,
  `updated_at` BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (`setting_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `{{PREFIX}}audit_logs` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id` BIGINT UNSIGNED DEFAULT NULL,
  `action` VARCHAR(64) NOT NULL,
  `device_id` VARCHAR(128) NOT NULL DEFAULT '',
  `ip` VARCHAR(45) NOT NULL DEFAULT '',
  `user_agent` VARCHAR(255) NOT NULL DEFAULT '',
  `meta_json` TEXT DEFAULT NULL,
  `created_at` BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_audit_user_created` (`user_id`, `created_at`),
  KEY `idx_audit_action_created` (`action`, `created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
