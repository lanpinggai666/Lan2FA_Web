<?php
/**
 * Lan2FA Configuration Template
 * Automatically generated to config/config.php by install.php.
 */
declare(strict_types=1);

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

return [
    'app' => [
        'name' => 'Lan2FA Cloud',
        'url' => 'https://2fa.example.com',
        'secret' => 'REPLACE_WITH_64_HEX_RANDOM_SECRET',
        'debug' => false,
        'trust_proxy' => false,
    ],
    'db' => [
        'host' => '127.0.0.1',
        'port' => 3306,
        'database' => 'lan2fa',
        'username' => 'lan2fa',
        'password' => '',
        'prefix' => 'lan2fa_',
        'charset' => 'utf8mb4',
    ],
];
