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
        // Optional when trust_proxy = true: restrict trusted reverse proxy IPs/CIDRs and explicit client IP header
        'trusted_proxies' => [], // e.g. ['127.0.0.1', '::1', '10.0.0.0/8']
        'proxy_ip_header' => '', // e.g. 'CF-Connecting-IP' (Cloudflare only) or 'X-Real-IP' (Nginx)
        'allow_private_smtp' => false, // set true only if intentionally using a LAN/localhost SMTP relay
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
