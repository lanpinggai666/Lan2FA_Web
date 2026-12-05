<?php
declare(strict_types=1);

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

// PSR-4 Autoloader for Lan2FA\* -> app/*
spl_autoload_register(static function (string $class): void {
    $prefix = 'Lan2FA\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $relative = substr($class, strlen($prefix));
    $file = LAN2FA_ROOT . '/app/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

// Check installation lock
$lockFile = LAN2FA_ROOT . '/storage/install.lock';
$configFile = LAN2FA_ROOT . '/config/config.php';

if (!is_file($lockFile) || !is_file($configFile)) {
    $uri = $_SERVER['REQUEST_URI'] ?? '/';
    if (str_starts_with($uri, '/api/')) {
        http_response_code(503);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['error' => 'not_installed', 'message' => 'Application is not installed yet.']);
        exit;
    }
    header('Location: /install.php', true, 302);
    exit;
}

$configData = require $configFile;
if (!is_array($configData)) {
    http_response_code(500);
    exit('Invalid configuration file.');
}

\Lan2FA\Core\Config::init($configData);

$debug = (bool)\Lan2FA\Core\Config::get('app.debug', false);
error_reporting(E_ALL);
ini_set('display_errors', $debug ? '1' : '0');
ini_set('log_errors', '1');
ini_set('error_log', LAN2FA_ROOT . '/storage/php_error.log');

set_exception_handler(static function (\Throwable $e) use ($debug): void {
    error_log('[Lan2FA Uncaught] ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
    $uri = $_SERVER['REQUEST_URI'] ?? '/';
    if (str_starts_with($uri, '/api/')) {
        \Lan2FA\Core\Response::json([
            'error' => 'server_error',
            'message' => $debug ? $e->getMessage() : 'Internal server error',
        ], 500);
    } else {
        \Lan2FA\Core\Response::errorPage(500, '服务器内部错误', $debug ? $e->getMessage() : '请求处理过程中发生意外错误，请稍后重试。');
    }
});
