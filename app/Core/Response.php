<?php
declare(strict_types=1);

namespace Lan2FA\Core;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

final class Response
{
    public static function applySecurityHeaders(string $captchaProvider = 'none'): void
    {
        if (headers_sent()) {
            return;
        }

        header('X-Frame-Options: DENY');
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: no-referrer');
        header('Permissions-Policy: camera=(self), microphone=(), geolocation=()');

        if (Request::isHttps()) {
            header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
        }

        $scriptSrc = ["'self'"];
        $frameSrc  = ["'self'"];
        $connectSrc = ["'self'"];
        $styleSrc  = ["'self'", "'unsafe-inline'"];
        $imgSrc    = ["'self'", 'data:', 'blob:', 'https:'];

        switch ($captchaProvider) {
            case 'turnstile':
                $scriptSrc[] = 'https://challenges.cloudflare.com';
                $frameSrc[]  = 'https://challenges.cloudflare.com';
                $connectSrc[] = 'https://challenges.cloudflare.com';
                break;
            case 'geetest':
                $scriptSrc[] = 'https://static.geetest.com';
                $scriptSrc[] = 'https://gcaptcha4.geetest.com';
                $connectSrc[] = 'https://gcaptcha4.geetest.com';
                $connectSrc[] = 'https://static.geetest.com';
                $styleSrc[]  = 'https://static.geetest.com';
                break;
            case 'hcaptcha':
                $scriptSrc[] = 'https://js.hcaptcha.com';
                $scriptSrc[] = 'https://*.hcaptcha.com';
                $frameSrc[]  = 'https://newassets.hcaptcha.com';
                $frameSrc[]  = 'https://*.hcaptcha.com';
                $connectSrc[] = 'https://api.hcaptcha.com';
                $connectSrc[] = 'https://*.hcaptcha.com';
                $styleSrc[]  = 'https://*.hcaptcha.com';
                break;
        }

        $csp = implode('; ', [
            "default-src 'self'",
            'script-src ' . implode(' ', $scriptSrc),
            'style-src ' . implode(' ', $styleSrc),
            'img-src ' . implode(' ', $imgSrc),
            "font-src 'self' data:",
            'connect-src ' . implode(' ', $connectSrc),
            'frame-src ' . implode(' ', $frameSrc),
            "object-src 'none'",
            "base-uri 'self'",
            "frame-ancestors 'none'",
        ]);
        header('Content-Security-Policy: ' . $csp);
    }

    public static function json(array $data, int $status = 200, array $extraHeaders = []): never
    {
        self::applySecurityHeaders('none');
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store, no-cache, must-revalidate, private');
        foreach ($extraHeaders as $k => $v) {
            header($k . ': ' . $v);
        }
        echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    public static function view(string $viewName, array $vars = [], int $status = 200, string $captchaProvider = 'none'): never
    {
        self::applySecurityHeaders($captchaProvider);
        http_response_code($status);
        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-store, private');
        $file = LAN2FA_ROOT . '/views/' . $viewName . '.php';
        if (!is_file($file)) {
            echo 'View not found.';
            exit;
        }
        extract($vars, EXTR_SKIP);
        require $file;
        exit;
    }

    public static function redirect(string $url, int $status = 302): never
    {
        self::applySecurityHeaders('none');
        header('Location: ' . $url, true, $status);
        exit;
    }

    public static function errorPage(int $status, string $title, string $message): never
    {
        self::view('error', [
            'status'  => $status,
            'title'   => $title,
            'message' => $message,
        ], $status);
    }
}
