<?php
declare(strict_types=1);

namespace Lan2FA\Services;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

/**
 * Dependency-free native PHP SMTP client supporting SSL/TLS and STARTTLS.
 */
final class Mailer
{
    public static function isConfigured(): bool
    {
        return SettingsService::get('smtp_host') !== '' && SettingsService::get('smtp_from_email') !== '';
    }

    public static function sendOtpEmail(string $toEmail, string $otpCode): void
    {
        $siteName = SettingsService::get('site_name', 'Lan2FA Cloud');
        $subject = "[{$siteName}] 登录验证码：{$otpCode}";
        $safeSite = htmlspecialchars($siteName, ENT_QUOTES, 'UTF-8');
        $safeCode = htmlspecialchars($otpCode, ENT_QUOTES, 'UTF-8');

        $html = <<<HTML
<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"></head>
<body style="margin:0;padding:24px;background:#F3F3F3;font-family:'Segoe UI',system-ui,-apple-system,sans-serif;color:#1A1A1A;">
  <div style="max-width:480px;margin:0 auto;background:#FFFFFF;border:1px solid #E5E5E5;border-radius:12px;padding:28px;">
    <div style="font-size:18px;font-weight:600;color:#0067C0;margin-bottom:16px;">{$safeSite}</div>
    <p style="margin:0 0 14px;font-size:14px;line-height:1.6;">您好，您正在使用邮箱验证码登录或注册 <strong>{$safeSite}</strong>。</p>
    <div style="background:#F6F7F9;border:1px solid #E2E6EC;border-radius:8px;padding:18px;text-align:center;margin:18px 0;">
      <div style="font-size:32px;font-weight:700;letter-spacing:8px;color:#0067C0;font-variant-numeric:tabular-nums;">{$safeCode}</div>
    </div>
    <p style="margin:0 0 8px;font-size:13px;color:#605E5C;">验证码 <strong>5 分钟</strong> 内有效，最多可尝试 5 次。请勿向任何人泄露此验证码。</p>
    <p style="margin:0;font-size:12px;color:#8A8886;">如果这不是您本人的操作，请忽略此邮件。</p>
  </div>
</body>
</html>
HTML;

        self::send($toEmail, $subject, $html);
    }

    public static function send(string $toEmail, string $subject, string $htmlBody, ?array $overrideConfig = null): void
    {
        $host = trim((string)($overrideConfig['smtp_host'] ?? SettingsService::get('smtp_host')));
        $port = (int)($overrideConfig['smtp_port'] ?? SettingsService::get('smtp_port', '465'));
        $user = trim((string)($overrideConfig['smtp_user'] ?? SettingsService::get('smtp_user')));
        $pass = (string)($overrideConfig['smtp_pass'] ?? SettingsService::get('smtp_pass'));
        $enc  = strtolower(trim((string)($overrideConfig['smtp_encryption'] ?? SettingsService::get('smtp_encryption', 'ssl'))));
        $fromEmail = trim((string)($overrideConfig['smtp_from_email'] ?? SettingsService::get('smtp_from_email')));
        $fromName  = trim((string)($overrideConfig['smtp_from_name'] ?? SettingsService::get('smtp_from_name', SettingsService::get('site_name', 'Lan2FA Cloud'))));

        if ($host === '' || $fromEmail === '') {
            throw new \RuntimeException('SMTP 发信参数未配置完成。');
        }
        if ($port < 1 || $port > 65535) {
            throw new \RuntimeException('SMTP 端口无效。');
        }
        // Prevent SMTP header injection
        if (preg_match('/[\r\n]/', $toEmail) || preg_match('/[\r\n]/', $fromEmail) || preg_match('/[\r\n]/', $subject)) {
            throw new \InvalidArgumentException('邮件头包含非法换行字符。');
        }

        $transport = $enc === 'ssl' ? 'ssl://' : 'tcp://';
        $ctx = stream_context_create([
            'ssl' => [
                'verify_peer'       => true,
                'verify_peer_name'  => true,
                'allow_self_signed' => false,
            ],
        ]);

        $errno = 0;
        $errstr = '';
        $sock = @stream_socket_client($transport . $host . ':' . $port, $errno, $errstr, 15, STREAM_CLIENT_CONNECT, $ctx);
        if (!$sock) {
            throw new \RuntimeException("无法连接 SMTP 服务器 ({$host}:{$port}): {$errstr} ({$errno})");
        }
        stream_set_timeout($sock, 15);

        try {
            self::expect($sock, [220]);
            $ehloHost = preg_replace('/[^a-zA-Z0-9.-]/', '', (string)($_SERVER['SERVER_NAME'] ?? 'localhost')) ?: 'localhost';
            self::cmd($sock, "EHLO {$ehloHost}", [250]);

            if ($enc === 'tls' || $enc === 'starttls') {
                self::cmd($sock, 'STARTTLS', [220]);
                $crypto = @stream_socket_enable_crypto($sock, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT);
                if ($crypto !== true) {
                    throw new \RuntimeException('SMTP STARTTLS 加密握手失败。');
                }
                self::cmd($sock, "EHLO {$ehloHost}", [250]);
            }

            if ($user !== '') {
                self::cmd($sock, 'AUTH LOGIN', [334]);
                self::cmd($sock, base64_encode($user), [334]);
                self::cmd($sock, base64_encode($pass), [235]);
            }

            self::cmd($sock, "MAIL FROM:<{$fromEmail}>", [250]);
            self::cmd($sock, "RCPT TO:<{$toEmail}>", [250, 251]);
            self::cmd($sock, 'DATA', [354]);

            $encodedFromName = '=?UTF-8?B?' . base64_encode($fromName) . '?=';
            $encodedSubject  = '=?UTF-8?B?' . base64_encode($subject) . '?=';
            $date = gmdate('D, d M Y H:i:s +0000');
            $msgId = '<' . bin2hex(random_bytes(16)) . '@' . $ehloHost . '>';
            $b64Body = chunk_split(base64_encode($htmlBody));

            $headers = [
                "Date: {$date}",
                "Message-ID: {$msgId}",
                "From: {$encodedFromName} <{$fromEmail}>",
                "To: <{$toEmail}>",
                "Subject: {$encodedSubject}",
                'MIME-Version: 1.0',
                'Content-Type: text/html; charset=UTF-8',
                'Content-Transfer-Encoding: base64',
            ];

            $payload = implode("\r\n", $headers) . "\r\n\r\n" . $b64Body . "\r\n.\r\n";
            fwrite($sock, $payload);
            self::expect($sock, [250]);
            @fwrite($sock, "QUIT\r\n");
        } finally {
            fclose($sock);
        }
    }

    private static function cmd($sock, string $command, array $expectedCodes): string
    {
        fwrite($sock, $command . "\r\n");
        return self::expect($sock, $expectedCodes);
    }

    private static function expect($sock, array $expectedCodes): string
    {
        $response = '';
        while (($line = fgets($sock, 515)) !== false) {
            $response .= $line;
            if (strlen($line) < 4 || $line[3] === ' ') {
                break;
            }
        }
        $code = (int)substr($response, 0, 3);
        if (!in_array($code, $expectedCodes, true)) {
            throw new \RuntimeException('SMTP 服务器返回异常: ' . trim($response));
        }
        return $response;
    }
}
