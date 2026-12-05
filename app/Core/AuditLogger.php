<?php
declare(strict_types=1);

namespace Lan2FA\Core;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

/**
 * Records security events. NEVER accepts or logs secrets, passwords, or vault ciphertext.
 */
final class AuditLogger
{
    public static function log(string $action, ?int $userId = null, array $meta = [], string $deviceId = ''): void
    {
        try {
            $safeMeta = self::sanitizeMeta($meta);
            $table = Database::table('audit_logs');
            Database::execute(
                "INSERT INTO {$table} (user_id, action, device_id, ip, user_agent, meta_json, created_at)
                 VALUES (:uid, :action, :did, :ip, :ua, :meta, :ts)",
                [
                    'uid'    => $userId,
                    'action' => substr($action, 0, 64),
                    'did'    => substr($deviceId !== '' ? $deviceId : Request::deviceId(), 0, 128),
                    'ip'     => Request::ip(),
                    'ua'     => Request::userAgent(),
                    'meta'   => empty($safeMeta) ? null : json_encode($safeMeta, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                    'ts'     => time(),
                ]
            );
        } catch (\Throwable $e) {
            error_log('[Lan2FA AuditLogger] ' . $e->getMessage());
        }
    }

    private static function sanitizeMeta(array $meta): array
    {
        $forbidden = ['secret', 'password', 'payload', 'payload_b64', 'token', 'access_token', 'refresh_token', 'code', 'api_key'];
        $clean = [];
        foreach ($meta as $k => $v) {
            $kl = strtolower((string)$k);
            foreach ($forbidden as $bad) {
                if (str_contains($kl, $bad)) {
                    continue 2;
                }
            }
            if (is_scalar($v) || $v === null) {
                $clean[$k] = $v;
            }
        }
        return $clean;
    }
}
