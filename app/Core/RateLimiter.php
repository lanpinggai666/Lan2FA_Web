<?php
declare(strict_types=1);

namespace Lan2FA\Core;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

/**
 * Sliding-window rate limiter backed by MySQL.
 */
final class RateLimiter
{
    /**
     * Checks and increments a rate-limit bucket.
     * Returns ['allowed' => bool, 'remaining' => int, 'retry_after' => int].
     */
    public static function hit(string $scope, string $identifier, int $maxHits, int $windowSeconds): array
    {
        $now = time();
        $bucketKey = Security::sha256($scope . '|' . $identifier);
        $table = Database::table('rate_limits');

        // Occasional probabilistic cleanup of expired rows
        if (random_int(1, 50) === 1) {
            Database::execute("DELETE FROM {$table} WHERE expires_at < :now", ['now' => $now]);
        }

        $row = Database::fetchOne(
            "SELECT hits, window_start, expires_at FROM {$table} WHERE bucket_key = :k",
            ['k' => $bucketKey]
        );

        if ($row === null || (int)$row['expires_at'] <= $now) {
            $expiresAt = $now + $windowSeconds;
            Database::execute(
                "INSERT INTO {$table} (bucket_key, hits, window_start, expires_at)
                 VALUES (:k, 1, :ws, :exp)
                 ON DUPLICATE KEY UPDATE hits = 1, window_start = VALUES(window_start), expires_at = VALUES(expires_at)",
                ['k' => $bucketKey, 'ws' => $now, 'exp' => $expiresAt]
            );
            return [
                'allowed'     => true,
                'remaining'   => max(0, $maxHits - 1),
                'retry_after' => 0,
            ];
        }

        $hits = (int)$row['hits'];
        $expiresAt = (int)$row['expires_at'];

        if ($hits >= $maxHits) {
            return [
                'allowed'     => false,
                'remaining'   => 0,
                'retry_after' => max(1, $expiresAt - $now),
            ];
        }

        Database::execute(
            "UPDATE {$table} SET hits = hits + 1 WHERE bucket_key = :k",
            ['k' => $bucketKey]
        );

        return [
            'allowed'     => true,
            'remaining'   => max(0, $maxHits - $hits - 1),
            'retry_after' => 0,
        ];
    }

    public static function enforce(string $scope, string $identifier, int $maxHits, int $windowSeconds): void
    {
        $res = self::hit($scope, $identifier, $maxHits, $windowSeconds);
        if (!$res['allowed']) {
            Response::json([
                'error'       => 'rate_limited',
                'message'     => '请求过于频繁，请稍后再试。',
                'retry_after' => $res['retry_after'],
            ], 429, ['Retry-After' => (string)$res['retry_after']]);
        }
    }
}
