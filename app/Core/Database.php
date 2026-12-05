<?php
declare(strict_types=1);

namespace Lan2FA\Core;

use PDO;
use PDOStatement;

if (!defined('LAN2FA_ROOT')) {
    http_response_code(403);
    exit('Forbidden');
}

final class Database
{
    private static ?PDO $pdo = null;
    private static string $prefix = 'lan2fa_';

    public static function pdo(): PDO
    {
        if (self::$pdo instanceof PDO) {
            return self::$pdo;
        }

        $host = (string)Config::get('db.host', '127.0.0.1');
        $port = (int)Config::get('db.port', 3306);
        $db   = (string)Config::get('db.database', '');
        $user = (string)Config::get('db.username', '');
        $pass = (string)Config::get('db.password', '');
        $charset = (string)Config::get('db.charset', 'utf8mb4');
        $prefix = (string)Config::get('db.prefix', 'lan2fa_');

        if (!preg_match('/^[a-zA-Z0-9_]{0,32}$/', $prefix)) {
            throw new \RuntimeException('Invalid database table prefix.');
        }
        self::$prefix = $prefix;

        $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=%s', $host, $port, $db, $charset);
        self::$pdo = new PDO($dsn, $user, $pass, [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
            PDO::ATTR_STRINGIFY_FETCHES  => false,
        ]);

        return self::$pdo;
    }

    public static function table(string $name): string
    {
        if (!preg_match('/^[a-z0-9_]+$/', $name)) {
            throw new \InvalidArgumentException('Invalid table identifier.');
        }
        if (self::$pdo === null) {
            self::pdo();
        }
        return '`' . self::$prefix . $name . '`';
    }

    public static function query(string $sql, array $params = []): PDOStatement
    {
        $stmt = self::pdo()->prepare($sql);
        $stmt->execute($params);
        return $stmt;
    }

    public static function fetchOne(string $sql, array $params = []): ?array
    {
        $row = self::query($sql, $params)->fetch();
        return $row === false ? null : $row;
    }

    public static function fetchAll(string $sql, array $params = []): array
    {
        return self::query($sql, $params)->fetchAll();
    }

    public static function execute(string $sql, array $params = []): int
    {
        return self::query($sql, $params)->rowCount();
    }

    public static function lastInsertId(): int
    {
        return (int)self::pdo()->lastInsertId();
    }

    public static function beginTransaction(): void
    {
        self::pdo()->beginTransaction();
    }

    public static function commit(): void
    {
        self::pdo()->commit();
    }

    public static function rollBack(): void
    {
        if (self::pdo()->inTransaction()) {
            self::pdo()->rollBack();
        }
    }
}
