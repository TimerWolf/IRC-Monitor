<?php
declare(strict_types=1);

namespace IrcMonitor\Storage;

use InvalidArgumentException;
use PDO;
use RuntimeException;

final class ConnectionTest
{
    /** @param array<string,mixed> $input */
    public static function run(array $input): string
    {
        $type = (string) ($input['type'] ?? '');
        if ($type === 'json' || $type === 'sqlite') {
            $path = (string) ($input['path'] ?? '');
            if ($path === '' || !str_starts_with($path, '/') || !is_file($path) || !is_readable($path) || !is_writable($path)) {
                throw new InvalidArgumentException('Choose an existing, readable and writable absolute file path.');
            }
            if ($type === 'json') {
                $contents = file_get_contents($path);
                if ($contents === false) {
                    throw new RuntimeException('Cannot read the JSON file.');
                }
                json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
                return 'The JSON file is readable, writable and valid JSON.';
            }
            $pdo = new PDO('sqlite:' . $path, null, null, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            ]);
            if ($pdo->query('PRAGMA quick_check')->fetchColumn() !== 'ok') {
                throw new RuntimeException('SQLite integrity check failed.');
            }
            return 'SQLite connection and integrity check succeeded.';
        }

        if (!in_array($type, ['mysql', 'pgsql'], true)) {
            throw new InvalidArgumentException('Select a supported storage type.');
        }
        if (!in_array($type, PDO::getAvailableDrivers(), true)) {
            throw new RuntimeException('The PHP PDO ' . $type . ' driver is not installed.');
        }
        if ($type === 'mysql') {
            throw new RuntimeException('MySQL connection testing is not available yet.');
        }
        $host = trim((string) ($input['host'] ?? ''));
        $database = trim((string) ($input['database'] ?? ''));
        $port = filter_var($input['port'] ?? '', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 65535]]);
        $caFile = (string) ($input['ca_file'] ?? '');
        if (preg_match('/\A[A-Za-z0-9.-]+\z/', $host) !== 1
            || preg_match('/\A[A-Za-z0-9_.-]+\z/', $database) !== 1 || $port === false) {
            throw new InvalidArgumentException('Enter a valid host, port and database name.');
        }
        if ($caFile === '' || !str_starts_with($caFile, '/') || !is_file($caFile) || !is_readable($caFile)) {
            throw new InvalidArgumentException('Enter an absolute path to a readable TLS CA file.');
        }
        if (strpbrk($caFile, ";'\\") !== false) {
            throw new InvalidArgumentException('The TLS CA path contains unsupported characters.');
        }
        $options = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT => 5];
        $dsn = "pgsql:host=$host;port=$port;dbname=$database;connect_timeout=5;sslmode=verify-full;sslrootcert=$caFile";
        $pdo = new PDO($dsn, (string) ($input['username'] ?? ''), (string) ($input['password'] ?? ''), $options);
        $pdo->query('SELECT 1');
        return 'Database connection succeeded using verified TLS.';
    }
}
