<?php
declare(strict_types=1);

namespace IrcMonitor\Storage;

use InvalidArgumentException;
use IrcMonitor\Irc\NetworkConfig;
use JsonException;
use PDO;
use PDOException;
use Throwable;

/**
 * Exports and imports monitor settings as JSON, or reads them from another IRCMonitor SQLite database.
 * Every entry is validated before any is returned, so a single invalid entry rejects the whole import.
 */
final class MonitorTransfer
{
    public const FORMAT = 'ircmonitor-settings';
    public const VERSION = 1;
    public const MAX_BYTES = 262144;

    private const MODES = ['cli', 'request', 'worker'];
    private const SQLITE_HEADER = "SQLite format 3\0";

    /** @param array<string,array{configuration:array<string,mixed>,mode:string,enabled:bool}> $monitors */
    public static function export(array $monitors): string
    {
        $entries = [];
        foreach ($monitors as $name => $monitor) {
            $configuration = $monitor['configuration'];
            // Local file paths are machine-specific and are never imported, so they are not exported.
            unset($configuration['ca_file'], $configuration['sasl_password'], $configuration['server_password']);
            $entries[] = [
                'name' => (string) $name,
                'mode' => $monitor['mode'],
                'enabled' => $monitor['enabled'],
                'configuration' => $configuration,
            ];
        }

        return json_encode(
            ['format' => self::FORMAT, 'version' => self::VERSION, 'monitors' => $entries],
            JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
        );
    }

    /**
     * @param mixed $file An entry from $_FILES
     * @return list<array{name:string,mode:string,enabled:bool,configuration:array<string,mixed>}>
     */
    public static function parseUpload(mixed $file): array
    {
        if (!is_array($file) || ($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK
            || !is_uploaded_file((string) ($file['tmp_name'] ?? ''))) {
            throw new InvalidArgumentException('Choose a settings file to import');
        }

        return self::parseFile((string) $file['tmp_name']);
    }

    /** @return list<array{name:string,mode:string,enabled:bool,configuration:array<string,mixed>}> */
    public static function parseFile(string $path): array
    {
        $size = filesize($path);
        if ($size === false || $size === 0 || $size > self::MAX_BYTES) {
            throw new InvalidArgumentException('The settings file must be between 1 byte and 256 KB');
        }

        $header = file_get_contents($path, false, null, 0, strlen(self::SQLITE_HEADER));
        if ($header === self::SQLITE_HEADER) {
            return self::parseSqlite($path);
        }

        $contents = file_get_contents($path);
        if ($contents === false) {
            throw new InvalidArgumentException('The settings file could not be read');
        }

        return self::parseJson($contents);
    }

    /** @return list<array{name:string,mode:string,enabled:bool,configuration:array<string,mixed>}> */
    public static function parseJson(string $json): array
    {
        try {
            $data = json_decode($json, true, 64, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new InvalidArgumentException('The file is not valid JSON');
        }

        if (!is_array($data) || ($data['format'] ?? null) !== self::FORMAT
            || ($data['version'] ?? null) !== self::VERSION || !is_array($data['monitors'] ?? null)) {
            throw new InvalidArgumentException('The file is not an IRCMonitor settings export');
        }

        return self::validate($data['monitors']);
    }

    /** @return list<array{name:string,mode:string,enabled:bool,configuration:array<string,mixed>}> */
    public static function parseSqlite(string $path): array
    {
        try {
            $pdo = new PDO('sqlite:' . $path, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
            $rows = $pdo->query('SELECT network, configuration, mode, enabled FROM monitors ORDER BY network')
                ->fetchAll(PDO::FETCH_ASSOC);
        } catch (PDOException) {
            throw new InvalidArgumentException('The SQLite file does not contain IRCMonitor monitor settings');
        }

        $monitors = [];
        foreach ($rows as $row) {
            $monitors[] = [
                'name' => (string) $row['network'],
                'mode' => (string) $row['mode'],
                'enabled' => $row['enabled'],
                'configuration' => json_decode((string) $row['configuration'], true, 64),
            ];
        }

        return self::validate($monitors);
    }

    /**
     * @param array<array-key,mixed> $monitors
     * @return list<array{name:string,mode:string,enabled:bool,configuration:array<string,mixed>}>
     */
    private static function validate(array $monitors): array
    {
        $result = [];
        $seen = [];
        foreach (array_values($monitors) as $index => $entry) {
            if (!is_array($entry)) {
                throw new InvalidArgumentException('Monitor entry ' . ($index + 1) . ' is not an object');
            }

            $name = $entry['name'] ?? null;
            $mode = $entry['mode'] ?? null;
            $configuration = $entry['configuration'] ?? null;
            if (!is_string($name) || !is_string($mode) || !is_array($configuration)) {
                throw new InvalidArgumentException('Monitor entry ' . ($index + 1) . ' is missing name, mode or configuration');
            }
            if (isset($seen[$name])) {
                throw new InvalidArgumentException("Network '$name' appears more than once");
            }
            if (!in_array($mode, self::MODES, true)) {
                throw new InvalidArgumentException("Network '$name' has an invalid mode");
            }

            try {
                NetworkConfig::fromArray($name, $configuration);
            } catch (Throwable $e) {
                throw new InvalidArgumentException("Network '$name': " . $e->getMessage());
            }
            // Passwords are never imported; SqliteStore keeps the stored ones and checks SASL has a secret.
            unset($configuration['sasl_password'], $configuration['server_password']);
            $passwordFile = $configuration['sasl_password_file'] ?? null;
            if ($passwordFile === null || $passwordFile === '') {
                unset($configuration['sasl_password_file']);
            } elseif (!is_string($passwordFile) || !str_starts_with($passwordFile, '/')) {
                throw new InvalidArgumentException("Network '$name': SASL password file path must be absolute");
            }

            $seen[$name] = true;
            $result[] = [
                'name' => $name,
                'mode' => $mode,
                'enabled' => filter_var($entry['enabled'] ?? false, FILTER_VALIDATE_BOOLEAN),
                'configuration' => $configuration,
            ];
        }

        if ($result === []) {
            throw new InvalidArgumentException('The file contains no networks');
        }

        return $result;
    }
}
