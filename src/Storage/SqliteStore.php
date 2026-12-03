<?php
declare(strict_types=1);

namespace IrcMonitor\Storage;

use PDO;
use RuntimeException;
use SQLite3;
use Throwable;

final class SqliteStore
{
    private const MAX_DETAIL_LENGTH = 300;

    private PDO $pdo;
    private string $backupPath;

    public function __construct(private readonly string $path)
    {
        $dir = dirname($path);
        if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new RuntimeException('Cannot create database directory');
        }

        $databaseExists = is_file($path);
        $previousUmask = umask(0117);
        try {
            $this->pdo = new PDO('sqlite:' . $path, null, null, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_EMULATE_PREPARES => false,
            ]);
        } finally {
            umask($previousUmask);
        }
        clearstatcache(true, $path);
        if (!$databaseExists && is_file($path) && (fileperms($path) & 0020) === 0 && !chmod($path, 0660)) {
            throw new RuntimeException('Cannot set database permissions for shared access');
        }
        if (!is_writable($path) || !is_writable($dir)) {
            throw new RuntimeException('Database file and directory must be writable by the PHP process');
        }

        $this->pdo->exec('PRAGMA foreign_keys = ON');
        $this->pdo->exec('PRAGMA busy_timeout = 5000');
        $this->pdo->exec('PRAGMA journal_mode = WAL');
        $this->pdo->exec(
            'CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                occurred_at INTEGER NOT NULL,
                network TEXT NOT NULL,
                type TEXT NOT NULL,
                channel TEXT,
                nick TEXT,
                detail TEXT
            )'
        );
        $this->pdo->exec('CREATE INDEX IF NOT EXISTS idx_events_network_time ON events (network, occurred_at)');
        $this->pdo->exec(
            'CREATE TABLE IF NOT EXISTS status (
                network TEXT PRIMARY KEY,
                updated_at INTEGER NOT NULL,
                state TEXT NOT NULL
            )'
        );
        $this->pdo->exec(
            'CREATE TABLE IF NOT EXISTS monitors (
                network TEXT PRIMARY KEY,
                configuration TEXT NOT NULL,
                mode TEXT NOT NULL CHECK(mode IN (\'cli\', \'request\', \'worker\')),
                enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0, 1))
            )'
        );
        $this->pdo->exec('CREATE TABLE IF NOT EXISTS hidden_networks (network TEXT PRIMARY KEY)');
        $this->pdo->exec(
            'CREATE TABLE IF NOT EXISTS public_status_links (
                token TEXT PRIMARY KEY,
                target TEXT NOT NULL UNIQUE
            )'
        );
        $this->backupPath = $path . '.backup.sqlite';
        $this->withBackupLock(function (): void {
            if (is_file($this->backupPath)) {
                if ($this->restoreMissing() > 0) {
                    $this->writeBackup();
                }
            } else {
                $this->writeBackup();
            }
        });
    }

    private function withBackupLock(callable $operation): void
    {
        $previousUmask = umask(0117);
        try {
            $lock = fopen($this->path . '.backup.lock', 'c');
        } finally {
            umask($previousUmask);
        }
        if ($lock === false) {
            throw new RuntimeException('Cannot open database backup lock');
        }
        try {
            if (!flock($lock, LOCK_EX)) {
                throw new RuntimeException('Cannot lock database backup');
            }
            try {
                $operation();
            } finally {
                flock($lock, LOCK_UN);
            }
        } finally {
            fclose($lock);
        }
    }

    private function restoreMissing(): int
    {
        $attach = $this->pdo->prepare('ATTACH DATABASE ? AS backup');
        $attach->execute([$this->backupPath]);
        try {
            if ($this->pdo->query('PRAGMA backup.quick_check')->fetchColumn() !== 'ok') {
                throw new RuntimeException('Database backup integrity check failed');
            }
            $this->pdo->exec('BEGIN IMMEDIATE');
            try {
                $count = $this->pdo->exec(
                    'INSERT OR IGNORE INTO monitors (network, configuration, mode, enabled)
                     SELECT network, configuration, mode, enabled FROM backup.monitors'
                );
                $count += $this->pdo->exec(
                    'INSERT OR IGNORE INTO events (id, occurred_at, network, type, channel, nick, detail)
                     SELECT id, occurred_at, network, type, channel, nick, detail FROM backup.events'
                );
                $hasLinks = $this->pdo->query("SELECT 1 FROM backup.sqlite_master WHERE type = 'table' AND name = 'public_status_links'")->fetchColumn();
                if ($hasLinks) {
                    $count += $this->pdo->exec(
                        'INSERT OR IGNORE INTO public_status_links (token, target)
                         SELECT token, target FROM backup.public_status_links'
                    );
                }
                $status = $this->pdo->prepare(
                    'INSERT OR IGNORE INTO status (network, updated_at, state) VALUES (?, ?, ?)'
                );
                foreach ($this->pdo->query('SELECT network, updated_at, state FROM backup.status') as $row) {
                    $state = json_decode((string) $row['state'], true, 512, JSON_THROW_ON_ERROR);
                    if (!is_array($state)) {
                        throw new RuntimeException('Invalid status in database backup');
                    }
                    $state['connected'] = false;
                    $state['restored'] = true;
                    $status->execute([
                        $row['network'], $row['updated_at'],
                        json_encode($state, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE),
                    ]);
                    $count += $status->rowCount();
                }
                $this->pdo->exec('COMMIT');
                return $count;
            } catch (Throwable $e) {
                $this->pdo->exec('ROLLBACK');
                throw $e;
            }
        } finally {
            $this->pdo->exec('DETACH DATABASE backup');
        }
    }

    private function writeBackup(): void
    {
        $temporary = tempnam(dirname($this->backupPath), '.ircbackup-');
        if ($temporary === false) {
            throw new RuntimeException('Cannot create temporary database backup');
        }
        try {
            if (!chmod($temporary, 0660)) {
                throw new RuntimeException('Cannot set database backup permissions');
            }
            $this->backupTo($temporary);
            if (!rename($temporary, $this->backupPath)) {
                throw new RuntimeException('Cannot replace database backup');
            }
        } finally {
            if (is_file($temporary)) {
                unlink($temporary);
            }
        }
    }

    private function backupTo(string $path): void
    {
        $source = new SQLite3($this->path, SQLITE3_OPEN_READONLY);
        try {
            $source->busyTimeout(5000);
            $destination = new SQLite3($path, SQLITE3_OPEN_READWRITE);
            try {
                if (!$source->backup($destination)) {
                    throw new RuntimeException('Cannot create database backup');
                }
            } finally {
                $destination->close();
            }
        } finally {
            $source->close();
        }
    }

    /**
     * Creates a consistent, private snapshot. The caller must delete the returned file.
     */
    public function createExportSnapshot(): string
    {
        $path = tempnam(sys_get_temp_dir(), 'ircmonitor-export-');
        if ($path === false) {
            throw new RuntimeException('Cannot create database export');
        }
        try {
            if (!chmod($path, 0600)) {
                throw new RuntimeException('Cannot protect database export');
            }
            $this->backupTo($path);
            return $path;
        } catch (Throwable $e) {
            if (!unlink($path)) {
                error_log('IRCMonitor: failed to remove temporary database export');
            }
            throw $e;
        }
    }

    private function backup(): void
    {
        $this->withBackupLock(fn () => $this->writeBackup());
    }

    /**
     * @param list<array<string,string>> $targets
     * @return array<string,string> JSON target => opaque token
     */
    public function publicStatusLinks(array $targets): array
    {
        $insert = $this->pdo->prepare('INSERT OR IGNORE INTO public_status_links (token, target) VALUES (?, ?)');
        $changed = false;
        $this->pdo->exec('BEGIN IMMEDIATE');
        try {
            $existing = $this->pdo->query('SELECT target, token FROM public_status_links')->fetchAll(PDO::FETCH_KEY_PAIR);
            foreach ($targets as $target) {
                $key = json_encode($target, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
                if (!isset($existing[$key])) {
                    $token = bin2hex(random_bytes(32));
                    $insert->execute([$token, $key]);
                    if ($insert->rowCount() !== 1) {
                        throw new RuntimeException('Cannot create public status link');
                    }
                    $existing[$key] = $token;
                    $changed = true;
                }
            }
            $this->pdo->exec('COMMIT');
        } catch (Throwable $e) {
            $this->pdo->exec('ROLLBACK');
            throw $e;
        }
        if ($changed) {
            $this->backup();
        }
        return $existing;
    }

    /** @return array<string,string>|null */
    public function publicStatusTarget(string $token): ?array
    {
        if (preg_match('/\A[a-f0-9]{64}\z/', $token) !== 1) {
            return null;
        }
        $stmt = $this->pdo->prepare('SELECT target FROM public_status_links WHERE token = ?');
        $stmt->execute([$token]);
        $target = $stmt->fetchColumn();
        if ($target === false) {
            return null;
        }
        $decoded = json_decode((string) $target, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new RuntimeException('Invalid public status link target');
        }
        return $decoded;
    }

    /** @return array<string,array{configuration:array<string,mixed>,mode:string,enabled:bool}> */
    public function monitors(): array
    {
        $rows = $this->pdo->query('SELECT network, configuration, mode, enabled FROM monitors ORDER BY network')
            ->fetchAll(PDO::FETCH_ASSOC);
        $monitors = [];
        foreach ($rows as $row) {
            $configuration = json_decode((string) $row['configuration'], true, 512, JSON_THROW_ON_ERROR);
            if (!is_array($configuration)) {
                throw new RuntimeException('Invalid stored monitor configuration');
            }
            $monitors[(string) $row['network']] = [
                'configuration' => $configuration,
                'mode' => (string) $row['mode'],
                'enabled' => (bool) $row['enabled'],
            ];
        }
        return $monitors;
    }

    /** @param array<string,mixed> $configuration */
    public function saveMonitor(string $name, array $configuration, string $mode, bool $enabled): void
    {
        \IrcMonitor\Irc\NetworkConfig::fromArray($name, $configuration);
        if (!in_array($mode, ['cli', 'request', 'worker'], true)) {
            throw new \InvalidArgumentException('Invalid monitor mode');
        }
        $json = json_encode($configuration, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
        $stmt = $this->pdo->prepare(
            'INSERT INTO monitors (network, configuration, mode, enabled) VALUES (?, ?, ?, ?)
             ON CONFLICT(network) DO UPDATE SET configuration=excluded.configuration, mode=excluded.mode, enabled=excluded.enabled'
        );
        $stmt->execute([$name, $json, $mode, $enabled ? 1 : 0]);
        $this->pdo->prepare('DELETE FROM hidden_networks WHERE network = ?')->execute([$name]);
        $this->backup();
    }

    /** Config-file networks removed from the dashboard (the config file itself is never modified). @return list<string> */
    public function hiddenNetworks(): array
    {
        return array_map('strval', $this->pdo->query('SELECT network FROM hidden_networks')->fetchAll(PDO::FETCH_COLUMN));
    }

    /** Removes a config-file network from the dashboard together with its status and events. */
    public function hideNetwork(string $name): void
    {
        if (isset($this->monitors()[$name])) {
            throw new \InvalidArgumentException('Use delete for networks saved in the dashboard');
        }
        $this->pdo->exec('BEGIN IMMEDIATE');
        try {
            $this->pdo->prepare('INSERT OR IGNORE INTO hidden_networks (network) VALUES (?)')->execute([$name]);
            foreach (['status', 'events'] as $table) {
                $this->pdo->prepare("DELETE FROM $table WHERE network = ?")->execute([$name]);
            }
            $this->pdo->exec('COMMIT');
        } catch (\Throwable $e) {
            $this->pdo->exec('ROLLBACK');
            throw $e;
        }
        $this->backup();
    }

    /** Moves settings, status and events to a new network name in one transaction. */
    public function renameMonitor(string $from, string $to): void
    {
        if (preg_match('/^[A-Za-z0-9_-]{1,64}$/', $to) !== 1) {
            throw new \InvalidArgumentException('Invalid network name');
        }
        $monitors = $this->monitors();
        if (!isset($monitors[$from])) {
            throw new \InvalidArgumentException('Only networks saved in the dashboard can be renamed');
        }
        if (isset($monitors[$to])) {
            throw new \InvalidArgumentException('A network with that name already exists');
        }
        if ($monitors[$from]['enabled']) {
            throw new \InvalidArgumentException('Stop the worker before renaming the network');
        }
        $this->pdo->exec('BEGIN IMMEDIATE');
        try {
            foreach (['status', 'events'] as $table) {
                $this->pdo->prepare("DELETE FROM $table WHERE network = ?")->execute([$to]);
            }
            foreach (['monitors', 'status', 'events'] as $table) {
                $stmt = $this->pdo->prepare("UPDATE $table SET network = ? WHERE network = ?");
                $stmt->execute([$to, $from]);
            }
            $this->pdo->exec('COMMIT');
        } catch (\Throwable $e) {
            $this->pdo->exec('ROLLBACK');
            throw $e;
        }
        $this->backup();
    }

    /** Removes a network saved in the dashboard together with its status and events. */
    public function deleteMonitor(string $name): void
    {
        $monitors = $this->monitors();
        if (!isset($monitors[$name])) {
            throw new \InvalidArgumentException('Only networks saved in the dashboard can be deleted');
        }
        if ($monitors[$name]['enabled']) {
            throw new \InvalidArgumentException('Stop the worker before deleting the network');
        }
        $this->pdo->exec('BEGIN IMMEDIATE');
        try {
            foreach (['monitors', 'status', 'events'] as $table) {
                $this->pdo->prepare("DELETE FROM $table WHERE network = ?")->execute([$name]);
            }
            $this->pdo->exec('COMMIT');
        } catch (\Throwable $e) {
            $this->pdo->exec('ROLLBACK');
            throw $e;
        }
        $this->backup();
    }

    /**
     * Saves imported monitors. Entries are expected to be validated by MonitorTransfer already.
     * ca_file and passwords are never taken from an import; stored values are kept.
     *
     * @param list<array{name:string,mode:string,enabled:bool,configuration:array<string,mixed>}> $entries
     */
    public function importMonitors(array $entries): int
    {
        $existing = $this->monitors();
        $prepared = [];
        foreach ($entries as $entry) {
            $configuration = $entry['configuration'];
            unset($configuration['ca_file'], $configuration['sasl_password'], $configuration['server_password']);
            foreach (['ca_file', 'sasl_password', 'server_password'] as $key) {
                if (isset($existing[$entry['name']]['configuration'][$key])) {
                    $configuration[$key] = $existing[$entry['name']]['configuration'][$key];
                }
            }
            if (!empty($configuration['sasl_enabled']) && empty($configuration['sasl_password']) && empty($configuration['sasl_password_file'])) {
                throw new \InvalidArgumentException("Network '{$entry['name']}': SASL is on but no password is configured");
            }
            $prepared[] = [$entry['name'], $configuration, $entry['mode'], $entry['enabled']];
        }
        foreach ($prepared as [$name, $configuration, $mode, $enabled]) {
            $this->saveMonitor($name, $configuration, $mode, $enabled);
        }

        return count($entries);
    }

    public function addEvent(string $network, string $type, ?string $channel, ?string $nick, ?string $detail): void
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO events (occurred_at, network, type, channel, nick, detail) VALUES (?, ?, ?, ?, ?, ?)'
        );
        $stmt->execute([
            time(),
            $this->clean($network, 64),
            $this->clean($type, 32),
            $channel === null ? null : $this->clean($channel, 64),
            $nick === null ? null : $this->clean($nick, 64),
            $detail === null ? null : $this->clean($detail, self::MAX_DETAIL_LENGTH),
        ]);
        $this->backup();
    }

    /** @param array<string,mixed> $state */
    public function saveStatus(string $network, array $state): void
    {
        $json = json_encode($state, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        $stmt = $this->pdo->prepare(
            'INSERT INTO status (network, updated_at, state) VALUES (?, ?, ?)
             ON CONFLICT(network) DO UPDATE SET updated_at = excluded.updated_at, state = excluded.state'
        );
        $stmt->execute([$network, time(), $json]);
        $this->backup();
    }

    /** Forgets the last result of a network, e.g. because its settings changed and the result no longer applies. */
    public function resetStatus(string $network): void
    {
        $this->pdo->prepare('DELETE FROM status WHERE network = ?')->execute([$network]);
        $this->backup();
    }

    /** @return list<array{network:string,updated_at:int,state:array<string,mixed>}> */
    public function statuses(): array
    {
        $rows = $this->pdo->query('SELECT network, updated_at, state FROM status ORDER BY network')->fetchAll(PDO::FETCH_ASSOC);

        return array_map(static fn (array $row): array => [
            'network' => (string) $row['network'],
            'updated_at' => (int) $row['updated_at'],
            'state' => json_decode((string) $row['state'], true, 512, JSON_THROW_ON_ERROR) ?? [],
        ], $rows);
    }

    /** @return list<array<string,mixed>> */
    public function recentEvents(int $limit = 100): array
    {
        $limit = max(1, min(500, $limit));
        $stmt = $this->pdo->prepare(
            'SELECT id, occurred_at, network, type, channel, nick, detail FROM events ORDER BY id DESC LIMIT ?'
        );
        $stmt->bindValue(1, $limit, PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    /**
     * Aggregates the retained events. Pruned events are not counted.
     *
     * @return array{
     *     total:int,
     *     last_day:int,
     *     last_week:int,
     *     by_network:list<array{network:string,total:int,last_day:int,last_event:int}>,
     *     by_type:list<array{type:string,total:int}>,
     *     daily:list<array{day:string,total:int}>
     * }
     */
    public function statistics(int $now): array
    {
        $dayAgo = $now - 86400;
        $weekAgo = $now - 7 * 86400;
        $firstDay = intdiv($now, 86400) - 13;

        $totals = $this->pdo->query(
            "SELECT COUNT(*) AS total, COALESCE(SUM(occurred_at >= $dayAgo), 0) AS last_day,
                    COALESCE(SUM(occurred_at >= $weekAgo), 0) AS last_week FROM events"
        )->fetch(PDO::FETCH_ASSOC);

        $byNetwork = $this->pdo->query(
            "SELECT network, COUNT(*) AS total, COALESCE(SUM(occurred_at >= $dayAgo), 0) AS last_day,
                    MAX(occurred_at) AS last_event FROM events GROUP BY network ORDER BY total DESC, network"
        )->fetchAll(PDO::FETCH_ASSOC);

        $byType = $this->pdo->query(
            'SELECT type, COUNT(*) AS total FROM events GROUP BY type ORDER BY total DESC, type'
        )->fetchAll(PDO::FETCH_ASSOC);

        $counts = [];
        foreach ($this->pdo->query(
            "SELECT occurred_at / 86400 AS day, COUNT(*) AS total FROM events
             WHERE occurred_at >= $firstDay * 86400 GROUP BY day"
        )->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $counts[(int) $row['day']] = (int) $row['total'];
        }
        $daily = [];
        for ($day = $firstDay; $day <= intdiv($now, 86400); $day++) {
            $daily[] = ['day' => gmdate('Y-m-d', $day * 86400), 'total' => $counts[$day] ?? 0];
        }

        return [
            'total' => (int) $totals['total'],
            'last_day' => (int) $totals['last_day'],
            'last_week' => (int) $totals['last_week'],
            'by_network' => array_map(static fn (array $row): array => [
                'network' => (string) $row['network'],
                'total' => (int) $row['total'],
                'last_day' => (int) $row['last_day'],
                'last_event' => (int) $row['last_event'],
            ], $byNetwork),
            'by_type' => array_map(static fn (array $row): array => [
                'type' => (string) $row['type'],
                'total' => (int) $row['total'],
            ], $byType),
            'daily' => $daily,
        ];
    }

    public function pruneEvents(int $olderThanSeconds): int
    {
        $stmt = $this->pdo->prepare('DELETE FROM events WHERE occurred_at < ?');
        $stmt->execute([time() - $olderThanSeconds]);
        $count = $stmt->rowCount();
        if ($count > 0) {
            $this->backup();
        }
        return $count;
    }

    private function clean(string $value, int $maxLength): string
    {
        $value = preg_replace('/[\x00-\x1F\x7F]/u', ' ', $value) ?? '';
        $value = mb_strcut($value, 0, $maxLength, 'UTF-8');

        return $value;
    }
}
