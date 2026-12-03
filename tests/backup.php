<?php
declare(strict_types=1);

require __DIR__ . '/../bootstrap.php';

use IrcMonitor\Config;
use IrcMonitor\Storage\SqliteStore;

/** @return array{string,string,int} */
function statusRequest(string $config, array $query, ?string $sessionDir = null): array
{
    $script = '$_GET=json_decode($argv[2], true, 512, JSON_THROW_ON_ERROR);'
        . '$_SERVER["REQUEST_METHOD"]="GET"; $_SERVER["HTTPS"]="on";'
        . 'if ($argv[3] !== "") { session_save_path($argv[3]); $_COOKIE["IRCMONITOR_SID"]="testsession"; }'
        . 'register_shutdown_function(static function (): void { fwrite(STDERR, " HTTP_STATUS=" . http_response_code()); });'
        . 'require $argv[1];';
    $process = proc_open(
        [PHP_BINARY, '-r', $script, __DIR__ . '/../public/status.php', json_encode($query, JSON_THROW_ON_ERROR), $sessionDir ?? ''],
        [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']],
        $pipes,
        null,
        ['IRCMONITOR_CONFIG' => $config],
    );
    if (!is_resource($process)) {
        throw new RuntimeException('Cannot start status page test');
    }
    fclose($pipes[0]);
    $output = stream_get_contents($pipes[1]);
    $errors = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return [$output, $errors, proc_close($process)];
}

/** @return array{string,string,int} */
function exportRequest(string $config, ?string $sessionDir): array
{
    $script = '$_GET=["export"=>"database"]; $_SERVER["REQUEST_METHOD"]="GET"; $_SERVER["HTTPS"]="on";'
        . 'if ($argv[2] !== "") { session_save_path($argv[2]); $_COOKIE["IRCMONITOR_SID"]="testsession"; }'
        . 'register_shutdown_function(static function (): void { fwrite(STDERR, " HTTP_STATUS=" . http_response_code()); });'
        . 'require $argv[1];';
    $process = proc_open(
        [PHP_BINARY, '-r', $script, __DIR__ . '/../public/index.php', $sessionDir ?? ''],
        [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']],
        $pipes,
        null,
        ['IRCMONITOR_CONFIG' => $config],
    );
    if (!is_resource($process)) {
        throw new RuntimeException('Cannot start database export test');
    }
    fclose($pipes[0]);
    $output = stream_get_contents($pipes[1]);
    $errors = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return [$output, $errors, proc_close($process)];
}

$path = tempnam(sys_get_temp_dir(), 'irc-backup-test-');
if ($path === false || !unlink($path) || !mkdir($path, 0700)) {
    throw new RuntimeException('Cannot create backup test directory');
}
try {
    $configPath = $path . '/config.php';
    file_put_contents($configPath, '<?php return ' . var_export([
        'dashboard' => ['password_hash' => password_hash('test password', PASSWORD_DEFAULT)],
    ], true) . ';');
    chmod($configPath, 0600);
    if (Config::load($configPath)->databasePath() !== $path . '/ircmonitor.sqlite') {
        throw new RuntimeException('Default database is not next to the configuration');
    }

    $database = $path . '/ircmonitor.sqlite';
    $backup = $database . '.backup.sqlite';
    $settings = [
        'host' => 'irc.example.net', 'port' => 6697, 'nick' => 'Nick', 'username' => 'nick',
        'realname' => 'Test', 'channels' => ['#test', '#other'], 'network' => 'PrivateGroup',
        'subnetwork' => 'PrivateSub', 'allow_heartbeat_fallback' => true, 'server_password' => 'test-password',
    ];
    $store = new SqliteStore($database);
    clearstatcache(true, $database);
    if ((fileperms($database) & 0660) !== 0660) {
        throw new RuntimeException('New database is not group-writable');
    }
    $store->saveMonitor('test', $settings, 'worker', true);
    $store->saveStatus('test', [
        'connected' => true, 'channels' => [], 'users' => [],
        'checks' => [
            ['key' => 'connect', 'label' => 'Connected to private.example:6697', 'status' => 'ok', 'detail' => 'ok'],
            ['key' => 'user', 'label' => 'PrivateNick in #test', 'status' => 'ok', 'detail' => 'ok', 'channel' => '#test'],
            ['key' => 'user', 'label' => 'PrivateNick in #other', 'status' => 'ok', 'detail' => 'ok', 'channel' => '#other'],
        ],
    ]);
    $store->addEvent('test', 'join', '#test', 'Nick', null);
    $target = ['check' => 'test', 'channel' => '#test'];
    $key = json_encode($target, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
    $token = $store->publicStatusLinks([$target])[$key];
    if (!preg_match('/\A[a-f0-9]{64}\z/', $token)
        || $store->publicStatusLinks([$target])[$key] !== $token
        || $store->publicStatusTarget($token) !== $target
        || $store->publicStatusTarget('not-a-token') !== null) {
        throw new RuntimeException('Public status links are not stable or cannot be resolved');
    }
    [$publicPage, $errors, $exit] = statusRequest($configPath, ['id' => $token]);
    if ($exit !== 0 || !str_contains($publicPage, '2/2 checks passed')
        || str_contains($publicPage, 'PrivateNick') || str_contains($publicPage, '#test')
        || str_contains($publicPage, 'private.example') || str_contains($errors, 'Warning')) {
        throw new RuntimeException('Public status page exposed target details or failed');
    }
    [$legacyPage, $errors, $exit] = statusRequest($configPath, ['check' => 'test', 'channel' => '#test']);
    if ($exit !== 0 || !str_contains($errors, 'HTTP_STATUS=404') || str_contains($legacyPage, 'PrivateNick')) {
        throw new RuntimeException('Legacy public status URL was not rejected');
    }
    file_put_contents($path . '/sess_testsession', 'user|s:5:"admin";last_seen|i:' . time() . ';');
    [$adminPage, $errors, $exit] = statusRequest($configPath, ['id' => $token], $path);
    if ($exit !== 0 || !str_contains($adminPage, 'PrivateNick in #test')
        || str_contains($adminPage, 'PrivateNick in #other')
        || !str_contains($adminPage, 'Public view') || str_contains($errors, 'Warning')) {
        throw new RuntimeException('Logged-in status details did not render');
    }
    $groupTarget = ['group' => 'PrivateGroup', 'sub' => 'PrivateSub'];
    $groupKey = json_encode($groupTarget, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
    $groupToken = $store->publicStatusLinks([$groupTarget])[$groupKey];
    [$groupPage, $errors, $exit] = statusRequest($configPath, ['id' => $groupToken], $path);
    if ($exit !== 0 || $groupToken === $token || !str_contains($groupPage, 'PrivateNick in #other')
        || !str_contains($groupPage, 'PrivateGroup / PrivateSub') || str_contains($errors, 'Warning')) {
        throw new RuntimeException('Sub-network status link did not resolve correctly');
    }
    $snapshot = $store->createExportSnapshot();
    try {
        clearstatcache(true, $snapshot);
        $pdoSnapshot = new PDO('sqlite:' . $snapshot, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        if ((fileperms($snapshot) & 0077) !== 0
            || $pdoSnapshot->query('PRAGMA quick_check')->fetchColumn() !== 'ok'
            || $pdoSnapshot->query('SELECT COUNT(*) FROM events')->fetchColumn() !== 1
            || $pdoSnapshot->query('SELECT COUNT(*) FROM public_status_links')->fetchColumn() !== 2
            || !str_contains((string) $pdoSnapshot->query('SELECT configuration FROM monitors')->fetchColumn(), 'test-password')) {
            throw new RuntimeException('Database export did not preserve the full database privately');
        }
        $pdoSnapshot = null;
    } finally {
        unlink($snapshot);
    }
    [$unauthenticatedExport, $errors, $exit] = exportRequest($configPath, null);
    if ($exit !== 0 || !str_contains($errors, 'HTTP_STATUS=403')
        || str_starts_with($unauthenticatedExport, "SQLite format 3\0")) {
        throw new RuntimeException('Unauthenticated database export was not rejected');
    }
    [$export, $errors, $exit] = exportRequest($configPath, $path);
    if ($exit !== 0 || !str_starts_with($export, "SQLite format 3\0")
        || !str_contains($export, 'test-password') || str_contains($errors, 'Warning')) {
        throw new RuntimeException('Authenticated database export failed');
    }
    if (!is_file($backup)) {
        throw new RuntimeException('Backup was not created');
    }
    unset($store);

    $pdo = new PDO('sqlite:' . $database, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $pdo->exec("UPDATE monitors SET mode='cli', enabled=0 WHERE network='test'");
    $pdo->exec('DELETE FROM status');
    $pdo->exec('DELETE FROM events');
    $pdo = null;
    $store = new SqliteStore($database);
    $monitor = $store->monitors()['test'] ?? [];
    $status = $store->statuses()[0]['state'] ?? [];
    if (($monitor['mode'] ?? '') !== 'cli' || ($monitor['enabled'] ?? true) !== false) {
        throw new RuntimeException('Backup replaced an existing primary database record');
    }
    if (($status['connected'] ?? null) !== false || ($status['restored'] ?? false) !== true
        || count($store->recentEvents()) !== 1) {
        throw new RuntimeException('Missing status or event was not restored safely');
    }
    unset($store);

    foreach ([$database, $database . '-wal', $database . '-shm'] as $file) {
        if (is_file($file) && !unlink($file)) {
            throw new RuntimeException('Cannot remove test database');
        }
    }
    $store = new SqliteStore($database);
    if (($store->monitors()['test']['mode'] ?? '') !== 'cli'
        || count($store->recentEvents()) !== 1 || count($store->statuses()) !== 1
        || $store->publicStatusTarget($token) !== $target) {
        throw new RuntimeException('Backup did not restore the missing database');
    }
    unset($store);

    file_put_contents($backup, 'invalid backup');
    $backupHash = hash_file('sha256', $backup);
    try {
        new SqliteStore($database);
        throw new RuntimeException('Corrupt backup was accepted');
    } catch (PDOException $e) {
        if (hash_file('sha256', $backup) !== $backupHash) {
            throw new RuntimeException('Corrupt backup was overwritten', 0, $e);
        }
    }
    echo "SQLite backup, missing-record recovery, precedence and corruption tests passed\n";
} finally {
    foreach (new DirectoryIterator($path) as $entry) {
        if (!$entry->isDot() && $entry->isFile()) {
            unlink($entry->getPathname());
        }
    }
    rmdir($path);
}
