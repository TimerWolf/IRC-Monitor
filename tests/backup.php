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

    $groupConfig = $path . '/group-config.php';
    file_put_contents($groupConfig, '<?php return ' . var_export([
        'database' => $path . '/groups.sqlite',
        'dashboard' => ['password_hash' => password_hash('test password', PASSWORD_DEFAULT)],
    ], true) . ';');
    chmod($groupConfig, 0600);
    $groupStore = new SqliteStore($path . '/groups.sqlite');
    foreach (['z-check' => 'Zulu', 'b-check' => 'Alpha', 'a-check' => 'Alpha', 'net-check' => 'PrivateGroup'] as $checkName => $subnetwork) {
        $checkSettings = array_replace($settings, [
            'subnetwork' => $subnetwork, 'channels' => ['#Alpha', '#zebra'],
            'scope' => $checkName === 'z-check' ? 'network' : 'all',
        ]);
        $groupStore->saveMonitor($checkName, $checkSettings, 'cli', false);
        $checkSteps = [
            ['key' => 'user', 'label' => 'User in #zebra', 'status' => 'ok', 'detail' => 'present', 'channel' => '#zebra'],
            ['key' => 'channel', 'label' => 'In channel #alpha', 'status' => 'fail', 'detail' => 'not joined', 'channel' => '#alpha'],
            ['key' => 'register', 'label' => 'IRC login', 'status' => 'skip', 'detail' => 'not reached'],
            ['key' => 'connect', 'label' => 'Connection', 'status' => 'ok', 'detail' => 'connected'],
        ];
        $groupStore->saveStatus($checkName, [
            'connected' => true,
            'checks' => $checkName === 'z-check' ? [$checkSteps[3]] : $checkSteps,
        ]);
    }
    $fullGroup = ['group' => 'PrivateGroup'];
    $fullGroupKey = json_encode($fullGroup, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
    $fullGroupToken = $groupStore->publicStatusLinks([$fullGroup])[$fullGroupKey];
    [$groupDetails, $errors, $exit] = statusRequest($groupConfig, ['id' => $fullGroupToken], $path);
    $overviewStart = strpos($groupDetails, '<section class="network-overview');
    $treeStart = strpos($groupDetails, '<section class="details-tree');
    $overview = $overviewStart === false || $treeStart === false ? '' : substr($groupDetails, $overviewStart, $treeStart - $overviewStart);
    if ($overviewStart === false || $treeStart === false || $overviewStart >= $treeStart
        || !str_contains($overview, '<h3>PrivateGroup</h3>')
        || substr_count($overview, '<li class=') !== 2
        || !str_contains($overview, 'Connection established - 4/4 checks passed')
        || !str_contains($overview, '0/4 checks passed; 3 skipped, 1 not reported')
        || str_contains($overview, '#Alpha') || !str_contains($groupDetails, 'id="countdown"')) {
        throw new RuntimeException('Network overview did not summarise the connection results');
    }
    $tree = $treeStart === false ? '' : substr($groupDetails, $treeStart);
    $networkStart = strpos($tree, '<section class="subnetwork-group">');
    $networkTree = $networkStart === false ? '' : substr($tree, $networkStart);
    $positions = array_map(static fn (string $text): int|false => strpos($networkTree, $text), [
        '<h4>PrivateGroup</h4>', '<h4>Alpha</h4>', 'ID: a-check', 'ID: b-check', '<h4>Zulu</h4>',
    ]);
    $sortedPositions = $positions;
    sort($sortedPositions);
    $stepPositions = array_map(static fn (string $text): int|false => strpos($tree, $text), [
        '<h4>PrivateGroup</h4>', '<h6>Connection</h6>', '>Connection<small>', '>IRC login<small>',
        '<strong>#Alpha</strong>', '>In channel #alpha<small>', '<strong>#zebra</strong>', '>User in #zebra<small>',
    ]);
    $sortedStepPositions = $stepPositions;
    sort($sortedStepPositions);
    if ($exit !== 0 || in_array(false, $positions, true) || $positions !== array_values(array_unique($positions))
        || $positions !== $sortedPositions || in_array(false, $stepPositions, true) || $stepPositions !== $sortedStepPositions
        || !str_contains($tree, '>Failed</span>')
        || !str_contains($tree, '>Skipped</span>')
        || !str_contains($tree, '<details class="check" open>')
        || str_contains($tree, 'Last reported connection and login steps for each check.')
        || !str_contains($tree, 'Not included in connection-only checks.')
        || !str_contains($tree, '<h6>Check settings</h6>') || !str_contains($tree, 'Connection, channel and user')
        || !str_contains($groupDetails, 'class="admin-only">PrivateGroup</span>')
        || str_contains($tree, 'ID: z-check') || str_contains($tree, 'test-password')
        || substr_count(substr($networkTree, (int) strpos($networkTree, 'ID: a-check'), (int) strpos($networkTree, 'ID: b-check') - (int) strpos($networkTree, 'ID: a-check')), '<strong>#Alpha</strong>') !== 1
        || str_contains($errors, 'Warning')) {
        throw new RuntimeException('Logged-in status details were not grouped or sorted correctly');
    }
    [$publicGroup, $errors, $exit] = statusRequest($groupConfig, ['id' => $fullGroupToken]);
    if ($exit !== 0 || str_contains($publicGroup, 'PrivateGroup') || str_contains($publicGroup, 'a-check')
        || str_contains($publicGroup, '#alpha') || str_contains($publicGroup, 'details-tree admin-only')
        || str_contains($publicGroup, 'network-overview admin-only') || !str_contains($publicGroup, 'id="countdown"')
        || str_contains($errors, 'Warning')) {
        throw new RuntimeException('Public group status exposed check details');
    }
    $groupStore->saveStatus('a-check', [
        'connected' => false,
        'checks' => [
            ['key' => 'connect', 'label' => 'Connection', 'status' => 'fail', 'detail' => 'failed'],
            ['key' => 'register', 'label' => 'IRC login', 'status' => 'wait', 'detail' => 'waiting'],
        ],
    ]);
    $groupStore->saveStatus('b-check', [
        'checking' => true, 'started_at' => time(),
        'checks' => [['key' => 'connect', 'label' => 'Connection', 'status' => 'ok', 'detail' => 'old result']],
    ]);
    [$mixedPage, $errors, $exit] = statusRequest($groupConfig, ['id' => $fullGroupToken], $path);
    $overviewStart = strpos($mixedPage, '<section class="network-overview');
    $treeStart = strpos($mixedPage, '<section class="details-tree');
    $mixedOverview = $overviewStart === false || $treeStart === false ? '' : substr($mixedPage, $overviewStart, $treeStart - $overviewStart);
    if ($exit !== 0 || !str_contains($mixedOverview, '2/4 checks passed; 1 failed, 1 waiting')
        || !str_contains($mixedOverview, '0/4 checks passed; 2 waiting, 1 skipped, 1 not reported')
        || !str_contains($mixedOverview, '>Failed</span>') || !str_contains($mixedOverview, '>Waiting</span>')
        || str_contains($errors, 'Warning')) {
        throw new RuntimeException('Network overview masked failed or ongoing connection checks');
    }
    foreach (['net-check', 'a-check', 'b-check', 'z-check'] as $checkName) {
        $groupStore->saveStatus($checkName, ['checking' => true, 'started_at' => time(), 'checks' => []]);
    }
    [$checkingPage, $errors, $exit] = statusRequest($groupConfig, ['id' => $fullGroupToken], $path);
    if ($exit !== 0 || !str_contains($checkingPage, 'Checks are in progress. Reload to see when another check can run.')
        || !str_contains($checkingPage, '0/4 checks passed; 4 waiting') || str_contains($errors, 'Warning')) {
        throw new RuntimeException('Ongoing checks were presented as available or passed');
    }
    unset($groupStore);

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
