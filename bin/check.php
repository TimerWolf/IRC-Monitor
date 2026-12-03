<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

require __DIR__ . '/../bootstrap.php';

use IrcMonitor\Config;
use IrcMonitor\Monitor;
use IrcMonitor\Storage\SqliteStore;

try {
    $name = $argv[1] ?? '';
    if ($name === '') {
        throw new InvalidArgumentException('Usage: php bin/check.php <network>');
    }
    $config = Config::load();
    $store = new SqliteStore($config->databasePath());
    $result = Monitor::runOnce($config, $store, $name);
    echo json_encode($result, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), "\n";
} catch (Throwable $e) {
    fwrite(STDERR, 'Monitor failed: ' . $e->getMessage() . PHP_EOL);
    exit(1);
}
