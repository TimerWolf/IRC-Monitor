<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

require __DIR__ . '/../bootstrap.php';

use IrcMonitor\Config;
use IrcMonitor\Storage\SqliteStore;

if (!extension_loaded('pcntl')) {
    fwrite(STDERR, "The pcntl extension is required\n");
    exit(1);
}

try {
    $config = Config::load();
    $store = new SqliteStore($config->databasePath());
    $previousUmask = umask(0117);
    try {
        $lock = fopen($config->databasePath() . '.worker.lock', 'c');
    } finally {
        umask($previousUmask);
    }
    if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
        throw new RuntimeException('Cannot acquire worker lock; another worker may be running');
    }
} catch (Throwable $e) {
    fwrite(STDERR, 'Worker startup failed: ' . $e->getMessage() . PHP_EOL);
    exit(1);
}

$stop = false;
pcntl_async_signals(true);
$stopHandler = static function () use (&$stop): void { $stop = true; };
pcntl_signal(SIGTERM, $stopHandler);
pcntl_signal(SIGINT, $stopHandler);
/** @var array<string,array{process:resource,definition:string}> $children */
$children = [];
/** @var array<string,array{definition:string,delay:int,next:float}> $retries */
$retries = [];

try {
    while (!$stop) {
        $desired = array_filter($store->monitors(), static fn (array $monitor): bool =>
            $monitor['mode'] === 'worker' && $monitor['enabled']);
        foreach ($children as $name => $child) {
            $status = proc_get_status($child['process']);
            $definition = isset($desired[$name]) ? json_encode($desired[$name], JSON_THROW_ON_ERROR) : null;
            if (!$status['running'] || $definition !== $child['definition']) {
                if ($status['running']) {
                    proc_terminate($child['process'], SIGTERM);
                }
                proc_close($child['process']);
                unset($children[$name]);
                if (!$status['running'] && $definition === $child['definition']) {
                    $delay = min(300, ($retries[$name]['delay'] ?? 2) * 2);
                    $retries[$name] = ['definition' => $definition, 'delay' => $delay, 'next' => microtime(true) + $delay];
                    fwrite(STDERR, 'Monitor for ' . $name . ' exited; retrying in ' . $delay . ' seconds' . PHP_EOL);
                } else {
                    unset($retries[$name]);
                }
            }
        }
        foreach ($desired as $name => $definition) {
            if (isset($children[$name])) {
                continue;
            }
            $encodedDefinition = json_encode($definition, JSON_THROW_ON_ERROR);
            if (isset($retries[$name]) && $retries[$name]['definition'] === $encodedDefinition
                && microtime(true) < $retries[$name]['next']) {
                continue;
            }
            if (isset($retries[$name]) && $retries[$name]['definition'] !== $encodedDefinition) {
                unset($retries[$name]);
            }
            $process = proc_open(
                [PHP_BINARY, __DIR__ . '/monitor.php', $name],
                [['file', '/dev/null', 'r'], ['file', '/dev/null', 'a'], STDERR],
                $pipes,
            );
            if (!is_resource($process)) {
                throw new RuntimeException('Cannot start monitor for ' . $name);
            }
            $children[$name] = ['process' => $process, 'definition' => $encodedDefinition];
            fwrite(STDERR, 'Started monitor for ' . $name . PHP_EOL);
        }
        sleep(2);
    }
} catch (Throwable $e) {
    fwrite(STDERR, 'Worker failed: ' . $e->getMessage() . PHP_EOL);
    $exitCode = 1;
} finally {
    foreach ($children as $child) {
        proc_terminate($child['process'], SIGTERM);
        proc_close($child['process']);
    }
    flock($lock, LOCK_UN);
    fclose($lock);
}
exit($exitCode ?? 0);
