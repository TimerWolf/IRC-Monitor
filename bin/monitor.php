<?php
declare(strict_types=1);

/*
 * Usage: php bin/monitor.php <network>
 * Run one process per configured network. CLI only.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

require __DIR__ . '/../bootstrap.php';

use IrcMonitor\Config;
use IrcMonitor\Dashboard\CheckReport;
use IrcMonitor\Irc\Client;
use IrcMonitor\Irc\NetworkConfig;
use IrcMonitor\Monitor;
use IrcMonitor\Storage\SqliteStore;

const MIN_BACKOFF = 5;
const MAX_BACKOFF = 300;
const STATUS_INTERVAL = 10.0;
const EVENT_RETENTION = 30 * 86400;
const STABLE_SESSION = 120.0;

function logLine(string $message): void
{
    fwrite(STDERR, '[' . date('Y-m-d H:i:s') . '] ' . $message . PHP_EOL);
}

$networkName = $argv[1] ?? '';
$store = null;
if (!extension_loaded('pcntl')) {
    logLine('The pcntl extension is required');
    exit(1);
}

try {
    $config = Config::load();
    $store = new SqliteStore($config->databasePath());
    $definition = Monitor::definition($config, $store, $networkName);
    $network = NetworkConfig::fromArray($networkName, $definition['configuration']);
    $password = Config::networkPassword($definition['configuration']);
} catch (Throwable $e) {
    logLine('Startup failed: ' . $e->getMessage());
    if ($store instanceof SqliteStore && $networkName !== '') {
        try {
            $store->saveStatus($networkName, ['connected' => false, 'error' => $e->getMessage(), 'users' => [], 'channels' => []]);
            $store->addEvent($networkName, 'error', null, null, $e->getMessage());
        } catch (Throwable $storageError) {
            logLine('Cannot record startup failure: ' . $storageError->getMessage());
        }
    }
    exit(1);
}

$store->pruneEvents(EVENT_RETENTION);

$stop = false;
$currentClient = null;
pcntl_async_signals(true);
$requestStop = static function () use (&$stop, &$currentClient): void {
    $stop = true;
    $currentClient?->requestStop();
};
pcntl_signal(SIGTERM, $requestStop);
pcntl_signal(SIGINT, $requestStop);

$backoff = MIN_BACKOFF;
while (!$stop) {
    $startedAt = microtime(true);
    $lastStatus = 0.0;
    $name = $network->name;

    $onEvent = static function (string $type, ?string $channel, ?string $nick, ?string $detail) use ($store, $name): void {
        $store->addEvent($name, $type, $channel, $nick, $detail);
    };
    $previousState = [];
    foreach ($store->statuses() as $row) {
        if ($row['network'] === $name) {
            $previousState = $row['state'];
        }
    }
    $onTick = static function (Client $client) use ($store, $name, $network, &$lastStatus, &$previousState): void {
        if (microtime(true) - $lastStatus < STATUS_INTERVAL) {
            return;
        }
        $lastStatus = microtime(true);
        $snapshot = $client->state()->snapshot();
        $snapshot['connected'] = $client->isReady();
        $snapshot['error'] = null;
        $snapshot = CheckReport::record(
            $previousState,
            $snapshot,
            CheckReport::build($network, $client->progress(), $snapshot, null),
            null,
            false,
        );
        $previousState = $snapshot;
        $store->saveStatus($name, $snapshot);
    };

    try {
        logLine('Connecting to ' . $name);
        $currentClient = new Client($network, $password, $onEvent, $onTick);
        if ($stop) {
            break;
        }
        $currentClient->run();
    } catch (Throwable $e) {
        $message = substr($e->getMessage(), 0, 200);
        logLine($name . ' disconnected: ' . $message);
        $failed = ['connected' => false, 'error' => $message, 'users' => [], 'channels' => []];
        $steps = $currentClient === null
            ? [['key' => 'connect', 'label' => 'Connected to ' . $network->host . ':' . $network->port, 'status' => 'fail', 'detail' => $message]]
            : CheckReport::build($network, $currentClient->progress(), $currentClient->state()->snapshot(), $message);
        $previousState = CheckReport::record($previousState, $failed, $steps, null, false);
        $store->saveStatus($name, $previousState);
        try {
            $onEvent('error', null, null, $message);
        } catch (Throwable $storageError) {
            logLine('Could not record disconnect event: ' . $storageError->getMessage());
        }
    }
    $currentClient = null;

    if ($stop) {
        break;
    }
    if (microtime(true) - $startedAt > STABLE_SESSION) {
        $backoff = MIN_BACKOFF;
    }

    $delay = $backoff + random_int(0, (int) ($backoff / 4));
    logLine(sprintf('Reconnecting to %s in %d seconds', $name, $delay));
    for ($waited = 0; $waited < $delay && !$stop; $waited++) {
        sleep(1);
    }
    $backoff = min(MAX_BACKOFF, $backoff * 2);
}

$store->saveStatus($networkName, ['connected' => false, 'error' => null, 'users' => [], 'channels' => []]);
logLine($networkName . ' stopped');
exit(0);
