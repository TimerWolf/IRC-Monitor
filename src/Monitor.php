<?php
declare(strict_types=1);

namespace IrcMonitor;

use IrcMonitor\Dashboard\CheckReport;
use IrcMonitor\Irc\Client;
use IrcMonitor\Irc\NetworkConfig;
use IrcMonitor\Storage\SqliteStore;
use RuntimeException;
use Throwable;

final class Monitor
{
    /**
     * @return array{configuration:array<string,mixed>,mode:string,enabled:bool}
     */
    public static function definition(Config $config, SqliteStore $store, string $name): array
    {
        $stored = $store->monitors()[$name] ?? null;
        if ($stored !== null) {
            return $stored;
        }
        $configuration = $config->networkDefinitions()[$name] ?? null;
        if ($configuration === null) {
            throw new RuntimeException('Unknown network');
        }
        return ['configuration' => $configuration, 'mode' => 'cli', 'enabled' => false];
    }

    /** @return array<string,mixed> */
    public static function runOnce(Config $config, SqliteStore $store, string $name, ?string $scope = null, ?string $channel = null): array
    {
        $definition = self::definition($config, $store, $name);
        $partial = ($scope !== null && $scope !== 'all') || $channel !== null;
        if ($scope !== null) {
            $definition['configuration']['scope'] = $scope;
        }
        if ($channel !== null) {
            $definition['configuration']['channels'] = [$channel];
        }
        $startedAt = microtime(true);
        $previous = [];
        foreach ($store->statuses() as $status) {
            if ($status['network'] === $name) {
                $previous = $status['state'];
            }
        }
        $eta = (int) ($previous['duration_ms'] ?? $previous['eta_ms'] ?? 10000);
        $store->saveStatus($name, array_merge($previous, [
            'checking' => true, 'started_at' => $startedAt, 'eta_ms' => $eta, 'connected' => false,
        ]));
        $network = null;
        $client = null;
        try {
            $network = NetworkConfig::fromArray($name, $definition['configuration']);
            $password = Config::networkPassword($definition['configuration']);
            $client = new Client(
                $network,
                $password,
                static fn (string $type, ?string $channel, ?string $nick, ?string $detail) =>
                    $store->addEvent($name, $type, $channel, $nick, $detail),
                static function (): void {},
            );
            $client->run(true);
            $snapshot = $client->state()->snapshot();
            $snapshot['connected'] = false;
            $snapshot['observation'] = 'completed';
            $snapshot['error'] = null;
            $snapshot['duration_ms'] = (int) round((microtime(true) - $startedAt) * 1000);
            $snapshot = CheckReport::record(
                $previous,
                $snapshot,
                $partial
                    ? CheckReport::merge((array) ($previous['checks'] ?? []), CheckReport::build($network, $client->progress(), $snapshot, null))
                    : CheckReport::build($network, $client->progress(), $snapshot, null),
                $snapshot['duration_ms'],
                true,
            );
            $store->saveStatus($name, $snapshot);
            return $snapshot;
        } catch (Throwable $e) {
            $duration = (int) round((microtime(true) - $startedAt) * 1000);
            $failed = [
                'connected' => false, 'observation' => 'failed', 'error' => $e->getMessage(), 'users' => [], 'channels' => [],
                'duration_ms' => $duration,
            ];
            $steps = $network === null || $client === null
                ? [['key' => 'connect', 'label' => 'Connected to the server', 'status' => 'fail', 'detail' => $e->getMessage()]]
                : CheckReport::build($network, $client->progress(), $client->state()->snapshot(), $e->getMessage());
            $store->saveStatus($name, CheckReport::record($previous, $failed, $partial ? CheckReport::merge((array) ($previous['checks'] ?? []), $steps) : $steps, $duration, true));
            $store->addEvent($name, 'error', null, null, $e->getMessage());
            throw $e;
        }
    }
}
