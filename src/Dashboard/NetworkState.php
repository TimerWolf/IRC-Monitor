<?php
declare(strict_types=1);

namespace IrcMonitor\Dashboard;

/** Turns a stored status record into what the dashboard shows for one network. */
final class NetworkState
{
    public const STALE_SECONDS = 30;
    public const CHECK_TIMEOUT_SECONDS = 180;
    public const DEFAULT_ETA_MS = 10000;

    /**
     * @param array{updated_at:int,state:array<string,mixed>}|null $status
     * @return array{key:string,label:string,detail:string,updated_at:?int,started_at:?float,eta_ms:int,duration_ms:?int,channels:int,users:int,steps:list<array<string,mixed>>,history:list<array<string,mixed>>,passed:int,total:int}
     */
    public static function describe(?array $status, bool $enabled, int $now): array
    {
        $state = $status['state'] ?? [];
        $updatedAt = $status['updated_at'] ?? null;
        $result = [
            'key' => 'unknown',
            'label' => 'Not checked',
            'detail' => 'No status yet',
            'updated_at' => $updatedAt,
            'started_at' => null,
            'eta_ms' => (int) ($state['eta_ms'] ?? self::DEFAULT_ETA_MS),
            'duration_ms' => isset($state['duration_ms']) ? (int) $state['duration_ms'] : null,
            'channels' => count((array) ($state['channels'] ?? [])),
            'users' => count((array) ($state['users'] ?? [])),
            'steps' => array_values((array) ($state['checks'] ?? [])),
            'history' => array_map(
                static fn (array $run): array => $run + ['at_text' => date('Y-m-d H:i:s', (int) ($run['at'] ?? 0))],
                array_values((array) ($state['history'] ?? [])),
            ),
            'passed' => 0,
            'total' => 0,
        ];
        $summary = CheckReport::summarise($result['steps']);
        $result['passed'] = $summary['passed'];
        $result['total'] = $summary['total'];
        $error = isset($state['error']) && is_string($state['error']) && $state['error'] !== '' ? $state['error'] : null;

        if (!empty($state['checking']) && isset($state['started_at'])
            && $now - (float) $state['started_at'] <= self::CHECK_TIMEOUT_SECONDS) {
            $result['key'] = 'checking';
            $result['label'] = 'Checking';
            $result['detail'] = 'Connecting to the network';
            $result['started_at'] = (float) $state['started_at'];
            $result['duration_ms'] = null;
        } elseif (!empty($state['connected']) && $updatedAt !== null && $now - $updatedAt <= self::STALE_SECONDS) {
            $result['key'] = 'up';
            $result['label'] = 'Up';
            $result['detail'] = 'Connected';
            self::applyChecks($result, $summary);
        } elseif (!empty($state['connected'])) {
            $result['key'] = 'down';
            $result['label'] = 'Down';
            $result['detail'] = 'No update for ' . ($updatedAt === null ? 'a while' : ($now - $updatedAt) . ' s');
        } elseif (!empty($state['restored'])) {
            $result['key'] = 'down';
            $result['label'] = 'Down';
            $result['detail'] = 'Restored from backup; not connected';
        } elseif (($state['observation'] ?? '') === 'completed') {
            $result['key'] = 'up';
            $result['label'] = 'Up';
            $result['detail'] = 'Last check succeeded';
            self::applyChecks($result, $summary);
        } elseif ($error !== null) {
            $result['key'] = 'down';
            $result['label'] = 'Down';
            $result['detail'] = $error;
        } elseif ($enabled) {
            $result['key'] = 'checking';
            $result['label'] = 'Starting';
            $result['detail'] = 'Waiting for the worker to connect';
        } elseif ($status !== null) {
            $result['key'] = 'down';
            $result['label'] = 'Down';
            $result['detail'] = 'Not connected';
        }

        return $result;
    }

    /**
     * @param array<string,mixed> $result
     * @param array{passed:int,failed:int,waiting:int,skipped:int,total:int,first_failure:?string} $summary
     */
    private static function applyChecks(array &$result, array $summary): void
    {
        if ($summary['total'] === 0) {
            return;
        }
        if ($summary['failed'] > 0) {
            $result['key'] = 'down';
            $result['label'] = 'Down';
            $result['detail'] = (string) $summary['first_failure'];
        } elseif ($summary['skipped'] > 0) {
            $result['key'] = 'down';
            $result['label'] = 'Down';
            $result['detail'] = $summary['skipped'] . ' of ' . $summary['total'] . ' checks could not be performed';
        } elseif ($summary['waiting'] > 0) {
            $result['detail'] = $summary['passed'] . '/' . $summary['total'] . ' checks passed, waiting for the rest';
        } else {
            $result['detail'] = 'All ' . $summary['total'] . ' checks passed';
        }
    }
}
