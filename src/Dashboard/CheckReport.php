<?php
declare(strict_types=1);

namespace IrcMonitor\Dashboard;

use IrcMonitor\Irc\NetworkConfig;

/** Evaluates what a check proved, one step at a time, and keeps a short history of the runs. */
final class CheckReport
{
    public const HISTORY_LIMIT = 25;

    /**
     * @param array{socket:bool,registered:bool,pending:list<string>} $progress
     * @param array<string,mixed> $snapshot
     * @return list<array{key:string,label:string,status:string,detail:string}>
     */
    public static function build(NetworkConfig $config, array $progress, array $snapshot, ?string $error): array
    {
        $steps = [];
        $address = $config->host . ':' . $config->port;
        if ($progress['socket']) {
            $steps[] = self::step('connect', 'Connected to ' . $address, 'ok', 'Connection established');
        } else {
            $steps[] = self::step('connect', 'Connected to ' . $address, $error === null ? 'wait' : 'fail', $error ?? 'Connecting');
        }

        if ($progress['registered']) {
            $steps[] = self::step('register', 'Logged in to the IRC network', 'ok', 'Server accepted the registration');
        } elseif (!$progress['socket']) {
            $steps[] = self::step('register', 'Logged in to the IRC network', 'skip', 'Not reached');
        } else {
            $steps[] = self::step('register', 'Logged in to the IRC network', $error === null ? 'wait' : 'fail', $error ?? 'Waiting for the server welcome');
        }

        $channels = [];
        foreach ((array) ($snapshot['channels'] ?? []) as $name => $info) {
            $channels[strtolower((string) $name)] = (array) $info;
        }
        $watch = $config->watchNick ?? $config->nick;

        foreach ($config->channels as $channel) {
            $info = $channels[strtolower($channel)] ?? null;
            $pending = in_array(strtolower($channel), array_map('strtolower', $progress['pending']), true);
            if ($info !== null && !$pending) {
                $steps[] = self::step('channel', 'In channel ' . $channel, 'ok', 'Channel member list received', $channel);
                $present = false;
                foreach ((array) ($info['users'] ?? []) as $user) {
                    $nick = (string) ($user['nick'] ?? '');
                    if ($config->watchCaseSensitive ? $nick === $watch : strtolower($nick) === strtolower($watch)) {
                        $present = true;
                        break;
                    }
                }
                $steps[] = self::step(
                    'user',
                    'User ' . $watch . ' in ' . $channel,
                    $present ? 'ok' : 'fail',
                    $present ? 'User is in the channel' : ('User not found in the channel' . ($config->watchCaseSensitive ? ' (case sensitive)' : '')),
                    $channel,
                );
            } elseif (!$progress['registered']) {
                $steps[] = self::step('channel', 'In channel ' . $channel, 'skip', 'Not reached', $channel);
                $steps[] = self::step('user', 'User ' . $watch . ' in ' . $channel, 'skip', 'Not reached', $channel);
            } elseif ($error === null) {
                $steps[] = self::step('channel', 'In channel ' . $channel, 'wait', 'Waiting for the member list', $channel);
                $steps[] = self::step('user', 'User ' . $watch . ' in ' . $channel, 'wait', 'Waiting for the member list', $channel);
            } else {
                $mentions = stripos($error, $channel) !== false;
                $steps[] = self::step('channel', 'In channel ' . $channel, 'fail', $mentions ? $error : 'Not joined (' . $error . ')', $channel);
                $steps[] = self::step('user', 'User ' . $watch . ' in ' . $channel, 'skip', 'Channel not joined', $channel);
            }
        }

        $keep = match ($config->scope) {
            'network' => ['connect', 'register'],
            'channel' => ['connect', 'register', 'channel'],
            'user' => ['connect', 'register', 'user'],
            default => null,
        };

        return $keep === null ? $steps : array_values(array_filter($steps, static fn (array $step): bool => in_array($step['key'], $keep, true)));
    }

    /**
     * Combines the steps of a partial run with the earlier result: new steps replace old ones with
     * the same key and channel, the rest is kept unless the connection itself failed.
     *
     * @param list<array<string,mixed>> $previous
     * @param list<array<string,mixed>> $new
     * @return list<array<string,mixed>>
     */
    public static function merge(array $previous, array $new): array
    {
        $id = static fn (array $step): string => $step['key'] . '|' . strtolower((string) ($step['channel'] ?? ''));
        foreach ($new as $step) {
            if ($step['key'] === 'connect' && $step['status'] !== 'ok') {
                return $new;
            }
        }
        $replaced = array_flip(array_map($id, $new));
        $kept = array_filter($previous, static fn (array $step): bool => !isset($replaced[$id($step)]));

        return array_values(array_merge($new, $kept));
    }

    /**
     * Adds the steps and a history entry to a status state. Unless $always is set, a run that
     * looks exactly like the previous one is not logged again (used by the continuous worker).
     *
     * @param array<string,mixed> $previous
     * @param array<string,mixed> $state
     * @param list<array{key:string,label:string,status:string,detail:string}> $steps
     * @return array<string,mixed>
     */
    public static function record(array $previous, array $state, array $steps, ?int $durationMs, bool $always): array
    {
        $history = array_values((array) ($previous['history'] ?? []));
        $entry = [
            'at' => time(),
            'duration_ms' => $durationMs,
            'ok' => self::summarise($steps)['passed'] === count($steps),
            'steps' => $steps,
        ];
        $signature = static fn (array $steps): string => json_encode(array_map(
            static fn (array $step): array => [$step['key'], $step['status'], $step['detail']],
            $steps,
        ), JSON_THROW_ON_ERROR);
        $last = $history[0] ?? null;
        if ($always || $last === null || $signature((array) $last['steps']) !== $signature($steps)) {
            array_unshift($history, $entry);
        }
        $state['checks'] = $steps;
        $state['history'] = array_slice($history, 0, self::HISTORY_LIMIT);

        return $state;
    }

    /**
     * @param list<array{key:string,label:string,status:string,detail:string}> $steps
     * @return array{passed:int,failed:int,waiting:int,skipped:int,total:int,first_failure:?string}
     */
    public static function summarise(array $steps): array
    {
        $counts = ['passed' => 0, 'failed' => 0, 'waiting' => 0, 'skipped' => 0, 'total' => count($steps), 'first_failure' => null];
        foreach ($steps as $step) {
            if ($step['status'] === 'ok') {
                $counts['passed']++;
            } elseif ($step['status'] === 'fail') {
                $counts['failed']++;
                $counts['first_failure'] ??= $step['label'] . ': ' . $step['detail'];
            } elseif ($step['status'] === 'wait') {
                $counts['waiting']++;
            } else {
                $counts['skipped']++;
            }
        }

        return $counts;
    }

    /** @return array{key:string,label:string,status:string,detail:string,channel?:string} */
    private static function step(string $key, string $label, string $status, string $detail, ?string $channel = null): array
    {
        $step = ['key' => $key, 'label' => $label, 'status' => $status, 'detail' => $detail];
        if ($channel !== null) {
            $step['channel'] = $channel;
        }

        return $step;
    }
}
