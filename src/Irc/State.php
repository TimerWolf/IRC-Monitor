<?php
declare(strict_types=1);

namespace IrcMonitor\Irc;

/** In-memory view of channels and users, keyed by lowercase name. */
final class State
{
    /** @var array<string,array{name:string,users:array<string,string>,modes:array<string,true>}> */
    private array $channels = [];
    /** @var array<string,array{nick:string,account:?string,away:bool,channels:array<string,true>}> */
    private array $users = [];

    public function __construct(private string $selfNick = '')
    {
    }

    public function setSelfNick(string $nick): void
    {
        $this->selfNick = $nick;
    }

    public function isSelf(string $nick): bool
    {
        return strtolower($nick) === strtolower($this->selfNick);
    }

    public function joinChannel(string $channel): void
    {
        $key = strtolower($channel);
        $this->channels[$key] ??= ['name' => $channel, 'users' => [], 'modes' => []];
    }

    /** @param string $prefixModes status mode letters such as "o" or "v" */
    public function addUser(string $channel, string $nick, string $prefixModes = ''): void
    {
        $key = strtolower($channel);
        $this->joinChannel($channel);
        $this->channels[$key]['users'][strtolower($nick)] = $prefixModes;
        $this->ensureUser($nick);
        $this->users[strtolower($nick)]['channels'][$key] = true;
    }

    public function setUserMode(string $channel, string $nick, string $mode, bool $adding): void
    {
        $key = strtolower($channel);
        $nickKey = strtolower($nick);
        if (!isset($this->channels[$key]['users'][$nickKey])) {
            return;
        }
        $modes = str_replace($mode, '', $this->channels[$key]['users'][$nickKey]);
        $this->channels[$key]['users'][$nickKey] = $adding ? $modes . $mode : $modes;
    }

    public function removeUser(string $channel, string $nick): void
    {
        $key = strtolower($channel);
        $nickKey = strtolower($nick);
        unset($this->channels[$key]['users'][$nickKey]);
        unset($this->users[$nickKey]['channels'][$key]);
        $this->pruneUser($nickKey);
    }

    public function removeNickEverywhere(string $nick): void
    {
        $nickKey = strtolower($nick);
        foreach ($this->channels as $key => $_) {
            unset($this->channels[$key]['users'][$nickKey]);
        }
        unset($this->users[$nickKey]);
    }

    public function renameNick(string $old, string $new): void
    {
        $oldKey = strtolower($old);
        $newKey = strtolower($new);
        $isSelf = $this->isSelf($old);
        if (!isset($this->users[$oldKey])) {
            if ($isSelf) {
                $this->setSelfNick($new);
            }
            return;
        }
        $entry = $this->users[$oldKey];
        $entry['nick'] = $new;
        unset($this->users[$oldKey]);
        $this->users[$newKey] = $entry;
        foreach ($this->channels as $key => $channel) {
            if (array_key_exists($oldKey, $channel['users'])) {
                unset($this->channels[$key]['users'][$oldKey]);
                $this->channels[$key]['users'][$newKey] = $channel['users'][$oldKey];
            }
        }
        if ($isSelf) {
            $this->setSelfNick($new);
        }
    }

    public function removeChannel(string $channel): void
    {
        $key = strtolower($channel);
        if (!isset($this->channels[$key])) {
            return;
        }
        foreach (array_keys($this->channels[$key]['users']) as $nickKey) {
            unset($this->users[$nickKey]['channels'][$key]);
            $this->pruneUser($nickKey);
        }
        unset($this->channels[$key]);
    }

    public function setAccount(string $nick, ?string $account): void
    {
        $this->ensureUser($nick);
        $this->users[strtolower($nick)]['account'] = $account;
    }

    public function setAway(string $nick, bool $away): void
    {
        $this->ensureUser($nick);
        $this->users[strtolower($nick)]['away'] = $away;
    }

    public function addMode(string $channel, string $mode): void
    {
        $this->joinChannel($channel);
        $this->channels[strtolower($channel)]['modes'][$mode] = true;
    }

    public function removeMode(string $channel, string $mode): void
    {
        $this->joinChannel($channel);
        unset($this->channels[strtolower($channel)]['modes'][$mode]);
    }

    /** @return array<string,mixed> */
    public function snapshot(): array
    {
        $channels = [];
        foreach ($this->channels as $channel) {
            $channels[$channel['name']] = [
                'modes' => implode('', array_keys($channel['modes'])),
                'users' => array_map(
                    fn (string $nickKey): array => [
                        'nick' => $this->users[$nickKey]['nick'] ?? $nickKey,
                        'modes' => $channel['users'][$nickKey],
                    ],
                    array_keys($channel['users']),
                ),
            ];
        }
        $users = [];
        foreach ($this->users as $user) {
            $users[$user['nick']] = [
                'account' => $user['account'],
                'away' => $user['away'],
                'channels' => array_map(fn (string $key): string => $this->channels[$key]['name'] ?? $key, array_keys($user['channels'])),
            ];
        }
        ksort($channels);
        ksort($users);

        return ['channels' => $channels, 'users' => $users];
    }

    private function ensureUser(string $nick): void
    {
        $key = strtolower($nick);
        $this->users[$key] ??= ['nick' => $nick, 'account' => null, 'away' => false, 'channels' => []];
    }

    private function pruneUser(string $nickKey): void
    {
        if (isset($this->users[$nickKey]) && $this->users[$nickKey]['channels'] === []) {
            unset($this->users[$nickKey]);
        }
    }
}
