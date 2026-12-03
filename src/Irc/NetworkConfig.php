<?php
declare(strict_types=1);

namespace IrcMonitor\Irc;

use InvalidArgumentException;

final class NetworkConfig
{
    public const SCOPE_ALL = 'all';
    /** What a check is judged on: everything, only the connection, connection + channels, or connection + watched user. */
    public const SCOPES = ['all', 'network', 'channel', 'user'];

    private const HOST_PATTERN = '/^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/';
    private const NICK_PATTERN = '/^[A-Za-z\[\]\\\\`_^{|}][A-Za-z0-9\[\]\\\\`_^{|}-]{0,29}$/';
    private const CHANNEL_PATTERN = '/^[#&][^\x00-\x20\x7F,:]{1,49}$/';

    /** @param list<string> $channels */
    public function __construct(
        public readonly string $name,
        public readonly string $host,
        public readonly int $port,
        public readonly string $nick,
        public readonly string $username,
        public readonly string $realname,
        public readonly array $channels,
        public readonly ?string $saslUsername = null,
        public readonly bool $allowHeartbeatFallback = false,
        public readonly ?string $caFile = null,
        public readonly bool $useTls = true,
        public readonly bool $verifyCertificate = true,
        #[\SensitiveParameter] public readonly ?string $serverPassword = null,
        public readonly ?string $watchNick = null,
        public readonly bool $watchCaseSensitive = false,
        public readonly string $scope = self::SCOPE_ALL,
    ) {
        if (!in_array($scope, self::SCOPES, true)) {
            throw new InvalidArgumentException('Invalid check scope');
        }
        if (preg_match('/^[A-Za-z0-9_-]{1,64}$/', $name) !== 1) {
            throw new InvalidArgumentException('Invalid network name');
        }
        if (preg_match(self::HOST_PATTERN, $host) !== 1) {
            throw new InvalidArgumentException('Invalid host name');
        }
        if ($port < 1 || $port > 65535) {
            throw new InvalidArgumentException('Invalid port');
        }
        if (preg_match(self::NICK_PATTERN, $nick) !== 1) {
            throw new InvalidArgumentException('Invalid nick');
        }
        if (preg_match('/^[A-Za-z0-9._-]{1,32}$/', $username) !== 1) {
            throw new InvalidArgumentException('Invalid username');
        }
        if ($realname === '' || strlen($realname) > 100 || preg_match('/[\x00-\x1F]/', $realname) === 1) {
            throw new InvalidArgumentException('Invalid realname');
        }
        foreach ($channels as $channel) {
            if (preg_match(self::CHANNEL_PATTERN, $channel) !== 1) {
                throw new InvalidArgumentException('Invalid channel name: ' . $channel);
            }
        }
        if ($watchNick !== null && preg_match(self::NICK_PATTERN, $watchNick) !== 1) {
            throw new InvalidArgumentException('Invalid user to look for');
        }
        if ($serverPassword !== null
            && ($serverPassword === '' || strlen($serverPassword) > 100 || preg_match('/[\x00-\x20\x7F]/', $serverPassword) === 1)) {
            throw new InvalidArgumentException('Invalid server password');
        }
        if ($useTls && $caFile !== null && !is_file($caFile)) {
            throw new InvalidArgumentException('CA file not found');
        }
    }

    /** @param array<string,mixed> $data */
    public static function fromArray(string $name, array $data): self
    {
        if (isset($data['tls']) && !is_bool($data['tls'])) {
            throw new InvalidArgumentException('TLS setting must be a boolean');
        }
        if (isset($data['tls_verify']) && !is_bool($data['tls_verify'])) {
            throw new InvalidArgumentException('Certificate verification setting must be a boolean');
        }
        if (isset($data['watch_case_sensitive']) && !is_bool($data['watch_case_sensitive'])) {
            throw new InvalidArgumentException('Case sensitivity setting must be a boolean');
        }
        if (isset($data['network']) && (!is_string($data['network']) || preg_match('/^[A-Za-z0-9_-]{1,64}$/', $data['network']) !== 1)) {
            throw new InvalidArgumentException('Invalid network name');
        }
        if (isset($data['subnetwork']) && (!is_string($data['subnetwork']) || preg_match('/^[A-Za-z0-9_-]{1,64}$/', $data['subnetwork']) !== 1)) {
            throw new InvalidArgumentException('Invalid network name');
        }
        if (isset($data['kind']) && !in_array($data['kind'], ['user', 'bot'], true)) {
            throw new InvalidArgumentException('Type must be user or bot');
        }
        $host = (string) ($data['host'] ?? '');
        $port = (int) ($data['port'] ?? 6697);
        $channels = array_values(array_map('strval', (array) ($data['channels'] ?? [])));
        $scope = (string) ($data['scope'] ?? self::SCOPE_ALL);
        if ($scope === 'network') {
            $channels = [];
        }

        return new self(
            name: $name,
            host: $host,
            port: $port,
            nick: (string) ($data['nick'] ?? ''),
            username: (string) ($data['username'] ?? ($data['nick'] ?? '')),
            realname: (string) ($data['realname'] ?? 'IRCMonitor'),
            channels: $channels,
            saslUsername: isset($data['sasl_username']) ? (string) $data['sasl_username'] : null,
            allowHeartbeatFallback: (bool) ($data['allow_heartbeat_fallback'] ?? false),
            caFile: isset($data['ca_file']) ? (string) $data['ca_file'] : null,
            useTls: $data['tls'] ?? true,
            verifyCertificate: $data['tls_verify'] ?? true,
            serverPassword: isset($data['server_password']) && $data['server_password'] !== '' ? (string) $data['server_password'] : null,
            watchNick: isset($data['watch_nick']) && $data['watch_nick'] !== '' ? (string) $data['watch_nick'] : null,
            watchCaseSensitive: $data['watch_case_sensitive'] ?? false,
            scope: $scope,
        );
    }
}
