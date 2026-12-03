<?php
declare(strict_types=1);

namespace IrcMonitor;

use InvalidArgumentException;
use IrcMonitor\Irc\NetworkConfig;
use RuntimeException;

/**
 * Loads the PHP config file. The file is rejected when group or others can write it, or when
 * others can read it. Secrets (SASL passwords) live in separate files referenced from the config,
 * so the web dashboard never needs them.
 */
final class Config
{
    private const DEFAULT_IDLE_TIMEOUT = 1800;
    private const MIN_IDLE_TIMEOUT = 300;

    /** @param array<string,mixed> $data */
    private function __construct(
        private readonly array $data,
        private readonly string $path,
    ) {
    }

    public static function defaultPath(): string
    {
        $env = getenv('IRCMONITOR_CONFIG');
        if (is_string($env) && $env !== '') {
            return $env;
        }
        return dirname(__DIR__) . '/.config/ircmonitor/config.php';
    }

    public static function load(?string $path = null): self
    {
        $path ??= self::defaultPath();
        self::assertSecureFile($path, 0027, 'config file');

        $data = require $path;
        if (!is_array($data)) {
            throw new ConfigException('Config file must return an array');
        }

        return new self($data, $path);
    }

    public function path(): string
    {
        return $this->path;
    }

    public function databasePath(): string
    {
        $configured = $this->data['database'] ?? null;
        if (is_string($configured) && $configured !== '') {
            return $configured;
        }
        return dirname($this->path) . '/ircmonitor.sqlite';
    }

    /** @return array<string,NetworkConfig> */
    public function networks(): array
    {
        $networks = [];
        foreach ($this->networkDefinitions() as $name => $network) {
            $networks[(string) $name] = NetworkConfig::fromArray((string) $name, $network);
        }

        return $networks;
    }

    /** @return array<string,array<string,mixed>> */
    public function networkDefinitions(): array
    {
        $networks = [];
        foreach ((array) ($this->data['networks'] ?? []) as $name => $network) {
            if (!is_array($network)) {
                throw new InvalidArgumentException('Network "' . $name . '" must be an array');
            }
            $networks[(string) $name] = $network;
        }
        return $networks;
    }

    /** Reads the SASL password from the file referenced by the network, or null when unset. */
    public function saslPassword(string $network): ?string
    {
        return self::networkPassword($this->data['networks'][$network] ?? []);
    }

    /** @param array<string,mixed> $network */
    public static function saslEnabled(array $network): bool
    {
        if (array_key_exists('sasl_enabled', $network)) {
            if (!is_bool($network['sasl_enabled'])) {
                throw new InvalidArgumentException('SASL setting must be a boolean');
            }
            return $network['sasl_enabled'];
        }
        return is_string($network['sasl_password_file'] ?? null) && $network['sasl_password_file'] !== '';
    }

    /** @param array<string,mixed> $network */
    public static function networkPassword(array $network): ?string
    {
        if (!self::saslEnabled($network)) {
            return null;
        }
        if (is_string($network['sasl_password'] ?? null) && $network['sasl_password'] !== '') {
            return $network['sasl_password'];
        }
        $path = $network['sasl_password_file'] ?? null;
        if (!is_string($path) || $path === '') {
            throw new ConfigException('SASL is enabled but no password or password file is configured');
        }
        return self::readSaslPassword($path);
    }

    public static function readSaslPassword(mixed $entry): ?string
    {
        if (!is_string($entry) || $entry === '') {
            return null;
        }
        self::assertSecureFile($entry, 0077, 'SASL password file');
        $secret = file_get_contents($entry);
        if ($secret === false) {
            throw new RuntimeException('Cannot read SASL password file');
        }
        if ($secret === '') {
            throw new RuntimeException('SASL password file is empty');
        }

        return $secret;
    }

    public function dashboardPasswordHash(): ?string
    {
        $hash = $this->data['dashboard']['password_hash'] ?? null;

        return is_string($hash) && $hash !== '' ? $hash : null;
    }

    public function idleTimeout(): int
    {
        $value = (int) ($this->data['dashboard']['idle_timeout'] ?? self::DEFAULT_IDLE_TIMEOUT);

        return max(self::MIN_IDLE_TIMEOUT, $value);
    }

    /** Refuses files with any permission bit set in $forbiddenMask. */
    private static function assertSecureFile(string $path, int $forbiddenMask, string $label): void
    {
        if (!is_file($path)) {
            throw new ConfigException(ucfirst($label) . ' not found');
        }
        if (!is_readable($path)) {
            throw new ConfigException(ucfirst($label) . ' is not readable by the PHP process');
        }
        $perms = fileperms($path);
        if ($perms === false || ($perms & $forbiddenMask) !== 0) {
            throw new ConfigException(ucfirst($label) . ' has too-open permissions');
        }
    }
}
