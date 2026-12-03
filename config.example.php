<?php
// Copy this file to .config/ircmonitor/config.php and set permissions to
// 0640 (or 0600). Set IRCMONITOR_CONFIG to use a different location.
// Prefer a location outside the web root for production deployments.
// Secrets are never stored here: the SASL password lives in its own file.

declare(strict_types=1);

return [
    // SQLite database path. Must be writable by the monitor and the web user.
    'database' => null,

    'networks' => [
        'linknet' => [
            'host' => 'irc.link-net.org',
            'port' => 7000,
            'tls' => true,               // false permits unencrypted IRC traffic
            'nick' => 'Whiskey',
            'username' => 'Whiskey',
            'realname' => 'IRCMonitor',
            'channels' => ['#drr'],
            // SASL SCRAM-SHA-256 is mandatory when SASL is enabled.
            'sasl_username' => 'Whiskey',
            'sasl_enabled' => true,
            'sasl_password_file' => '/home/whiskey/.config/ircmonitor/linknet.sasl',
            // Only used when SASL is disabled.
            'allow_heartbeat_fallback' => false,
            // Optional CA bundle for servers with a private CA.
            // 'ca_file' => '/etc/ssl/certs/ca-certificates.crt',
        ],
    ],

    'dashboard' => [
        // Generate a password hash as described in README.md.
        'password_hash' => '',
        'idle_timeout' => 1800,          // seconds, minimum 300
    ],
];
