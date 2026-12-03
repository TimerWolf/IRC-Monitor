<?php
declare(strict_types=1);

require __DIR__ . '/../bootstrap.php';

use IrcMonitor\Irc\Connection;
use IrcMonitor\Irc\ConnectionException;
use IrcMonitor\Irc\NetworkConfig;

function listener(): array
{
    $server = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
    if ($server === false) {
        throw new RuntimeException('Cannot start local test server: ' . $error);
    }
    return [$server, (int) substr(strrchr(stream_socket_get_name($server, false), ':'), 1)];
}

[$server, $port] = listener();
$pid = pcntl_fork();
if ($pid === -1) {
    throw new RuntimeException('Cannot fork local test server');
}
if ($pid === 0) {
    $peer = stream_socket_accept($server, 5);
    if ($peer === false || fgets($peer) !== "PING :test\r\n") {
        exit(1);
    }
    fwrite($peer, "PONG :test\r\n");
    fclose($peer);
    fclose($server);
    exit(0);
}
fclose($server);
try {
    $config = new NetworkConfig('test', '127.0.0.1', $port, 'Nick', 'nick', 'Test', [], useTls: false);
    $connection = new Connection($config);
    $connection->open(3);
    $connection->send('PING :test');
    if ($connection->readLines(3) !== ['PONG :test']) {
        throw new RuntimeException('Plaintext transport did not exchange IRC lines');
    }
    $connection->close();
    pcntl_waitpid($pid, $status);
    $pid = null;
    if (!pcntl_wifexited($status) || pcntl_wexitstatus($status) !== 0) {
        throw new RuntimeException('Plaintext test server failed');
    }
} finally {
    if ($pid !== null) {
        posix_kill($pid, SIGTERM);
        pcntl_waitpid($pid, $status);
    }
}

[$server, $port] = listener();
$pid = pcntl_fork();
if ($pid === -1) {
    throw new RuntimeException('Cannot fork local test server');
}
if ($pid === 0) {
    $peer = stream_socket_accept($server, 5);
    if ($peer === false) {
        exit(1);
    }
    fwrite($peer, ":server NOTICE * :Plain IRC, not TLS\r\n");
    fclose($peer);
    fclose($server);
    exit(0);
}
fclose($server);
try {
    $config = new NetworkConfig('test', '127.0.0.1', $port, 'Nick', 'nick', 'Test', []);
    try {
        (new Connection($config))->open(3);
        throw new RuntimeException('TLS unexpectedly accepted a plaintext server');
    } catch (ConnectionException $e) {
        if (!str_contains($e->getMessage(), 'SSL operation failed')) {
            throw new RuntimeException('TLS error did not include the underlying diagnostic: ' . $e->getMessage(), 0, $e);
        }
    }
    pcntl_waitpid($pid, $status);
    $pid = null;
    if (!pcntl_wifexited($status) || pcntl_wexitstatus($status) !== 0) {
        throw new RuntimeException('TLS diagnostic test server failed');
    }
} finally {
    if ($pid !== null) {
        posix_kill($pid, SIGTERM);
        pcntl_waitpid($pid, $status);
    }
}
echo "Plaintext transport and TLS failure diagnostics passed\n";
