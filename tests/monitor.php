<?php
declare(strict_types=1);

require __DIR__ . '/../bootstrap.php';

use IrcMonitor\Config;
use IrcMonitor\Irc\ProtocolException;
use IrcMonitor\Monitor;
use IrcMonitor\Storage\SqliteStore;

$path = tempnam(sys_get_temp_dir(), 'irc-integration-');
if ($path === false || !unlink($path) || !mkdir($path, 0700)) {
    throw new RuntimeException('Cannot create integration test directory');
}
$pid = null;
$worker = null;
try {
    $sslConfig = $path . '/openssl.cnf';
    file_put_contents($sslConfig, "[req]\ndistinguished_name=dn\n[dn]\n[v3_req]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=CA:TRUE\nkeyUsage=digitalSignature,keyEncipherment,keyCertSign\n");
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $options = ['config' => $sslConfig, 'digest_alg' => 'sha256', 'x509_extensions' => 'v3_req'];
    $csr = $key === false ? false : openssl_csr_new(['commonName' => '127.0.0.1'], $key, $options);
    $cert = $csr === false ? false : openssl_csr_sign($csr, null, $key, 1, $options);
    if ($cert === false || !openssl_x509_export($cert, $certPem) || !openssl_pkey_export($key, $keyPem)) {
        throw new RuntimeException('Cannot create test certificate: ' . openssl_error_string());
    }
    file_put_contents($path . '/ca.pem', $certPem);
    file_put_contents($path . '/server.pem', $certPem . $keyPem);
    chmod($path . '/server.pem', 0600);
    $context = stream_context_create(['ssl' => ['local_cert' => $path . '/server.pem', 'allow_self_signed' => true]]);
    $server = stream_socket_server('tcp://127.0.0.1:0', $errno, $error, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $context);
    if ($server === false) {
        throw new RuntimeException('Cannot create test listener: ' . $error);
    }
    $address = stream_socket_get_name($server, false);
    $port = (int) substr(strrchr($address, ':'), 1);
    $configPath = $path . '/config.php';
    file_put_contents($configPath, '<?php return ' . var_export([
        'database' => $path . '/monitor.sqlite',
        'networks' => ['test' => [
            'host' => '127.0.0.1', 'port' => $port, 'nick' => 'Nick', 'username' => 'nick',
            'realname' => 'Test', 'channels' => ['#test'], 'allow_heartbeat_fallback' => true,
            'ca_file' => $path . '/ca.pem',
        ]],
        'dashboard' => ['password_hash' => password_hash('integration-test-password', PASSWORD_DEFAULT)],
    ], true) . ';');
    chmod($configPath, 0600);
    $pid = pcntl_fork();
    if ($pid === -1) {
        throw new RuntimeException('Cannot fork test server');
    }
    if ($pid === 0) {
        for ($attempt = 0; $attempt < 5; $attempt++) {
            $peer = stream_socket_accept($server, 15);
            if ($peer === false || stream_socket_enable_crypto($peer, true, STREAM_CRYPTO_METHOD_TLS_SERVER) !== true) {
                exit(2);
            }
            stream_set_timeout($peer, 30);
            while (($line = fgets($peer)) !== false) {
                $line = rtrim($line, "\r\n");
                if ($line === 'CAP LS 302') {
                    fwrite($peer, ":server CAP * LS :message-tags\r\n");
                } elseif ($line === 'CAP REQ :message-tags') {
                    fwrite($peer, ":server CAP Nick ACK :message-tags\r\n");
                } elseif ($line === 'CAP END') {
                    fwrite($peer, ":server 001 Nick :Welcome\r\n");
                } elseif ($line === 'JOIN #test') {
                    fwrite($peer, $attempt === 2
                        ? ":server 473 Nick #test :Invite only\r\n"
                        : ":Nick!u@host JOIN #test\r\n:server 353 Nick = #test :@Nick Alice\r\n:server 366 Nick #test :End of NAMES\r\n");
                } elseif (str_starts_with($line, 'QUIT')) {
                    break;
                }
            }
            fclose($peer);
        }
        fclose($server);
        exit(0);
    }
    fclose($server);
    $process = proc_open([PHP_BINARY, __DIR__ . '/../bin/check.php', 'test'], [
        ['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w'],
    ], $pipes, null, ['IRCMONITOR_CONFIG' => $configPath]);
    if (!is_resource($process)) {
        throw new RuntimeException('Cannot start CLI check');
    }
    fclose($pipes[0]);
    $output = stream_get_contents($pipes[1]);
    $errors = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    if (proc_close($process) !== 0) {
        throw new RuntimeException('CLI check failed: ' . $errors);
    }
    $result = json_decode($output, true, 512, JSON_THROW_ON_ERROR);
    if (($result['observation'] ?? null) !== 'completed' || count($result['channels']['#test']['users'] ?? []) !== 2) {
        throw new RuntimeException('CLI did not return the channel snapshot');
    }
    $config = Config::load($configPath);
    $store = new SqliteStore($config->databasePath());
    $status = $store->statuses()[0] ?? null;
    if (($status['state']['observation'] ?? null) !== 'completed') {
        throw new RuntimeException('CLI did not persist the snapshot');
    }
    $result = Monitor::runOnce($config, $store, 'test');
    if (($result['observation'] ?? null) !== 'completed' || count($result['channels']['#test']['users'] ?? []) !== 2) {
        throw new RuntimeException('PHP request did not return the channel snapshot');
    }
    try {
        Monitor::runOnce($config, $store, 'test');
        throw new RuntimeException('Failed channel join was accepted');
    } catch (ProtocolException $e) {
        if (!str_contains($e->getMessage(), '473')) {
            throw $e;
        }
    }
    if (($store->statuses()[0]['state']['observation'] ?? null) !== 'failed') {
        throw new RuntimeException('Failed channel join was not recorded');
    }
    $definition = $config->networkDefinitions()['test'];
    $store->saveMonitor('test', $definition, 'request', false);
    $script = '$_SERVER["HTTPS"]="on"; $_SERVER["REQUEST_METHOD"]="POST"; $_SERVER["REQUEST_URI"]="/";'
        . 'session_name("IRCMONITOR_SID"); session_id($argv[2]); session_start();'
        . '$_SESSION=["user"=>"admin", "last_seen"=>time(), "csrf"=>"test-token"]; session_write_close();'
        . '$_POST=["csrf"=>"test-token", "action"=>"run_once", "name"=>"test"];'
        . 'register_shutdown_function(static function (): void {'
        . 'fwrite(STDERR, "\nHTTP_STATUS=" . http_response_code() . " FLASH=" . ($_SESSION["flash"] ?? ""));'
        . '}); require $argv[1];';
    $request = proc_open([PHP_BINARY, '-d', 'session.save_path=' . $path, '-r', $script,
        __DIR__ . '/../public/index.php', bin2hex(random_bytes(16))], [
        ['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w'],
    ], $requestPipes, null, ['IRCMONITOR_CONFIG' => $configPath]);
    if (!is_resource($request)) {
        throw new RuntimeException('Cannot start test dashboard request');
    }
    fclose($requestPipes[0]);
    $requestOutput = stream_get_contents($requestPipes[1]);
    $requestErrors = stream_get_contents($requestPipes[2]);
    fclose($requestPipes[1]);
    fclose($requestPipes[2]);
    if (proc_close($request) !== 0 || !str_contains($requestErrors, 'HTTP_STATUS=303 FLASH=Check completed.')
        || ($store->statuses()[0]['state']['observation'] ?? null) !== 'completed') {
        throw new RuntimeException('Dashboard request failed: ' . $requestOutput . $requestErrors);
    }
    $store->saveMonitor('test', $definition, 'worker', true);
    $worker = proc_open([PHP_BINARY, __DIR__ . '/../bin/worker.php'], [
        ['pipe', 'r'], ['file', '/dev/null', 'a'], ['file', $path . '/worker.log', 'a'],
    ], $workerPipes, null, ['IRCMONITOR_CONFIG' => $configPath]);
    if (!is_resource($worker)) {
        throw new RuntimeException('Cannot start test worker');
    }
    fclose($workerPipes[0]);
    $deadline = microtime(true) + 18;
    do {
        usleep(200000);
        $state = $store->statuses()[0]['state'] ?? [];
    } while (empty($state['connected']) && microtime(true) < $deadline);
    if (empty($state['connected'])) {
        throw new RuntimeException('Worker did not connect and save its status: ' . file_get_contents($path . '/worker.log'));
    }
    $store->saveMonitor('test', $definition, 'worker', false);
    $deadline = microtime(true) + 12;
    do {
        usleep(200000);
        $state = $store->statuses()[0]['state'] ?? [];
    } while (!empty($state['connected']) && microtime(true) < $deadline);
    if (!empty($state['connected'])) {
        throw new RuntimeException('Worker did not stop the monitor');
    }
    proc_terminate($worker, SIGTERM);
    proc_close($worker);
    $worker = null;
    pcntl_waitpid($pid, $childStatus);
    $pid = null;
    if (!pcntl_wifexited($childStatus) || pcntl_wexitstatus($childStatus) !== 0) {
        throw new RuntimeException('Test server failed');
    }
    echo "CLI, PHP request, worker start/stop, TLS, SQLite and failed-join integration tests passed\n";
} finally {
    if (is_resource($worker)) {
        proc_terminate($worker, SIGTERM);
        proc_close($worker);
    }
    if ($pid !== null && $pid > 0) {
        posix_kill($pid, SIGTERM);
        pcntl_waitpid($pid, $childStatus);
    }
    foreach (new DirectoryIterator($path) as $entry) {
        if (!$entry->isDot() && $entry->isFile()) {
            unlink($entry->getPathname());
        }
    }
    rmdir($path);
}
