<?php
declare(strict_types=1);

require __DIR__ . '/../bootstrap.php';

use IrcMonitor\Config;
use IrcMonitor\Dashboard\CheckReport;
use IrcMonitor\Dashboard\NetworkState;
use IrcMonitor\ConfigException;
use IrcMonitor\Irc\AuthenticationException;
use IrcMonitor\Irc\Client;
use IrcMonitor\Irc\Connection;
use IrcMonitor\Irc\Message;
use IrcMonitor\Irc\NetworkConfig;
use IrcMonitor\Irc\ProtocolException;
use IrcMonitor\Irc\Sasl\ScramSha256;
use IrcMonitor\Irc\State;
use IrcMonitor\Storage\MonitorTransfer;
use IrcMonitor\Storage\ConnectionTest;
use IrcMonitor\Storage\SqliteStore;

$failures = 0;
$passes = 0;

function check(string $name, bool $condition): void
{
    global $failures, $passes;
    if ($condition) {
        $passes++;
        return;
    }
    $failures++;
    fwrite(STDERR, "FAIL: $name\n");
}

function throwsException(callable $fn, string $class): bool
{
    try {
        $fn();
    } catch (Throwable $e) {
        return $e instanceof $class;
    }
    return false;
}

/** @return array{string,string,int} */
function dashboardRequest(string $configPath): array
{
    $script = '$_SERVER["HTTPS"] = "on"; $_SERVER["REQUEST_METHOD"] = "GET";'
        . 'register_shutdown_function(static function (): void { fwrite(STDERR, "\nHTTP_STATUS=" . http_response_code()); });'
        . 'require $argv[1];';
    $process = proc_open(
        [PHP_BINARY, '-r', $script, __DIR__ . '/../public/index.php'],
        [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']],
        $pipes,
        null,
        ['IRCMONITOR_CONFIG' => $configPath],
    );
    if (!is_resource($process)) {
        throw new RuntimeException('Cannot start dashboard test');
    }
    fclose($pipes[0]);
    $output = stream_get_contents($pipes[1]);
    $errors = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return [$output, $errors, proc_close($process)];
}

/** @return array{string,string,int} */
function dashboardLogin(string $configPath, string $sessionDir, string $password): array
{
    $script = '$_SERVER["HTTPS"]="on"; $_SERVER["REQUEST_METHOD"]="POST"; $_SERVER["REQUEST_URI"]="/";'
        . 'session_name("IRCMONITOR_SID"); session_id($argv[2]); session_start();'
        . '$_SESSION["csrf"]="test-token"; session_write_close();'
        . '$_POST=["csrf"=>"test-token", "action"=>"login", "password"=>$argv[3]];'
        . 'register_shutdown_function(static function (): void {'
        . 'fwrite(STDERR, "\nHTTP_STATUS=" . http_response_code() . " AUTH=" . (isset($_SESSION["user"]) ? "yes" : "no"));'
        . '}); require $argv[1];';
    $process = proc_open(
        [PHP_BINARY, '-d', 'session.save_path=' . $sessionDir, '-r', $script,
            __DIR__ . '/../public/index.php', bin2hex(random_bytes(16)), $password],
        [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']],
        $pipes,
        null,
        ['IRCMONITOR_CONFIG' => $configPath],
    );
    if (!is_resource($process)) {
        throw new RuntimeException('Cannot start dashboard login test');
    }
    fclose($pipes[0]);
    $output = stream_get_contents($pipes[1]);
    $errors = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return [$output, $errors, proc_close($process)];
}

/** @param array<string,string> $data @return array{string,string,int} */
function dashboardAction(string $configPath, string $sessionDir, array $data, bool $authenticated): array
{
    $script = '$_SERVER["HTTPS"]="on"; $_SERVER["REQUEST_METHOD"]="POST"; $_SERVER["REQUEST_URI"]="/";'
        . 'session_name("IRCMONITOR_SID"); session_id($argv[2]); session_start();'
        . '$_SESSION["csrf"]="test-token"; $_SESSION["last_seen"]=time();'
        . 'if ($argv[4] === "yes") { $_SESSION["user"]="admin"; } session_write_close();'
        . '$_POST=json_decode($argv[3], true, 512, JSON_THROW_ON_ERROR);'
        . 'register_shutdown_function(static function (): void { fwrite(STDERR, "\nHTTP_STATUS=" . http_response_code() . " FLASH=" . ($_SESSION["flash"] ?? "")); });'
        . 'require $argv[1];';
    $process = proc_open(
        [PHP_BINARY, '-d', 'session.save_path=' . $sessionDir, '-r', $script,
            __DIR__ . '/../public/index.php', bin2hex(random_bytes(16)), json_encode($data, JSON_THROW_ON_ERROR),
            $authenticated ? 'yes' : 'no'],
        [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']],
        $pipes,
        null,
        ['IRCMONITOR_CONFIG' => $configPath],
    );
    if (!is_resource($process)) {
        throw new RuntimeException('Cannot start dashboard action test');
    }
    fclose($pipes[0]);
    $output = stream_get_contents($pipes[1]);
    $errors = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return [$output, $errors, proc_close($process)];
}

/** @return array{string,string,int} */
function dashboardPage(string $configPath, string $sessionDir, string $view = ''): array
{
    $script = '$_SERVER["HTTPS"]="on"; $_SERVER["REQUEST_METHOD"]="GET";'
        . '$_GET["view"]=$argv[3];'
        . 'session_name("IRCMONITOR_SID"); session_id($argv[2]); session_start();'
        . '$_SESSION=["user"=>"admin", "last_seen"=>time(), "csrf"=>"test-token"]; session_write_close();'
        . 'require $argv[1];';
    $process = proc_open(
        [PHP_BINARY, '-d', 'session.save_path=' . $sessionDir, '-r', $script,
            __DIR__ . '/../public/index.php', bin2hex(random_bytes(16)), $view],
        [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']],
        $pipes,
        null,
        ['IRCMONITOR_CONFIG' => $configPath],
    );
    if (!is_resource($process)) {
        throw new RuntimeException('Cannot start dashboard page test');
    }
    fclose($pipes[0]);
    $output = stream_get_contents($pipes[1]);
    $errors = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return [$output, $errors, proc_close($process)];
}

// SCRAM-SHA-256 test vector from RFC 7677, section 3.
$scram = new ScramSha256('user', 'pencil', 'rOprNGfwEbeRWgbNEkqO');
check('scram client-first', $scram->clientFirst() === 'n,,n=user,r=rOprNGfwEbeRWgbNEkqO');
$serverFirst = 'r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096';
check(
    'scram client-final proof',
    $scram->clientFinal($serverFirst)
        === 'c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ='
);
check('scram accepts valid server signature', $scram->verifyServerFinal('v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4='));
check('scram rejects bad server signature', !(new ScramSha256('user', 'pencil', 'rOprNGfwEbeRWgbNEkqO'))->verifyServerFinal('v=AAAA'));

$badNonce = new ScramSha256('user', 'pencil', 'abc');
$badNonce->clientFirst();
check('scram rejects server nonce not extending client nonce', throwsException(
    fn () => $badNonce->clientFinal('r=zzz,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096'),
    AuthenticationException::class,
));
$badIterations = new ScramSha256('user', 'pencil', 'abc');
$badIterations->clientFirst();
check('scram rejects iteration count below minimum', throwsException(
    fn () => $badIterations->clientFinal('r=abcdef,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=10'),
    AuthenticationException::class,
));
$duplicateAttribute = new ScramSha256('user', 'pencil', 'abc');
$duplicateAttribute->clientFirst();
check('scram rejects duplicate attributes', throwsException(
    fn () => $duplicateAttribute->clientFinal('r=abcdef,r=abcdef,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096'),
    AuthenticationException::class,
));

$message = Message::parse('@time=2024-01-01T00:00:00Z;msgid=a\\sb :nick!user@host JOIN #drr account :Real Name');
check('message tags are parsed and unescaped', $message->tags['msgid'] === 'a b');
check('message prefix nick', $message->nick() === 'nick');
check('message command uppercased', $message->command === 'JOIN');
check('message trailing param kept intact', $message->trailing() === 'Real Name');

$ping = Message::parse('PING :irc.example.net');
check('ping parsed', $ping->command === 'PING' && $ping->trailing() === 'irc.example.net');

check('CR in line is rejected', throwsException(fn () => Message::parse("PING :a\rPONG"), ProtocolException::class));
check('LF in line is rejected', throwsException(fn () => Message::parse("PING :a\nPONG"), ProtocolException::class));
check('NUL in line is rejected', throwsException(fn () => Message::parse("PING :a\0b"), ProtocolException::class));
check('oversize body is rejected', throwsException(
    fn () => Message::parse('PRIVMSG #drr :' . str_repeat('a', 600)),
    ProtocolException::class,
));

$state = new State('Whiskey');
$state->joinChannel('#DRR');
$state->addUser('#drr', 'Alice', 'o');
$state->addUser('#drr', 'Bob');
$state->renameNick('Alice', 'Alicia');
check('rename keeps channel membership', str_contains(json_encode($state->snapshot()), 'Alicia'));
$state->removeUser('#drr', 'Bob');
$snapshot = $state->snapshot();
check('removed user is pruned from user index', !array_key_exists('Bob', $snapshot['users']));
$state->removeChannel('#drr');
check('removed channel leaves no users', $state->snapshot()['channels'] === []);

$state = new State('Nick');
$state->renameNick('Nick', 'Other');
check('self nick changes even before joining a channel', $state->isSelf('Other'));
$state->addUser('#test', 'Other', 'o');
$state->renameNick('Other', 'OTHER');
$snapshot = $state->snapshot();
check('case-only nick change preserves membership and modes',
    ($snapshot['channels']['#test']['users'][0] ?? null) === ['nick' => 'OTHER', 'modes' => 'o']);

check('network config accepts valid values', (new NetworkConfig(
    name: 'linknet',
    host: 'irc.link-net.org',
    port: 7000,
    nick: 'Whiskey',
    username: 'Whiskey',
    realname: 'IRCMonitor',
    channels: ['#drr'],
))->port === 7000);
check('network config rejects channel with comma', throwsException(
    fn () => new NetworkConfig('x', 'irc.example.net', 6697, 'Nick', 'nick', 'r', ['#a,#b']),
    InvalidArgumentException::class,
));
check('network config rejects host with spaces', throwsException(
    fn () => new NetworkConfig('x', 'irc example.net', 6697, 'Nick', 'nick', 'r', []),
    InvalidArgumentException::class,
));
check('TLS is enabled by default', NetworkConfig::fromArray('test', [
    'host' => 'irc.example.net', 'nick' => 'Nick',
])->useTls);
check('TLS can be explicitly disabled', !NetworkConfig::fromArray('test', [
    'host' => 'irc.example.net', 'nick' => 'Nick', 'tls' => false,
])->useTls);
check('non-boolean TLS setting is rejected', throwsException(
    fn () => NetworkConfig::fromArray('test', ['host' => 'irc.example.net', 'nick' => 'Nick', 'tls' => 'false']),
    InvalidArgumentException::class,
));
check('disabled SASL does not read a stored password path', Config::networkPassword([
    'sasl_enabled' => false, 'sasl_password_file' => '/missing/test-password',
]) === null);
check('enabled SASL without password file fails explicitly', throwsException(
    fn () => Config::networkPassword(['sasl_enabled' => true]),
    ConfigException::class,
));
check('invalid SASL setting is rejected', throwsException(
    fn () => Config::networkPassword(['sasl_enabled' => 'false']),
    InvalidArgumentException::class,
));

$secretFile = tempnam(sys_get_temp_dir(), 'irc-secret-');
$configFile = tempnam(sys_get_temp_dir(), 'irc-config-');
$sessionDir = tempnam(sys_get_temp_dir(), 'irc-sessions-');
if ($secretFile === false || $configFile === false || $sessionDir === false) {
    throw new RuntimeException('Cannot create temporary configuration files');
}
unlink($sessionDir);
if (!mkdir($sessionDir, 0700)) {
    throw new RuntimeException('Cannot create temporary session directory');
}
try {
    file_put_contents($secretFile, " password ");
    file_put_contents($configFile, '<?php return ' . var_export([
        'networks' => ['test' => ['sasl_password_file' => $secretFile]],
    ], true) . ';');
    chmod($secretFile, 0600);
    chmod($configFile, 0600);
    check('SASL password preserves whitespace', Config::load($configFile)->saslPassword('test') === ' password ');
    [$output, $errors, $exit] = dashboardRequest($configFile);
    check('dashboard reports missing password hash', $exit === 0
        && str_contains($output, 'dashboard password hash is missing or invalid')
        && str_contains($errors, 'HTTP_STATUS=500'));
    [$output, $errors, $exit] = dashboardRequest($configFile . '.missing');
    check('dashboard reports missing configuration', $exit === 0
        && str_contains($output, 'Config file not found')
        && str_contains($errors, 'HTTP_STATUS=500'));
    chmod($configFile, 0666);
    clearstatcache(true, $configFile);
    check('insecure configuration permissions are rejected', throwsException(
        fn () => Config::load($configFile),
        ConfigException::class,
    ));
    [$output, $errors, $exit] = dashboardRequest($configFile);
    check('dashboard reports insecure configuration permissions', $exit === 0
        && str_contains($output, 'Config file has too-open permissions')
        && str_contains($errors, 'HTTP_STATUS=500'));
    chmod($configFile, 0600);
    file_put_contents($configFile, '<?php return ' . var_export([
        'dashboard' => ['password_hash' => password_hash('', PASSWORD_ARGON2ID)],
    ], true) . ';');
    [$output, $errors, $exit] = dashboardLogin($configFile, $sessionDir, 'nonempty test password');
    check('dashboard reports an empty password hash', $exit === 0
        && str_contains($output, 'password hash is for an empty password')
        && str_contains($errors, 'HTTP_STATUS=500'));
    file_put_contents($configFile, '<?php return ' . var_export([
        'dashboard' => ['password_hash' => password_hash('correct test password', PASSWORD_ARGON2ID)],
    ], true) . ';');
    [$output, $errors, $exit] = dashboardLogin($configFile, $sessionDir, 'correct test password');
    check('dashboard accepts the configured password', $exit === 0
        && str_contains($errors, 'HTTP_STATUS=303 AUTH=yes'));
    [$output, $errors, $exit] = dashboardLogin($configFile, $sessionDir, 'wrong test password');
    check('dashboard rejects an incorrect password', $exit === 0
        && str_contains($errors, 'HTTP_STATUS=303 AUTH=no'));
    file_put_contents($configFile, '<?php return ' . var_export([
        'database' => $configFile . '.sqlite',
        'dashboard' => ['password_hash' => password_hash('correct test password', PASSWORD_ARGON2ID)],
    ], true) . ';');
    $form = [
        'csrf' => 'test-token', 'action' => 'save_monitor', 'name' => 'test',
        'host' => 'irc.example.net', 'port' => '6697', 'nick' => 'Nick', 'username' => 'nick',
        'realname' => 'Test', 'channels' => '#one, #two', 'allow_heartbeat_fallback' => '1',
        'tls' => '1', 'sasl_enabled' => '0', 'mode' => 'worker',
    ];
    [$output, $errors, $exit] = dashboardAction($configFile, $sessionDir, $form, false);
    check('unauthenticated dashboard cannot change monitors', $exit === 0
        && str_contains($output, 'Login required') && str_contains($errors, 'HTTP_STATUS=403'));
    $invalidForm = $form;
    $invalidForm['csrf'] = 'wrong';
    [$output, $errors, $exit] = dashboardAction($configFile, $sessionDir, $invalidForm, true);
    check('monitor changes require CSRF token', $exit === 0
        && str_contains($output, 'Invalid or missing CSRF token') && str_contains($errors, 'HTTP_STATUS=403'));
    [$output, $errors, $exit] = dashboardAction($configFile, $sessionDir, $form, true);
    $testStore = new SqliteStore($configFile . '.sqlite');
    check('storage connection test checks SQLite without changing it',
        str_contains(ConnectionTest::run(['type' => 'sqlite', 'path' => $configFile . '.sqlite']), 'succeeded'));
    check('storage connection test does not create missing files',
        throwsException(fn () => ConnectionTest::run(['type' => 'sqlite', 'path' => $configFile . '.missing']), InvalidArgumentException::class)
        && !file_exists($configFile . '.missing'));
    $connectionJson = $configFile . '.json';
    file_put_contents($connectionJson, '{"valid":true}');
    check('storage connection test accepts valid JSON',
        str_contains(ConnectionTest::run(['type' => 'json', 'path' => $connectionJson]), 'valid JSON'));
    file_put_contents($connectionJson, '{invalid');
    check('storage connection test rejects malformed JSON',
        throwsException(fn () => ConnectionTest::run(['type' => 'json', 'path' => $connectionJson]), JsonException::class));
    unlink($connectionJson);
    [$testOutput, $testErrors, $testExit] = dashboardAction($configFile, $sessionDir, [
        'csrf' => 'test-token', 'action' => 'test_storage_connection', 'type' => 'sqlite', 'path' => $configFile . '.sqlite',
    ], false);
    check('storage connection test requires login', $testExit === 0 && str_contains($testErrors, 'HTTP_STATUS=403'));
    [$testOutput, $testErrors, $testExit] = dashboardAction($configFile, $sessionDir, [
        'csrf' => 'test-token', 'action' => 'test_storage_connection', 'type' => 'sqlite', 'path' => $configFile . '.sqlite',
    ], true);
    check('storage connection test reports success to the dashboard',
        $testExit === 0 && str_contains($testErrors, 'HTTP_STATUS=303')
        && str_contains($testErrors, 'SQLite connection and integrity check succeeded.'));
    [$testOutput, $testErrors, $testExit] = dashboardAction($configFile, $sessionDir, [
        'csrf' => 'invalid', 'action' => 'test_storage_connection', 'type' => 'sqlite', 'path' => $configFile . '.sqlite',
    ], true);
    check('storage connection test requires CSRF', $testExit === 0 && str_contains($testErrors, 'HTTP_STATUS=403'));
    $savedMonitor = $testStore->monitors()['test'] ?? null;
    check('dashboard saves monitor configuration and mode', $exit === 0
        && str_contains($errors, 'HTTP_STATUS=303')
        && ($savedMonitor['mode'] ?? null) === 'worker'
        && ($savedMonitor['configuration']['channels'] ?? null) === ['#one', '#two']
        && ($savedMonitor['configuration']['tls'] ?? null) === true
        && ($savedMonitor['configuration']['sasl_enabled'] ?? null) === false);
    $form['tls'] = '0';
    $form['sasl_enabled'] = '1';
    $form['sasl_password_file'] = $secretFile;
    [$output, $errors, $exit] = dashboardAction($configFile, $sessionDir, $form, true);
    $savedMonitor = $testStore->monitors()['test'] ?? null;
    check('dashboard saves plaintext and enabled SASL independently', $exit === 0
        && ($savedMonitor['configuration']['tls'] ?? null) === false
        && ($savedMonitor['configuration']['sasl_enabled'] ?? null) === true
        && ($savedMonitor['configuration']['sasl_password_file'] ?? null) === $secretFile);
    $form['sasl_enabled'] = '0';
    [$output, $errors, $exit] = dashboardAction($configFile, $sessionDir, $form, true);
    $savedMonitor = $testStore->monitors()['test'] ?? null;
    check('disabling SASL preserves its password path', $exit === 0
        && ($savedMonitor['configuration']['sasl_enabled'] ?? null) === false
        && ($savedMonitor['configuration']['sasl_password_file'] ?? null) === $secretFile);
    [$output, $errors, $exit] = dashboardPage($configFile, $sessionDir);
    check('dashboard displays TLS and SASL selectors and advanced IRC settings', $exit === 0
        && str_contains($output, 'name="tls" data-tls')
        && str_contains($output, 'name="sasl_enabled" data-sasl')
        && str_contains($output, '<summary>Advanced IRC settings</summary>')
        && str_contains($output, 'Without TLS, IRC traffic is unencrypted'));
    check('dashboard exposes theme control and defaults to dark', $exit === 0
        && str_contains($output, '<html lang="en" data-theme="dark">')
        && str_contains($output, 'id="theme-toggle"'));
    $botSettings = $savedMonitor['configuration'];
    $botSettings['kind'] = 'bot';
    $testStore->saveMonitor('bot-test', $botSettings, 'cli', false);
    foreach (['test', 'bot-test'] as $testName) {
        $testStore->saveStatus($testName, [
            'connected' => true,
            'checks' => [
                ['key' => 'channel', 'label' => 'In channel #one', 'status' => 'ok', 'detail' => 'Joined', 'channel' => '#one'],
                ['key' => 'user', 'label' => 'User Nick in #one', 'status' => 'ok', 'detail' => 'User is in the channel', 'channel' => '#one'],
            ],
        ]);
    }
    [$tableOutput, $tableErrors, $tableExit] = dashboardPage($configFile, $sessionDir);
    preg_match_all('~<tr class="sub-row channel-sub"[^>]*data-parent="(test|bot-test)"[^>]*>(.*?)</tr>~s', $tableOutput, $channelRows, PREG_SET_ORDER);
    $rendered = [];
    foreach ($channelRows as $channelRow) {
        if (str_contains($channelRow[2], '<strong>#one</strong>')) {
            $rendered[$channelRow[1]] = $channelRow[2];
        }
    }
    check('channel rows label watched bots and users separately', $tableExit === 0
        && str_contains($rendered['bot-test'] ?? '', 'In the channel, bot present')
        && str_contains($rendered['bot-test'] ?? '', '</svg>Bot</span>')
        && str_contains($rendered['test'] ?? '', 'In the channel, user present')
        && str_contains($rendered['test'] ?? '', '</svg>User</span>')
        && !str_contains($tableErrors, 'Warning'));
    check('dashboard links to settings without showing storage controls in the table view', $exit === 0
        && str_contains($output, 'href="?view=settings"')
        && !str_contains($output, 'id="storage-test-form"'));
    [$output, $errors, $exit] = dashboardPage($configFile, $sessionDir, 'settings');
    check('settings page groups existing storage, import and export controls', $exit === 0
        && str_contains($output, 'id="storage-test-form"')
        && str_contains($output, 'MySQL / MariaDB (not available yet)')
        && str_contains($output, 'name="action" value="import_settings"')
        && str_contains($output, 'href="?export=settings"')
        && str_contains($output, 'href="?export=database"')
        && !str_contains($output, 'id="networks"'));
    [$output, $errors, $exit] = dashboardAction($configFile, $sessionDir, [
        'csrf' => 'test-token', 'action' => 'worker_start', 'name' => 'test',
    ], true);
    check('dashboard requests worker start', $exit === 0 && str_contains($errors, 'HTTP_STATUS=303')
        && ($testStore->monitors()['test']['enabled'] ?? false));
    [$output, $errors, $exit] = dashboardAction($configFile, $sessionDir, [
        'csrf' => 'test-token', 'action' => 'worker_stop', 'name' => 'test',
    ], true);
    check('dashboard requests worker stop', $exit === 0 && str_contains($errors, 'HTTP_STATUS=303')
        && !($testStore->monitors()['test']['enabled'] ?? true));
    unset($testStore);
} finally {
    unlink($secretFile);
    unlink($configFile);
    foreach ([$configFile . '.sqlite', $configFile . '.sqlite-wal', $configFile . '.sqlite-shm',
        $configFile . '.sqlite.backup.lock', $configFile . '.sqlite.backup.sqlite'] as $testFile) {
        if (is_file($testFile)) {
            unlink($testFile);
        }
    }
    foreach (new DirectoryIterator($sessionDir) as $entry) {
        if (!$entry->isDot() && $entry->isFile() && str_starts_with($entry->getFilename(), 'sess_')) {
            unlink($entry->getPathname());
        }
    }
    rmdir($sessionDir);
}

$savedConfigEnv = getenv('IRCMONITOR_CONFIG');
putenv('IRCMONITOR_CONFIG');
check('default config is in the project', Config::defaultPath() === dirname(__DIR__) . '/.config/ircmonitor/config.php');
putenv('IRCMONITOR_CONFIG=/test/custom-config.php');
check('config environment override remains supported', Config::defaultPath() === '/test/custom-config.php');
putenv($savedConfigEnv === false ? 'IRCMONITOR_CONFIG' : 'IRCMONITOR_CONFIG=' . $savedConfigEnv);

$client = new Client(
    new NetworkConfig('test', 'irc.example.net', 6697, 'Nick', 'nick', 'Test', []),
    'test-password',
    static function (): void {},
    static function (): void {},
);
$dispatch = new ReflectionMethod(Client::class, 'dispatch');
$phase = new ReflectionProperty(Client::class, 'phase');
$phase->setValue($client, 'sasl');
check('premature SASL success is rejected', throwsException(
    fn () => $dispatch->invoke($client, ':server 903 Nick :SASL successful'),
    AuthenticationException::class,
));
check('welcome during SASL is rejected', throwsException(
    fn () => $dispatch->invoke($client, ':server 001 Nick :Welcome'),
    ProtocolException::class,
));
check('premature welcome does not mark client ready', !$client->isReady());

$sockets = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
if ($sockets === false) {
    throw new RuntimeException('Cannot create test socket pair');
}
stream_set_blocking($sockets[1], false);
$config = new NetworkConfig('test', 'irc.example.net', 6697, 'Nick', 'nick', 'Test', ['#test'], 'user');
$client = new Client($config, 'pencil', static function (): void {}, static function (): void {});
$connection = (new ReflectionProperty(Client::class, 'connection'))->getValue($client);
(new ReflectionProperty(Connection::class, 'socket'))->setValue($connection, $sockets[0]);
$begin = new ReflectionMethod(Client::class, 'beginRegistration');
$begin->invoke($client);
check('registration starts CAP, NICK and USER together',
    stream_get_contents($sockets[1]) === "CAP LS 302\r\nNICK Nick\r\nUSER nick 0 * :Test\r\n");
$dispatch->invoke($client, ':server CAP Nick LS :sasl=SCRAM-SHA-256 account-notify');
check('client requests offered capabilities', stream_get_contents($sockets[1]) === "CAP REQ :sasl account-notify\r\n");
$dispatch->invoke($client, ':server CAP Nick ACK :sasl account-notify');
check('client starts SCRAM', stream_get_contents($sockets[1]) === "AUTHENTICATE SCRAM-SHA-256\r\n");
(new ReflectionProperty(Client::class, 'scram'))->setValue($client, new ScramSha256('user', 'pencil', 'rOprNGfwEbeRWgbNEkqO'));
$dispatch->invoke($client, 'AUTHENTICATE +');
check('client sends SCRAM client-first', stream_get_contents($sockets[1]) ===
    'AUTHENTICATE ' . base64_encode('n,,n=user,r=rOprNGfwEbeRWgbNEkqO') . "\r\n");
$dispatch->invoke($client, 'AUTHENTICATE ' . base64_encode($serverFirst));
check('client sends SCRAM client-final', stream_get_contents($sockets[1]) ===
    'AUTHENTICATE ' . base64_encode('c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=') . "\r\n");
$dispatch->invoke($client, 'AUTHENTICATE ' . base64_encode('v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4='));
check('client confirms verified server signature', stream_get_contents($sockets[1]) === "AUTHENTICATE +\r\n");
$dispatch->invoke($client, ':server 903 Nick :SASL successful');
check('client ends CAP without repeating registration', stream_get_contents($sockets[1]) === "CAP END\r\n");
$dispatch->invoke($client, ':server 001 Nick :Welcome');
check('registered client joins configured channel', $client->isReady() && stream_get_contents($sockets[1]) === "JOIN #test\r\n");
(new ReflectionProperty(Client::class, 'pendingNames'))->setValue($client, ['#test' => true]);
$joinFailure = static function (string $line) use ($dispatch, $client): string {
    try {
        $dispatch->invoke($client, $line);
    } catch (ProtocolException $e) {
        return $e->getMessage();
    }
    return '';
};
check('classic numeric join failure reports code and name', str_contains($joinFailure(':server 473 Nick #test :Cannot join channel (+i)'), '473 ERR_INVITEONLYCHAN'));
check('IRCv3 FAIL join failure reports command and code', str_contains($joinFailure(':server FAIL JOIN INVITE_ONLY_CHAN #test :Cannot join channel (+i)'), 'FAIL JOIN INVITE_ONLY_CHAN: Cannot join channel (+i)'));
$dispatch->invoke($client, ':Nick!user@host JOIN #test user :Test');
check('own JOIN records channel membership', ($client->state()->snapshot()['channels']['#test']['users'][0]['nick'] ?? null) === 'Nick');
$pingSentAt = new ReflectionProperty(Client::class, 'pingSentAt');
$pingToken = new ReflectionProperty(Client::class, 'pingToken');
$pingSentAt->setValue($client, 100.0);
$pingToken->setValue($client, 'expected');
$dispatch->invoke($client, ':server PONG server :unrelated');
check('unrelated PONG does not clear heartbeat', $pingSentAt->getValue($client) === 100.0);
$dispatch->invoke($client, ':server PONG server :expected');
check('matching PONG clears heartbeat', $pingSentAt->getValue($client) === null);
$connection->close();
fclose($sockets[1]);

$sockets = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
if ($sockets === false) {
    throw new RuntimeException('Cannot create test socket pair');
}
stream_set_blocking($sockets[1], false);
$client = new Client($config, 'pencil', static function (): void {}, static function (): void {});
$connection = (new ReflectionProperty(Client::class, 'connection'))->getValue($client);
(new ReflectionProperty(Connection::class, 'socket'))->setValue($connection, $sockets[0]);
$begin->invoke($client);
stream_get_contents($sockets[1]);
$dispatch->invoke($client, ':server CAP Nick LS :sasl=SCRAM-SHA-256');
stream_get_contents($sockets[1]);
check('negative SASL acknowledgement is rejected', throwsException(
    fn () => $dispatch->invoke($client, ':server CAP Nick ACK :-sasl'),
    ProtocolException::class,
));
$connection->close();
fclose($sockets[1]);

$sockets = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
if ($sockets === false) {
    throw new RuntimeException('Cannot create test socket pair');
}
stream_set_blocking($sockets[1], false);
$fallbackConfig = new NetworkConfig('test', 'irc.example.net', 6697, 'Nick', 'nick', 'Test', [], null, true);
$client = new Client($fallbackConfig, null, static function (): void {}, static function (): void {});
$connection = (new ReflectionProperty(Client::class, 'connection'))->getValue($client);
(new ReflectionProperty(Connection::class, 'socket'))->setValue($connection, $sockets[0]);
$begin->invoke($client);
stream_get_contents($sockets[1]);
$dispatch->invoke($client, ':server 421 Nick CAP :Unknown command');
check('classic fallback does not repeat NICK or USER', stream_get_contents($sockets[1]) === '');
$dispatch->invoke($client, ':server 001 Nick :Welcome');
check('classic fallback completes registration', $client->isReady());
$connection->close();
fclose($sockets[1]);

$sockets = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
if ($sockets === false) {
    throw new RuntimeException('Cannot create test socket pair');
}
stream_set_blocking($sockets[1], false);
$client = new Client($config, 'pencil', static function (): void {}, static function (): void {});
$connection = (new ReflectionProperty(Client::class, 'connection'))->getValue($client);
(new ReflectionProperty(Connection::class, 'socket'))->setValue($connection, $sockets[0]);
$begin->invoke($client);
stream_get_contents($sockets[1]);
check('classic fallback is rejected when SASL is configured', throwsException(
    fn () => $dispatch->invoke($client, ':server 421 Nick CAP :Unknown command'),
    ProtocolException::class,
));
check('SASL configuration rejects a server without SASL', throwsException(
    fn () => $dispatch->invoke($client, ':server CAP Nick LS :account-notify'),
    AuthenticationException::class,
));
$connection->close();
fclose($sockets[1]);

$sockets = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
if ($sockets === false) {
    throw new RuntimeException('Cannot create test socket pair');
}
stream_set_blocking($sockets[1], false);
$client = new Client($fallbackConfig, null, static function (): void {}, static function (): void {});
$connection = (new ReflectionProperty(Client::class, 'connection'))->getValue($client);
(new ReflectionProperty(Connection::class, 'socket'))->setValue($connection, $sockets[0]);
$begin->invoke($client);
stream_get_contents($sockets[1]);
$dispatch->invoke($client, ':server CAP Nick LS :sasl=SCRAM-SHA-256 account-notify');
check('SASL is not requested when no password is configured',
    stream_get_contents($sockets[1]) === "CAP REQ :account-notify\r\n");
$connection->close();
fclose($sockets[1]);

$transferSettings = [
    'host' => 'irc.example.net', 'port' => 6697, 'nick' => 'Nick', 'username' => 'nick',
    'realname' => 'Test', 'channels' => ['#test'], 'allow_heartbeat_fallback' => true,
];
$exported = MonitorTransfer::export(['test' => [
    'configuration' => $transferSettings + ['ca_file' => '/etc/ssl/private.pem'],
    'mode' => 'worker', 'enabled' => true,
]]);
$parsed = MonitorTransfer::parseJson($exported);
check('settings export round-trips through import parsing',
    count($parsed) === 1 && $parsed[0]['name'] === 'test' && $parsed[0]['mode'] === 'worker'
    && $parsed[0]['enabled'] === true && $parsed[0]['configuration']['host'] === 'irc.example.net');
check('settings export omits the local ca_file', !isset($parsed[0]['configuration']['ca_file'])
    && !str_contains($exported, 'private.pem'));
check('settings import rejects an unknown mode', (function () use ($transferSettings): bool {
    try {
        MonitorTransfer::parseJson(json_encode(['format' => 'ircmonitor-settings', 'version' => 1, 'monitors' => [
            ['name' => 'test', 'mode' => 'daemon', 'enabled' => true, 'configuration' => $transferSettings],
        ]]));
        return false;
    } catch (InvalidArgumentException) {
        return true;
    }
})());
check('settings import rejects duplicate network names', (function () use ($transferSettings): bool {
    $entry = ['name' => 'test', 'mode' => 'cli', 'enabled' => false, 'configuration' => $transferSettings];
    try {
        MonitorTransfer::parseJson(json_encode(['format' => 'ircmonitor-settings', 'version' => 1, 'monitors' => [$entry, $entry]]));
        return false;
    } catch (InvalidArgumentException) {
        return true;
    }
})());

$stateNow = 1000;
$describe = static fn (?array $state, bool $enabled = false, int $updated = 995): array => \IrcMonitor\Dashboard\NetworkState::describe(
    $state === null ? null : ['updated_at' => $updated, 'state' => $state], $enabled, $stateNow
);
check('state: fresh connection is up', $describe(['connected' => true])['key'] === 'up');
check('state: stale connection is down', $describe(['connected' => true], false, 900)['key'] === 'down');
check('state: running check shows checking with start time', $describe(['checking' => true, 'started_at' => 990.0, 'eta_ms' => 4000])['key'] === 'checking'
    && $describe(['checking' => true, 'started_at' => 990.0, 'eta_ms' => 4000])['eta_ms'] === 4000);
check('state: abandoned check stops showing checking', $describe(['checking' => true, 'started_at' => 100.0])['key'] !== 'checking');
check('state: completed check is up and failed check is down', $describe(['observation' => 'completed', 'duration_ms' => 1500])['key'] === 'up'
    && $describe(['error' => 'boom'])['key'] === 'down' && $describe(null)['key'] === 'unknown');
check('state: enabled worker without status is starting', $describe(null, true)['label'] === 'Not checked'
    || $describe(['connected' => false], true)['label'] === 'Starting');

$transferPath = tempnam(sys_get_temp_dir(), 'irc-transfer-test-');
if ($transferPath === false) {
    throw new RuntimeException('Cannot create transfer test database');
}
try {
    $storedCaFile = $transferPath . '.ca.pem';
    file_put_contents($storedCaFile, '');
    $transferStore = new SqliteStore($transferPath);
    $transferStore->saveMonitor('test', $transferSettings + ['ca_file' => $storedCaFile], 'cli', false);
    $transferStore->importMonitors([[
        'name' => 'test', 'mode' => 'worker', 'enabled' => true,
        'configuration' => $transferSettings + ['ca_file' => '/tmp/attacker.pem'],
    ]]);
    $imported = $transferStore->monitors()['test'] ?? null;
    check('import keeps the stored ca_file and the enabled flag',
        $imported !== null && $imported['mode'] === 'worker' && $imported['enabled'] === true
        && ($imported['configuration']['ca_file'] ?? null) === $storedCaFile);
    $transferStore->saveMonitor('other', $transferSettings, 'cli', false);
    $transferStore->addEvent('other', 'join', '#a', 'x', null);
    $transferStore->renameMonitor('other', 'renamed');
    $afterRename = $transferStore->monitors();
    check('rename moves settings and events and keeps no old record',
        isset($afterRename['renamed']) && !isset($afterRename['other'])
        && count($transferStore->recentEvents(10)) === 1
        && $transferStore->recentEvents(10)[0]['network'] === 'renamed');
    $secretSettings = $transferSettings + ['sasl_enabled' => true, 'sasl_password' => 'stored-secret', 'server_password' => 'srv-secret'];
    $transferStore->saveMonitor('secret', $secretSettings, 'cli', false);
    check('stored SASL password is used', \IrcMonitor\Config::networkPassword($secretSettings) === 'stored-secret');
    check('server password reaches NetworkConfig', NetworkConfig::fromArray('secret', $secretSettings)->serverPassword === 'srv-secret');
    check('export omits passwords', !str_contains(MonitorTransfer::export($transferStore->monitors()), '-secret'));
    $transferStore->importMonitors([[
        'name' => 'secret', 'mode' => 'cli', 'enabled' => false,
        'configuration' => $secretSettings + ['sasl_password' => 'attacker', 'server_password' => 'attacker'],
    ]]);
    check('import keeps stored passwords', ($transferStore->monitors()['secret']['configuration']['sasl_password'] ?? null) === 'stored-secret'
        && ($transferStore->monitors()['secret']['configuration']['server_password'] ?? null) === 'srv-secret');
    check('server password with spaces is rejected', throwsException(
        fn () => NetworkConfig::fromArray('x', $transferSettings + ['server_password' => 'a b']),
        InvalidArgumentException::class,
    ));
    check('rename rejects an existing name and a running worker', (function () use ($transferStore): bool {
        try {
            $transferStore->renameMonitor('renamed', 'test');
            return false;
        } catch (InvalidArgumentException) {
        }
        try {
            $transferStore->renameMonitor('test', 'fresh');
            return false;
        } catch (InvalidArgumentException) {
            return true;
        }
    })());
    $transferStore->saveMonitor('gone', ['host' => 'irc.example', 'port' => 6697, 'nick' => 'a', 'channels' => []], 'worker', false);
    $transferStore->addEvent('gone', 'error', null, null, 'x');
    $transferStore->deleteMonitor('gone');
    check('delete removes the network and its events', !isset($transferStore->monitors()['gone'])
        && array_filter($transferStore->recentEvents(50), static fn (array $event): bool => $event['network'] === 'gone') === []);
    check('delete rejects a running worker', (function () use ($transferStore): bool {
        try {
            $transferStore->deleteMonitor('test');
            return false;
        } catch (InvalidArgumentException) {
            return true;
        }
    })());
    $transferStore->hideNetwork('fromfile');
    check('hiding a config-file network records it, saving under that name unhides it', (function () use ($transferStore): bool {
        $hidden = $transferStore->hiddenNetworks() === ['fromfile'];
        $transferStore->saveMonitor('fromfile', ['host' => 'irc.example', 'port' => 6697, 'nick' => 'a', 'channels' => []], 'cli', false);
        return $hidden && $transferStore->hiddenNetworks() === [];
    })());
    unset($transferStore);
} finally {
    foreach ([$transferPath, $transferPath . '-wal', $transferPath . '-shm', $transferPath . '.backup.sqlite', $transferPath . '.ca.pem'] as $file) {
        if (is_file($file)) {
            unlink($file);
        }
    }
}

check('network label is validated', (function (): bool {
    try {
        NetworkConfig::fromArray('a', ['host' => 'h', 'port' => 6697, 'nick' => 'n', 'channels' => [], 'network' => 'bad name']);
        return false;
    } catch (InvalidArgumentException) {
        return NetworkConfig::fromArray('a', ['host' => 'h', 'port' => 6697, 'nick' => 'n', 'channels' => [], 'network' => 'LinkNet'])->name === 'a';
    }
})());

check('a skipped step is never counted as passed', (function (): bool {
    $steps = [
        ['key' => 'connect', 'label' => 'c', 'status' => 'ok', 'detail' => ''],
        ['key' => 'user', 'label' => 'u', 'status' => 'skip', 'detail' => ''],
    ];
    $view = NetworkState::describe(['updated_at' => 100, 'state' => ['connected' => true, 'checks' => $steps]], false, 101);
    return $view['key'] === 'down' && $view['passed'] === 1 && str_contains($view['detail'], 'could not be performed');
})());

check('numerics are described with code and name', \IrcMonitor\Irc\Numerics::describe('473') === '473 ERR_INVITEONLYCHAN: invite-only channel (+i), an invite is required'
    && str_starts_with(\IrcMonitor\Irc\Numerics::describe('599'), '599 ERR_UNKNOWN_599'));

$reportConfig = static fn (bool $case): NetworkConfig => NetworkConfig::fromArray('rep', [
    'host' => 'irc.example', 'nick' => 'Monitor', 'channels' => ['#drr'], 'watch_nick' => 'Whiskey', 'watch_case_sensitive' => $case,
]);
$reportSnapshot = ['channels' => ['#drr' => ['modes' => '', 'users' => [['nick' => 'whiskey', 'modes' => '']]]]];
$ready = ['socket' => true, 'registered' => true, 'pending' => []];
$statuses = static fn (array $steps): array => array_column($steps, 'status', 'key');
check('check report passes when the user is present (ignoring case)', $statuses(CheckReport::build($reportConfig(false), $ready, $reportSnapshot, null)) === ['connect' => 'ok', 'register' => 'ok', 'channel' => 'ok', 'user' => 'ok']);
check('check report fails on a case mismatch when matching case', $statuses(CheckReport::build($reportConfig(true), $ready, $reportSnapshot, null))['user'] === 'fail');
check('check report marks later steps skipped when connecting failed', $statuses(CheckReport::build($reportConfig(false), ['socket' => false, 'registered' => false, 'pending' => []], [], 'boom')) === ['connect' => 'fail', 'register' => 'skip', 'channel' => 'skip', 'user' => 'skip']);
$scoped = static fn (string $scope): array => array_keys($statuses(CheckReport::build(NetworkConfig::fromArray('t', ['host' => 'irc.example.net', 'nick' => 'Nick', 'channels' => ['#test'], 'scope' => $scope]), $ready, $reportSnapshot, null)));
check('check scope limits which steps decide the result', $scoped('network') === ['connect', 'register'] && $scoped('channel') === ['connect', 'register', 'channel'] && $scoped('user') === ['connect', 'register', 'user']);
check('network scope joins no channels', NetworkConfig::fromArray('t', ['host' => 'irc.example.net', 'nick' => 'Nick', 'channels' => ['#test'], 'scope' => 'network'])->channels === []);
$stateSteps = CheckReport::build($reportConfig(true), $ready, $reportSnapshot, null);
$described = NetworkState::describe(['updated_at' => time(), 'state' => ['observation' => 'completed', 'checks' => $stateSteps]], false, time());
check('a failed check step makes the network down with the reason', $described['key'] === 'down' && str_contains($described['detail'], 'User Whiskey in #drr'));
$recorded = CheckReport::record([], ['x' => 1], $stateSteps, 10, false);
check('an identical run is not logged twice unless forced', count(CheckReport::record($recorded, ['x' => 1], $stateSteps, 10, false)['history']) === 1
    && count(CheckReport::record($recorded, ['x' => 1], $stateSteps, 10, true)['history']) === 2);
$old = [['key' => 'connect', 'status' => 'ok', 'detail' => ''], ['key' => 'channel', 'status' => 'ok', 'detail' => '', 'channel' => '#a'], ['key' => 'channel', 'status' => 'ok', 'detail' => '', 'channel' => '#b']];
$partial = CheckReport::merge($old, [['key' => 'connect', 'status' => 'ok', 'detail' => ''], ['key' => 'channel', 'status' => 'fail', 'detail' => '', 'channel' => '#a']]);
check('a partial run replaces only its own steps', count($partial) === 3 && array_column($partial, 'status') === ['ok', 'fail', 'ok']);
check('a failed connection discards the old steps', count(CheckReport::merge($old, [['key' => 'connect', 'status' => 'fail', 'detail' => '']])) === 1);

echo "Passed: $passes, failed: $failures\n";
exit($failures === 0 ? 0 : 1);
