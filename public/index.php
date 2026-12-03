<?php
declare(strict_types=1);

require __DIR__ . '/../bootstrap.php';

use IrcMonitor\Config;
use IrcMonitor\ConfigException;
use IrcMonitor\Monitor;
use IrcMonitor\Dashboard\NetworkState;
use IrcMonitor\Storage\ConnectionTest;
use IrcMonitor\Storage\MonitorTransfer;
use IrcMonitor\Storage\SqliteStore;

const LOGIN_FAILURE_DELAY_MICROSECONDS = 1_000_000;
const EVENT_LIMIT = 100;
const STATUS_STALE_SECONDS = 30;

function e(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function sendSecurityHeaders(string $nonce): void
{
    header('Content-Type: text/html; charset=UTF-8');
    header('Cache-Control: no-store, private');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Strict-Transport-Security: max-age=31536000');
    header("Content-Security-Policy: default-src 'none'; style-src 'nonce-{$nonce}'; script-src 'nonce-{$nonce}'; connect-src 'self'; form-action 'self'; "
        . "frame-ancestors 'none'; base-uri 'none'");
}

function redirectSelf(?string $view = null): void
{
    $path = strtok((string) ($_SERVER['REQUEST_URI'] ?? '/'), '?') ?: '/';
    header('Location: ' . $path . ($view === 'settings' ? '?view=settings' : ''), true, 303);
    exit;
}

function fail(int $status, string $message): never
{
    http_response_code($status);
    header('Content-Type: text/plain; charset=UTF-8');
    header('Cache-Control: no-store');
    echo $message;
    exit;
}

/**
 * Monitors shown on the dashboard and exported: config-file networks overridden by stored settings.
 *
 * @return array<string,array{configuration:array<string,mixed>,mode:string,enabled:bool}>
 */
function loadMonitors(Config $config, SqliteStore $store): array
{
    $monitors = [];
    $hidden = $store->hiddenNetworks();
    foreach ($config->networkDefinitions() as $name => $definition) {
        if (in_array($name, $hidden, true)) {
            continue;
        }
        $monitors[$name] = ['configuration' => $definition, 'mode' => 'cli', 'enabled' => false];
    }

    return array_replace($monitors, $store->monitors());
}

/**
 * Names of the checks that belong to an IRC network group (and sub-network when $sub is not empty).
 *
 * @return list<string>
 */
function groupTargets(Config $config, SqliteStore $store, string $group, string $sub): array
{
    $targets = [];
    foreach (loadMonitors($config, $store) as $key => $item) {
        $c = $item['configuration'];
        if ((string) ($c['network'] ?? $key) === $group && ($sub === '' || (string) ($c['subnetwork'] ?? $key) === $sub)) {
            $targets[] = (string) $key;
        }
    }

    return $targets;
}

/** Select with the check level used for a single run (the saved setting is used when empty). */
function levelSelect(array $kinds = ['user', 'bot']): string
{
    $options = ['' => 'Saved level', 'network' => 'Connection only', 'channel' => 'Connection + channel'];
    if (in_array('user', $kinds, true)) {
        $options['user'] = 'Connection + user';
    }
    if (in_array('bot', $kinds, true)) {
        $options['bot'] = 'Connection + bot';
    }
    $options['all'] = 'All three';
    $html = '<select name="level" class="level-select" title="What this run checks" aria-label="Check level">';
    foreach ($options as $value => $text) {
        $html .= '<option value="' . e($value) . '">' . e($text) . '</option>';
    }

    return $html . '</select>';
}

/** Run and start/stop controls for a whole IRC network group ($sub === '') or one sub-network. */
function groupActions(string $csrf, string $group, string $sub, bool $allEnabled, array $kinds, string $publicUrl): string
{
    $hidden = '<input type="hidden" name="csrf" value="' . e($csrf) . '"><input type="hidden" name="group" value="' . e($group) . '">'
        . '<input type="hidden" name="sub" value="' . e($sub) . '">';
    $scopeText = $sub === '' ? 'everything in ' . $group : $sub;

    return '<div class="row-actions">' . '<form method="post" class="inline" data-ajax="check">' . $hidden . levelSelect($kinds)
        . '<input type="hidden" name="action" value="run_once"><button type="submit" class="icon-button secondary" title="Run a check for ' . e($scopeText) . '" aria-label="Run check for ' . e($scopeText) . '">' . icon('refresh') . '</button></form> '
        . '<form method="post" class="inline" data-ajax="reload">' . $hidden
        . '<input type="hidden" name="action" value="' . ($allEnabled ? 'worker_stop' : 'worker_start') . '"><button type="submit" class="icon-button secondary ' . ($allEnabled ? 'is-on' : '') . '" title="' . ($allEnabled ? 'Stop' : 'Start') . ' continuous monitoring of ' . e($scopeText) . '" aria-label="' . ($allEnabled ? 'Stop' : 'Start') . ' monitoring of ' . e($scopeText) . '">' . icon($allEnabled ? 'stop' : 'play') . '</button></form> '
        . '<form method="post" class="inline" data-ajax="reload" data-confirm="Delete ' . e($scopeText) . ' with all its checks?">' . $hidden
        . '<input type="hidden" name="action" value="delete_group"><button type="submit" class="icon-button secondary danger" title="Delete ' . e($scopeText) . '" aria-label="Delete ' . e($scopeText) . '">' . icon('trash') . '</button></form> '
        . '<a class="button icon-button secondary" href="' . e($publicUrl) . '" target="_blank" rel="noopener noreferrer" title="Public UP/DOWN page for ' . e($scopeText) . '" aria-label="Public status page for ' . e($scopeText) . '">' . icon('link') . '</a> '
        . '<span class="slot"></span><button type="button" class="icon-button secondary" data-toggle="#gedit-' . md5($group . "\0" . $sub) . '" title="Edit ' . e($scopeText) . '" aria-label="Edit ' . e($scopeText) . '">' . icon('edit') . '</button></div>';
}

/** Bulk edit for a group or sub-network: empty fields are left unchanged on every check in it. */
function groupEditForm(string $csrf, string $group, string $sub): string
{
    $field = static fn (string $label, string $input): string => '<label>' . e($label) . ' ' . $input . '</label>';
    $html = '<form method="post" class="network-form"><input type="hidden" name="csrf" value="' . e($csrf) . '">'
        . '<input type="hidden" name="action" value="save_group"><input type="hidden" name="group" value="' . e($group) . '"><input type="hidden" name="sub" value="' . e($sub) . '">'
        . '<p class="muted">Changes apply to every check in ' . e($sub === '' ? $group : $group . ' / ' . $sub) . '. Leave a field empty to keep it as it is.</p>'
        . $field('IRC network (rename)', '<input name="new_network" maxlength="64" pattern="[A-Za-z0-9_\-]*" placeholder="' . e($group) . '">');
    if ($sub !== '') {
        $html .= $field('Network (rename)', '<input name="new_subnetwork" maxlength="64" pattern="[A-Za-z0-9_\-]*" placeholder="' . e($sub) . '">');
    }
    $options = '<option value="">Unchanged</option>';
    foreach (['all' => 'All three', 'network' => 'Connection only', 'channel' => 'Connection + channel', 'user' => 'Connection + user/bot'] as $value => $text) {
        $options .= '<option value="' . e($value) . '">' . e($text) . '</option>';
    }

    return $html . $field('Check level', '<select name="level">' . $options . '</select>')
        . $field('Host', '<input name="host" placeholder="Unchanged">')
        . $field('Port', '<input name="port" inputmode="numeric" pattern="[0-9]{1,5}" placeholder="Unchanged">')
        . $field('Nick', '<input name="nick" placeholder="Unchanged">')
        . '<div class="form-actions"><button type="submit">' . icon('check') . ' Update all</button></div></form>';
}

function icon(string $name, string $class = ''): string
{
    return '<svg class="icon ' . e($class) . '" aria-hidden="true"><use href="#i-' . e($name) . '"></use></svg>';
}

/**
 * @param list<array<string,mixed>> $steps
 * @return list<array{label:string,status:string,title:string}>
 */
function checkGroups(array $steps, string $kind): array
{
    $groups = ['Connection' => ['connect', 'register'], 'Channel' => ['channel'], $kind === 'bot' ? 'Bot' : 'User' => ['user']];
    $result = [];
    foreach ($groups as $label => $keys) {
        $own = array_values(array_filter($steps, static fn (array $step): bool => in_array($step['key'] ?? '', $keys, true)));
        $statuses = array_column($own, 'status');
        $status = $own === [] ? 'skip' : (in_array('fail', $statuses, true) ? 'fail' : (in_array('wait', $statuses, true) ? 'wait'
            : (in_array('skip', $statuses, true) ? 'skip' : 'ok')));
        $result[] = ['label' => $label, 'status' => $status, 'title' => implode("\n", array_map(
            static fn (array $step): string => ($step['label'] ?? '') . ' - ' . ($step['detail'] ?? ''),
            $own,
        ))];
    }

    return $result;
}

function eventTone(string $type): string
{
    return match (true) {
        in_array($type, ['error', 'protocol_error', 'kick', 'join_error'], true) => 'bad',
        in_array($type, ['connected', 'join', 'nick_fallback'], true) => 'good',
        default => 'neutral',
    };
}

/** @param array<string,mixed> $values */
function monitorForm(string $name, array $values, string $csrf): void
{
    $channels = is_array($values['channels'] ?? null) ? implode(', ', $values['channels']) : '';
    $tls = $values['tls'] ?? true;
    $verify = $values['tls_verify'] ?? true;
    $sasl = Config::saslEnabled($values);
    ?>
    <form method="post" class="network-form">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="save_monitor">
        <?php if ($name !== ''): ?><input type="hidden" name="original_name" value="<?= e($name) ?>"><?php endif; ?>
        <label>IRC network (pick an existing one to join its group, or type a new one) <input name="network" list="known-networks" maxlength="64" pattern="[A-Za-z0-9_\-]*" placeholder="Same as check name" value="<?= e((string) ($values['network'] ?? '')) ?>"></label>
        <label>Network (e.g. the ZNC network) <input name="subnetwork" list="known-subnetworks" maxlength="64" pattern="[A-Za-z0-9_\-]*" placeholder="Same as check name" value="<?= e((string) ($values['subnetwork'] ?? '')) ?>"></label>
        <label>Type (what is watched)
            <select name="kind">
                <option value="user"<?= ($values['kind'] ?? 'user') === 'user' ? ' selected' : '' ?>>User</option>
                <option value="bot"<?= ($values['kind'] ?? 'user') === 'bot' ? ' selected' : '' ?>>Bot</option>
            </select>
        </label>
        <label>Check scope (what decides Up/Down)
            <select name="scope">
                <?php foreach (['all' => 'All three: connection, channel and user/bot', 'network' => 'Connection only (connect and login)', 'channel' => 'Connection + channel joined', 'user' => 'Connection + user/bot present'] as $key => $text): ?>
                <option value="<?= e($key) ?>"<?= ($values['scope'] ?? 'all') === $key ? ' selected' : '' ?>><?= e($text) ?></option>
                <?php endforeach; ?>
            </select>
        </label>
        <label>Check name (internal id, must be unique; blank = generated) <input name="name"<?= $name !== '' ? ' required' : '' ?> maxlength="64" pattern="[A-Za-z0-9_\-]+" value="<?= e($name) ?>"></label>
        <label>Host <input name="host" required value="<?= e($values['host'] ?? '') ?>"></label>
        <label>Port (a leading + forces TLS, e.g. +6697) <input name="port" required pattern="\+?[0-9]{1,5}" inputmode="numeric" value="<?= e($values['port'] ?? 6697) ?>"></label>
        <label>Nick <input name="nick" required value="<?= e($values['nick'] ?? '') ?>"></label>
        <label>Channels (comma-separated) <input name="channels" value="<?= e($channels) ?>"></label>
        <label>User to look for in the channels (blank = the nick above) <input name="watch_nick" value="<?= e($values['watch_nick'] ?? '') ?>"></label>
        <label>User name matching <select name="watch_case_sensitive">
            <option value="0" <?= empty($values['watch_case_sensitive']) ? 'selected' : '' ?>>Ignore upper/lower case</option>
            <option value="1" <?= !empty($values['watch_case_sensitive']) ? 'selected' : '' ?>>Match case exactly</option>
        </select></label>
        <label>TLS / SSL <select name="tls" data-tls>
            <option value="1" <?= $tls ? 'selected' : '' ?>>On</option>
            <option value="0" <?= !$tls ? 'selected' : '' ?>>Off</option>
        </select></label>
        <label>Server certificates <select name="tls_verify">
            <option value="1" <?= $verify ? 'selected' : '' ?>>Reject invalid certificates</option>
            <option value="0" <?= !$verify ? 'selected' : '' ?>>Accept invalid certificates (insecure)</option>
        </select></label>
        <p data-plaintext-warning class="bad">Without TLS, IRC traffic is unencrypted. SASL over plaintext can expose authentication to offline attacks.</p>
        <label>SASL <select name="sasl_enabled" data-sasl>
            <option value="1" <?= $sasl ? 'selected' : '' ?>>On</option>
            <option value="0" <?= !$sasl ? 'selected' : '' ?>>Off</option>
        </select></label>
        <div data-sasl-fields>
            <label>SASL password <input type="password" name="sasl_password" autocomplete="new-password" placeholder="<?= !empty($values['sasl_password']) ? 'Stored - leave blank to keep' : '' ?>"> <?php if ($name !== ''): ?><span class="secret-actions"><button type="button" class="secondary" data-secret="show" data-field="sasl_password" data-name="<?= e($name) ?>">Show</button> <button type="button" class="secondary" data-secret="copy" data-field="sasl_password" data-name="<?= e($name) ?>">Copy</button></span><?php endif; ?></label>
            <?php if (!empty($values['sasl_password'])): ?><label><input type="checkbox" name="clear_sasl_password" value="1"> Remove stored SASL password</label><?php endif; ?>
            <label>or SASL password file path <input name="sasl_password_file" value="<?= e($values['sasl_password_file'] ?? '') ?>"></label>
            <label>SASL account (optional; defaults to nick) <input name="sasl_username" value="<?= e($values['sasl_username'] ?? '') ?>"></label>
        </div>
        <details>
        <summary>Advanced IRC settings</summary>
        <label>Server password (PASS, optional) <input type="password" name="server_password" autocomplete="new-password" placeholder="<?= !empty($values['server_password']) ? 'Stored - leave blank to keep' : '' ?>"> <?php if ($name !== ''): ?><span class="secret-actions"><button type="button" class="secondary" data-secret="show" data-field="server_password" data-name="<?= e($name) ?>">Show</button> <button type="button" class="secondary" data-secret="copy" data-field="server_password" data-name="<?= e($name) ?>">Copy</button></span><?php endif; ?></label>
        <?php if (!empty($values['server_password'])): ?><label><input type="checkbox" name="clear_server_password" value="1"> Remove stored server password</label><?php endif; ?>
        <label>IRC username <input name="username" required value="<?= e($values['username'] ?? ($values['nick'] ?? 'ircmonitor')) ?>"></label>
        <label>IRC real name <input name="realname" required value="<?= e($values['realname'] ?? 'IRCMonitor') ?>"></label>
        <label><input type="checkbox" name="allow_heartbeat_fallback" value="1" <?= !empty($values['allow_heartbeat_fallback']) ? 'checked' : '' ?>> Allow classic fallback when SASL is off</label>
        </details>
        <label>Public status page cooldown (seconds, minimum 10) <input name="cooldown" type="number" min="10" max="86400" value="<?= e((string) ($values['cooldown'] ?? 60)) ?>"></label>
        <button type="submit"><?= icon('check') ?> <?= $name !== '' ? 'Update network' : 'Save network' ?></button>
        <?php if ($name !== ''): ?><button type="submit" class="secondary" name="save_as" value="new" title="Keep this check and add the values above as a new check (change the check name, or one is generated)"><?= icon('plus') ?> Save as new check</button><?php endif; ?>
    </form>
    <?php
}

if (($_SERVER['HTTPS'] ?? '') !== 'on') {
    fail(403, 'HTTPS is required');
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($method !== 'GET' && $method !== 'POST') {
    header('Allow: GET, POST');
    fail(405, 'Method not allowed');
}

try {
    $config = Config::load();
} catch (ConfigException $e) {
    error_log('IRCMonitor config error: ' . $e->getMessage() . ' (' . Config::defaultPath() . ')');
    fail(500, 'Dashboard is not configured: ' . $e->getMessage() . '.');
} catch (Throwable $e) {
    error_log('IRCMonitor config error: ' . $e->getMessage());
    fail(500, 'Dashboard is not configured: the config file could not be loaded. See the PHP error log.');
}

$dashboardHash = $config->dashboardPasswordHash();
if ($dashboardHash === null || (password_get_info($dashboardHash)['algo'] ?? null) === null) {
    error_log('IRCMonitor config error: dashboard password hash is missing or invalid');
    fail(500, 'Dashboard is not configured: dashboard password hash is missing or invalid.');
}

session_name('IRCMONITOR_SID');
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
session_set_cookie_params([
    'lifetime' => 0,
    'path' => rtrim(dirname((string) ($_SERVER['SCRIPT_NAME'] ?? '/')), '/') . '/',
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Strict',
]);
session_start();

$nonce = base64_encode(random_bytes(16));
sendSecurityHeaders($nonce);

$now = time();
if (isset($_SESSION['user'])) {
    $idle = $now - (int) ($_SESSION['last_seen'] ?? 0);
    if ($idle > $config->idleTimeout()) {
        $_SESSION = [];
        session_regenerate_id(true);
        $_SESSION['flash'] = 'Your session expired. Please log in again.';
    } else {
        $_SESSION['last_seen'] = $now;
    }
}
$_SESSION['csrf'] ??= bin2hex(random_bytes(32));

$isFetch = ($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '') === 'fetch';

if ($method === 'POST') {
    $token = (string) ($_POST['csrf'] ?? '');
    if (!hash_equals((string) $_SESSION['csrf'], $token)) {
        fail(403, 'Invalid or missing CSRF token');
    }

    $action = (string) ($_POST['action'] ?? '');
    if ($action === 'login') {
        $password = (string) ($_POST['password'] ?? '');
        if ($password !== '' && password_verify($password, $dashboardHash)) {
            session_regenerate_id(true);
            $_SESSION['user'] = 'admin';
            $_SESSION['last_seen'] = $now;
            $_SESSION['csrf'] = bin2hex(random_bytes(32));
        } else {
            if (password_verify('', $dashboardHash)) {
                error_log('IRCMonitor config error: dashboard password hash is for an empty password');
                fail(500, 'Dashboard is not configured: the password hash is for an empty password. Generate a new hash using a non-empty password.');
            }
            // Slow down failed attempts; a per-session delay alone does not stop brute force.
            usleep(LOGIN_FAILURE_DELAY_MICROSECONDS);
            $_SESSION['flash'] = 'Invalid credentials or dashboard not configured.';
        }
    } elseif ($action === 'test_storage_connection') {
        if (!isset($_SESSION['user'])) {
            fail(403, 'Login required');
        }
        try {
            $_SESSION['flash'] = ConnectionTest::run($_POST);
        } catch (PDOException $e) {
            error_log('IRCMonitor storage connection test: connection failed');
            $_SESSION['flash'] = 'Connection failed. Check the connection details, TLS certificate and database permissions.';
        } catch (JsonException $e) {
            $_SESSION['flash'] = 'The JSON file is not valid JSON.';
        } catch (InvalidArgumentException|RuntimeException $e) {
            error_log('IRCMonitor storage connection test: ' . $e->getMessage());
            $_SESSION['flash'] = 'Connection test failed: ' . $e->getMessage();
        }
    } elseif ($action === 'reveal_secret') {
        if (!isset($_SESSION['user'])) {
            fail(403, 'Login required');
        }
        $field = (string) ($_POST['field'] ?? '');
        if (!in_array($field, ['sasl_password', 'server_password'], true)) {
            fail(400, 'Unknown field');
        }
        try {
            $definition = Monitor::definition($config, new SqliteStore($config->databasePath()), (string) ($_POST['name'] ?? ''));
        } catch (Throwable $e) {
            fail(404, 'Unknown check');
        }
        header('Content-Type: application/json; charset=UTF-8');
        header('Cache-Control: no-store');
        echo json_encode(['value' => (string) ($definition['configuration'][$field] ?? '')], JSON_THROW_ON_ERROR);
        exit;
    } elseif ($action === 'logout' && isset($_SESSION['user'])) {
        $_SESSION = [];
        session_regenerate_id(true);
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    } elseif ($action === 'import_settings') {
        if (!isset($_SESSION['user'])) {
            fail(403, 'Login required');
        }
        try {
            $store = new SqliteStore($config->databasePath());
            $count = $store->importMonitors(MonitorTransfer::parseUpload($_FILES['settings'] ?? null));
            $_SESSION['flash'] = "Imported $count network setting(s).";
        } catch (Throwable $e) {
            error_log('IRCMonitor import error: ' . $e->getMessage());
            $_SESSION['flash'] = 'Import failed: ' . $e->getMessage();
        }
    } elseif (in_array($action, ['save_monitor', 'save_group', 'delete_group', 'remove_channel', 'worker_start', 'worker_stop', 'run_once', 'delete_monitor'], true)) {
        if (!isset($_SESSION['user'])) {
            fail(403, 'Login required');
        }
        try {
            $store = new SqliteStore($config->databasePath());
            $name = trim((string) ($_POST['name'] ?? ''));
            $copyFrom = ($action === 'save_monitor' && ($_POST['save_as'] ?? '') === 'new') ? (string) ($_POST['original_name'] ?? '') : '';
            if ($action === 'save_monitor' && ($name === '' || $name === $copyFrom) && ($copyFrom !== '' || ($_POST['original_name'] ?? '') === '')) {
                $base = trim(implode('-', array_filter([
                    (string) ($_POST['network'] ?? ''), (string) ($_POST['subnetwork'] ?? ''), (string) ($_POST['kind'] ?? ''),
                ], static fn (string $part): bool => $part !== '')), '-');
                $base = substr(preg_replace('/[^A-Za-z0-9_-]+/', '-', $base) ?? '', 0, 56);
                if ($base === '' || $base === $copyFrom) {
                    $base = substr($copyFrom . '-copy', 0, 60);
                }
                if ($base === '') {
                    throw new InvalidArgumentException('Give the check a name, or fill in IRC network and Network.');
                }
                $taken = array_merge(array_keys($store->monitors()), array_keys($config->networkDefinitions()));
                $name = $base;
                for ($i = 2; in_array($name, array_map('strval', $taken), true); $i++) {
                    $name = $base . '-' . $i;
                }
            }
            if ($action === 'save_monitor') {
                $originalName = $copyFrom !== '' ? '' : (string) ($_POST['original_name'] ?? '');
                $lookup = $copyFrom !== '' ? $copyFrom : ($originalName !== '' ? $originalName : $name);
                if ($copyFrom !== '' && (isset($store->monitors()[$name]) || isset($config->networkDefinitions()[$name]))) {
                    throw new InvalidArgumentException("A check named '$name' already exists. Give the copy another check name.");
                }
                $stored = $store->monitors()[$lookup] ?? null;
                $existing = $stored['configuration'] ?? ($config->networkDefinitions()[$lookup] ?? []);
                $channels = preg_split('/\s*,\s*/', trim((string) ($_POST['channels'] ?? '')), -1, PREG_SPLIT_NO_EMPTY);
                $rawPort = trim((string) ($_POST['port'] ?? ''));
                $plusPort = str_starts_with($rawPort, '+');
                $port = filter_var($plusPort ? substr($rawPort, 1) : $rawPort, FILTER_VALIDATE_INT);
                $tls = $plusPort ? '1' : ($_POST['tls'] ?? null);
                $sasl = $_POST['sasl_enabled'] ?? null;
                if ($channels === false || $port === false || !in_array($tls, ['0', '1'], true)
                    || !in_array($sasl, ['0', '1'], true)) {
                    throw new InvalidArgumentException('Invalid channels, port, TLS or SASL setting');
                }
                $values = [
                    'host' => trim((string) ($_POST['host'] ?? '')),
                    'port' => $port,
                    'nick' => trim((string) ($_POST['nick'] ?? '')),
                    'username' => trim((string) ($_POST['username'] ?? $existing['username'] ?? 'ircmonitor')),
                    'realname' => trim((string) ($_POST['realname'] ?? $existing['realname'] ?? 'IRCMonitor')),
                    'channels' => $channels,
                    'tls' => $tls === '1',
                    'tls_verify' => ($_POST['tls_verify'] ?? '1') !== '0',
                    'watch_nick' => trim((string) ($_POST['watch_nick'] ?? '')),
                    'watch_case_sensitive' => ($_POST['watch_case_sensitive'] ?? '0') === '1',
                    'sasl_enabled' => $sasl === '1',
                    'sasl_username' => trim((string) ($_POST['sasl_username'] ?? '')),
                    'sasl_password_file' => trim((string) ($_POST['sasl_password_file'] ?? '')),
                    'allow_heartbeat_fallback' => isset($_POST['allow_heartbeat_fallback']),
                ];
                $values['network'] = trim((string) ($_POST['network'] ?? ''));
                if ($values['network'] === '' || $values['network'] === $name) {
                    unset($values['network']);
                } elseif (preg_match('/^[A-Za-z0-9_-]{1,64}$/', $values['network']) !== 1) {
                    throw new InvalidArgumentException('Invalid network name');
                }
                $sub = trim((string) ($_POST['subnetwork'] ?? ''));
                if ($sub !== '' && $sub !== $name) {
                    $values['subnetwork'] = $sub;
                }
                $values['kind'] = (string) ($_POST['kind'] ?? 'user') === 'bot' ? 'bot' : 'user';
                $scope = (string) ($_POST['scope'] ?? 'all');
                if (!in_array($scope, \IrcMonitor\Irc\NetworkConfig::SCOPES, true)) {
                    throw new InvalidArgumentException('Invalid check scope');
                }
                if ($scope === 'all') {
                    unset($values['scope']);
                } else {
                    $values['scope'] = $scope;
                }
                $cooldown = filter_var($_POST['cooldown'] ?? 60, FILTER_VALIDATE_INT, ['options' => ['min_range' => 10, 'max_range' => 86400]]);
                if ($cooldown === false) {
                    throw new InvalidArgumentException('Cooldown must be between 10 and 86400 seconds');
                }
                $values['cooldown'] = $cooldown;
                if ($values['watch_nick'] === '') {
                    unset($values['watch_nick']);
                }
                if ($values['sasl_username'] === '') {
                    unset($values['sasl_username']);
                }
                if ($values['sasl_password_file'] === '') {
                    unset($values['sasl_password_file']);
                } elseif (!str_starts_with($values['sasl_password_file'], '/')) {
                    throw new InvalidArgumentException('SASL password file path must be absolute');
                }
                if (isset($existing['ca_file'])) {
                    $values['ca_file'] = $existing['ca_file'];
                }
                foreach (['sasl_password' => 'clear_sasl_password', 'server_password' => 'clear_server_password'] as $key => $clear) {
                    $posted = (string) ($_POST[$key] ?? '');
                    if ($posted !== '') {
                        $values[$key] = $posted;
                    } elseif (!isset($_POST[$clear]) && !empty($existing[$key])) {
                        $values[$key] = $existing[$key];
                    }
                }
                if (!$values['sasl_enabled']) {
                    unset($values['sasl_password']);
                } elseif (!isset($values['sasl_password']) && !isset($values['sasl_password_file'])) {
                    throw new InvalidArgumentException('SASL is on but no password or password file is configured');
                }
                $mode = (string) ($stored['mode'] ?? 'worker');
                $renamedConfigNetwork = false;
                if ($originalName !== '' && $originalName !== $name) {
                    if ($stored !== null) {
                        if (isset($config->networkDefinitions()[$name])) {
                            throw new InvalidArgumentException("A check named '$name' already exists in the config file. Choose another check name.");
                        }
                        $store->renameMonitor($originalName, $name);
                    } elseif (isset($config->networkDefinitions()[$originalName])
                        && !isset($store->monitors()[$name]) && !isset($config->networkDefinitions()[$name])) {
                        $renamedConfigNetwork = true;
                    } else {
                        throw new InvalidArgumentException("A check named '$name' already exists. Give it another check name (several checks can share the same network), or edit that check instead.");
                    }
                }
                $store->saveMonitor($name, $values, $mode, $copyFrom === '' && !empty($stored['enabled']));
                if ($renamedConfigNetwork) {
                    $store->hideNetwork($originalName);
                }
                $store->resetStatus($name);
                set_time_limit(120);
                session_write_close();
                try {
                    Monitor::runOnce($config, $store, $name);
                    $savedMessage = 'Network saved and checked.';
                } catch (Throwable $e) {
                    error_log('IRCMonitor check after save failed: ' . $e->getMessage());
                    $savedMessage = 'Network saved, but the check failed: ' . $e->getMessage();
                }
                session_start();
                $_SESSION['flash'] = $savedMessage;
            } elseif ($action === 'remove_channel') {
                $channel = (string) ($_POST['channel'] ?? '');
                $base = Monitor::definition($config, $store, $name);
                $values = $base['configuration'];
                $values['channels'] = array_values(array_filter(
                    (array) ($values['channels'] ?? []),
                    static fn (string $existing): bool => strcasecmp($existing, $channel) !== 0,
                ));
                $store->saveMonitor($name, $values, (string) $base['mode'], !empty($base['enabled']));
                $store->resetStatus($name);
                $_SESSION['flash'] = "Channel $channel removed from $name.";
            } elseif ($action === 'save_group' || $action === 'delete_group') {
                $groupName = (string) ($_POST['group'] ?? '');
                $subName = (string) ($_POST['sub'] ?? '');
                $targets = $groupName === '' ? [] : groupTargets($config, $store, $groupName, $subName);
                if ($targets === []) {
                    throw new InvalidArgumentException('Nothing found in that group');
                }
                if ($action === 'delete_group') {
                    foreach ($targets as $target) {
                        if (isset($store->monitors()[$target])) {
                            $store->deleteMonitor($target);
                        } else {
                            $store->hideNetwork($target);
                        }
                    }
                    $_SESSION['flash'] = count($targets) . ' checks deleted.';
                } else {
                    $newGroup = trim((string) ($_POST['new_network'] ?? ''));
                    $newSub = trim((string) ($_POST['new_subnetwork'] ?? ''));
                    $level = (string) ($_POST['level'] ?? '');
                    $host = trim((string) ($_POST['host'] ?? ''));
                    $portText = trim((string) ($_POST['port'] ?? ''));
                    $nick = trim((string) ($_POST['nick'] ?? ''));
                    foreach ([$newGroup, $newSub] as $label) {
                        if ($label !== '' && preg_match('/^[A-Za-z0-9_-]{1,64}$/', $label) !== 1) {
                            throw new InvalidArgumentException('Names may only contain letters, digits, - and _');
                        }
                    }
                    if ($level !== '' && !in_array($level, \IrcMonitor\Irc\NetworkConfig::SCOPES, true)) {
                        throw new InvalidArgumentException('Invalid check scope');
                    }
                    $newPort = null;
                    if ($portText !== '') {
                        $newPort = filter_var($portText, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 65535]]);
                        if ($newPort === false) {
                            throw new InvalidArgumentException('Invalid port');
                        }
                    }
                    $prepared = [];
                    foreach ($targets as $target) {
                        $base = Monitor::definition($config, $store, $target);
                        $values = $base['configuration'];
                        if ($newGroup !== '') {
                            $values['network'] = $newGroup;
                        }
                        if ($newSub !== '' && $subName !== '') {
                            $values['subnetwork'] = $newSub;
                        }
                        if ($level === 'all') {
                            unset($values['scope']);
                        } elseif ($level !== '') {
                            $values['scope'] = $level;
                        }
                        if ($host !== '') {
                            $values['host'] = $host;
                        }
                        if ($newPort !== null) {
                            $values['port'] = $newPort;
                        }
                        if ($nick !== '') {
                            $values['nick'] = $nick;
                        }
                        \IrcMonitor\Irc\NetworkConfig::fromArray($target, $values);
                        $prepared[$target] = [$values, (string) $base['mode'], !empty($base['enabled'])];
                    }
                    foreach ($prepared as $target => [$values, $mode, $enabled]) {
                        $store->saveMonitor((string) $target, $values, $mode, $enabled);
                    }
                    $_SESSION['flash'] = 'Updated ' . count($prepared) . ' checks.';
                }
            } elseif ($action === 'delete_monitor') {
                if (isset($store->monitors()[$name])) {
                    $store->deleteMonitor($name);
                } else {
                    $store->hideNetwork($name);
                }
                $_SESSION['flash'] = 'Network deleted.';
            } else {
                // Targets: a whole IRC network group, one sub-network, or one check (optionally one channel).
                $targets = [$name];
                $groupName = (string) ($_POST['group'] ?? '');
                if ($groupName !== '') {
                    $subName = (string) ($_POST['sub'] ?? '');
                    $targets = groupTargets($config, $store, $groupName, $subName);
                    if ($targets === []) {
                        throw new InvalidArgumentException('Nothing to check in that group');
                    }
                }
                if ($action === 'worker_start' || $action === 'worker_stop') {
                    foreach ($targets as $target) {
                        $definition = Monitor::definition($config, $store, $target);
                        $store->saveMonitor($target, $definition['configuration'], 'worker', $action === 'worker_start');
                    }
                    $_SESSION['flash'] = $action === 'worker_start'
                        ? 'Start requested. The PHP worker must be running.'
                        : 'Stop requested.';
                } else {
                    $level = (string) ($_POST['level'] ?? '');
                    $level = in_array($level, [...\IrcMonitor\Irc\NetworkConfig::SCOPES, 'bot'], true) ? $level : null;
                    if ($level === 'user' || $level === 'bot') {
                        // Only the checks watching that kind (user or bot) take part.
                        $all = loadMonitors($config, $store);
                        $targets = array_values(array_filter($targets, static fn (string $t): bool => (string) ($all[$t]['configuration']['kind'] ?? 'user') === $level));
                        if ($targets === []) {
                            throw new InvalidArgumentException("No $level checks to run here");
                        }
                        $level = 'user';
                    }
                    $onlyChannel = trim((string) ($_POST['channel'] ?? ''));
                    set_time_limit(60 + 60 * count($targets));
                    session_write_close();
                    $failures = [];
                    foreach ($targets as $target) {
                        try {
                            Monitor::runOnce($config, $store, $target, $level, $onlyChannel !== '' ? $onlyChannel : null);
                        } catch (Throwable $runError) {
                            $failures[] = $target . ': ' . $runError->getMessage();
                        }
                    }
                    session_start();
                    $_SESSION['flash'] = $failures === []
                        ? 'Check completed.'
                        : 'Monitor action failed: ' . implode('; ', $failures);
                }
            }
        } catch (Throwable $e) {
            error_log('IRCMonitor action error: ' . $e->getMessage());
            if (session_status() !== PHP_SESSION_ACTIVE) {
                session_start();
            }
            $_SESSION['flash'] = 'Monitor action failed: ' . $e->getMessage();
        }
    }
    if ($isFetch) {
        $message = (string) ($_SESSION['flash'] ?? '');
        unset($_SESSION['flash']);
        header('Content-Type: application/json; charset=UTF-8');
        echo json_encode(['ok' => str_starts_with($message, 'Monitor action failed') === false, 'message' => $message]);
        exit;
    }
    redirectSelf(in_array($action, ['test_storage_connection', 'import_settings'], true) ? 'settings' : null);
}

$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);
$loggedIn = isset($_SESSION['user']);

if ($method === 'GET' && ($_GET['export'] ?? '') === 'database') {
    if (!$loggedIn) {
        fail(403, 'Login required');
    }
    try {
        $snapshot = (new SqliteStore($config->databasePath()))->createExportSnapshot();
        $size = filesize($snapshot);
        if ($size === false) {
            if (!unlink($snapshot)) {
                error_log('IRCMonitor: failed to remove temporary database export');
            }
            throw new RuntimeException('Cannot determine export size');
        }
    } catch (Throwable $e) {
        error_log('IRCMonitor database export error: ' . $e->getMessage());
        fail(500, 'Database could not be exported');
    }
    session_write_close();
    header('Content-Type: application/vnd.sqlite3');
    header('Content-Disposition: attachment; filename="ircmonitor-backup.sqlite"');
    header('Content-Length: ' . $size);
    header('Cache-Control: no-store, private');
    try {
        if (readfile($snapshot) === false) {
            error_log('IRCMonitor: failed to send database export');
        }
    } finally {
        if (!unlink($snapshot)) {
            error_log('IRCMonitor: failed to remove temporary database export');
        }
    }
    exit;
}

if ($method === 'GET' && ($_GET['export'] ?? '') === 'settings') {
    if (!$loggedIn) {
        fail(403, 'Login required');
    }
    try {
        $json = MonitorTransfer::export(loadMonitors($config, new SqliteStore($config->databasePath())));
    } catch (Throwable $e) {
        error_log('IRCMonitor export error: ' . $e->getMessage());
        fail(500, 'Settings could not be exported');
    }
    header('Content-Type: application/json; charset=UTF-8');
    header('Content-Disposition: attachment; filename="ircmonitor-settings.json"');
    header('Cache-Control: no-store, private');
    header('X-Content-Type-Options: nosniff');
    echo $json;
    exit;
}

if ($method === 'GET' && ($_GET['api'] ?? '') === 'status') {
    header('Content-Type: application/json; charset=UTF-8');
    if (!$loggedIn) {
        http_response_code(403);
        echo json_encode(['error' => 'Login required']);
        exit;
    }
    try {
        $apiStore = new SqliteStore($config->databasePath());
        $apiStatuses = [];
        foreach ($apiStore->statuses() as $row) {
            $apiStatuses[$row['network']] = $row;
        }
        $networks = [];
        foreach (loadMonitors($config, $apiStore) as $name => $monitor) {
            $networks[$name] = NetworkState::describe($apiStatuses[$name] ?? null, $monitor['enabled'], time());
            $networks[$name]['updated_text'] = $networks[$name]['updated_at'] === null ? 'never' : date('Y-m-d H:i:s', $networks[$name]['updated_at']);
        }
        $latest = $apiStore->recentEvents(1);
        echo json_encode([
            'now' => time(),
            'networks' => $networks,
            'latest_event' => (int) ($latest[0]['id'] ?? 0),
        ], JSON_THROW_ON_ERROR);
    } catch (Throwable $e) {
        error_log('IRCMonitor status error: ' . $e->getMessage());
        http_response_code(500);
        echo json_encode(['error' => 'Status unavailable']);
    }
    exit;
}

$requestedView = $_GET['view'] ?? '';
$view = in_array($requestedView, ['statistics', 'settings'], true) ? $requestedView : 'dashboard';

?>
<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>IRCMonitor</title>
<script nonce="<?= e($nonce) ?>">
try {
    if (localStorage.getItem('ircmonitor-theme') === 'light') {
        document.documentElement.dataset.theme = 'light';
    }
} catch (error) {
    console.warn('Theme preference could not be loaded.', error);
}
</script>
<style nonce="<?= e($nonce) ?>">
:root {
    color-scheme: dark;
    --background: #090f1c; --surface: #111c2c; --surface-hover: #18283a;
    --input: #0c1625; --border: #25364a; --text: #edf5f9; --muted: #a0b3c5;
    --accent: #61dfcf; --button: #087c78; --button-hover: #09928a;
    --success: #65e4b7; --success-bg: #10362e; --danger: #ff91a1; --danger-bg: #3b202c; --warn: #f8cb70; --warn-bg: #3c301c; --warning-bg: #3c2b21; --warning-border: #8c5631;
    --shadow: 0 16px 40px rgb(0 0 0 / 18%);
}
html[data-theme="light"] {
    color-scheme: light;
    --background: #f1f5f7; --surface: #fff; --surface-hover: #f4f8f8;
    --input: #f6f9fa; --border: #d8e3e7; --text: #172d3a; --muted: #526977;
    --accent: #087b75; --button: #087c78; --button-hover: #066660;
    --success: #087650; --success-bg: #e6f7ef; --danger: #b52e49; --danger-bg: #fff0f2; --warn: #91600b; --warn-bg: #fff6df; --warning-bg: #fff7ed; --warning-border: #fdba74;
    --shadow: 0 16px 40px rgb(30 55 65 / 6%);
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--background); color: var(--text); font: 15px/1.5 system-ui, sans-serif; }
.shell { max-width: 1440px; margin: 0 auto; padding: 32px; }
.topbar { display: flex; justify-content: space-between; align-items: center; gap: 20px; padding-bottom: 24px; border-bottom: 1px solid var(--border); }
.brand { display: flex; align-items: center; gap: 14px; min-width: 0; }
.brand-icon { display: grid; place-items: center; flex: none; width: 48px; height: 48px; border: 1px solid var(--border); border-radius: 14px; background: var(--surface); color: var(--accent); }
.brand-icon svg { width: 27px; height: 27px; }
h1, h2 { margin: 0; line-height: 1.2; letter-spacing: -.025em; }
h1 { font-size: clamp(1.7rem, 3vw, 2.2rem); }
h2 { font-size: 1.2rem; }
p { margin: .5rem 0 0; }
.subtitle, .muted { color: var(--muted); }
.top-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.section-heading { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; margin: 32px 0 14px; }
.panel { background: var(--surface); border: 1px solid var(--border); border-radius: 16px; box-shadow: var(--shadow); }
.network-list { display: grid; gap: 12px; }
.network-card { padding: 18px 20px; }
.settings-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 16px; margin-top: 20px; align-items: start; }
.settings-card { padding: 22px; }
.settings-card h2 { margin: 0; }
.settings-card p { line-height: 1.5; }
.settings-card .network-form { max-width: none; }
.settings-card fieldset { display: grid; gap: 12px; margin: 0; padding: 0; border: 0; }
.settings-card fieldset[hidden] { display: none; }
.settings-status { display: inline-flex; gap: 6px; align-items: center; padding: 5px 10px; border: 1px solid var(--border); border-radius: 999px; background: var(--input); font-size: .8rem; }
.settings-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 16px; }
.network-title { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.network-title strong { font-size: 1.05rem; }
.mode { padding: 3px 9px; border: 1px solid var(--border); border-radius: 999px; background: var(--input); color: var(--muted); font-size: .75rem; font-weight: 650; text-transform: uppercase; }
button, .button, input, select { font: inherit; }
button, .button { display: inline-flex; align-items: center; justify-content: center; min-height: 40px; padding: 8px 14px; border: 1px solid transparent; border-radius: 10px; background: var(--button); color: #fff; font-weight: 650; text-decoration: none; cursor: pointer; }
button:hover, .button:hover { background: var(--button-hover); }
.secondary { background: var(--surface); color: var(--text); border-color: var(--border); }
.secondary:hover { background: var(--surface-hover); }
button:focus-visible, a:focus-visible, input:focus-visible, select:focus-visible, summary:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
input:not([type="checkbox"]), select { width: 100%; min-height: 40px; padding: 8px 10px; border: 1px solid var(--border); border-radius: 9px; background: var(--input); color: var(--text); }
input[readonly] { color: var(--muted); }
input[type="checkbox"] { accent-color: var(--button); }
form.inline { display: inline; }
details { margin-top: 12px; }
summary { color: var(--accent); cursor: pointer; font-weight: 650; }
.network-form { display: grid; gap: 12px; max-width: 650px; padding-top: 12px; }
.network-form label, .login-form label { display: grid; gap: 5px; color: var(--muted); font-size: .875rem; font-weight: 600; }
.network-form label:has(input[type="checkbox"]) { display: flex; align-items: center; }
.network-form details { padding: 12px; border: 1px solid var(--border); border-radius: 10px; }
.network-form details label { margin-top: 12px; }
.network-form button { justify-self: start; }
.table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 14px; background: var(--surface); box-shadow: var(--shadow); }
table { width: 100%; border-collapse: collapse; text-align: left; }
table.wide { min-width: 720px; }
th, td { padding: 14px 16px; border-bottom: 1px solid var(--border); vertical-align: top; overflow-wrap: anywhere; }
th { background: var(--input); color: var(--muted); font-size: .8rem; font-weight: 700; }
td { font-size: .875rem; }
tbody tr:hover { background: var(--surface-hover); }
tbody tr:last-child td { border-bottom: 0; }
th { white-space: nowrap; }
td.num, th.num { text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }
.chart-col { width: 40%; }
progress { width: 100%; height: 10px; accent-color: var(--accent); }
.tabs { display: flex; gap: 6px; margin-top: 24px; border-bottom: 1px solid var(--border); }
.tabs a { padding: 10px 14px; border-bottom: 2px solid transparent; color: var(--muted); text-decoration: none; font-weight: 650; }
.tabs a[aria-current="page"] { color: var(--text); border-bottom-color: var(--accent); }
.stat-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin-top: 24px; }
.stat { display: grid; gap: 4px; padding: 18px; }
.stat strong { font-size: 1.8rem; font-variant-numeric: tabular-nums; }
.flash { margin-top: 20px; padding: 12px 16px; background: var(--warning-bg); border: 1px solid var(--warning-border); border-radius: 10px; }
.ok { color: var(--success); font-weight: 700; }
.bad { color: var(--danger); font-weight: 700; }
code { color: var(--muted); overflow-wrap: anywhere; }
.login-panel { max-width: 420px; margin: 52px auto; padding: 28px; }
.login-form { display: grid; gap: 16px; margin-top: 20px; }
.theme-message { color: var(--danger); font-size: .8rem; }
[hidden] { display: none !important; }
.sprite { position: absolute; width: 0; height: 0; overflow: hidden; }
.icon { width: 1.1em; height: 1.1em; flex: none; fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; vertical-align: -.2em; }
.icon.inline { width: 1em; height: 1em; }
.icon.spin { animation: spin 1s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) { .icon.spin { animation: none; } }
.small { font-size: .8rem; }
.nowrap { white-space: nowrap; }
.tabs a { display: inline-flex; align-items: center; gap: 7px; }
h2 { display: flex; align-items: center; gap: 8px; }
button .icon, .button .icon { margin-right: 6px; }
.icon-button .icon, .chip .icon { margin-right: 0; }
.stat { display: flex; align-items: center; gap: 14px; padding: 14px 16px; }
.stat > span:not(.stat-icon), .stat > strong { display: block; }
.stat-text { display: grid; gap: 2px; }
.stat-text .muted { font-size: .8rem; }
.stat-text strong { font-size: 1.5rem; line-height: 1.1; }
.stat-icon { display: grid; place-items: center; flex: none; width: 46px; height: 46px; border-radius: 12px; background: var(--input); color: var(--accent); }
.stat-icon .icon { width: 1.4rem; height: 1.4rem; }
.stat-up strong, .stat-up .stat-icon { color: var(--success); }
.stat-up .stat-icon { background: var(--success-bg); }
.stat-down strong, .stat-down .stat-icon { color: var(--danger); }
.stat-down .stat-icon { background: var(--danger-bg); }
.stat-checking strong, .stat-checking .stat-icon { color: var(--warn); }
.stat-checking .stat-icon { background: var(--warn-bg); }
.toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; margin: 20px 0 14px; }
.search { position: relative; display: block; flex: 1 1 260px; max-width: 420px; }
.search .icon { position: absolute; left: 12px; top: 50%; transform: translateY(-50%); color: var(--muted); }
.search input { padding-left: 36px !important; }
.chips { display: flex; gap: 6px; }
.chip { min-height: 36px; padding: 6px 12px; background: var(--surface); color: var(--muted); border: 1px solid var(--border); gap: 6px; font-size: .85rem; }
.chip:hover { background: var(--surface-hover); }
.chip[aria-pressed="true"] { background: var(--button); color: #fff; border-color: var(--button); }
.toolbar .top-actions { margin-left: auto; }
.pill { display: inline-flex; align-items: center; gap: 6px; padding: 4px 12px; border-radius: 999px; font-weight: 700; font-size: .85rem; border: 1px solid transparent; }
.pill-up { color: var(--success); background: var(--success-bg); border-color: var(--success); }
.pill-down { color: var(--danger); background: var(--danger-bg); border-color: var(--danger); }
.pill-checking { color: var(--warn); background: var(--warn-bg); border-color: var(--warn); }
.pill-unknown { color: var(--muted); background: var(--input); border-color: var(--border); }
tr.channel-sub td { white-space: nowrap; background: color-mix(in srgb, var(--input) 60%, transparent); }
tr.sub-row td:nth-child(3) { opacity: .6; }
tr.network-row.has-channels { display: none; }
.level-select { width: 10.5rem; min-height: 36px; padding: 0 .5rem; font-size: .85rem; font-weight: 400; }
tr.subgroup-row td { background: color-mix(in srgb, var(--input) 80%, transparent); font-weight: 600; }
tr.group-row td { background: var(--input); font-weight: 700; }
tr.group-row[data-state="up"] td:first-child { box-shadow: inset 3px 0 0 var(--success); }
tr.group-row[data-state="down"] td:first-child { box-shadow: inset 3px 0 0 var(--danger); }
tr.channel-sub td:nth-child(3), tr.channel-sub td:nth-child(5) { opacity: .6; }
tr.network-row[data-state="up"] td:first-child { box-shadow: inset 3px 0 0 var(--success); }
tr.network-row[data-state="down"] td:first-child { box-shadow: inset 3px 0 0 var(--danger); }
tr.network-row[data-state="checking"] td:first-child { box-shadow: inset 3px 0 0 var(--warn); }
.edit-row td { background: var(--input); }
.edit-row .network-form { max-width: min(720px, calc(100vw - 96px)); }
.edit-row td > *, .log-row td > * { position: sticky; left: 0; }
.actions-col { white-space: nowrap; text-align: right; width: 1%; }
.icon-button { min-height: 36px; width: 36px; padding: 0; flex: none; }
.row-actions { display: flex; align-items: center; justify-content: flex-end; gap: 6px; }
.row-actions form.inline { display: flex; align-items: center; gap: 6px; margin: 0; }
.row-actions .slot { width: 36px; flex: none; }
.icon-button.is-on { color: #fff; }
.icon-button.danger { color: var(--danger); }
.icon-button.danger:hover { background: var(--danger-bg); }
.icon-button.is-on { background: var(--danger); }
.timing { white-space: nowrap; font-variant-numeric: tabular-nums; }
.timing progress { display: block; width: 130px; height: 6px; margin-top: 6px; }
.badge { display: inline-block; padding: 2px 9px; border-radius: 6px; font-size: .75rem; font-weight: 650; border: 1px solid var(--border); }
.badge-good { color: var(--success); border-color: var(--success); background: var(--success-bg); }
.badge-bad { color: var(--danger); border-color: var(--danger); background: var(--danger-bg); }
.badge-neutral { color: var(--muted); }
.user-chip { display: inline-block; margin: 0 6px 6px 0; padding: 2px 9px; border: 1px solid var(--border); border-radius: 999px; background: var(--input); font-size: .8rem; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .82rem; }
th.sortable-th { cursor: pointer; user-select: none; }
th.sortable-th:hover { color: var(--text); }
th .sort-icon { width: .95em; height: .95em; margin-left: 6px; opacity: .55; }
th[aria-sort] .sort-icon { opacity: 1; color: var(--accent); }
.page-size { display: inline-flex; align-items: center; gap: 8px; color: var(--muted); font-size: .85rem; }
.page-size select { width: auto; min-height: 36px; }
.filter-select { width: auto; min-width: 170px; }
.checks-col { white-space: nowrap; }
.check-chip { display: inline-flex; align-items: center; gap: 4px; margin: 2px 4px 2px 0; padding: 2px 8px; border-radius: 999px; font-size: .78rem; font-weight: 700; border: 1px solid var(--border); background: var(--input); color: var(--muted); }
.check-chip .icon { width: .9em; height: .9em; }
.check-ok { color: var(--success); background: var(--success-bg); border-color: var(--success); }
.check-fail { color: var(--danger); background: var(--danger-bg); border-color: var(--danger); }
.check-wait { color: var(--warn); background: var(--warn-bg); border-color: var(--warn); }
.log-row td { background: var(--input); }
.check-log { display: grid; gap: 14px; }
.check-run { border: 1px solid var(--border); border-radius: 8px; background: var(--surface); padding: 10px 12px; }
.check-run > header { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; margin-bottom: 6px; }
.check-run ol { margin: 0; padding: 0; list-style: none; display: grid; gap: 4px; }
.check-run li { display: flex; gap: 8px; align-items: baseline; font-size: .85rem; }
.check-run li .step-state { min-width: 4.5em; font-weight: 700; }
.step-ok .step-state { color: var(--success); }
.step-fail .step-state { color: var(--danger); }
.step-wait .step-state, .step-skip .step-state { color: var(--muted); }
#networks tbody tr.network-row td { white-space: nowrap; }
.message-col { max-width: 360px; overflow: hidden; text-overflow: ellipsis; }
.toast { position: fixed; right: 24px; bottom: 24px; z-index: 10; max-width: 420px; padding: 12px 18px; border-radius: 12px; background: var(--surface); border: 1px solid var(--border); box-shadow: var(--shadow); }
.toast.bad { border-color: var(--danger); }
.panel h2 { margin-bottom: 4px; }
#add-panel, #import-panel { margin-bottom: 14px; }
body {
    background: radial-gradient(ellipse at 10% 0%, color-mix(in srgb, var(--accent) 10%, transparent), transparent 38rem), var(--background);
    letter-spacing: .005em;
}
.shell { max-width: 1680px; padding: 32px 40px 64px; }
.topbar { padding-bottom: 26px; }
.brand-icon {
    width: 52px; height: 52px; border-radius: 16px;
    border-color: color-mix(in srgb, var(--accent) 35%, var(--border));
    background: color-mix(in srgb, var(--accent) 12%, var(--surface));
}
.brand h1 { font-size: 1.4rem; letter-spacing: -.04em; }
.brand .subtitle { margin-top: 3px; font-size: .83rem; }
.top-actions { gap: 8px; }
button, .button { border-radius: 9px; transition: background-color .15s, border-color .15s, box-shadow .15s; }
button:hover, .button:hover { box-shadow: 0 4px 14px rgb(0 0 0 / 12%); }
.secondary { background: color-mix(in srgb, var(--surface) 80%, transparent); }
input:not([type="checkbox"]), select { min-height: 42px; }
input::placeholder { color: var(--muted); opacity: .8; }
.tabs { gap: 4px; margin-top: 20px; padding-bottom: 12px; }
.tabs a { padding: 10px 15px; border: 0; border-radius: 9px; font-size: .9rem; }
.tabs a:hover { color: var(--text); background: var(--surface-hover); }
.tabs a[aria-current="page"] { color: var(--accent); background: color-mix(in srgb, var(--accent) 12%, var(--surface)); }
.section-heading { margin: 36px 0 16px; }
.section-heading h2 { font-size: 1.2rem; }
.section-heading p { font-size: .9rem; }
.panel, .table-wrap { border-radius: 16px; }
.stat-grid { gap: 14px; margin-top: 26px; }
.stat {
    position: relative; min-height: 108px; padding: 20px;
    background: linear-gradient(140deg, color-mix(in srgb, var(--accent) 4%, var(--surface)), var(--surface) 75%);
}
.stat > span.stat-text { display: grid; gap: 7px; min-width: 0; }
.stat-text .muted { font-size: .78rem; font-weight: 650; letter-spacing: .03em; }
.stat-text strong { font-size: 1.8rem; letter-spacing: -.04em; }
.stat-icon { width: 48px; height: 48px; border: 1px solid color-mix(in srgb, currentColor 18%, transparent); }
.toolbar { gap: 10px; margin: 0 0 16px; }
.search { max-width: 430px; }
.search input { padding-left: 40px !important; }
.toolbar .top-actions { width: auto; }
.table-wrap { position: relative; }
th, td { padding: 15px 16px; }
th { font-size: .72rem; letter-spacing: .06em; text-transform: uppercase; }
td { font-size: .85rem; }
.group-row td { border-bottom-color: color-mix(in srgb, var(--accent) 18%, var(--border)); }
.pill { padding: 4px 10px; font-size: .76rem; letter-spacing: .01em; }
.badge, .check-chip { font-size: .73rem; }
.settings-card { padding: 26px; }
.settings-card h2 .icon, .section-heading h2 .icon { color: var(--accent); }
.login-panel { max-width: 440px; margin: 80px auto; padding: 36px; }
.login-panel h2 { font-size: 1.5rem; }
.login-form button { min-height: 46px; }
.table-hint { display: none; margin: 0 0 8px; }
@media (max-width: 900px) {
    .toolbar .top-actions { margin-left: 0; }
    .table-hint { display: block; }
}
@media (max-width: 700px) {
    .shell { padding: 20px 16px 48px; }
    .topbar, .section-heading { align-items: flex-start; flex-direction: column; }
    .top-actions { width: 100%; }
    .network-card { padding: 16px; }
    .brand h1 { font-size: 1.3rem; }
    .tabs { overflow-x: auto; }
    .tabs a { white-space: nowrap; }
    .stat-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
    .stat { min-height: 96px; padding: 14px; gap: 10px; }
    .stat-icon { width: 40px; height: 40px; }
    .stat-text strong { font-size: 1.5rem; }
    .toolbar .search { flex-basis: 100%; max-width: none; }
    .toolbar .top-actions { width: 100%; }
    .login-panel { margin: 44px auto; padding: 24px; }
}
</style>
</head>
<body>
<svg class="sprite" aria-hidden="true" focusable="false"><defs>
<symbol id="i-server" viewBox="0 0 24 24"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><path d="M6 6h.01M6 18h.01"/></symbol>
<symbol id="i-up" viewBox="0 0 24 24"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><path d="M22 4 12 14.01l-3-3"/></symbol>
<symbol id="i-down" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><path d="m15 9-6 6M9 9l6 6"/></symbol>
<symbol id="i-clock" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/></symbol>
<symbol id="i-loader" viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-6.22-8.56"/></symbol>
<symbol id="i-play" viewBox="0 0 24 24"><path d="M5 3l14 9-14 9V3z"/></symbol>
<symbol id="i-stop" viewBox="0 0 24 24"><rect x="5" y="5" width="14" height="14" rx="2"/></symbol>
<symbol id="i-edit" viewBox="0 0 24 24"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4z"/></symbol>
<symbol id="i-lock" viewBox="0 0 24 24"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></symbol>
<symbol id="i-unlock" viewBox="0 0 24 24"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></symbol>
<symbol id="i-hash" viewBox="0 0 24 24"><path d="M4 9h16M4 15h16M10 3 8 21M16 3l-2 18"/></symbol>
<symbol id="i-refresh" viewBox="0 0 24 24"><path d="M23 4v6h-6M1 20v-6h6"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></symbol>
<symbol id="i-download" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/></symbol>
<symbol id="i-upload" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12"/></symbol>
<symbol id="i-chart" viewBox="0 0 24 24"><path d="M18 20V10M12 20V4M6 20v-6"/></symbol>
<symbol id="i-search" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></symbol>
<symbol id="i-plus" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></symbol>
<symbol id="i-sort" viewBox="0 0 24 24"><path d="M7 15l5 5 5-5M7 9l5-5 5 5"/></symbol>
<symbol id="i-trash" viewBox="0 0 24 24"><path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14M10 11v6M14 11v6"/></symbol>
<symbol id="i-check" viewBox="0 0 24 24"><path d="M20 6 9 17l-5-5"/></symbol>
<symbol id="i-activity" viewBox="0 0 24 24"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></symbol>
<symbol id="i-alert" viewBox="0 0 24 24"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></symbol>
<symbol id="i-link" viewBox="0 0 24 24"><path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></symbol>
<symbol id="i-list" viewBox="0 0 24 24"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></symbol>
</defs></svg>
<div class="shell">
<header class="topbar">
    <div class="brand">
        <span class="brand-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="2"></circle><circle cx="4" cy="5" r="2"></circle><circle cx="20" cy="5" r="2"></circle><circle cx="4" cy="19" r="2"></circle><circle cx="20" cy="19" r="2"></circle><path d="M5.5 6.5 10.5 10.5M18.5 6.5 13.5 10.5M5.5 17.5 10.5 13.5M18.5 17.5 13.5 13.5"></path></svg>
        </span>
        <div><h1>IRCMonitor</h1><p class="subtitle">Network monitoring dashboard</p></div>
    </div>
    <div class="top-actions">
        <button type="button" class="secondary" id="theme-toggle">Light mode</button>
        <?php if ($loggedIn): ?>
        <form method="post" action="" class="inline">
            <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
            <input type="hidden" name="action" value="logout">
            <button type="submit" class="secondary">Log out</button>
        </form>
        <?php endif; ?>
    </div>
</header>
<p id="theme-message" class="theme-message" role="status" hidden></p>
<?php if ($flash !== null): ?>
<div class="flash" role="status"><?= e($flash) ?></div>
<?php endif; ?>

<?php if (!$loggedIn): ?>
<section class="panel login-panel">
<h2>Welcome back</h2>
<p class="muted">Log in to manage your networks.</p>
<form method="post" action="" class="login-form">
    <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
    <input type="hidden" name="action" value="login">
    <label>Password <input type="password" name="password" autocomplete="current-password" required></label>
    <button type="submit">Log in</button>
</form>
</section>
<?php else: ?>
<?php
$store = null;
try {
    $store = new SqliteStore($config->databasePath());
    $statuses = $store->statuses();
    $events = $store->recentEvents(EVENT_LIMIT);
    $monitors = loadMonitors($config, $store);
    $knownNetworks = [];
    $knownSubnetworks = [];
    $linkTargets = [];
    foreach ($monitors as $n => $m) {
        $knownNetworks[(string) ($m['configuration']['network'] ?? $n)] = true;
        $knownSubnetworks[(string) ($m['configuration']['subnetwork'] ?? $n)] = true;
        $group = (string) ($m['configuration']['network'] ?? $n);
        $sub = (string) ($m['configuration']['subnetwork'] ?? $n);
        $linkTargets[] = ['group' => $group];
        $linkTargets[] = ['group' => $group, 'sub' => $sub];
        $linkTargets[] = ['check' => (string) $n];
        foreach ((array) ($m['configuration']['channels'] ?? []) as $channel) {
            $linkTargets[] = ['check' => (string) $n, 'channel' => (string) $channel];
        }
    }
    $publicLinks = $store->publicStatusLinks($linkTargets);
    $publicUrl = static fn (array $target): string => 'status.php?id='
        . $publicLinks[json_encode($target, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE)];
} catch (Throwable $e) {
    error_log('IRCMonitor storage error: ' . $e->getMessage());
    $statuses = [];
    $events = [];
    $monitors = [];
    echo '<div class="flash">Monitor data is unavailable: ' . e($e->getMessage()) . '</div>';
}
?>
<nav class="tabs" aria-label="Views">
    <a href="?" <?= $view === 'dashboard' ? 'aria-current="page"' : '' ?>><?= icon('server') ?> Networks</a>
    <a href="?view=statistics" <?= $view === 'statistics' ? 'aria-current="page"' : '' ?>><?= icon('chart') ?> Statistics</a>
    <a href="?view=settings" <?= $view === 'settings' ? 'aria-current="page"' : '' ?>><?= icon('edit') ?> Settings</a>
</nav>
<?php if ($view === 'statistics'): ?>
<?php
$stats = null;
try {
    $stats = $store?->statistics(time());
} catch (Throwable $e) {
    error_log('IRCMonitor statistics error: ' . $e->getMessage());
    echo '<div class="flash">Statistics are unavailable: ' . e($e->getMessage()) . '</div>';
}
?>
<?php if ($stats !== null): ?>
<div class="section-heading"><div><h2><?= icon('chart') ?> Statistics</h2><p class="muted">Based on the retained events. Pruned events are not counted.</p></div></div>
<div class="stat-grid">
    <div class="panel stat"><span class="stat-icon"><?= icon('activity') ?></span><span class="stat-text"><span class="muted">Total events</span><strong><?= (int) $stats['total'] ?></strong></span></div>
    <div class="panel stat"><span class="stat-icon"><?= icon('clock') ?></span><span class="stat-text"><span class="muted">Last 24 hours</span><strong><?= (int) $stats['last_day'] ?></strong></span></div>
    <div class="panel stat"><span class="stat-icon"><?= icon('chart') ?></span><span class="stat-text"><span class="muted">Last 7 days</span><strong><?= (int) $stats['last_week'] ?></strong></span></div>
    <div class="panel stat"><span class="stat-icon"><?= icon('server') ?></span><span class="stat-text"><span class="muted">Networks with events</span><strong><?= count($stats['by_network']) ?></strong></span></div>
</div>

<div class="section-heading"><div><h2>Events per day</h2><p class="muted">UTC, last 14 days.</p></div></div>
<?php $dailyMax = max(1, ...array_column($stats['daily'], 'total')); ?>
<div class="table-wrap">
<table class="sortable">
    <thead><tr><th>Day</th><th class="num">Events</th><th class="chart-col">Activity</th></tr></thead>
    <tbody>
    <?php foreach ($stats['daily'] as $day): ?>
    <tr>
        <td><?= e($day['day']) ?></td>
        <td class="num"><?= (int) $day['total'] ?></td>
        <td class="chart-col"><progress value="<?= (int) $day['total'] ?>" max="<?= $dailyMax ?>"></progress></td>
    </tr>
    <?php endforeach; ?>
    </tbody>
</table>
</div>

<div class="section-heading"><div><h2>By network</h2></div></div>
<div class="table-wrap">
<table class="sortable">
    <thead><tr><th>Network</th><th class="num">Total</th><th class="num">Last 24 hours</th><th>Last event</th></tr></thead>
    <tbody>
    <?php foreach ($stats['by_network'] as $row): ?>
    <tr>
        <td><?= icon('server', 'inline') ?> <?= e($row['network']) ?></td>
        <td class="num"><?= (int) $row['total'] ?></td>
        <td class="num"><?= (int) $row['last_day'] ?></td>
        <td><?= e(date('Y-m-d H:i:s', (int) $row['last_event'])) ?></td>
    </tr>
    <?php endforeach; ?>
    <?php if ($stats['by_network'] === []): ?>
    <tr class="placeholder"><td colspan="4" class="muted">No events yet.</td></tr>
    <?php endif; ?>
    </tbody>
</table>
</div>

<div class="section-heading"><div><h2>By type</h2></div></div>
<div class="table-wrap">
<table class="sortable">
    <thead><tr><th>Type</th><th class="num">Total</th></tr></thead>
    <tbody>
    <?php foreach ($stats['by_type'] as $row): ?>
    <tr>
        <td><span class="badge badge-<?= e(eventTone((string) $row['type'])) ?>"><?= e($row['type']) ?></span></td>
        <td class="num"><?= (int) $row['total'] ?></td>
    </tr>
    <?php endforeach; ?>
    <?php if ($stats['by_type'] === []): ?>
    <tr class="placeholder"><td colspan="2" class="muted">No events yet.</td></tr>
    <?php endif; ?>
    </tbody>
</table>
</div>
<?php endif; ?>
<?php elseif ($view === 'settings'): ?>
<div class="section-heading">
    <div><h2>Settings</h2><p class="muted">Manage storage tests, imports and exports.</p></div>
</div>
<div class="settings-grid">
    <section class="panel settings-card">
        <h2><?= icon('server') ?> Storage</h2>
        <p><span class="settings-status">Active storage: SQLite</span></p>
        <p class="muted">Test an existing file or database connection. This does not save credentials or change the active storage.</p>
        <form method="post" action="?view=settings" class="network-form" id="storage-test-form">
            <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
            <input type="hidden" name="action" value="test_storage_connection">
            <label>Storage type
                <select name="type" id="storage-test-type">
                    <option value="sqlite">SQLite</option>
                    <option value="json">JSON file</option>
                    <option value="mysql">MySQL / MariaDB (not available yet)</option>
                    <option value="pgsql">PostgreSQL</option>
                </select>
            </label>
            <fieldset id="storage-file-fields">
                <label>Existing file path <input name="path" value="<?= e($config->databasePath()) ?>"></label>
            </fieldset>
            <fieldset id="storage-server-fields" hidden>
                <label>Database host <input name="host" placeholder="db.example.com"></label>
                <label>Database port <input name="port" inputmode="numeric" placeholder="3306 or 5432"></label>
                <label>Database name <input name="database"></label>
                <label>Database username <input name="username" autocomplete="off"></label>
                <label>Database password <input type="password" name="password" autocomplete="new-password"></label>
                <label>Database TLS CA file <input name="ca_file" placeholder="/path/to/ca.pem"></label>
            </fieldset>
            <button type="submit">Test connection</button>
        </form>
        <p class="muted small">PostgreSQL requires its PHP PDO driver and verified TLS. MySQL/MariaDB testing, changing storage and migration are not available yet.</p>
    </section>
    <section class="panel settings-card">
        <h2><?= icon('upload') ?> Import settings</h2>
        <p class="muted">Import settings from a JSON export or an IRCMonitor SQLite database.</p>
        <form method="post" action="?view=settings" enctype="multipart/form-data" class="network-form">
            <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
            <input type="hidden" name="action" value="import_settings">
            <label>Settings file
                <input type="file" name="settings" accept=".json,.sqlite,.sqlite3,.db,application/json" required>
            </label>
            <p class="muted small">Matching networks are replaced. Existing CA paths and passwords are kept and are never imported.</p>
            <button type="submit"><?= icon('upload') ?> Import</button>
        </form>
    </section>
    <section class="panel settings-card">
        <h2><?= icon('download') ?> Export</h2>
        <p class="muted">Export network settings as JSON, or download a full SQLite backup.</p>
        <div class="settings-actions">
            <a class="button secondary" href="?export=settings"><?= icon('download') ?> Settings JSON</a>
            <a class="button secondary" href="?export=database"><?= icon('download') ?> Full SQLite backup</a>
        </div>
        <p class="muted small">The full backup includes stored passwords and private status links. It is not encrypted by IRCMonitor; store it securely.</p>
    </section>
</div>
<?php else: ?>
<?php
$statusMap = [];
foreach ($statuses as $row) {
    $statusMap[$row['network']] = $row;
}
$views = [];
$counts = ['up' => 0, 'down' => 0, 'checking' => 0, 'unknown' => 0];
foreach ($monitors as $name => $monitor) {
    $views[$name] = NetworkState::describe($statusMap[$name] ?? null, $monitor['enabled'], $now);
    $counts[$views[$name]['key']]++;
}
$dayEvents = 0;
try {
    $dayEvents = (int) ($store?->statistics(time())['last_day'] ?? 0);
} catch (Throwable $e) {
    error_log('IRCMonitor statistics error: ' . $e->getMessage());
}
$latestEventId = (int) ($events[0]['id'] ?? 0);
?>
<div class="stat-grid" data-latest-event="<?= $latestEventId ?>" id="kpis">
    <div class="panel stat"><span class="stat-icon"><?= icon('server') ?></span><span class="stat-text"><span class="muted">Networks</span><strong data-kpi="total"><?= count($monitors) ?></strong></span></div>
    <div class="panel stat stat-up"><span class="stat-icon"><?= icon('up') ?></span><span class="stat-text"><span class="muted">Up</span><strong data-kpi="up"><?= $counts['up'] ?></strong></span></div>
    <div class="panel stat stat-down"><span class="stat-icon"><?= icon('down') ?></span><span class="stat-text"><span class="muted">Down</span><strong data-kpi="down"><?= $counts['down'] ?></strong></span></div>
    <div class="panel stat stat-checking"><span class="stat-icon"><?= icon('loader') ?></span><span class="stat-text"><span class="muted">Checking</span><strong data-kpi="checking"><?= $counts['checking'] ?></strong></span></div>
    <div class="panel stat"><span class="stat-icon"><?= icon('activity') ?></span><span class="stat-text"><span class="muted">Events, 24 h</span><strong><?= $dayEvents ?></strong></span></div>
</div>

<div class="section-heading">
    <div><h2>Network overview</h2><p class="muted">Monitor connections and manage your checks.</p></div>
</div>
<div class="toolbar">
    <label class="search"><?= icon('search') ?><input type="search" id="network-search" aria-label="Search networks, hosts or channels" placeholder="Search networks, hosts or channels" autocomplete="off"></label>
    <select id="status-filter" class="filter-select" aria-label="Filter by status">
        <option value="all">All statuses</option>
        <option value="up">Up</option>
        <option value="down">Down</option>
        <option value="checking">Checking</option>
        <option value="unknown">Not checked</option>
    </select>
    <label class="page-size">Show <select data-page-size="#networks">
        <option value="10">10</option><option value="25">25</option><option value="50" selected>50</option><option value="0">All</option>
    </select></label>
    <div class="top-actions">
        <button type="button" data-toggle="#add-panel"><?= icon('plus') ?> Add network</button>
        <button type="button" class="secondary" data-toggle="#members-panel"><?= icon('hash') ?> Channels and users</button>
    </div>
</div>

<datalist id="known-networks"><?php foreach (array_keys($knownNetworks ?? []) as $option): ?><option value="<?= e((string) $option) ?>"><?php endforeach; ?></datalist>
<datalist id="known-subnetworks"><?php foreach (array_keys($knownSubnetworks ?? []) as $option): ?><option value="<?= e((string) $option) ?>"><?php endforeach; ?></datalist>
<section class="panel network-card" id="add-panel" hidden>
    <h2><?= icon('plus') ?> Add network</h2>
    <?php monitorForm('', [], $_SESSION['csrf']); ?>
</section>
<p class="table-hint muted small">Scroll horizontally to see all columns.</p>
<div class="table-wrap">
<table class="wide sortable" id="networks">
    <thead><tr><th class="num">#</th><th>Status</th><th>IRC Network</th><th>Channel</th><th>Network</th><th>Type</th><th>Nick</th><th>Address</th><th>Message</th><th>Checks</th><th class="num">Channels</th><th class="num">Users</th><th>Last check</th><th>Time</th><th class="actions-col nosort">Actions</th></tr></thead>
    <tbody>
    <?php
    $groupOf = static fn (string $n): string => (string) ($monitors[$n]['configuration']['network'] ?? $n);
    $subOf = static fn (string $n): string => (string) ($monitors[$n]['configuration']['subnetwork'] ?? $n);
    $order = array_map('strval', array_keys($monitors));
    usort($order, static fn (string $a, string $b): int => strcasecmp($groupOf($a), $groupOf($b)) ?: strcasecmp($subOf($a), $subOf($b)) ?: strcasecmp($a, $b));
    $subStates = [];
    $subEnabled = [];
    $groupEnabled = [];
    $subChannelsAll = [];
    $groupStates = [];
    $groupChannels = [];
    foreach ($order as $n) {
        $groupStates[$groupOf($n)][] = $views[$n]['key'];
        $subStates[$groupOf($n) . "\0" . $subOf($n)][] = $views[$n]['key'];
        $subEnabled[$groupOf($n) . "\0" . $subOf($n)][] = !empty($monitors[$n]['enabled']);
        $groupEnabled[$groupOf($n)][] = !empty($monitors[$n]['enabled']);
        $subChannelsAll[$groupOf($n) . "\0" . $subOf($n)] = array_merge($subChannelsAll[$groupOf($n) . "\0" . $subOf($n)] ?? [], (array) ($monitors[$n]['configuration']['channels'] ?? []));
        $groupChannels[$groupOf($n)] = array_merge($groupChannels[$groupOf($n)] ?? [], (array) ($monitors[$n]['configuration']['channels'] ?? []));
    }
    $seenGroups = [];
    $seenSubs = [];
    $kindsOf = static fn (array $names): array => array_values(array_unique(array_map(static fn (string $n): string => (string) ($monitors[$n]['configuration']['kind'] ?? 'user'), $names)));
    $stateOf = [];
    foreach ($statuses as $statusItem) {
        $stateOf[(string) $statusItem['network']] = (array) $statusItem['state'];
    }
    // Summary for a set of checks: distinct channels and users seen, newest check time and total duration.
    $summaryOf = static function (array $names) use ($stateOf, $views, $monitors): array {
        $channels = [];
        $users = [];
        $updated = null;
        $took = null;
        foreach ($names as $n) {
            foreach ((array) ($monitors[$n]['configuration']['channels'] ?? []) as $c) {
                $channels[strtolower((string) $c)] = true;
            }
            foreach ((array) ($stateOf[$n]['users'] ?? []) as $nick => $info) {
                $users[strtolower((string) $nick)] = true;
            }
            $updated = max($updated ?? 0, (int) ($views[$n]['updated_at'] ?? 0)) ?: $updated;
            if ($views[$n]['duration_ms'] !== null) {
                $took = ($took ?? 0) + (int) $views[$n]['duration_ms'];
            }
        }

        return ['channels' => count($channels), 'users' => count($users), 'updated' => $updated, 'took' => $took];
    };
    $summaryCells = static fn (array $sum): string =>
        '<td class="num" data-sort="' . $sum['channels'] . '">' . $sum['channels'] . '</td>'
        . '<td class="num" data-sort="' . $sum['users'] . '">' . $sum['users'] . '</td>'
        . '<td class="mono" data-sort="' . (int) $sum['updated'] . '">' . ($sum['updated'] === null ? 'never' : e(date('Y-m-d H:i:s', $sum['updated']))) . '</td>'
        . '<td class="timing" data-sort="' . (int) $sum['took'] . '">' . ($sum['took'] === null ? '-' : 'Took ' . e(number_format($sum['took'] / 1000, 1)) . ' s') . '</td>';
    $channelsOf = static fn (string $n): array => (array) ($monitors[$n]['configuration']['channels'] ?? []);
    $rowNo = 0; foreach ($order as $name): $monitor = $monitors[$name]; ?>
    <?php
    $rowNo++;
    $view_ = $views[$name];
    $cfg = $monitor['configuration'];
    $searchText = strtolower($name . ' ' . ($cfg['network'] ?? '') . ' ' . ($cfg['host'] ?? '') . ' ' . implode(' ', (array) ($cfg['channels'] ?? [])));
    $tlsOn = ($cfg['tls'] ?? true) !== false;
    ?>
    <?php
    $networkLabel = $groupOf($name);
    if (!isset($seenGroups[$networkLabel])):
        $seenGroups[$networkLabel] = true;
        $states = $groupStates[$networkLabel];
        $groupKey = in_array('down', $states, true) ? 'down' : (in_array('checking', $states, true) ? 'checking' : (in_array('up', $states, true) && count(array_unique($states)) === 1 ? 'up' : 'unknown'));
        $groupLabel = ['up' => 'Up', 'down' => 'Down', 'checking' => 'Checking', 'unknown' => 'Unknown'][$groupKey];
        $upCount = count(array_filter($states, static fn (string $k): bool => $k === 'up'));
    ?>
    <?php $groupNo = count($seenGroups); ?>
    <tr class="group-row" data-state="<?= e($groupKey) ?>" data-group="<?= e($networkLabel) ?>">
        <td class="num mono muted" data-sort="<?= $groupNo ?>"><?= $groupNo ?>/<?= count(array_unique(array_map($groupOf, $order))) ?></td>
        <td data-sort="<?= e($groupLabel) ?>"><span class="pill pill-<?= e($groupKey) ?>"><?= e($groupLabel) ?></span></td>
        <td data-sort="<?= e($networkLabel) ?>"><strong><?= e($networkLabel) ?></strong></td>
        <td data-sort="<?= count(array_unique($groupChannels[$networkLabel])) ?>"><span class="muted"><?= count(array_unique($groupChannels[$networkLabel])) ?> channels</span></td>
        <td data-sort=""><span class="muted"><?= count($states) ?> networks</span></td>
        <td></td><td></td><td></td>
        <td class="message-col"><?= $upCount ?> of <?= count($states) ?> networks up</td>
        <td></td><?= $summaryCells($summaryOf(array_values(array_filter($order, static fn (string $n): bool => $groupOf($n) === $networkLabel)))) ?>
        <td class="actions-col"><?= groupActions((string) $_SESSION['csrf'], $networkLabel, '', !in_array(false, $groupEnabled[$networkLabel], true), $kindsOf(array_filter($order, static fn (string $n): bool => $groupOf($n) === $networkLabel)), $publicUrl(['group' => $networkLabel])) ?></td>
    </tr>
    <tr class="edit-row" id="gedit-<?= e(md5($networkLabel . "\0")) ?>" hidden><td colspan="15"><?= groupEditForm((string) $_SESSION['csrf'], $networkLabel, '') ?></td></tr>
    <?php endif; ?>
    <?php
    $subLabelName = $subOf($name);
    $subId = $networkLabel . "\0" . $subLabelName;
    if (!isset($seenSubs[$subId])):
        $seenSubs[$subId] = true;
        $sStates = $subStates[$subId];
        $sKey = in_array('down', $sStates, true) ? 'down' : (in_array('checking', $sStates, true) ? 'checking' : (in_array('up', $sStates, true) && count(array_unique($sStates)) === 1 ? 'up' : 'unknown'));
        $sLabel = ['up' => 'Up', 'down' => 'Down', 'checking' => 'Checking', 'unknown' => 'Unknown'][$sKey];
        $sUp = count(array_filter($sStates, static fn (string $k): bool => $k === 'up'));
    ?>
    <tr class="sub-row subgroup-row" data-state="<?= e($sKey) ?>">
        <td></td>
        <td data-sort="<?= e($sLabel) ?>"><span class="pill pill-<?= e($sKey) ?>"><?= e($sLabel) ?></span></td>
        <td><span class="muted"><?= e($networkLabel) ?></span></td>
        <td><span class="muted"><?= count(array_unique($subChannelsAll[$subId])) ?> channels</span></td>
        <td><strong><?= e($subLabelName) ?></strong></td>
        <td></td><td></td><td></td>
        <td class="message-col"><?= $sUp ?> of <?= count($sStates) ?> checks up</td>
        <td></td><?= $summaryCells($summaryOf(array_values(array_filter($order, static fn (string $n): bool => $groupOf($n) === $networkLabel && $subOf($n) === $subLabelName)))) ?>
        <td class="actions-col"><?= groupActions((string) $_SESSION['csrf'], $networkLabel, $subLabelName, !in_array(false, $subEnabled[$subId], true), $kindsOf(array_filter($order, static fn (string $n): bool => $groupOf($n) === $networkLabel && $subOf($n) === $subLabelName)), $publicUrl(['group' => $networkLabel, 'sub' => $subLabelName])) ?></td>
    </tr>
    <tr class="edit-row" id="gedit-<?= e(md5($subId)) ?>" hidden><td colspan="15"><?= groupEditForm((string) $_SESSION['csrf'], $networkLabel, $subLabelName) ?></td></tr>
    <?php endif; ?>
    <tr class="network-row sub-row<?= $channelsOf($name) !== [] ? ' has-channels' : '' ?>" data-name="<?= e($name) ?>" data-kind="<?= ($cfg['kind'] ?? 'user') === 'bot' ? 'bot' : 'user' ?>" data-state="<?= e($view_['key']) ?>" data-search="<?= e($searchText) ?>"
        data-started="<?= e((string) ($view_['started_at'] ?? '')) ?>" data-eta="<?= (int) $view_['eta_ms'] ?>"
        data-duration="<?= e((string) ($view_['duration_ms'] ?? '')) ?>" data-updated="<?= e((string) ($view_['updated_at'] ?? '')) ?>">
        <td class="num mono muted" data-sort="<?= $rowNo ?>"></td>
        <td data-status data-sort="<?= e($view_['label']) ?>">
            <span class="pill pill-<?= e($view_['key']) ?>" data-pill><?= icon($view_['key'] === 'up' ? 'up' : ($view_['key'] === 'down' ? 'down' : ($view_['key'] === 'checking' ? 'loader' : 'clock')), $view_['key'] === 'checking' ? 'spin' : '') ?><span data-label><?= e($view_['label']) ?></span></span>
        </td>
        <?php $networkLabel = (string) ($cfg['network'] ?? $name); ?>
        <?php $channelList = (array) ($cfg['channels'] ?? []); $kind = (string) ($cfg['kind'] ?? 'user'); $scopeName = (string) ($cfg['scope'] ?? 'all'); $watched = (string) ($cfg['watch_nick'] ?? $cfg['nick'] ?? ''); ?>
        <td data-sort="<?= e($networkLabel) ?>"><span class="muted"><?= e($networkLabel) ?></span></td>
        <td data-sort="<?= e(implode(' ', $channelList)) ?>"><span class="muted"><?= $channelList === [] ? '-' : e(count($channelList) . ' ' . (count($channelList) === 1 ? 'channel' : 'channels')) ?></span></td>
        <td data-sort="<?= e((string) ($cfg['subnetwork'] ?? $name)) ?>"><strong><?= e((string) ($cfg['subnetwork'] ?? $name)) ?></strong><?php if (($cfg['subnetwork'] ?? $name) !== $name): ?> <span class="muted">(<?= e($name) ?>)</span><?php endif; ?><?php if ($scopeName !== 'all'): ?> <span class="muted">[<?= e($scopeName) ?>]</span><?php endif; ?></td>
        <td data-sort="<?= e($kind) ?>"><span class="check-chip"><?= $kind === 'bot' ? 'Bot' : 'User' ?></span></td>
        <td data-sort="<?= e($watched) ?>"><span class="muted"><?= e($watched) ?></span></td>
        <td data-sort="<?= e(($cfg['host'] ?? '') . ':' . str_pad((string) ($cfg['port'] ?? ''), 5, '0', STR_PAD_LEFT)) ?>">
            <span class="mono"><?= e(($cfg['host'] ?? '') . ':' . ($cfg['port'] ?? '')) ?></span>
            <span class="<?= $tlsOn ? 'ok' : 'bad' ?>" title="<?= $tlsOn ? 'TLS enabled' : 'Unencrypted connection' ?>"><?= icon($tlsOn ? 'lock' : 'unlock', 'inline') ?></span>
            <?php if ($tlsOn && ($cfg['tls_verify'] ?? true) === false): ?><span class="bad" title="Certificates are not verified"><?= icon('alert', 'inline') ?></span><?php endif; ?>
        </td>
        <td class="message-col" data-message title="<?= e($view_['detail']) ?>" data-sort="<?= e($view_['detail']) ?>"><?= e($view_['detail']) ?></td>
        <td class="checks-col" data-checks data-sort="<?= (int) $view_['passed'] ?>">
            <?php foreach (checkGroups($view_['steps'], $kind) as $group): ?>
            <span class="check-chip check-<?= e($group['status']) ?>" title="<?= e($group['title']) ?>"><?= icon($group['status'] === 'ok' ? 'check' : ($group['status'] === 'fail' ? 'alert' : 'clock')) ?><?= e($group['label']) ?></span>
            <?php endforeach; ?>
        </td>
        <td class="num" data-channels data-sort="<?= (int) $view_['channels'] ?>"><?= (int) $view_['channels'] ?></td>
        <td class="num" data-users data-sort="<?= (int) $view_['users'] ?>"><?= (int) $view_['users'] ?></td>
        <td class="mono" data-last data-sort="<?= (int) ($view_['updated_at'] ?? 0) ?>"><?= $view_['updated_at'] === null ? 'never' : e(date('Y-m-d H:i:s', $view_['updated_at'])) ?></td>
        <td class="timing" data-timing data-sort="<?= (int) ($view_['duration_ms'] ?? 0) ?>">
            <?php if ($view_['key'] === 'checking'): ?>Checking...
            <?php elseif ($view_['duration_ms'] !== null): ?>Took <?= e(number_format($view_['duration_ms'] / 1000, 1)) ?> s
            <?php else: ?>-<?php endif; ?>
            <progress data-progress value="0" max="1" hidden></progress>
        </td>
        <td class="actions-col">
<div class="row-actions">            <form method="post" class="inline" data-ajax="check">
                <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
                <input type="hidden" name="name" value="<?= e($name) ?>">
                <input type="hidden" name="action" value="run_once">
                <button type="submit" class="icon-button secondary" title="Run a check now" aria-label="Run check for <?= e($name) ?>"><?= icon('refresh') ?></button>
            </form>
            <form method="post" class="inline" data-ajax="reload">
                <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
                <input type="hidden" name="name" value="<?= e($name) ?>">
                <input type="hidden" name="action" value="<?= $monitor['enabled'] ? 'worker_stop' : 'worker_start' ?>">
                <button type="submit" class="icon-button secondary <?= $monitor['enabled'] ? 'is-on' : '' ?>" title="<?= $monitor['enabled'] ? 'Stop continuous monitoring' : 'Start continuous monitoring' ?>" aria-label="<?= $monitor['enabled'] ? 'Stop' : 'Start' ?> monitoring of <?= e($name) ?>"><?= icon($monitor['enabled'] ? 'stop' : 'play') ?></button>
            </form>
            <form method="post" class="inline" data-ajax="reload" data-confirm="Delete the network <?= e($name) ?> with all its status and events?">
                <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
                <input type="hidden" name="name" value="<?= e($name) ?>">
                <input type="hidden" name="action" value="delete_monitor">
                <button type="submit" class="icon-button secondary danger" title="Delete this network" aria-label="Delete <?= e($name) ?>"><?= icon('trash') ?></button>
            </form>
            <a class="button icon-button secondary" href="<?= e($publicUrl(['check' => $name])) ?>" target="_blank" rel="noopener noreferrer" title="Public UP/DOWN page" aria-label="Public status page for <?= e($name) ?>"><?= icon('link') ?></a>
            <button type="button" class="icon-button secondary" data-toggle="#log-<?= e(md5($name)) ?>" title="Show the check log" aria-label="Log for <?= e($name) ?>"><?= icon('list') ?></button>
            <button type="button" class="icon-button secondary" data-toggle="#edit-<?= e(md5($name)) ?>" title="Edit settings" aria-label="Edit <?= e($name) ?>"><?= icon('edit') ?></button></div>
        </td>
    </tr>
    <?php foreach ((array) ($cfg['channels'] ?? []) as $subChannel):
        $own = array_values(array_filter($view_['steps'], static fn (array $st): bool => strcasecmp((string) ($st['channel'] ?? ''), (string) $subChannel) === 0));
        $subStatuses = array_column($own, 'status');
        $subKey = $own === [] ? 'unknown' : (in_array('fail', $subStatuses, true) ? 'down' : (in_array('skip', $subStatuses, true) ? 'down' : (in_array('wait', $subStatuses, true) ? 'checking' : 'up')));
        $subLabel = ['up' => 'Up', 'down' => 'Down', 'checking' => 'Checking', 'unknown' => 'Unknown'][$subKey];
        $subDetail = '';
        foreach ($own as $st) {
            if (($st['status'] ?? '') !== 'ok') { $subDetail = (string) $st['detail']; break; }
        }
        if ($kind === 'bot' && str_starts_with($subDetail, 'User not found in the channel')) {
            $subDetail = 'Bot' . substr($subDetail, strlen('User'));
        }
        $subDetail = $subDetail !== '' ? $subDetail : ($own === [] ? 'No result yet'
            : (in_array('user', array_column($own, 'key'), true)
                ? 'In the channel, ' . ($kind === 'bot' ? 'bot' : 'user') . ' present' : 'In the channel'));
    ?>
    <tr class="sub-row channel-sub" data-state="<?= e($subKey) ?>" data-parent="<?= e($name) ?>">
        <td></td>
        <td><span class="pill pill-<?= e($subKey) ?>"><?= e($subLabel) ?></span></td>
        <td data-sort="<?= e($groupOf($name)) ?>"><span class="muted"><?= e($groupOf($name)) ?></span></td>
        <td data-sort="<?= e((string) $subChannel) ?>"><span class="muted sub-mark">&#9492;</span> <strong><?= e((string) $subChannel) ?></strong></td>
        <td><span class="muted"><?= e((string) ($cfg['subnetwork'] ?? $name)) ?></span></td>
        <td><span class="check-chip"><?= $kind === 'bot' ? 'Bot' : 'User' ?></span></td>
        <td><span class="muted"><?= e($watched) ?></span></td>
        <td><span class="mono muted"><?= e(($cfg['host'] ?? '') . ':' . ($cfg['port'] ?? '')) ?></span></td>
        <td class="message-col" title="<?= e($subDetail) ?>"><?= e($subDetail) ?></td>
        <td class="checks-col">
            <?php foreach (checkGroups($own, $kind) as $group): if ($group['label'] === 'Connection') { continue; } ?>
            <span class="check-chip check-<?= e($group['status']) ?>" title="<?= e($group['title']) ?>"><?= icon($group['status'] === 'ok' ? 'check' : ($group['status'] === 'fail' ? 'alert' : 'clock')) ?><?= e($group['label']) ?></span>
            <?php endforeach; ?>
        </td>
        <?php
        $chanUsers = 0;
        foreach ((array) ($stateOf[$name]['channels'] ?? []) as $chanName => $chanInfo) {
            if (strcasecmp((string) $chanName, (string) $subChannel) === 0) { $chanUsers = count((array) ($chanInfo['users'] ?? [])); }
        }
        ?>
        <td class="num">1</td><td class="num"><?= $chanUsers ?></td>
        <td class="mono"><?= $view_['updated_at'] === null ? 'never' : e(date('Y-m-d H:i:s', $view_['updated_at'])) ?></td>
        <td class="timing"><?= $view_['duration_ms'] === null ? '-' : 'Took ' . e(number_format($view_['duration_ms'] / 1000, 1)) . ' s' ?></td>
        <td class="actions-col">
<div class="row-actions">            <form method="post" class="inline" data-ajax="check">
                <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
                <input type="hidden" name="name" value="<?= e($name) ?>">
                <input type="hidden" name="channel" value="<?= e((string) $subChannel) ?>">
                <?= levelSelect([$kind]) ?>
                <input type="hidden" name="action" value="run_once">
                <button type="submit" class="icon-button secondary" title="Run a check now" aria-label="Run check for <?= e($name) ?>"><?= icon('refresh') ?></button>
            </form>
            <form method="post" class="inline" data-ajax="reload">
                <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
                <input type="hidden" name="name" value="<?= e($name) ?>">
                <input type="hidden" name="action" value="<?= $monitor['enabled'] ? 'worker_stop' : 'worker_start' ?>">
                <button type="submit" class="icon-button secondary <?= $monitor['enabled'] ? 'is-on' : '' ?>" title="<?= $monitor['enabled'] ? 'Stop continuous monitoring' : 'Start continuous monitoring' ?>" aria-label="<?= $monitor['enabled'] ? 'Stop' : 'Start' ?> monitoring of <?= e($name) ?>"><?= icon($monitor['enabled'] ? 'stop' : 'play') ?></button>
            </form>
            <form method="post" class="inline" data-ajax="reload" data-confirm="Remove the channel <?= e((string) $subChannel) ?> from <?= e($name) ?>?">
                <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
                <input type="hidden" name="name" value="<?= e($name) ?>">
                <input type="hidden" name="channel" value="<?= e((string) $subChannel) ?>">
                <input type="hidden" name="action" value="remove_channel">
                <button type="submit" class="icon-button secondary danger" title="Remove this channel" aria-label="Remove <?= e((string) $subChannel) ?>"><?= icon('trash') ?></button>
            </form>
            <a class="button icon-button secondary" href="<?= e($publicUrl(['check' => $name, 'channel' => (string) $subChannel])) ?>" target="_blank" rel="noopener noreferrer" title="Public UP/DOWN page" aria-label="Public status page for <?= e($name) ?>"><?= icon('link') ?></a>
            <button type="button" class="icon-button secondary" data-toggle="#log-<?= e(md5($name)) ?>" title="Show the check log" aria-label="Log for <?= e($name) ?>"><?= icon('list') ?></button>
            <button type="button" class="icon-button secondary" data-toggle="#edit-<?= e(md5($name)) ?>" title="Edit settings (shared with <?= e($name) ?>)" aria-label="Edit <?= e($name) ?>"><?= icon('edit') ?></button></div>
        </td>
    </tr>
    <?php endforeach; ?>
    <tr class="log-row" id="log-<?= e(md5($name)) ?>" data-for="<?= e($name) ?>" hidden>
        <td colspan="15"><div class="check-log" data-log><span class="muted">No checks logged yet. Run a check to see each step.</span></div></td>
    </tr>
    <tr class="edit-row" id="edit-<?= e(md5($name)) ?>" data-for="<?= e($name) ?>" hidden>
        <td colspan="15"><?php monitorForm($name, $monitor['configuration'], $_SESSION['csrf']); ?></td>
    </tr>
    <?php endforeach; ?>
    <?php if ($monitors === []): ?>
    <tr class="placeholder"><td colspan="15" class="muted">No networks yet. Use "Add network" to create one.</td></tr>
    <?php endif; ?>
    <tr id="no-match" class="placeholder" hidden><td colspan="15" class="muted">No networks match the filter.</td></tr>
    </tbody>
</table>
</div>
<p class="muted small"><?= icon('refresh', 'inline') ?> Run a check for a single connection test. The play button keeps a network monitored continuously while the PHP worker (<code>php bin/worker.php</code>) is running. <code>php bin/check.php &lt;network&gt;</code> runs a check from the command line or cron.</p>

<section id="members-panel" hidden>
<div class="section-heading"><div><h2><?= icon('hash') ?> Channels and users</h2><p class="muted">Latest observed membership.</p></div></div>
<div class="table-wrap">
<table class="wide sortable">
    <thead><tr><th>Network</th><th>Channels</th><th>Users</th></tr></thead>
    <tbody>
    <?php foreach ($statuses as $status): ?>
    <?php $state = $status['state']; ?>
    <tr>
        <td><strong><?= e($status['network']) ?></strong></td>
        <td>
            <?php foreach (($state['channels'] ?? []) as $channel => $info): ?>
                <div><strong><?= e($channel) ?></strong> <span class="muted">(<?= e($info['modes'] ?? '') ?>)</span>: <?= e(implode(', ', array_column($info['users'] ?? [], 'nick'))) ?></div>
            <?php endforeach; ?>
        </td>
        <td>
            <?php foreach (($state['users'] ?? []) as $nick => $info): ?>
                <span class="user-chip"><?= e($nick) ?><?php if (!empty($info['account'])): ?> <span class="muted">(<?= e($info['account']) ?>)</span><?php endif; ?><?php if (!empty($info['away'])): ?> <span class="muted">away</span><?php endif; ?></span>
            <?php endforeach; ?>
        </td>
    </tr>
    <?php endforeach; ?>
    <?php if ($statuses === []): ?>
    <tr class="placeholder"><td colspan="3" class="muted">No network status yet.</td></tr>
    <?php endif; ?>
    </tbody>
</table>
</div>
</section>

<div class="section-heading"><div><h2><?= icon('list') ?> Recent events</h2><p class="muted">The latest monitor activity.</p></div>
    <label class="page-size">Show <select data-page-size="#events"><option value="10">10</option><option value="25" selected>25</option><option value="50">50</option><option value="0">All</option></select></label></div>
<div class="table-wrap">
<table class="wide sortable" id="events">
    <thead><tr><th>Time</th><th>Network</th><th>Type</th><th>Channel</th><th>Nick</th><th>Detail</th></tr></thead>
    <tbody>
    <?php foreach ($events as $event): ?>
    <tr>
        <td class="nowrap mono" data-sort="<?= (int) $event['occurred_at'] ?>"><?= e(date('Y-m-d H:i:s', (int) $event['occurred_at'])) ?></td>
        <td><?= e($event['network']) ?></td>
        <td><span class="badge badge-<?= e(eventTone((string) $event['type'])) ?>"><?= e($event['type']) ?></span></td>
        <td><?= e($event['channel']) ?></td>
        <td><?= e($event['nick']) ?></td>
        <td><?= e($event['detail']) ?></td>
    </tr>
    <?php endforeach; ?>
    <?php if ($events === []): ?>
    <tr class="placeholder"><td colspan="6" class="muted">No events yet.</td></tr>
    <?php endif; ?>
    </tbody>
</table>
</div>
<?php endif; ?>
<?php endif; ?>
</div>
<div id="toast" class="toast" role="status" hidden></div>
<script nonce="<?= e($nonce) ?>">
const themeButton = document.getElementById('theme-toggle');
const themeMessage = document.getElementById('theme-message');
const updateThemeButton = () => {
    const light = document.documentElement.dataset.theme === 'light';
    themeButton.textContent = light ? 'Dark mode' : 'Light mode';
};
updateThemeButton();
themeButton.addEventListener('click', () => {
    const theme = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = theme;
    updateThemeButton();
    try {
        localStorage.setItem('ircmonitor-theme', theme);
        themeMessage.hidden = true;
    } catch (error) {
        console.warn('Theme preference could not be saved.', error);
        themeMessage.textContent = 'Theme preference could not be saved in this browser.';
        themeMessage.hidden = false;
    }
});
<?php if ($loggedIn): ?>
<?php if ($view === 'settings'): ?>
const storageType = document.getElementById('storage-test-type');
const storageFileFields = document.getElementById('storage-file-fields');
const storageServerFields = document.getElementById('storage-server-fields');
const storagePath = storageFileFields.querySelector('[name="path"]');
const sqlitePath = storagePath.value;
const updateStorageFields = () => {
    const isFile = storageType.value === 'sqlite' || storageType.value === 'json';
    storageFileFields.hidden = !isFile;
    storageServerFields.hidden = isFile;
    if (storageType.value === 'json' && storagePath.value === sqlitePath) {
        storagePath.value = '';
    } else if (storageType.value === 'sqlite' && storagePath.value === '') {
        storagePath.value = sqlitePath;
    }
};
storageType.addEventListener('change', updateStorageFields);
updateStorageFields();
<?php endif; ?>
document.querySelectorAll('.network-form').forEach((form) => {
    const tls = form.querySelector('[data-tls]');
    const sasl = form.querySelector('[data-sasl]');
    if (!tls || !sasl) {
        return;
    }
    const update = () => {
        form.querySelector('[data-plaintext-warning]').hidden = tls.value === '1';
        form.querySelector('[data-sasl-fields]').hidden = sasl.value === '0';
    };
    tls.addEventListener('change', update);
    sasl.addEventListener('change', update);
    update();
});

const sortableValue = (row, index) => {
    const cell = row.children[index];
    return (cell?.dataset.sort ?? cell?.textContent ?? '').trim();
};
const sortUnits = (table, index, direction) => {
    const body = table.tBodies[0];
    const units = [];
    Array.from(body.children).forEach((tr) => {
        if ((tr.classList.contains('edit-row') || tr.classList.contains('log-row') || tr.classList.contains('sub-row') || tr.classList.contains('channel-sub')) && units.length > 0) {
            units[units.length - 1].push(tr);
        } else if (!tr.classList.contains('placeholder')) {
            units.push([tr]);
        }
    });
    const keys = units.map((unit) => sortableValue(unit[0], index));
    const numeric = keys.every((key) => key !== '' && !Number.isNaN(Number(key)));
    const order = units.map((unit, position) => ({ unit, key: keys[position], position }));
    order.sort((a, b) => {
        const result = numeric ? Number(a.key) - Number(b.key) : a.key.localeCompare(b.key, undefined, { numeric: true, sensitivity: 'base' });
        return (result || a.position - b.position) * direction;
    });
    const anchor = body.querySelector('tr.placeholder');
    order.forEach(({ unit }) => unit.forEach((tr) => body.insertBefore(tr, anchor)));
};
const paginate = (table, limit) => {
    if (table.id === 'networks') { return; }
    Array.from(table.tBodies[0].children).filter((tr) => !tr.classList.contains('placeholder')).forEach((tr, position) => {
        tr.hidden = limit !== 0 && position >= limit;
    });
};
document.querySelectorAll('table.sortable').forEach((table) => {
    table.querySelectorAll('thead th:not(.nosort)').forEach((th, index) => {
        th.classList.add('sortable-th');
        th.insertAdjacentHTML('beforeend', '<svg class="icon sort-icon" aria-hidden="true"><use href="#i-sort"></use></svg>');
        th.tabIndex = 0;
        const sort = () => {
            const direction = th.getAttribute('aria-sort') === 'ascending' ? -1 : 1;
            table.querySelectorAll('thead th').forEach((other) => other.removeAttribute('aria-sort'));
            th.setAttribute('aria-sort', direction === 1 ? 'ascending' : 'descending');
            sortUnits(table, index, direction);
            const select = document.querySelector(`[data-page-size="#${table.id}"]`);
            if (table.id === 'networks') { document.dispatchEvent(new Event('networks-sorted')); } else if (select) { paginate(table, Number(select.value)); }
        };
        th.addEventListener('click', sort);
        th.addEventListener('keydown', (event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); sort(); } });
    });
});
document.querySelectorAll('[data-page-size]').forEach((select) => {
    const table = document.querySelector(select.dataset.pageSize);
    if (table && table.id !== 'networks') {
        select.addEventListener('change', () => paginate(table, Number(select.value)));
        paginate(table, Number(select.value));
    }
});

<?php if ($view === 'dashboard'): ?>
const rows = Array.from(document.querySelectorAll('tr.network-row'));
const toast = document.getElementById('toast');
const iconFor = { up: 'up', down: 'down', checking: 'loader', unknown: 'clock' };
const csrf = <?= json_encode($_SESSION['csrf']) ?>;
let toastTimer = null;
let latestEvent = Number(document.getElementById('kpis').dataset.latestEvent);
let filter = 'all';

const showToast = (message, bad = false) => {
    toast.textContent = message;
    toast.classList.toggle('bad', bad);
    toast.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toast.hidden = true; }, 6000);
};
const seconds = (ms) => (ms / 1000).toFixed(1);

const applyState = (row, s) => {
    row.dataset.state = s.key;
    row.dataset.started = s.started_at ?? '';
    row.dataset.eta = s.eta_ms;
    row.dataset.duration = s.duration_ms ?? '';
    row.dataset.updated = s.updated_at ?? '';
    const pill = row.querySelector('[data-pill]');
    pill.className = `pill pill-${s.key}`;
    pill.querySelector('use').setAttribute('href', `#i-${iconFor[s.key] ?? 'clock'}`);
    pill.querySelector('svg').classList.toggle('spin', s.key === 'checking');
    pill.querySelector('[data-label]').textContent = s.label;
    const put = (selector, text, sort) => {
        const cell = row.querySelector(selector);
        cell.textContent = text;
        cell.title = text;
        cell.dataset.sort = sort;
    };
    row.querySelector('[data-status]').dataset.sort = s.label;
    put('[data-message]', s.detail, s.detail);
    put('[data-channels]', s.channels, s.channels);
    put('[data-users]', s.users, s.users);
    put('[data-last]', s.updated_text ?? row.querySelector('[data-last]').textContent, s.updated_at ?? 0);
    row.querySelector('[data-timing]').dataset.sort = s.duration_ms ?? 0;
    renderChecks(row, s);
    renderTiming(row);
    applyFilter();
    updateKpis();
};

const groupDefinitions = [['Connection', ['connect', 'register']], ['Channel', ['channel']], ['User', ['user']]];
const stateIcon = { ok: 'check', fail: 'alert', wait: 'clock', skip: 'clock' };
const stateText = { ok: 'OK', fail: 'Failed', wait: 'Waiting', skip: 'Skipped' };
const makeIcon = (name) => {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('class', 'icon');
    svg.setAttribute('aria-hidden', 'true');
    const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
    use.setAttribute('href', `#i-${name}`);
    svg.append(use);
    return svg;
};
const groupStatus = (own) => {
    const statuses = own.map((step) => step.status);
    if (own.length === 0) { return 'skip'; }
    if (statuses.includes('fail')) { return 'fail'; }
    if (statuses.includes('wait')) { return 'wait'; }
    return statuses.includes('skip') ? 'skip' : 'ok';
};
const renderChecks = (row, s) => {
    const steps = s.steps ?? [];
    const cell = row.querySelector('[data-checks]');
    cell.dataset.sort = s.passed ?? 0;
    cell.replaceChildren(...groupDefinitions.map(([label, keys]) => {
        const own = steps.filter((step) => keys.includes(step.key));
        const status = groupStatus(own);
        const chip = document.createElement('span');
        chip.className = `check-chip check-${status}`;
        chip.title = own.map((step) => `${step.label} - ${step.detail}`).join('\n');
        chip.append(makeIcon(stateIcon[status]), label === 'User' && row.dataset.kind === 'bot' ? 'Bot' : label);
        return chip;
    }));
    const log = document.querySelector(`tr.log-row[data-for="${CSS.escape(row.dataset.name)}"] [data-log]`);
    const history = s.history ?? [];
    if (!log || history.length === 0) { return; }
    log.replaceChildren(...history.slice(0, 1).map((run, index) => {
        const box = document.createElement('div');
        box.className = 'check-run';
        const header = document.createElement('header');
        const title = document.createElement('strong');
        title.textContent = 'Latest check';
        const when = document.createElement('span');
        when.className = 'mono muted';
        when.textContent = run.at_text;
        const result = document.createElement('span');
        result.className = `pill pill-${run.ok ? 'up' : 'down'}`;
        result.textContent = run.ok ? 'All passed' : 'Failed';
        header.append(title, when, result);
        if (run.duration_ms !== null && run.duration_ms !== undefined) {
            const took = document.createElement('span');
            took.className = 'muted';
            took.textContent = `${seconds(run.duration_ms)} s`;
            header.append(took);
        }
        const list = document.createElement('ol');
        run.steps.forEach((step) => {
            const item = document.createElement('li');
            item.className = `step-${step.status}`;
            const state = document.createElement('span');
            state.className = 'step-state';
            state.textContent = stateText[step.status] ?? step.status;
            const label = document.createElement('span');
            label.textContent = step.label;
            const detail = document.createElement('span');
            detail.className = 'muted';
            detail.textContent = step.detail;
            item.append(state, label, detail);
            list.append(item);
        });
        box.append(header, list);
        return box;
    }));
};

const renderTiming = (row) => {
    const cell = row.querySelector('[data-timing]');
    const bar = cell.querySelector('[data-progress]');
    let text = cell.firstChild;
    if (!text || text.nodeType !== Node.TEXT_NODE) {
        text = document.createTextNode('');
        cell.prepend(text);
    }
    if (row.dataset.state === 'checking') {
        const started = Number(row.dataset.started) || (Date.now() / 1000);
        const eta = Number(row.dataset.eta) || 10000;
        const elapsed = Math.max(0, Date.now() - started * 1000);
        text.textContent = `${seconds(elapsed)} s / ETA ~${seconds(Math.max(eta, elapsed))} s`;
        bar.hidden = false;
        bar.max = Math.max(eta, elapsed);
        bar.value = elapsed;
    } else {
        bar.hidden = true;
        text.textContent = row.dataset.duration !== '' ? `Took ${seconds(Number(row.dataset.duration))} s` : '-';
    }
};

const updateKpis = () => {
    const counts = { up: 0, down: 0, checking: 0 };
    rows.forEach((row) => { if (row.dataset.state in counts) { counts[row.dataset.state]++; } });
    Object.entries(counts).forEach(([key, value]) => {
        document.querySelector(`[data-kpi="${key}"]`).textContent = value;
    });
};

const applyFilter = () => {
    const term = document.getElementById('network-search').value.trim().toLowerCase();
    const limit = Number(document.querySelector('[data-page-size="#networks"]').value);
    let matches = 0;
    let shown = 0;
    document.querySelectorAll('tr.network-row').forEach((row) => {
        const match = (filter === 'all' || row.dataset.state === filter) && row.dataset.search.includes(term);
        if (match) { matches++; }
        const show = match && (limit === 0 || shown < limit);
        if (show) { shown++; }
        row.hidden = !show;
        if (!show) {
            document.querySelectorAll(`tr.edit-row[data-for="${CSS.escape(row.dataset.name)}"], tr.log-row[data-for="${CSS.escape(row.dataset.name)}"]`).forEach((extra) => { extra.hidden = true; });
        }
    });
    document.getElementById('no-match').hidden = rows.length === 0 || matches > 0;
};

const poll = async () => {
    try {
        const response = await fetch('?api=status', { credentials: 'same-origin', cache: 'no-store' });
        if (!response.ok) { throw new Error(`HTTP ${response.status}`); }
        const data = await response.json();
        rows.forEach((row) => {
            if (data.networks[row.dataset.name]) { applyState(row, data.networks[row.dataset.name]); }
        });
        if (data.latest_event !== latestEvent) {
            latestEvent = data.latest_event;
            if (!document.querySelector('tr.edit-row:not([hidden]), tr.log-row:not([hidden]), section[id$="-panel"]:not([hidden])')) {
                window.location.reload();
            }
        }
    } catch (error) {
        console.warn('Status refresh failed.', error);
    }
};

document.querySelectorAll('[data-toggle]').forEach((button) => {
    button.addEventListener('click', () => {
        const target = document.querySelector(button.dataset.toggle);
        target.hidden = !target.hidden;
        if (!target.hidden) {
            const wrap = target.closest('.table-wrap');
            if (wrap) { wrap.scrollLeft = 0; }
            target.scrollIntoView({ block: 'nearest' });
        }
    });
});
document.getElementById('status-filter').addEventListener('change', (event) => {
    filter = event.target.value;
    applyFilter();
});
document.querySelector('[data-page-size="#networks"]').addEventListener('change', applyFilter);
document.addEventListener('networks-sorted', applyFilter);
document.getElementById('network-search').addEventListener('input', applyFilter);

const fetchSecret = async (button) => {
    const form = button.closest('form');
    const body = new FormData();
    body.set('csrf', form.querySelector('[name="csrf"]').value);
    body.set('action', 'reveal_secret');
    body.set('name', button.dataset.name);
    body.set('field', button.dataset.field);
    const response = await fetch('', { method: 'POST', body, credentials: 'same-origin', headers: { 'X-Requested-With': 'fetch' } });
    if (!response.ok) { throw new Error('Request failed'); }
    return (await response.json()).value;
};
document.addEventListener('click', async (event) => {
    const button = event.target.closest('[data-secret]');
    if (!button) { return; }
    const input = button.closest('label').querySelector('input[name="' + button.dataset.field + '"]');
    try {
        if (button.dataset.secret === 'show') {
            if (input.type === 'text') {
                input.type = 'password';
                if (input.dataset.revealed) { input.value = ''; delete input.dataset.revealed; }
                button.textContent = 'Show';
                return;
            }
            if (input.value === '') {
                const value = await fetchSecret(button);
                if (value === '') { showToast('No password is stored.', true); return; }
                input.value = value;
                input.dataset.revealed = '1';
            }
            input.type = 'text';
            button.textContent = 'Hide';
        } else {
            const value = input.value !== '' ? input.value : await fetchSecret(button);
            if (value === '') { showToast('No password is stored.', true); return; }
            await navigator.clipboard.writeText(value);
            showToast('Password copied to the clipboard.', false);
        }
    } catch (error) {
        showToast('Could not read the password.', true);
    }
});
document.querySelectorAll('form[data-ajax]').forEach((form) => {
    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
            return;
        }
        const subRow = form.closest('tr.channel-sub, tr.subgroup-row, tr.group-row');
        const row = subRow ? (subRow.dataset.parent ? document.querySelector(`tr.network-row[data-name="${CSS.escape(subRow.dataset.parent)}"]`) : null) : form.closest('tr.network-row');
        const kind = form.dataset.ajax;
        const button = form.querySelector('button');
        button.disabled = true;
        if (kind === 'check' && row) {
            applyState(row, {
                key: 'checking', label: 'Checking', detail: 'Connecting to the network', started_at: Date.now() / 1000,
                eta_ms: Number(row.dataset.duration || row.dataset.eta) || 10000, duration_ms: null,
                updated_at: Number(row.dataset.updated) || null,
                channels: row.querySelector('[data-channels]').textContent, users: row.querySelector('[data-users]').textContent,
            });
        }
        try {
            const response = await fetch('', {
                method: 'POST', body: new FormData(form), credentials: 'same-origin',
                headers: { 'X-Requested-With': 'fetch' },
            });
            const result = await response.json();
            showToast(result.message || 'Done', !result.ok);
            if (kind === 'reload' || (kind === 'check' && subRow)) {
                window.location.reload();
                return;
            }
        } catch (error) {
            console.warn('Action failed.', error);
            showToast('The request failed. Check the connection and try again.', true);
        } finally {
            button.disabled = false;
        }
        poll();
    });
});

rows.forEach(renderTiming);
applyFilter();
poll();
setInterval(() => rows.forEach((row) => { if (row.dataset.state === 'checking') { renderTiming(row); } }), 250);
setInterval(() => {
    if (document.visibilityState === 'visible') { poll(); }
}, 3000);
<?php endif; ?>
<?php endif; ?>

</script>
</body>
</html>
