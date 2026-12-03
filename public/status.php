<?php
declare(strict_types=1);

require __DIR__ . '/../bootstrap.php';

use IrcMonitor\Config;
use IrcMonitor\Dashboard\NetworkState;
use IrcMonitor\Monitor;
use IrcMonitor\Storage\SqliteStore;

const DEFAULT_COOLDOWN_SECONDS = 60;
const MIN_COOLDOWN_SECONDS = 10;

function e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function duration(int $seconds): string
{
    $parts = [];
    foreach (['year' => 31536000, 'month' => 2592000, 'day' => 86400, 'hour' => 3600, 'minute' => 60, 'second' => 1] as $unit => $size) {
        if ($seconds >= $size || ($unit === 'second' && $parts === [])) {
            $count = intdiv($seconds, $size);
            $seconds -= $count * $size;
            $parts[] = $count . ' ' . $unit . ($count === 1 ? '' : 's');
        }
    }

    return implode(' ', array_slice($parts, 0, 2));
}

// Public page: never reveal the server address.
function publicText(string $text): string
{
    return preg_replace('/\b[\w.-]+:\d{2,5}\b/', 'the server', $text) ?? $text;
}

/** @param list<array<string,mixed>> $steps */
function renderSteps(array $steps): void
{
    ?>
    <ul class="steps">
        <?php foreach ($steps as $step): ?>
        <?php $status = (string) ($step['status'] ?? ''); ?>
        <li class="<?= e($status) ?>">
            <span><?= e(publicText((string) ($step['label'] ?? ''))) ?><small><?= e(publicText((string) ($step['detail'] ?? ''))) ?></small></span>
            <span class="step-state"><?= e(['ok' => 'Passed', 'fail' => 'Failed', 'wait' => 'Waiting', 'skip' => 'Skipped'][$status] ?? 'Unknown') ?></span>
        </li>
        <?php endforeach; ?>
    </ul>
    <?php
}

$nonce = base64_encode(random_bytes(16));
header('Content-Type: text/html; charset=UTF-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header("Content-Security-Policy: default-src 'none'; style-src 'nonce-{$nonce}'; script-src 'nonce-{$nonce}'; frame-ancestors 'none'; base-uri 'none'");

// Details are only for a logged-in dashboard user. The session is read without being created or extended.
$admin = false;
if (isset($_COOKIE['IRCMONITOR_SID'])) {
    session_name('IRCMONITOR_SID');
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    session_start(['read_and_close' => true]);
    try {
        $admin = isset($_SESSION['user'])
            && time() - (int) ($_SESSION['last_seen'] ?? 0) <= Config::load()->idleTimeout();
    } catch (Throwable $e) {
        $admin = false;
    }
}

$name = '';
$groupName = '';
$subName = '';
$onlyChannel = '';
$title = '';
$result = 'unknown';
$remaining = 0;
$cooldown = DEFAULT_COOLDOWN_SECONDS;
$steps = [];
$detailGroups = [];
$connectionResults = ['connect' => [], 'register' => []];
$networkSteps = [];
$summary = null;
$durationMs = null;
$etaMs = 0;
$updatedAt = null;
$reason = '';

// A page covers one check, or every check of an IRC network group / sub-network.
$members = [];
$definition = null;
try {
    $config = Config::load();
    $store = new SqliteStore($config->databasePath());
    $target = count($_GET) === 1 && is_string($_GET['id'] ?? null)
        ? $store->publicStatusTarget($_GET['id']) : null;
    $name = (string) ($target['check'] ?? '');
    $groupName = (string) ($target['group'] ?? '');
    $subName = (string) ($target['sub'] ?? '');
    $onlyChannel = (string) ($target['channel'] ?? '');
    $title = $name;
    if ($groupName !== '') {
        $title = $groupName . ($subName !== '' ? ' / ' . $subName : '');
        $all = array_diff_key($config->networkDefinitions(), array_flip($store->hiddenNetworks()));
        foreach (array_replace(array_map(static fn (array $c): array => ['configuration' => $c], $all), $store->monitors()) as $key => $item) {
            $c = $item['configuration'];
            if ((string) ($c['network'] ?? $key) === $groupName && ($subName === '' || (string) ($c['subnetwork'] ?? $key) === $subName)) {
                $members[(string) $key] = $c;
            }
        }
        $definition = $members === [] ? null : true;
    } elseif (preg_match('/^[A-Za-z0-9_-]{1,64}$/', $name) === 1 && !in_array($name, $store->hiddenNetworks(), true)) {
        $found = Monitor::definition($config, $store, $name);
        $members[$name] = $found['configuration'];
        $definition = $found;
        if ($onlyChannel !== '') {
            $known = array_values(array_filter((array) ($found['configuration']['channels'] ?? []), static fn ($c): bool => strcasecmp((string) $c, $onlyChannel) === 0));
            if ($known === []) {
                $definition = null;
            } else {
                $onlyChannel = (string) $known[0];
                $title = (string) ($found['configuration']['subnetwork'] ?? $name) . ' / ' . $onlyChannel;
            }
        }
    }
} catch (Throwable $e) {
    error_log('IRCMonitor public status error: ' . $e->getMessage());
    $definition = null;
}

if ($definition === null) {
    http_response_code(404);
    $result = 'unknown';
} else {
    $results = [];
    $ages = [];
    $remainings = [];
    $durations = [];
    $updates = [];
    $etas = [];
    $reasons = [];
    foreach ($members as $memberName => $memberConfig) {
        $memberName = (string) $memberName;
        $memberCooldown = max(MIN_COOLDOWN_SECONDS, (int) ($memberConfig['cooldown'] ?? DEFAULT_COOLDOWN_SECONDS));
        $find = static function () use ($store, $memberName): ?array {
            foreach ($store->statuses() as $status) {
                if ($status['network'] === $memberName) {
                    return $status;
                }
            }

            return null;
        };
        $status = $find();
        $age = $status === null ? PHP_INT_MAX : time() - $status['updated_at'];
        $checking = !empty($status['state']['checking']) && $age < NetworkState::CHECK_TIMEOUT_SECONDS;

        if ($age >= $memberCooldown && !$checking) {
            // One check at a time per network; concurrent visitors get the stored result.
            $lock = fopen($config->databasePath() . '.status-' . md5($memberName) . '.lock', 'c');
            if ($lock !== false && flock($lock, LOCK_EX | LOCK_NB)) {
                try {
                    set_time_limit(120);
                    Monitor::runOnce($config, $store, $memberName, null, $onlyChannel !== '' ? $onlyChannel : null);
                } catch (Throwable $e) {
                    error_log('IRCMonitor public check failed: ' . $e->getMessage());
                } finally {
                    flock($lock, LOCK_UN);
                }
            }
            if ($lock !== false) {
                fclose($lock);
            }
            $status = $find();
            $age = $status === null ? PHP_INT_MAX : time() - $status['updated_at'];
        }

        $view = NetworkState::describe($status, false, time());
        $results[] = $view['key'] === 'up' ? 'up' : ($view['key'] === 'checking' ? 'checking' : 'down');
        if (!$checking) {
            $remainings[] = max(0, $memberCooldown - ($age === PHP_INT_MAX ? $memberCooldown : $age));
        }
        $prefix = count($members) > 1 ? (string) ($memberConfig['subnetwork'] ?? $memberName) . ' (' . (string) ($memberConfig['kind'] ?? 'user') . '): ' : '';
        $memberSteps = [];
        foreach ($view['steps'] as $step) {
            if ($onlyChannel !== '' && isset($step['channel']) && strcasecmp((string) $step['channel'], $onlyChannel) !== 0) {
                continue;
            }
            $memberSteps[] = $step;
            $step['label'] = $prefix . (string) ($step['label'] ?? '');
            $steps[] = $step;
        }
        foreach (array_keys($connectionResults) as $key) {
            $matching = array_values(array_filter($memberSteps, static fn (array $step): bool => ($step['key'] ?? '') === $key));
            $stepStatus = (string) ($matching[0]['status'] ?? '');
            $connectionResults[$key][] = $checking ? 'wait'
                : (in_array($stepStatus, ['ok', 'fail', 'wait', 'skip'], true) ? $stepStatus : 'unknown');
        }
        usort($memberSteps, static function (array $a, array $b): int {
            $channelA = (string) ($a['channel'] ?? '');
            $channelB = (string) ($b['channel'] ?? '');
            $order = ['connect' => 0, 'register' => 1, 'channel' => 2, 'user' => 3];
            return ($channelA === '' ? 0 : 1) <=> ($channelB === '' ? 0 : 1)
                ?: strnatcasecmp($channelA, $channelB)
                ?: (($order[$a['key'] ?? ''] ?? 4) <=> ($order[$b['key'] ?? ''] ?? 4))
                ?: strnatcasecmp((string) ($a['label'] ?? ''), (string) ($b['label'] ?? ''));
        });
        $memberState = $view['key'];
        if ($onlyChannel !== '' && $memberSteps !== []) {
            $states = array_column($memberSteps, 'status');
            $memberState = array_intersect(['fail', 'skip'], $states) !== [] ? 'down'
                : (in_array('wait', $states, true) ? 'checking' : 'up');
        }
        $network = (string) ($memberConfig['network'] ?? $memberName);
        $subnetwork = (string) ($memberConfig['subnetwork'] ?? $memberName);
        $detailGroups[$network][$subnetwork][$memberName] = [
            'kind' => (string) ($memberConfig['kind'] ?? 'user'),
            'state' => $memberState,
            'detail' => $view['detail'],
            'steps' => $memberSteps,
            'scope' => (string) ($memberConfig['scope'] ?? 'all'),
            'nick' => (string) ($memberConfig['nick'] ?? ''),
            'watch_nick' => (string) (($memberConfig['watch_nick'] ?? '') ?: ($memberConfig['nick'] ?? '')),
            'watch_case_sensitive' => (bool) ($memberConfig['watch_case_sensitive'] ?? false),
            'tls' => ($memberConfig['tls'] ?? true) !== false,
            'tls_verify' => ($memberConfig['tls_verify'] ?? true) !== false,
            'sasl' => Config::saslEnabled($memberConfig),
            'channels' => $onlyChannel !== '' ? [$onlyChannel] : (array) ($memberConfig['channels'] ?? []),
        ];
        $durations[] = $view['duration_ms'];
        $etas[] = $view['eta_ms'];
        $updates[] = $view['updated_at'];
        if ($view['key'] !== 'up') {
            $reasons[] = $prefix . $view['detail'];
        }
    }
    if ($onlyChannel !== '' && $steps !== []) {
        // Judge only the connection and this channel, not the other channels of the check.
        $stepStates = array_column($steps, 'status');
        $results = [array_intersect(['fail', 'skip'], $stepStates) !== [] ? 'down' : (in_array('wait', $stepStates, true) ? 'checking' : 'up')];
        $reasons = [];
        foreach ($steps as $step) {
            if (($step['status'] ?? '') !== 'ok') {
                $reasons[] = (string) ($step['label'] ?? '') . ': ' . (string) ($step['detail'] ?? '');
                break;
            }
        }
    }
    $result = in_array('down', $results, true) ? 'down' : (in_array('checking', $results, true) ? 'checking' : 'up');
    $remaining = $remainings === [] ? null : min($remainings);
    $summary = \IrcMonitor\Dashboard\CheckReport::summarise($steps);
    $known = array_filter($durations, static fn ($d): bool => $d !== null);
    $durationMs = $known === [] ? null : array_sum($known);
    $etaMs = $etas === [] ? 0 : max($etas);
    $knownUpdates = array_filter($updates, static fn ($u): bool => $u !== null);
    $updatedAt = $knownUpdates === [] || count($knownUpdates) < count($updates) ? null : min($knownUpdates);
    $reason = $result === 'up' ? 'All checks passed' : implode('; ', array_slice($reasons, 0, 3));
    foreach ([
        'connect' => ['Connected to the server', 'Connection established'],
        'register' => ['Logged in to the IRC network', 'Server accepted the registration'],
    ] as $key => [$stepLabel, $successDetail]) {
        $counts = array_count_values($connectionResults[$key]);
        $total = count($connectionResults[$key]);
        $passed = $counts['ok'] ?? 0;
        $stepStatus = isset($counts['fail']) ? 'fail' : (isset($counts['wait']) ? 'wait'
            : (isset($counts['skip']) ? 'skip' : (isset($counts['unknown']) || $total === 0 ? 'unknown' : 'ok')));
        $details = [];
        foreach (['fail' => 'failed', 'wait' => 'waiting', 'skip' => 'skipped', 'unknown' => 'not reported'] as $state => $text) {
            if (isset($counts[$state])) {
                $details[] = $counts[$state] . ' ' . $text;
            }
        }
        $networkSteps[] = [
            'label' => $stepLabel,
            'status' => $stepStatus,
            'detail' => ($stepStatus === 'ok' ? $successDetail . ' - ' : '')
                . $passed . '/' . $total . ' checks passed'
                . ($details !== [] ? '; ' . implode(', ', $details) : ''),
        ];
    }
    ksort($detailGroups, SORT_NATURAL | SORT_FLAG_CASE);
    foreach ($detailGroups as $network => &$subnetworks) {
        uksort($subnetworks, static function ($a, $b) use ($network): int {
            $aIsNetwork = strcasecmp((string) $a, (string) $network) === 0;
            $bIsNetwork = strcasecmp((string) $b, (string) $network) === 0;
            return (int) $bIsNetwork <=> (int) $aIsNetwork ?: strnatcasecmp((string) $a, (string) $b);
        });
        foreach ($subnetworks as &$checks) {
            ksort($checks, SORT_NATURAL | SORT_FLAG_CASE);
        }
        unset($checks);
    }
    unset($subnetworks);
}

$label = ['up' => 'UP', 'down' => 'DOWN', 'checking' => 'CHECKING', 'unknown' => 'UNKNOWN'][$result];
$adminNetwork = $detailGroups !== [] ? (string) array_key_first($detailGroups) : $title;
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title><?= e($label) ?><?= $admin ? ' - ' . e($title) : '' ?></title>
<style nonce="<?= e($nonce) ?>">
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; font: 15px/1.5 system-ui, sans-serif; background: radial-gradient(ellipse at 50% 0%, #153e48, transparent 38rem), #090f1c; color: #edf5f9; }
main { width: min(100%, 560px); text-align: center; padding: 40px; background: #111c2c; border: 1px solid #25364a; border-radius: 22px; box-shadow: 0 20px 60px rgb(0 0 0 / 25%); }
h1 { margin: 0 0 18px; font-size: .85rem; font-weight: 700; letter-spacing: .1em; text-transform: uppercase; color: #a0b3c5; }
.state { font-size: clamp(2.4rem, 10vw, 4rem); line-height: 1.1; letter-spacing: -.04em; font-weight: 800; padding: 18px 36px; border-radius: 16px; border: 1px solid; display: inline-block; }
.up { color: #65e4b7; background: #10362e; border-color: #347b62; }
.down { color: #ff91a1; background: #3b202c; border-color: #8e4659; }
.checking, .unknown { color: #f8cb70; background: #3c301c; border-color: #8c7139; }
p { color: #a0b3c5; margin-top: 20px; }
.tabs { display: flex; gap: 6px; justify-content: center; margin-bottom: 16px; }
.tab { background: #0c1625; color: #a0b3c5; border: 1px solid #25364a; border-radius: 9px; padding: 8px 16px; font: inherit; font-size: .85rem; cursor: pointer; }
.tab.active { color: #61dfcf; border-color: #347b78; background: #173b40; }
.tab:focus-visible { outline: 3px solid #61dfcf; outline-offset: 2px; }
[hidden] { display: none !important; }
.hint { font-size: .85rem; color: #a0b3c5; }
.reason { max-width: 480px; margin: 16px auto 0; color: #cbd5e1; }
.meta { display: flex; gap: 8px; justify-content: center; flex-wrap: wrap; margin-top: 16px; }
.meta > span { background: #0c1625; border: 1px solid #25364a; border-radius: 999px; padding: 6px 12px; font-size: .8rem; color: #a0b3c5; }
.cooldown { margin: 16px 0 0; font-size: .85rem; }
.network-overview { margin-top: 30px; text-align: left; }
.network-overview h2 { margin: 0 0 14px; font-size: 1rem; }
.network-overview-card { padding: 18px; border: 1px solid #304658; border-radius: 14px; background: #0c1625; }
.network-overview-card h3 { margin: 0; color: #61dfcf; font-size: 1rem; overflow-wrap: anywhere; }
.network-overview-card h4 { margin: 14px 0 0; color: #a0b3c5; font-size: .7rem; letter-spacing: .08em; text-transform: uppercase; }
.network-overview-card .steps { margin-top: 6px; }
.details-tree { margin-top: 30px; text-align: left; }
.details-heading { margin: 0 0 14px; font-size: 1rem; }
.network-group { margin-top: 16px; padding: 18px; border: 1px solid #304658; border-radius: 14px; background: #0c1625; }
.subnetwork-group h4, .check-heading h5 { margin: 0; overflow-wrap: anywhere; }
.group-label { display: block; margin-bottom: 3px; color: #a0b3c5; font-size: .7rem; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; }
.subnetwork-group { margin-top: 22px; }
.subnetwork-group:first-child { margin-top: 0; }
.subnetwork-group h4 { padding-bottom: 8px; border-bottom: 1px solid #25364a; font-size: .95rem; }
.check { margin-top: 10px; padding: 14px; border: 1px solid #25364a; border-radius: 10px; background: #111c2c; }
.check-heading { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 12px; cursor: pointer; list-style: none; }
.check-heading::-webkit-details-marker { display: none; }
.check-heading::after { content: '+'; color: #a0b3c5; font-size: 1.2rem; line-height: 1; }
.check[open] > .check-heading::after { content: '\2212'; }
.check-heading:focus-visible { outline: 3px solid #61dfcf; outline-offset: 4px; border-radius: 2px; }
.check-heading h5 { font-size: .9rem; }
.check-id { color: #a0b3c5; font-size: .75rem; font-weight: 400; overflow-wrap: anywhere; }
.check-count { color: #a0b3c5; font-size: .75rem; }
.check-state { font-size: .72rem; font-weight: 700; text-transform: uppercase; }
.check-state.up { color: #65e4b7; }
.check-state.down { color: #ff91a1; }
.check-state.checking, .check-state.unknown { color: #f8cb70; }
.check-state { margin-left: auto; padding: 3px 8px; border-radius: 999px; }
.check-detail { margin: 8px 0 0; color: #a0b3c5; font-size: .8rem; overflow-wrap: anywhere; }
.check-section { margin-top: 16px; padding-top: 14px; border-top: 1px solid #25364a; }
.check-section h6 { margin: 0 0 10px; color: #a0b3c5; font-size: .7rem; letter-spacing: .08em; text-transform: uppercase; }
.channel { margin-top: 10px; padding: 12px; border: 1px solid #25364a; border-radius: 9px; background: #0c1625; }
.channel strong { color: #d3efec; font-size: .88rem; overflow-wrap: anywhere; }
.channel .steps { margin-top: 8px; }
.empty-detail { margin: 0; color: #a0b3c5; font-size: .8rem; }
.settings-list { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; margin: 0; }
.settings-list div { min-width: 0; }
.settings-list dt { color: #a0b3c5; font-size: .72rem; }
.settings-list dd { margin: 2px 0 0; font-size: .82rem; overflow-wrap: anywhere; }
.steps { list-style: none; padding: 0; margin: 10px 0 0; }
.steps li { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; padding: 9px 0; border-top: 1px solid #25364a; font-size: .85rem; }
.steps li > span:first-child { min-width: 0; overflow-wrap: anywhere; }
.steps small { display: block; margin-top: 2px; color: #a0b3c5; }
.step-state { flex: none; font-size: .7rem; font-weight: 700; text-transform: uppercase; color: #a0b3c5; }
.steps .ok .step-state { color: #65e4b7; }
.steps .fail .step-state { color: #ff91a1; }
.steps .wait .step-state { color: #f8cb70; }
@media (max-width: 480px) { main { padding: 28px 20px; } .tabs { flex-wrap: wrap; } .network-group { padding: 14px; } }
</style>
</head>
<body>
<main>
    <?php if ($admin): ?>
    <div class="tabs" role="tablist">
        <button type="button" class="tab active" data-view="details" role="tab">Details (logged in)</button>
        <button type="button" class="tab" data-view="public" role="tab">Public view</button>
    </div>
    <?php endif; ?>
    <h1><span class="admin-only"><?= e($admin ? $adminNetwork : '') ?></span><span class="public-only" <?= $admin ? 'hidden' : '' ?>>Status</span></h1>
    <div class="state <?= e($result) ?>"><?= e($label) ?></div>
    <?php if ($definition !== null): ?>
    <?php if ($admin): ?><p class="reason admin-only"><?= e(publicText($reason)) ?></p><?php endif; ?>
    <div class="meta">
        <span title="When the last check finished"><?= $updatedAt === null ? 'Never checked' : 'Last checked <time id="stamp" data-ts="' . (int) $updatedAt . '">' . e(date('Y-m-d H:i:s', $updatedAt)) . '</time> (<span id="age" data-s="' . (int) (time() - $updatedAt) . '">' . duration(time() - $updatedAt) . '</span> ago)' ?></span>
        <?php if ($result === 'checking'): ?>
        <span title="Estimated time for a check">ETA ~<?= e(number_format($etaMs / 1000, 1)) ?> s</span>
        <?php elseif ($durationMs !== null): ?>
        <span title="How long the last check took">Took <?= e(number_format($durationMs / 1000, 1)) ?> s</span>
        <?php endif; ?>
        <?php if ($summary !== null && $summary['total'] > 0): ?>
        <span title="Checks that passed"><?= (int) $summary['passed'] ?>/<?= (int) $summary['total'] ?> checks passed</span>
        <?php endif; ?>
    </div>
    <p class="cooldown" id="countdown"><?= $remaining === null ? 'Checks are in progress. Reload to see when another check can run.' : ($remaining > 0 ? 'A new check can run in ' . e(duration($remaining)) : 'Reload the page to run a new check.') ?></p>
    <p class="hint public-only"<?= $admin ? ' hidden' : '' ?>>Log in to the dashboard to see details and errors.</p>
    <?php if ($admin && $detailGroups !== []): ?>
    <section class="network-overview admin-only" aria-labelledby="network-heading">
        <h2 id="network-heading">Network</h2>
        <div class="network-overview-card">
            <h3><?= e($adminNetwork) ?></h3>
            <h4>Connection</h4>
            <?php renderSteps($networkSteps); ?>
        </div>
    </section>
    <section class="details-tree admin-only" aria-labelledby="details-heading">
        <h2 class="details-heading" id="details-heading">Check details</h2>
        <?php foreach ($detailGroups as $network => $subnetworks): ?>
        <section class="network-group">
            <?php foreach ($subnetworks as $subnetwork => $checks): ?>
            <section class="subnetwork-group">
                <span class="group-label">Network</span>
                <h4><?= e((string) $subnetwork) ?></h4>
                <?php $kindCounts = array_count_values(array_column($checks, 'kind')); ?>
                <?php foreach ($checks as $checkName => $check): ?>
                <?php
                $checkSummary = \IrcMonitor\Dashboard\CheckReport::summarise($check['steps']);
                $channels = [];
                foreach ($check['channels'] as $channel) {
                    $channel = (string) $channel;
                    $channels[strtolower($channel)] = ['name' => $channel, 'steps' => []];
                }
                $otherSteps = [];
                $connectionSteps = [];
                foreach ($check['steps'] as $step) {
                    $channel = (string) ($step['channel'] ?? '');
                    if ($channel !== '') {
                        $channelKey = strtolower($channel);
                        $channels[$channelKey] ??= ['name' => $channel, 'steps' => []];
                        $channels[$channelKey]['steps'][] = $step;
                    } elseif (in_array($step['key'] ?? '', ['connect', 'register'], true)) {
                        $connectionSteps[] = $step;
                    } else {
                        $otherSteps[] = $step;
                    }
                }
                ksort($channels, SORT_NATURAL | SORT_FLAG_CASE);
                ?>
                <details class="check"<?= $check['state'] !== 'up' ? ' open' : '' ?>>
                    <summary class="check-heading">
                        <h5><?= e(ucfirst($check['kind'])) ?></h5>
                        <?php if ($kindCounts[$check['kind']] > 1): ?><span class="check-id">ID: <?= e((string) $checkName) ?></span><?php endif; ?>
                        <?php if ($checkSummary['total'] > 0): ?><span class="check-count"><?= (int) $checkSummary['passed'] ?>/<?= (int) $checkSummary['total'] ?> passed</span><?php endif; ?>
                        <span class="check-state <?= e($check['state']) ?>"><?= e(['up' => 'Up', 'down' => 'Down', 'checking' => 'Checking', 'unknown' => 'Not checked'][$check['state']] ?? 'Unknown') ?></span>
                    </summary>
                    <?php if ($onlyChannel === '' || $check['steps'] === []): ?>
                    <p class="check-detail"><?= e(publicText($check['detail'])) ?></p>
                    <?php endif; ?>
                    <section class="check-section">
                        <h6>Connection</h6>
                        <?php if ($connectionSteps !== []): ?>
                        <?php renderSteps($connectionSteps); ?>
                        <?php else: ?>
                        <p class="empty-detail">No connection results reported.</p>
                        <?php endif; ?>
                    </section>
                    <section class="check-section">
                        <h6>Channels</h6>
                        <?php if ($channels === []): ?><p class="empty-detail">No channels configured.</p><?php endif; ?>
                        <?php foreach ($channels as $channel): ?>
                        <div class="channel">
                            <strong><?= e($channel['name']) ?></strong>
                            <?php if ($channel['steps'] !== []): ?>
                            <?php renderSteps($channel['steps']); ?>
                            <?php else: ?>
                            <p class="empty-detail"><?= $check['scope'] === 'network' ? 'Not included in connection-only checks.' : 'No results reported for this channel.' ?></p>
                            <?php endif; ?>
                        </div>
                        <?php endforeach; ?>
                    </section>
                    <?php if ($otherSteps !== []): ?>
                    <section class="check-section"><h6>Other checks</h6><?php renderSteps($otherSteps); ?></section>
                    <?php endif; ?>
                    <section class="check-section">
                        <h6>Check settings</h6>
                        <dl class="settings-list">
                            <div><dt>Scope</dt><dd><?= e(['all' => 'Connection, channel and user', 'network' => 'Connection only', 'channel' => 'Connection and channel', 'user' => 'Connection and user'][$check['scope']] ?? $check['scope']) ?></dd></div>
                            <div><dt>Monitor nick</dt><dd><?= e($check['nick'] !== '' ? $check['nick'] : 'Not configured') ?></dd></div>
                            <div><dt>Watched nick</dt><dd><?= e($check['watch_nick'] !== '' ? $check['watch_nick'] : 'Not configured') ?></dd></div>
                            <div><dt>Nick matching</dt><dd><?= $check['watch_case_sensitive'] ? 'Case-sensitive' : 'Case-insensitive' ?></dd></div>
                            <div><dt>TLS</dt><dd><?= !$check['tls'] ? 'Off' : ($check['tls_verify'] ? 'On, certificate verified' : 'On, certificate not verified') ?></dd></div>
                            <div><dt>SASL</dt><dd><?= $check['sasl'] ? 'Enabled' : 'Disabled' ?></dd></div>
                        </dl>
                    </section>
                </details>
                <?php endforeach; ?>
            </section>
            <?php endforeach; ?>
        </section>
        <?php endforeach; ?>
    </section>
    <?php endif; ?>
    <?php endif; ?>
</main>
<?php if ($definition !== null): ?>
<script nonce="<?= e($nonce) ?>">
<?php if ($result === 'checking'): ?>
setTimeout(() => location.reload(), <?= max(3000, (int) $etaMs) ?>);
<?php endif; ?>
document.querySelectorAll('.tab').forEach((tab) => {
    tab.addEventListener('click', () => {
        const pub = tab.dataset.view === 'public';
        document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t === tab));
        document.querySelectorAll('.admin-only').forEach((el) => { el.hidden = pub; });
        document.querySelectorAll('.public-only').forEach((el) => { el.hidden = !pub; });
    });
});
const stamp = document.getElementById('stamp');
if (stamp) {
    stamp.textContent = new Date(Number(stamp.dataset.ts) * 1000).toLocaleString('sv-SE');
}
const age = document.getElementById('age');
const units = [['year', 31536000], ['month', 2592000], ['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]];
function duration(total) {
    const parts = [];
    for (const [unit, size] of units) {
        if (total >= size || (unit === 'second' && parts.length === 0)) {
            const count = Math.floor(total / size);
            total -= count * size;
            parts.push(count + ' ' + unit + (count === 1 ? '' : 's'));
        }
    }
    return parts.slice(0, 2).join(' ');
}
let ageSeconds = age ? Number(age.dataset.s) : 0;
if (age) {
    setInterval(() => { ageSeconds += 1; age.textContent = duration(ageSeconds); }, 1000);
}
<?php if ($remaining !== null && $remaining > 0): ?>
const cooldownEndsAt = Date.now() + <?= (int) $remaining ?> * 1000;
const out = document.getElementById('countdown');
const timer = setInterval(() => {
    const left = Math.max(0, Math.ceil((cooldownEndsAt - Date.now()) / 1000));
    if (left <= 0) {
        clearInterval(timer);
        out.textContent = 'Reload the page to run a new check.';
        return;
    }
    out.textContent = 'A new check can run in ' + duration(left);
}, 1000);
<?php endif; ?>
</script>
<?php endif; ?>
</body>
</html>
