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
        $remainings[] = max(0, $memberCooldown - ($age === PHP_INT_MAX ? $memberCooldown : $age));
        $prefix = count($members) > 1 ? (string) ($memberConfig['subnetwork'] ?? $memberName) . ' (' . (string) ($memberConfig['kind'] ?? 'user') . '): ' : '';
        foreach ($view['steps'] as $step) {
            if ($onlyChannel !== '' && isset($step['channel']) && strcasecmp((string) $step['channel'], $onlyChannel) !== 0) {
                continue;
            }
            $step['label'] = $prefix . (string) ($step['label'] ?? '');
            $steps[] = $step;
        }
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
    $remaining = $remainings === [] ? 0 : min($remainings);
    $summary = \IrcMonitor\Dashboard\CheckReport::summarise($steps);
    $known = array_filter($durations, static fn ($d): bool => $d !== null);
    $durationMs = $known === [] ? null : array_sum($known);
    $etaMs = $etas === [] ? 0 : max($etas);
    $knownUpdates = array_filter($updates, static fn ($u): bool => $u !== null);
    $updatedAt = $knownUpdates === [] || count($knownUpdates) < count($updates) ? null : min($knownUpdates);
    $reason = $result === 'up' ? 'All checks passed' : implode('; ', array_slice($reasons, 0, 3));
}

$label = ['up' => 'UP', 'down' => 'DOWN', 'checking' => 'CHECKING', 'unknown' => 'UNKNOWN'][$result];
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title><?= e($label) ?><?= $admin ? ' - ' . e($title) : '' ?></title>
<style nonce="<?= e($nonce) ?>">
body { margin: 0; min-height: 100vh; display: grid; place-items: center; font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; }
main { text-align: center; padding: 24px; }
h1 { margin: 0 0 8px; font-size: 1rem; font-weight: 600; color: #94a3b8; }
.state { font-size: 4rem; font-weight: 800; padding: 12px 40px; border-radius: 18px; border: 2px solid; display: inline-block; }
.up { color: #34d399; background: #064e3b55; border-color: #34d399; }
.down { color: #f87171; background: #7f1d1d55; border-color: #f87171; }
.checking, .unknown { color: #fbbf24; background: #78350f55; border-color: #fbbf24; }
p { color: #94a3b8; margin-top: 16px; }
.tabs { display: flex; gap: 6px; justify-content: center; margin-bottom: 16px; }
.tab { background: #1e293b; color: #94a3b8; border: 1px solid #334155; border-radius: 999px; padding: 6px 16px; font: inherit; font-size: .85rem; cursor: pointer; }
.tab.active { color: #e2e8f0; border-color: #94a3b8; }
[hidden] { display: none !important; }
.hint { font-size: .85rem; color: #64748b; }
.reason { max-width: 480px; margin: 16px auto 0; color: #cbd5e1; }
.meta { display: flex; gap: 8px; justify-content: center; flex-wrap: wrap; margin-top: 16px; }
.meta > span { background: #1e293b; border-radius: 999px; padding: 4px 12px; font-size: .85rem; color: #94a3b8; }
.steps { list-style: none; padding: 0; margin: 20px auto 0; max-width: 480px; text-align: left; }
.steps li { display: flex; gap: 10px; padding: 6px 12px; border-radius: 8px; background: #1e293b; margin-bottom: 4px; cursor: help; font-size: .9rem; }
.steps li::before { content: ''; flex: none; width: 10px; height: 10px; margin-top: 5px; border-radius: 50%; background: #64748b; }
.steps .ok::before { background: #34d399; }
.steps .fail::before { background: #f87171; }
.steps .wait::before { background: #fbbf24; }
.steps small { display: block; color: #94a3b8; }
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
    <h1><span class="admin-only"><?= e($admin ? $title : '') ?></span><span class="public-only" <?= $admin ? 'hidden' : '' ?>>Status</span></h1>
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
    <p class="hint public-only"<?= $admin ? ' hidden' : '' ?>>Log in to the dashboard to see details and errors.</p>
    <?php if ($admin && $steps !== []): ?>
    <ul class="steps admin-only">
        <?php foreach ($steps as $step): ?>
        <li class="<?= e((string) ($step['status'] ?? '')) ?>" title="<?= e(publicText((string) ($step['detail'] ?? ''))) ?>">
            <span><?= e(publicText((string) ($step['label'] ?? ''))) ?><small><?= e(publicText((string) ($step['detail'] ?? ''))) ?></small></span>
        </li>
        <?php endforeach; ?>
    </ul>
    <?php endif; ?>
    <p>A new check can run in <span id="countdown"><?= e(duration((int) $remaining)) ?></span></p>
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
let left = <?= (int) $remaining ?>;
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
const out = document.getElementById('countdown');
const timer = setInterval(() => {
    left -= 1;
    if (left <= 0) {
        clearInterval(timer);
        out.parentElement.textContent = 'Reload the page to run a new check.';
        return;
    }
    out.textContent = duration(left);
}, 1000);
</script>
<?php endif; ?>
</body>
</html>
