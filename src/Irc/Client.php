<?php
declare(strict_types=1);

namespace IrcMonitor\Irc;

use Closure;
use IrcMonitor\Irc\Sasl\ScramSha256;

/**
 * IRC protocol client. Negotiates IRCv3 capabilities and SASL SCRAM-SHA-256 when a
 * password is configured. Classic registration (heartbeat mode) is only used when
 * explicitly allowed and SASL is disabled, so SASL can never be
 * silently downgraded.
 */
final class Client
{
    private const CAP_TIMEOUT = 10.0;
    private const REGISTRATION_TIMEOUT = 90.0;
    private const PING_INTERVAL = 60.0;
    private const PONG_TIMEOUT = 30.0;
    private const SASL_CHUNK = 400;
    private const SASL_MAX_BUFFER = 8192;
    private const MAX_TOKEN_LENGTH = 400;
    private const JOIN_BATCH = 5;
    private const WANTED_CAPS = ['sasl', 'message-tags', 'account-notify', 'extended-join', 'away-notify', 'standard-replies'];
    private const SYMBOL_TO_MODE = ['@' => 'o', '+' => 'v', '%' => 'h', '~' => 'q', '&' => 'a'];
    private const PREFIX_MODES = 'ohvqa';
    /** Channel modes whose parameter is always present (list modes and keys). */
    private const ALWAYS_ARG_MODES = 'beIk';

    private const PHASE_CAP_LS = 'cap_ls';
    private const PHASE_CAP_ACK = 'cap_ack';
    private const PHASE_SASL = 'sasl';
    private const PHASE_REGISTER = 'register';
    private const PHASE_READY = 'ready';

    private readonly Connection $connection;
    private readonly State $state;
    private string $phase = self::PHASE_CAP_LS;
    private float $phaseStartedAt = 0.0;
    private float $registrationStartedAt = 0.0;
    private bool $stopRequested = false;
    private bool $heartbeatOnly = false;
    private int $malformedLines = 0;

    /** @var array<string,string> capability name => value from CAP LS */
    private array $offeredCaps = [];
    /** @var array<string,true> */
    private array $ackedCaps = [];

    private ?ScramSha256 $scram = null;
    private string $saslStep = '';
    private string $authBuffer = '';

    private float $lastPingAt = 0.0;
    private ?float $pingSentAt = null;
    private ?string $pingToken = null;
    /** @var array<string,true> */
    private array $pendingNames = [];

    /**
     * @param Closure(string,?string,?string,?string):void $onEvent receives type, channel, nick, detail
     * @param Closure(Client):void $onTick called about once per loop iteration
     */
    public function __construct(
        private readonly NetworkConfig $config,
        #[\SensitiveParameter] private readonly ?string $password,
        private readonly Closure $onEvent,
        private readonly Closure $onTick,
    ) {
        $this->connection = new Connection($config);
        $this->state = new State($config->nick);
    }

    public function state(): State
    {
        return $this->state;
    }

    /** @return array{socket:bool,registered:bool,pending:list<string>} */
    public function progress(): array
    {
        return ['socket' => $this->socketOpened, 'registered' => $this->registered, 'pending' => array_keys($this->pendingNames)];
    }

    public function isReady(): bool
    {
        return $this->phase === self::PHASE_READY;
    }

    public function requestStop(): void
    {
        $this->stopRequested = true;
    }

    /** Connects and runs until stopped. Throws on any protocol, auth, or connection failure. */
    public function run(bool $once = false): void
    {
        $this->registrationStartedAt = microtime(true);
        $this->pendingNames = array_fill_keys(array_map('strtolower', $this->config->channels), true);
        $this->connection->open();
        $this->socketOpened = true;
        try {
            $this->beginRegistration();
            while (!$this->stopRequested) {
                foreach ($this->connection->readLines(1.0) as $raw) {
                    $this->dispatch($raw);
                }
                ($this->onTick)($this);
                $this->tick();
                if ($once && $this->isReady() && $this->pendingNames === []) {
                    $this->stopRequested = true;
                }
                if ($once && microtime(true) - $this->registrationStartedAt > 90.0 && !$this->stopRequested) {
                    throw new ConnectionException('Snapshot timed out while waiting for channel names');
                }
            }
            $this->connection->send('QUIT :Shutting down');
        } finally {
            $this->connection->close();
        }
    }

    private function beginRegistration(): void
    {
        $this->nickAttempts = 0;
        $this->setPhase(self::PHASE_CAP_LS);
        $this->connection->send('CAP LS 302');
        if ($this->config->serverPassword !== null) {
            $this->connection->send('PASS :' . $this->config->serverPassword);
        }
        $this->connection->send('NICK ' . $this->config->nick);
        $this->connection->send('USER ' . $this->config->username . ' 0 * :' . $this->config->realname);
    }

    private bool $socketOpened = false;
    private bool $registered = false;
    private int $nickAttempts = 0;
    private const MAX_NICK_ATTEMPTS = 5;

    private function dispatch(string $raw): void
    {
        try {
            $msg = Message::parse($raw);
        } catch (ProtocolException) {
            // Log only the first malformed line per connection to avoid flooding storage.
            if ($this->malformedLines++ === 0) {
                $this->emit('protocol_error', null, null, 'Malformed line from server');
            }

            return;
        }

        match ($msg->command) {
            'PING' => $this->connection->send('PONG :' . substr((string) $msg->trailing(), 0, self::MAX_TOKEN_LENGTH)),
            'PONG' => $this->handlePong($msg),
            'CAP' => $this->handleCap($msg),
            'AUTHENTICATE' => $this->handleAuthenticate($msg),
            '903' => $this->handleSaslSuccess(),
            '904', '905', '906', '907' => throw new AuthenticationException('SASL authentication failed (' . $msg->command . ')'),
            '001' => $this->handleWelcome($msg),
            '421' => $this->handleUnknownCommand($msg),
            '464' => throw new AuthenticationException(Numerics::describe('464') . ' (set Server password, e.g. user/network:password for ZNC)'),
            '433' => $this->handleNickInUse(),
            '353' => $this->handleNames($msg),
            '366' => $this->handleEndOfNames($msg),
            'FAIL' => $this->handleStandardFail($msg),
            'JOIN' => $this->handleJoin($msg),
            'PART' => $this->handlePart($msg),
            'QUIT' => $this->handleQuit($msg),
            'NICK' => $this->handleNick($msg),
            'KICK' => $this->handleKick($msg),
            'ACCOUNT' => $this->handleAccount($msg),
            'AWAY' => $this->state->setAway((string) $msg->nick(), $msg->params !== []),
            'MODE' => $this->handleMode($msg),
            'ERROR' => throw new ConnectionException('Server closed the link'),
            default => Numerics::isError($msg->command) ? $this->handleJoinError($msg) : null,
        };
    }

    private function tick(): void
    {
        $now = microtime(true);

        if ($this->phase === self::PHASE_CAP_LS && $now - $this->phaseStartedAt > self::CAP_TIMEOUT) {
            $this->fallbackToHeartbeat('no CAP response from server');
        }
        if ($this->phase !== self::PHASE_READY && $now - $this->registrationStartedAt > self::REGISTRATION_TIMEOUT) {
            throw new ConnectionException('Registration timed out');
        }

        if ($this->phase !== self::PHASE_READY) {
            return;
        }
        if ($this->pingSentAt !== null) {
            if ($now - $this->pingSentAt > self::PONG_TIMEOUT) {
                throw new ConnectionException('Ping timeout');
            }
        } elseif ($now - $this->lastPingAt >= self::PING_INTERVAL) {
            $this->pingToken = bin2hex(random_bytes(16));
            $this->connection->send('PING :' . $this->pingToken);
            $this->lastPingAt = $now;
            $this->pingSentAt = $now;
        }
    }

    private function handlePong(Message $msg): void
    {
        if ($this->pingToken !== null && $msg->trailing() === $this->pingToken) {
            $this->pingSentAt = null;
            $this->pingToken = null;
        }
    }

    private function handleCap(Message $msg): void
    {
        $subcommand = strtoupper($msg->params[1] ?? '');
        $list = (string) $msg->trailing();

        switch ($subcommand) {
            case 'LS':
                foreach ($this->splitList($list) as $cap) {
                    [$name, $value] = explode('=', $cap, 2) + [1 => ''];
                    $this->offeredCaps[strtolower($name)] = $value;
                }
                // A "*" in position 2 marks a multi-line LS reply that is not finished yet.
                if (count($msg->params) === 4 && $msg->params[2] === '*') {
                    return;
                }
                $this->onCapLsComplete();
                break;

            case 'ACK':
                if ($this->phase !== self::PHASE_CAP_ACK) {
                    return;
                }
                foreach ($this->splitList($list) as $cap) {
                    if (str_starts_with($cap, '-')) {
                        throw new ProtocolException('Server disabled a requested capability');
                    }
                    $this->ackedCaps[strtolower(ltrim($cap, '-~='))] = true;
                }
                $this->finishCapNegotiation();
                break;

            case 'NAK':
                throw new ProtocolException('Server rejected capability request');
        }
    }

    private function onCapLsComplete(): void
    {
        if ($this->phase !== self::PHASE_CAP_LS) {
            return;
        }

        if ($this->password !== null) {
            if (!isset($this->offeredCaps['sasl'])) {
                throw new AuthenticationException('Server does not offer SASL');
            }
            $mechanisms = strtoupper($this->offeredCaps['sasl']);
            if ($mechanisms !== '' && !str_contains(',' . $mechanisms . ',', ',SCRAM-SHA-256,')) {
                throw new AuthenticationException('Server does not offer SCRAM-SHA-256');
            }
        }

        $wanted = array_values(array_filter(
            self::WANTED_CAPS,
            fn (string $cap): bool => isset($this->offeredCaps[$cap]) && ($cap !== 'sasl' || $this->password !== null),
        ));
        $this->setPhase(self::PHASE_CAP_ACK);
        if ($wanted === []) {
            $this->finishCapNegotiation();

            return;
        }
        $this->connection->send('CAP REQ :' . implode(' ', $wanted));
    }

    private function finishCapNegotiation(): void
    {
        if ($this->password !== null) {
            if (!isset($this->ackedCaps['sasl'])) {
                throw new AuthenticationException('Server did not acknowledge SASL');
            }
            $this->startSasl();

            return;
        }

        $this->connection->send('CAP END');
        $this->sendRegistration();
    }

    private function startSasl(): void
    {
        $this->setPhase(self::PHASE_SASL);
        $this->scram = new ScramSha256($this->config->saslUsername ?? $this->config->nick, (string) $this->password);
        $this->saslStep = 'mechanism';
        $this->authBuffer = '';
        $this->connection->send('AUTHENTICATE SCRAM-SHA-256');
    }

    private function handleAuthenticate(Message $msg): void
    {
        if ($this->phase !== self::PHASE_SASL) {
            return;
        }

        $data = $msg->params[0] ?? '';
        if ($data === '+') {
            $payload = $this->authBuffer;
            $this->authBuffer = '';
        } else {
            if (strlen($data) > self::SASL_CHUNK || strlen($this->authBuffer) + strlen($data) > self::SASL_MAX_BUFFER) {
                throw new AuthenticationException('SASL challenge too large');
            }
            $this->authBuffer .= $data;
            if (strlen($data) === self::SASL_CHUNK) {
                return;
            }
            $payload = $this->authBuffer;
            $this->authBuffer = '';
        }

        $decoded = $payload === '' ? '' : base64_decode($payload, true);
        if ($decoded === false || $this->scram === null) {
            throw new AuthenticationException('Invalid SASL challenge from server');
        }

        switch ($this->saslStep) {
            case 'mechanism':
                if ($decoded !== '') {
                    throw new AuthenticationException('Unexpected initial SASL challenge');
                }
                $this->sendAuthPayload(base64_encode($this->scram->clientFirst()));
                $this->saslStep = 'client-first';
                break;

            case 'client-first':
                $this->sendAuthPayload(base64_encode($this->scram->clientFinal($decoded)));
                $this->saslStep = 'client-final';
                break;

            case 'client-final':
                if (!$this->scram->verifyServerFinal($decoded)) {
                    throw new AuthenticationException('SCRAM server signature mismatch');
                }
                $this->sendAuthPayload('');
                $this->saslStep = 'complete';
                break;

            default:
                throw new AuthenticationException('Unexpected SASL challenge');
        }
    }

    private function sendAuthPayload(string $payload): void
    {
        if ($payload === '') {
            $this->connection->send('AUTHENTICATE +');

            return;
        }
        foreach (str_split($payload, self::SASL_CHUNK) as $chunk) {
            $this->connection->send('AUTHENTICATE ' . $chunk);
        }
        if (strlen($payload) % self::SASL_CHUNK === 0) {
            $this->connection->send('AUTHENTICATE +');
        }
    }

    private function handleSaslSuccess(): void
    {
        if ($this->phase !== self::PHASE_SASL) {
            return;
        }
        if ($this->saslStep !== 'complete') {
            throw new AuthenticationException('SASL success received before SCRAM server verification');
        }
        $this->scram = null;
        $this->authBuffer = '';
        $this->emit('sasl', null, null, 'SASL SCRAM-SHA-256 succeeded');
        $this->connection->send('CAP END');
        $this->sendRegistration();
    }

    private function handleUnknownCommand(Message $msg): void
    {
        if ($this->phase === self::PHASE_CAP_LS && ($msg->params[1] ?? '') === 'CAP') {
            $this->fallbackToHeartbeat('server does not understand CAP');
        }
    }

    /**
     * Classic registration without IRCv3. Refused when a SASL password is configured,
     * because silently continuing without authentication would be a security downgrade.
     */
    private function fallbackToHeartbeat(string $reason): void
    {
        if ($this->password !== null || !$this->config->allowHeartbeatFallback) {
            throw new ProtocolException('IRCv3 negotiation failed (' . $reason . ') and heartbeat fallback is not permitted');
        }
        $this->heartbeatOnly = true;
        $this->emit('fallback', null, null, 'Classic heartbeat registration: ' . $reason);
        $this->sendRegistration();
    }

    private function sendRegistration(): void
    {
        $this->setPhase(self::PHASE_REGISTER);
    }

    /** The monitor's own nick is only an identity, so a collision during registration selects a fallback nick. */
    private function handleNickInUse(): void
    {
        if ($this->phase === self::PHASE_READY) {
            return;
        }
        if (++$this->nickAttempts > self::MAX_NICK_ATTEMPTS) {
            throw new ProtocolException('No free nickname found');
        }
        $nick = substr($this->config->nick, 0, 30 - strlen((string) $this->nickAttempts) - 1) . '_' . $this->nickAttempts;
        $this->connection->send('NICK ' . $nick);
        $this->emit('nick_fallback', null, $nick, 'Nickname in use, trying ' . $nick);
    }

    private function handleWelcome(Message $msg): void
    {
        if ($this->phase !== self::PHASE_REGISTER) {
            throw new ProtocolException('Unexpected welcome before registration completed');
        }
        $nick = $msg->params[0] ?? $this->config->nick;
        $this->state->setSelfNick($nick);
        $this->setPhase(self::PHASE_READY);
        $this->registered = true;
        $this->lastPingAt = microtime(true);

        $mode = $this->heartbeatOnly ? 'classic heartbeat mode' : 'IRCv3 mode';
        $this->emit('connected', null, $nick, $mode);

        foreach (array_chunk($this->config->channels, self::JOIN_BATCH) as $batch) {
            $this->connection->send('JOIN ' . implode(',', $batch));
        }
    }

    private function handleNames(Message $msg): void
    {
        $channel = $msg->params[2] ?? '';
        foreach ($this->splitList((string) $msg->trailing()) as $entry) {
            $symbol = $entry[0] ?? '';
            $letter = self::SYMBOL_TO_MODE[$symbol] ?? '';
            $nick = $letter !== '' ? substr($entry, 1) : $entry;
            if ($nick === '' || !$this->isValidNick($nick)) {
                continue;
            }
            $this->state->addUser($channel, $nick, $letter);
        }
    }

    private function handleEndOfNames(Message $msg): void
    {
        unset($this->pendingNames[strtolower($msg->params[1] ?? '')]);
    }

    private function handleJoinError(Message $msg): void
    {
        $channel = $msg->params[1] ?? '';
        $server = trim((string) ($msg->params[2] ?? ''));
        if (isset($this->pendingNames[strtolower($channel)])) {
            throw new ProtocolException(
                'Channel join failed for ' . $channel . ' - ' . Numerics::describe($msg->command)
                . ($server !== '' ? ' [' . $server . ']' : '')
            );
        }
    }

    /** IRCv3 standard replies: FAIL <command> <code> [<context>...] :<description>. Only used when the server acked the capability; numerics remain the fallback. */
    private function handleStandardFail(Message $msg): void
    {
        $params = $msg->params;
        $description = (string) $msg->trailing();
        foreach (array_slice($params, 2, -1) as $context) {
            if (isset($this->pendingNames[strtolower($context)])) {
                throw new ProtocolException(
                    'Channel join failed for ' . $context . ' - FAIL ' . ($params[0] ?? '') . ' ' . ($params[1] ?? '')
                    . ($description !== '' ? ': ' . $description : '')
                );
            }
        }
    }

    private function handleJoin(Message $msg): void
    {
        $channel = $msg->params[0] ?? '';
        $nick = (string) $msg->nick();
        if ($nick === '' || $channel === '') {
            return;
        }
        if ($this->state->isSelf($nick)) {
            $this->state->joinChannel($channel);
        }
        $this->state->addUser($channel, $nick);
        // extended-join sends the account name as the second parameter.
        $account = $msg->params[1] ?? '*';
        if ($account !== '*') {
            $this->state->setAccount($nick, $account);
        }
        $this->emit('join', $channel, $nick, null);
    }

    private function handlePart(Message $msg): void
    {
        $channel = $msg->params[0] ?? '';
        $nick = (string) $msg->nick();
        if ($this->state->isSelf($nick)) {
            $this->state->removeChannel($channel);
        } else {
            $this->state->removeUser($channel, $nick);
        }
        $this->emit('part', $channel, $nick, null);
    }

    private function handleQuit(Message $msg): void
    {
        $nick = (string) $msg->nick();
        if ($this->state->isSelf($nick)) {
            return;
        }
        $this->state->removeNickEverywhere($nick);
        $this->emit('quit', null, $nick, null);
    }

    private function handleNick(Message $msg): void
    {
        $old = (string) $msg->nick();
        $new = $msg->params[0] ?? '';
        if ($old === '' || $new === '') {
            return;
        }
        $this->state->renameNick($old, $new);
        $this->emit('nick', null, $old, 'now ' . $new);
    }

    private function handleKick(Message $msg): void
    {
        $channel = $msg->params[0] ?? '';
        $target = $msg->params[1] ?? '';
        if ($this->state->isSelf($target)) {
            $this->state->removeChannel($channel);
        } else {
            $this->state->removeUser($channel, $target);
        }
        $this->emit('kick', $channel, $target, 'by ' . (string) $msg->nick());
    }

    private function handleAccount(Message $msg): void
    {
        $nick = (string) $msg->nick();
        $account = $msg->params[0] ?? '*';
        $this->state->setAccount($nick, $account === '*' ? null : $account);
        $this->emit('account', null, $nick, $account === '*' ? 'logged out' : 'logged in as ' . $account);
    }

    private function handleMode(Message $msg): void
    {
        $target = $msg->params[0] ?? '';
        // Only channel modes are tracked; user modes are ignored.
        if (!str_starts_with($target, '#') && !str_starts_with($target, '&')) {
            return;
        }
        $modeString = $msg->params[1] ?? '';
        if ($modeString === '') {
            return;
        }

        $args = array_slice($msg->params, 2);
        $adding = true;
        $setter = (string) $msg->nick();
        $length = strlen($modeString);
        for ($i = 0; $i < $length; $i++) {
            $char = $modeString[$i];
            if ($char === '+') {
                $adding = true;
                continue;
            }
            if ($char === '-') {
                $adding = false;
                continue;
            }
            if (str_contains(self::PREFIX_MODES, $char)) {
                $nick = array_shift($args) ?? '';
                if ($nick !== '') {
                    $this->state->setUserMode($target, $nick, $char, $adding);
                }
            } elseif (str_contains(self::ALWAYS_ARG_MODES, $char) || ($char === 'l' && $adding)) {
                // Consume the parameter. Ban and exception lists are not stored, and key values are never stored.
                array_shift($args);
                if ($char === 'k' || $char === 'l') {
                    $this->setChannelMode($target, $char, $adding);
                }
            } elseif (ctype_alpha($char)) {
                $this->setChannelMode($target, $char, $adding);
            }
        }

        $this->emit('mode', $target, $setter, $modeString);
    }

    private function setChannelMode(string $channel, string $mode, bool $adding): void
    {
        if ($adding) {
            $this->state->addMode($channel, $mode);
        } else {
            $this->state->removeMode($channel, $mode);
        }
    }

    private function setPhase(string $phase): void
    {
        $this->phase = $phase;
        $this->phaseStartedAt = microtime(true);
    }

    private function emit(string $type, ?string $channel, ?string $nick, ?string $detail): void
    {
        ($this->onEvent)($type, $channel, $nick, $detail);
    }

    /** @return list<string> */
    private function splitList(string $list): array
    {
        return preg_split('/\s+/', trim($list), -1, PREG_SPLIT_NO_EMPTY) ?: [];
    }

    private function isValidNick(string $nick): bool
    {
        return preg_match('/^[A-Za-z\[\]\\\\`_^{|}][A-Za-z0-9\[\]\\\\`_^{|}-]{0,29}$/', $nick) === 1;
    }
}
