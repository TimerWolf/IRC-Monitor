<?php
declare(strict_types=1);

namespace IrcMonitor\Irc;

/**
 * Non-blocking IRC line transport. When TLS is enabled, certificates and peer names are verified.
 */
final class Connection
{
    private const MAX_LINE_BUFFER = 16384;

    /** @var resource|null */
    private $socket = null;
    private string $buffer = '';

    public function __construct(private readonly NetworkConfig $config)
    {
    }

    public function open(float $timeout = 15.0): void
    {
        $sslOptions = [
            'verify_peer' => $this->config->verifyCertificate,
            'verify_peer_name' => $this->config->verifyCertificate,
            'peer_name' => $this->config->host,
            'allow_self_signed' => !$this->config->verifyCertificate,
            'SNI_enabled' => true,
            'disable_compression' => true,
            'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
        ];
        if ($this->config->caFile !== null) {
            $sslOptions['cafile'] = $this->config->caFile;
        }
        $context = stream_context_create(['ssl' => $sslOptions]);

        $errno = 0;
        $errstr = '';
        $uri = sprintf('%s://%s:%d', $this->config->useTls ? 'tls' : 'tcp', $this->config->host, $this->config->port);
        $warnings = [];
        set_error_handler(static function (int $severity, string $message) use (&$warnings): bool {
            $warnings[] = $message;
            return true;
        }, E_WARNING);
        try {
            $socket = stream_socket_client($uri, $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $context);
        } finally {
            restore_error_handler();
        }
        if ($socket === false) {
            $details = array_values(array_unique(array_filter([$errstr, ...$warnings])));
            throw new ConnectionException('Connection failed (' . ($this->config->useTls ? 'TLS' : 'TCP')
                . ($errno !== 0 ? ', code ' . $errno : '') . '): '
                . ($details !== [] ? implode('; ', $details) : 'PHP provided no further diagnostic'));
        }

        $meta = stream_get_meta_data($socket);
        $protocol = $meta['crypto']['protocol'] ?? '';
        if ($this->config->useTls && !in_array($protocol, ['TLSv1.2', 'TLSv1.3'], true)) {
            fclose($socket);
            throw new ConnectionException('TLS handshake did not negotiate TLS 1.2 or newer');
        }

        stream_set_blocking($socket, false);
        $this->socket = $socket;
        $this->buffer = '';
    }

    public function isOpen(): bool
    {
        return is_resource($this->socket);
    }

    /**
     * Waits up to $timeout seconds for input and returns complete lines without CRLF.
     *
     * @return list<string>
     */
    public function readLines(float $timeout): array
    {
        if (!$this->isOpen()) {
            throw new ConnectionException('Not connected');
        }

        $read = [$this->socket];
        $write = null;
        $except = null;
        $seconds = (int) floor($timeout);
        $micro = (int) (($timeout - $seconds) * 1_000_000);
        $ready = @stream_select($read, $write, $except, $seconds, $micro);
        if ($ready === false) {
            throw new ConnectionException('Select failed');
        }

        if ($ready > 0) {
            $chunk = fread($this->socket, 4096);
            if ($chunk === false || ($chunk === '' && feof($this->socket))) {
                $this->close();
                throw new ConnectionException($this->config->useTls
                    ? 'Connection closed by server'
                    : 'Connection closed by server (the port may require TLS - try enabling TLS)');
            }
            $this->buffer .= $chunk;
            if (strlen($this->buffer) > self::MAX_LINE_BUFFER) {
                $this->close();
                throw new ConnectionException('Input buffer overflow');
            }
        }

        $lines = [];
        while (($pos = strpos($this->buffer, "\n")) !== false) {
            $line = rtrim(substr($this->buffer, 0, $pos), "\r");
            $this->buffer = substr($this->buffer, $pos + 1);
            if ($line !== '') {
                $lines[] = $line;
            }
        }

        return $lines;
    }

    public function send(string $line): void
    {
        if (!$this->isOpen()) {
            throw new ConnectionException('Not connected');
        }
        if (strlen($line) > Message::MAX_BODY_BYTES || preg_match('/[\x00\r\n]/', $line) === 1) {
            throw new ProtocolException('Refusing to send malformed IRC line');
        }

        $data = $line . "\r\n";
        $written = 0;
        $total = strlen($data);
        while ($written < $total) {
            $n = fwrite($this->socket, substr($data, $written));
            if ($n === false || $n === 0) {
                $this->close();
                throw new ConnectionException('Write failed');
            }
            $written += $n;
        }
    }

    public function close(): void
    {
        if (is_resource($this->socket)) {
            fclose($this->socket);
        }
        $this->socket = null;
        $this->buffer = '';
    }
}
