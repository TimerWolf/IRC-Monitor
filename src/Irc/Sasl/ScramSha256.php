<?php
declare(strict_types=1);

namespace IrcMonitor\Irc\Sasl;

use IrcMonitor\Irc\AuthenticationException;
use SensitiveParameter;

/** SCRAM-SHA-256 client as defined by RFC 5802 and RFC 7677, without channel binding. */
final class ScramSha256
{
    private const MIN_ITERATIONS = 4096;
    private const MAX_ITERATIONS = 600000;

    private readonly string $clientNonce;
    private string $clientFirstBare = '';
    private string $expectedServerSignature = '';

    public function __construct(
        private readonly string $username,
        #[SensitiveParameter] private readonly string $password,
        ?string $nonce = null,
    ) {
        $this->clientNonce = $nonce ?? base64_encode(random_bytes(24));
    }

    public function clientFirst(): string
    {
        $this->clientFirstBare = 'n=' . self::escapeName($this->username) . ',r=' . $this->clientNonce;

        return 'n,,' . $this->clientFirstBare;
    }

    public function clientFinal(string $serverFirst): string
    {
        if ($this->clientFirstBare === '') {
            throw new AuthenticationException('SCRAM client-first message has not been sent');
        }
        $attributes = self::parseAttributes($serverFirst);
        $nonce = $attributes['r'] ?? '';
        $salt = base64_decode($attributes['s'] ?? '', true);
        $iterations = filter_var($attributes['i'] ?? null, FILTER_VALIDATE_INT, [
            'options' => ['min_range' => self::MIN_ITERATIONS, 'max_range' => self::MAX_ITERATIONS],
        ]);

        if (
            isset($attributes['m'])
            || !str_starts_with($nonce, $this->clientNonce)
            || strlen($nonce) <= strlen($this->clientNonce)
            || $salt === false
            || $salt === ''
            || $iterations === false
        ) {
            throw new AuthenticationException('Invalid SCRAM server-first message');
        }

        $saltedPassword = hash_pbkdf2('sha256', $this->password, $salt, $iterations, 32, true);
        $clientKey = hash_hmac('sha256', 'Client Key', $saltedPassword, true);
        $storedKey = hash('sha256', $clientKey, true);
        $clientFinalWithoutProof = 'c=' . base64_encode('n,,') . ',r=' . $nonce;
        $authMessage = $this->clientFirstBare . ',' . $serverFirst . ',' . $clientFinalWithoutProof;

        $clientSignature = hash_hmac('sha256', $authMessage, $storedKey, true);
        $proof = $clientKey ^ $clientSignature;

        $serverKey = hash_hmac('sha256', 'Server Key', $saltedPassword, true);
        $this->expectedServerSignature = hash_hmac('sha256', $authMessage, $serverKey, true);

        return $clientFinalWithoutProof . ',p=' . base64_encode($proof);
    }

    public function verifyServerFinal(string $serverFinal): bool
    {
        if ($this->expectedServerSignature === '') {
            return false;
        }
        $attributes = self::parseAttributes($serverFinal);
        if (isset($attributes['e']) || isset($attributes['m'])) {
            return false;
        }
        $signature = base64_decode($attributes['v'] ?? '', true);

        return $signature !== false && hash_equals($this->expectedServerSignature, $signature);
    }

    /** @return array<string,string> */
    private static function parseAttributes(string $message): array
    {
        $attributes = [];
        foreach (explode(',', $message) as $part) {
            if (strlen($part) < 3 || $part[1] !== '=' || !ctype_alpha($part[0]) || isset($attributes[$part[0]])) {
                throw new AuthenticationException('Invalid SCRAM attributes');
            }
            $attributes[$part[0]] = substr($part, 2);
        }

        return $attributes;
    }

    private static function escapeName(string $name): string
    {
        return str_replace(['=', ','], ['=3D', '=2C'], $name);
    }
}
