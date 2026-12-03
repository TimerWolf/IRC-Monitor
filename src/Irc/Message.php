<?php
declare(strict_types=1);

namespace IrcMonitor\Irc;

final class Message
{
    /** Maximum line length including tags, per IRCv3 message-tags. */
    public const MAX_TAGGED_BYTES = 8191;
    /** Maximum message length without tags (512 minus CRLF). */
    public const MAX_BODY_BYTES = 510;
    private const MAX_PARAMS = 15;

    /**
     * @param array<string,string> $tags
     * @param list<string> $params
     */
    public function __construct(
        public readonly array $tags,
        public readonly ?string $prefix,
        public readonly string $command,
        public readonly array $params,
    ) {
    }

    public static function parse(string $line): self
    {
        if (strlen($line) > self::MAX_TAGGED_BYTES || preg_match('/[\x00\r\n]/', $line) === 1) {
            throw new ProtocolException('Malformed IRC line');
        }

        $tags = [];
        if (str_starts_with($line, '@')) {
            [$rawTags, $line] = self::takeToken(substr($line, 1));
            $tags = self::parseTags($rawTags);
        }

        if (strlen($line) > self::MAX_BODY_BYTES) {
            throw new ProtocolException('IRC message body too long');
        }

        $prefix = null;
        if (str_starts_with($line, ':')) {
            [$prefix, $line] = self::takeToken(substr($line, 1));
        }

        [$command, $rest] = self::takeToken($line);
        if (preg_match('/^(?:[A-Za-z]+|[0-9]{3})$/', $command) !== 1) {
            throw new ProtocolException('Invalid IRC command');
        }

        $params = [];
        while ($rest !== '') {
            if ($rest[0] === ':') {
                $params[] = substr($rest, 1);
                break;
            }
            [$param, $rest] = self::takeToken($rest);
            $params[] = $param;
        }
        if (count($params) > self::MAX_PARAMS) {
            throw new ProtocolException('Too many IRC parameters');
        }

        return new self($tags, $prefix, strtoupper($command), $params);
    }

    /** Nick part of the prefix, or the server name when no user part is present. */
    public function nick(): ?string
    {
        if ($this->prefix === null || $this->prefix === '') {
            return null;
        }
        $bang = strpos($this->prefix, '!');

        return $bang === false ? $this->prefix : substr($this->prefix, 0, $bang);
    }

    public function trailing(): ?string
    {
        return $this->params === [] ? null : $this->params[array_key_last($this->params)];
    }

    /** @return array{0:string,1:string} token and remainder */
    private static function takeToken(string $input): array
    {
        $space = strpos($input, ' ');
        if ($space === false) {
            return [$input, ''];
        }

        return [substr($input, 0, $space), ltrim(substr($input, $space + 1), ' ')];
    }

    /** @return array<string,string> */
    private static function parseTags(string $raw): array
    {
        $tags = [];
        foreach (explode(';', $raw) as $tag) {
            if ($tag === '') {
                continue;
            }
            [$key, $value] = explode('=', $tag, 2) + [1 => ''];
            if (preg_match('/^\+?[A-Za-z0-9._\/-]+$/', $key) !== 1) {
                throw new ProtocolException('Invalid IRC tag key');
            }
            $tags[$key] = self::unescapeTagValue($value);
        }

        return $tags;
    }

    private static function unescapeTagValue(string $value): string
    {
        $out = '';
        $length = strlen($value);
        for ($i = 0; $i < $length; $i++) {
            $char = $value[$i];
            if ($char !== '\\') {
                $out .= $char;
                continue;
            }
            if ($i + 1 >= $length) {
                break;
            }
            $next = $value[++$i];
            $out .= match ($next) {
                ':' => ';',
                's' => ' ',
                'r' => "\r",
                'n' => "\n",
                default => $next,
            };
        }

        return $out;
    }
}
