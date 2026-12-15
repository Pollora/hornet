<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Tls;

/**
 * Reads the first TLS record a server sends back to {@see ClientHello}. The bytes are those of a stranger: every length is
 * checked against what is there, and what does not fit is unclear, never a yes or a no.
 *
 * @internal
 */
final class ServerAnswer
{
    /** The size of the header of a TLS record: type, version, length. */
    public const int HEADER = 5;

    private const int LONGEST = 16384;

    /** The "random" that makes a ServerHello a HelloRetryRequest (RFC 8446, 4.1.3). */
    private const string RETRY = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';

    /** handshake_failure, illegal_parameter, insufficient_security: the alerts that turn an offer down. */
    private const array REFUSALS = [40, 47, 71];

    /**
     * @return int|null how many bytes follow this header; null when it is not the header of a record this reads
     */
    public static function length(string $header): ?int
    {
        if (strlen($header) !== self::HEADER || ($header[0] !== "\x15" && $header[0] !== "\x16") || $header[1] !== "\x03") {
            return null;
        }

        $length = self::number($header, 3);

        return $length > 0 && $length <= self::LONGEST ? $length : null;
    }

    public static function read(string $record, TlsGroup $offered): TlsAnswer
    {
        $body = substr($record, self::HEADER);

        if (self::length(substr($record, 0, self::HEADER)) !== strlen($body)) {
            return TlsAnswer::Unclear;
        }

        if ($record[0] === "\x15") {
            return strlen($body) === 2 && in_array(ord($body[1]), self::REFUSALS, true) ? TlsAnswer::Refused : TlsAnswer::Unclear;
        }

        return self::retryNames($body, $offered) ? TlsAnswer::Accepted : TlsAnswer::Unclear;
    }

    /** Whether this is a HelloRetryRequest of TLS 1.3 asking for a key of the group that was offered. */
    private static function retryNames(string $body, TlsGroup $offered): bool
    {
        // type (1), length (3), version (2), random (32), length of the session id (1)
        if (strlen($body) < 39 || $body[0] !== "\x02" || bin2hex(substr($body, 6, 32)) !== self::RETRY) {
            return false;
        }

        $end = 4 + (ord($body[1]) << 16) + self::number($body, 2);
        $session = ord($body[38]);
        // after the session id: cipher suite (2), compression (1), length of the extensions (2)
        $at = 39 + $session + 5;

        if ($session > 32 || $end > strlen($body) || $at > $end || $at + self::number($body, $at - 2) !== $end) {
            return false;
        }

        $extensions = [];

        while ($at + 4 <= $end) {
            $type = self::number($body, $at);
            $size = self::number($body, $at + 2);
            $at += 4;

            // RFC 8446, 4.2: never two extensions of one type
            if ($at + $size > $end || isset($extensions[$type])) {
                return false;
            }

            $extensions[$type] = substr($body, $at, $size);
            $at += $size;
        }

        return $at === $end
            && ($extensions[43] ?? '') === "\x03\x04"
            && ($extensions[51] ?? '') === pack('n', $offered->value);
    }

    /** Two bytes, the high one first; the caller has checked that they are there. */
    private static function number(string $bytes, int $at): int
    {
        return (ord($bytes[$at]) << 8) + ord($bytes[$at + 1]);
    }
}
