<?php

declare(strict_types=1);

namespace Pollora\Hornet\Tests\Fixtures;

/**
 * Records as servers send them. The HelloRetryRequest is the one recorded from OpenSSL and from a CDN (both send these bytes,
 * but for the session id, which is an echo of ours, and the group).
 */
final class TlsRecords
{
    public const string RETRY = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';

    /** What OpenSSL and github.com answered to a group they do not have: handshake_failure. */
    public const string HANDSHAKE_FAILURE = '15030300020228';

    /** What a server limited to TLS 1.2 answered: protocol_version. */
    public const string PROTOCOL_VERSION = '15030300020246';

    public static function retry(int $group = 0x11EC): string
    {
        return self::hello(self::RETRY, '002b00020304'.'00330002'.sprintf('%04x', $group));
    }

    /** A ServerHello, as bytes: the parts a test may bend. */
    public static function hello(string $random, string $extensions, ?string $session = null, ?int $extensionsLength = null, int $type = 2, ?int $messageLength = null): string
    {
        $session ??= str_repeat('ab', 32);
        $body = '0303'.$random.sprintf('%02x', strlen($session) / 2).$session.'1301'.'00'.sprintf('%04x', $extensionsLength ?? strlen($extensions) / 2).$extensions;
        $message = sprintf('%02x%06x', $type, $messageLength ?? strlen($body) / 2).$body;

        return self::record($message);
    }

    public static function record(string $payload, string $header = '160303'): string
    {
        return (string) hex2bin($header.sprintf('%04x', strlen($payload) / 2).$payload);
    }
}
