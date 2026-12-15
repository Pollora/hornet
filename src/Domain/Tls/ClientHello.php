<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Tls;

/**
 * The first message of a TLS 1.3 connection (RFC 8446), offering one group and no key for it.
 *
 * A server that takes the group must then ask for the key (HelloRetryRequest, naming the group), one that does not sends an
 * alert. So no key is ever computed, and the version of OpenSSL of the server that asks does not matter.
 *
 * @internal
 */
final class ClientHello
{
    private const array SIGNATURE_ALGORITHMS = [0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401];

    /**
     * @return string the whole TLS record, ready to be written
     */
    public static function record(string $host, TlsGroup $group): string
    {
        $extensions = self::serverName($host)
            .self::extension(10, self::vector(pack('n', $group->value)))
            .self::extension(13, self::vector(pack('n*', ...self::SIGNATURE_ALGORITHMS)))
            .self::extension(43, "\x02\x03\x04") // supported_versions: TLS 1.3 only
            .self::extension(51, pack('n', 0)); // key_share: none

        $body = "\x03\x03".random_bytes(32)
            ."\x20".random_bytes(32) // session id, as a browser sends one
            .self::vector(pack('n*', 0x1301, 0x1302, 0x1303))
            ."\x01\x00"
            .self::vector($extensions);

        return "\x16\x03\x01".self::vector("\x01".substr(pack('N', strlen($body)), 1).$body);
    }

    /** RFC 6066: a name is announced, an IP address never is. */
    private static function serverName(string $host): string
    {
        $name = rtrim($host, '.');

        if (filter_var(trim($name, '[]'), FILTER_VALIDATE_IP) !== false) {
            return '';
        }

        return self::extension(0, self::vector("\0".self::vector($name)));
    }

    private static function extension(int $type, string $data): string
    {
        return pack('n', $type).self::vector($data);
    }

    private static function vector(string $data): string
    {
        return pack('n', strlen($data)).$data;
    }
}
