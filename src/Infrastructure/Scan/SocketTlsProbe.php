<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\Scan;

use Pollora\Hornet\Domain\Tls\ClientHello;
use Pollora\Hornet\Domain\Tls\ServerAnswer;
use Pollora\Hornet\Domain\Tls\TlsAnswer;
use Pollora\Hornet\Domain\Tls\TlsGroup;
use Pollora\Hornet\Domain\Tls\TlsProbe;

/**
 * The probe over a plain socket: the HTTP client of WordPress does not go down to TLS. One record is written, one is read.
 *
 * @internal
 */
final readonly class SocketTlsProbe implements TlsProbe
{
    /**
     * @param  float  $timeout  seconds to open the connection, and then seconds for the whole answer to arrive
     */
    public function __construct(private float $timeout = 3.0) {}

    public function offer(string $host, int $port, TlsGroup $group): TlsAnswer
    {
        // Only a name or an address: nothing that would change what the address of the socket means. A host may also forbid sockets.
        if (preg_match('/\A(?:[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,252})|\[[0-9A-Fa-f:.]+\])\z/', $host) !== 1 || ! function_exists('stream_socket_client')) {
            return TlsAnswer::Unreachable;
        }

        // A refused connection, a name that does not resolve, a reset: warnings of PHP, and here answers like any other
        set_error_handler(static fn (): bool => true);

        try {
            return $this->ask($host, $port, $group);
        } finally {
            restore_error_handler();
        }
    }

    private function ask(string $host, int $port, TlsGroup $group): TlsAnswer
    {
        $socket = stream_socket_client('tcp://'.$host.':'.$port, $code, $error, $this->timeout);

        if ($socket === false) {
            return TlsAnswer::Unreachable;
        }

        try {
            $deadline = microtime(true) + $this->timeout;
            $hello = ClientHello::record($host, $group);
            stream_set_timeout($socket, (int) $this->timeout, (int) (fmod($this->timeout, 1) * 1_000_000));

            if (fwrite($socket, $hello) !== strlen($hello)) {
                return TlsAnswer::Unclear;
            }

            // Exactly that many bytes, or null when they did not all arrive in time
            $read = static function (int $length) use ($socket, $deadline): ?string {
                $bytes = '';

                while (strlen($bytes) < $length) {
                    $left = $deadline - microtime(true);

                    if ($left <= 0) {
                        return null;
                    }

                    stream_set_timeout($socket, (int) $left, (int) (fmod($left, 1) * 1_000_000));
                    $chunk = fread($socket, max(1, $length - strlen($bytes)));

                    if ($chunk === false || $chunk === '') {
                        return null;
                    }

                    $bytes .= $chunk;
                }

                return $bytes;
            };

            $header = $read(ServerAnswer::HEADER);
            $length = $header === null ? null : ServerAnswer::length($header);
            $body = $length === null ? null : $read($length);

            return $body === null ? TlsAnswer::Unclear : ServerAnswer::read($header.$body, $group);
        } finally {
            fclose($socket);
        }
    }
}
