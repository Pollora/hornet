<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Tls;

/**
 * Asks a server whether it takes one group of key exchange in TLS 1.3.
 *
 * @internal
 */
interface TlsProbe
{
    /**
     * Never throws: what could not be asked or read is an answer too.
     *
     * @param  string  $host  a name or an address, as written in a URL (an IPv6 address in brackets)
     */
    public function offer(string $host, int $port, TlsGroup $group): TlsAnswer;
}
