<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Tls;

/**
 * A group of TLS key exchange, by its number in the IANA registry.
 *
 * @internal
 */
enum TlsGroup: int
{
    case X25519 = 0x001D;
    case X25519MLKEM768 = 0x11EC;
}
