<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Tls;

/**
 * What a server said when offered one group of key exchange.
 *
 * @internal
 */
enum TlsAnswer
{
    case Accepted;

    /** An alert that says no to what was offered. It may be about the group, or about TLS 1.3 altogether. */
    case Refused;

    /** No connection was opened. */
    case Unreachable;

    /** Silence, a cut answer, something that is not TLS 1.3, another alert: nothing can be told from it. */
    case Unclear;
}
