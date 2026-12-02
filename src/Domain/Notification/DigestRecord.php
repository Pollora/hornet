<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Notification;

use DateTimeImmutable;

/**
 * The last summary that reached a channel: when, and which checks it showed as open.
 *
 * @internal
 */
final readonly class DigestRecord
{
    /**
     * @param  list<string>  $open  ids of checks
     */
    public function __construct(
        public DateTimeImmutable $sentAt,
        public array $open,
    ) {}
}
