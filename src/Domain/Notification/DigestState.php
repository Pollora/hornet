<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Notification;

/**
 * What the digest remembers between two runs, apart from what the immediate alerts were told.
 *
 * @internal
 */
interface DigestState
{
    public function last(string $channel): ?DigestRecord;

    public function record(string $channel, DigestRecord $record): void;
}
