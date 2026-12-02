<?php

declare(strict_types=1);

namespace Pollora\Hornet\Tests\Fixtures;

use Pollora\Hornet\Domain\Notification\DigestRecord;
use Pollora\Hornet\Domain\Notification\DigestState;

final class InMemoryDigestState implements DigestState
{
    /** @var array<string, DigestRecord> */
    public array $records = [];

    public function last(string $channel): ?DigestRecord
    {
        return $this->records[$channel] ?? null;
    }

    public function record(string $channel, DigestRecord $record): void
    {
        $this->records[$channel] = $record;
    }
}
