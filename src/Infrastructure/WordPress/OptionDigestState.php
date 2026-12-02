<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\WordPress;

use DateTimeImmutable;
use DateTimeZone;
use Pollora\Hornet\Domain\Notification\DigestRecord;
use Pollora\Hornet\Domain\Notification\DigestState;

/**
 * The last summary of each channel, in one option of the site that is not loaded on every request. Only the audit writes it,
 * under its lock.
 *
 * @internal
 */
final class OptionDigestState implements DigestState
{
    private const string OPTION = 'hornet_digest_state';

    public function last(string $channel): ?DigestRecord
    {
        $entry = $this->read()[$channel] ?? null;

        if (! is_array($entry) || ! is_int($entry['at'] ?? null) || ! is_array($entry['open'] ?? null)) {
            return null;
        }

        return new DigestRecord((new DateTimeImmutable('@'.$entry['at']))->setTimezone(new DateTimeZone('UTC')), array_values(array_filter($entry['open'], is_string(...))));
    }

    public function record(string $channel, DigestRecord $record): void
    {
        $stored = $this->read();
        $stored[$channel] = ['at' => $record->sentAt->getTimestamp(), 'open' => $record->open];
        update_option(self::OPTION, $stored, false);
    }

    /**
     * @return array<mixed>
     */
    private function read(): array
    {
        $stored = get_option(self::OPTION, []);

        return is_array($stored) ? $stored : [];
    }
}
