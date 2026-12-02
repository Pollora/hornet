<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Notification;

use DateTimeImmutable;

/**
 * What a periodic summary says besides the findings that are open: what changed since the one before, and what was not verified.
 *
 * "Now passing" means that a check that was open in the last summary passed in this audit. A check that could not run is not
 * counted there.
 *
 * @internal
 */
final readonly class DigestSummary
{
    /**
     * @param  DateTimeImmutable|null  $since  when the last summary reached the channel; null for the first one
     * @param  int  $new  how many of the open findings were not in the last summary
     * @param  list<string>  $resolved  what the checks that pass again say now
     * @param  int  $unverified  how many checks could not give a verdict
     */
    public function __construct(
        public DigestFrequency $frequency,
        public ?DateTimeImmutable $since,
        public int $new,
        public array $resolved,
        public int $unverified,
    ) {}

    /**
     * @return array{frequency: string, since: ?string, new: int, resolved: list<string>, unverified: int}
     */
    public function toArray(): array
    {
        return ['frequency' => $this->frequency->value, 'since' => $this->since?->format(DATE_ATOM), 'new' => $this->new, 'resolved' => $this->resolved, 'unverified' => $this->unverified];
    }
}
