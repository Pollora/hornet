<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Csp;

/**
 * The counts of the reports, within bounds: at most {@see self::MAX_ENTRIES} kinds of violation, each forgotten a retention after its
 * first report, however often it comes back (it then starts again from nothing).
 *
 * When the list is full, a new kind takes the place of the one reported the least, the longest ago among equals: somebody who invents
 * sources pushes out the other rare ones, not those that real visitors report over and over. How many reports left the list that way is
 * said, for the same retention.
 *
 * @internal
 */
final readonly class CspTally
{
    public const int MAX_ENTRIES = 100;

    /**
     * @param  array<string, CspCount>  $counts  by directive and source
     */
    private function __construct(
        private array $counts = [],
        public int $discarded = 0,
        private int $discardedSince = 0,
    ) {}

    public static function empty(): self
    {
        return new self;
    }

    /**
     * What is left at a moment.
     *
     * @param  int  $retention  seconds
     */
    public function at(int $now, int $retention): self
    {
        $oldest = $now - $retention;
        $kept = array_filter($this->counts, static fn (CspCount $one): bool => $one->firstSeen > $oldest);
        $discarded = $this->discarded > 0 && $this->discardedSince > $oldest;

        return new self($kept, $discarded ? $this->discarded : 0, $discarded ? $this->discardedSince : 0);
    }

    public function with(CspViolation $violation, int $now): self
    {
        $counts = $this->counts;
        $discarded = $this->discarded;
        $since = $this->discardedSince;
        $key = self::key($violation);

        if (isset($counts[$key])) {
            $counts[$key] = $counts[$key]->again($now);
        } else {
            if (count($counts) >= self::MAX_ENTRIES) {
                $least = $counts;
                uasort($least, static fn (CspCount $a, CspCount $b): int => [$a->count, $a->lastSeen] <=> [$b->count, $b->lastSeen]);
                $out = (string) array_key_first($least);
                $since = $discarded > 0 ? $since : $now;
                $discarded += $counts[$out]->count;
                unset($counts[$out]);
            }

            $counts[$key] = new CspCount($violation, 1, $now, $now);
        }

        return new self($counts, $discarded, $since);
    }

    /**
     * @return list<CspCount> the most reported first, the latest first among equals
     */
    public function counts(): array
    {
        $counts = array_values($this->counts);
        usort($counts, static fn (CspCount $a, CspCount $b): int => [$b->count, $b->lastSeen] <=> [$a->count, $a->lastSeen]);

        return $counts;
    }

    public function isEmpty(): bool
    {
        return $this->counts === [] && $this->discarded === 0;
    }

    /**
     * @return array{entries: list<array{directive: string, blocked: string, count: int, first_seen: int, last_seen: int}>, discarded: int, discarded_since: int}
     */
    public function toArray(): array
    {
        return ['entries' => array_map(static fn (CspCount $one): array => $one->toArray(), array_values($this->counts)), 'discarded' => $this->discarded, 'discarded_since' => $this->discardedSince];
    }

    /**
     * Reads what was stored. What is damaged is left out.
     */
    public static function fromArray(mixed $value): self
    {
        if (! is_array($value)) {
            return new self;
        }

        $counts = [];

        foreach (is_array($value['entries'] ?? null) ? $value['entries'] : [] as $entry) {
            $one = CspCount::fromArray($entry);

            if ($one instanceof CspCount && count($counts) < self::MAX_ENTRIES) {
                $counts[self::key($one->violation)] = $one;
            }
        }

        $discarded = $value['discarded'] ?? null;
        $since = $value['discarded_since'] ?? null;

        return is_int($discarded) && $discarded > 0 && is_int($since) ? new self($counts, $discarded, $since) : new self($counts);
    }

    private static function key(CspViolation $violation): string
    {
        return $violation->directive.' '.$violation->blocked;
    }
}
