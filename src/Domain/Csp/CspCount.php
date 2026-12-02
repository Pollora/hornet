<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Csp;

/**
 * How often one kind of violation was reported, and when: nothing else is kept of the reports.
 *
 * @internal
 */
final readonly class CspCount
{
    public function __construct(
        public CspViolation $violation,
        public int $count,
        public int $firstSeen,
        public int $lastSeen,
    ) {}

    public function again(int $now): self
    {
        return new self($this->violation, $this->count + 1, $this->firstSeen, $now);
    }

    /**
     * @return array{directive: string, blocked: string, count: int, first_seen: int, last_seen: int}
     */
    public function toArray(): array
    {
        return ['directive' => $this->violation->directive, 'blocked' => $this->violation->blocked, 'count' => $this->count, 'first_seen' => $this->firstSeen, 'last_seen' => $this->lastSeen];
    }

    /**
     * Reads what was stored, and gives nothing for what this class could not have written.
     */
    public static function fromArray(mixed $value): ?self
    {
        if (! is_array($value) || ! is_int($value['count'] ?? null) || ! is_int($value['first_seen'] ?? null) || ! is_int($value['last_seen'] ?? null) || $value['count'] < 1) {
            return null;
        }

        $violation = CspViolation::fromReport($value['directive'] ?? null, $value['blocked'] ?? null);

        if (! $violation instanceof CspViolation || $violation->directive !== ($value['directive'] ?? null) || $violation->blocked !== ($value['blocked'] ?? null)) {
            return null;
        }

        return new self($violation, $value['count'], $value['first_seen'], $value['last_seen']);
    }
}
