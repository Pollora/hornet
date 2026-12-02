<?php

declare(strict_types=1);

namespace Pollora\Hornet\Application\Csp;

use Pollora\Hornet\Domain\Clock;
use Pollora\Hornet\Domain\Csp\CspReportStore;
use Pollora\Hornet\Domain\Csp\CspTally;
use Pollora\Hornet\Domain\Csp\CspViolation;

/**
 * The counts of the reports of the Content-Security-Policy. What is older than the retention is forgotten whenever they are read or
 * written.
 *
 * @internal
 */
final readonly class CspReports
{
    private const int DAY = 86400;

    public function __construct(
        private CspReportStore $store,
        private Clock $clock,
        public int $retentionDays,
    ) {}

    public function current(): CspTally
    {
        $stored = $this->store->load();
        $left = $this->left($stored);

        return $left->toArray() === $stored->toArray() ? $left : $this->store->update($this->left(...));
    }

    /**
     * @param  list<CspViolation>  $violations
     */
    public function record(array $violations): void
    {
        if ($violations === []) {
            return;
        }

        $this->store->update(function (CspTally $stored) use ($violations): CspTally {
            $tally = $this->left($stored);

            foreach ($violations as $violation) {
                $tally = $tally->with($violation, $this->clock->now()->getTimestamp());
            }

            return $tally;
        });
    }

    public function clear(): void
    {
        $this->store->update(static fn (): CspTally => CspTally::empty());
    }

    private function left(CspTally $tally): CspTally
    {
        return $tally->at($this->clock->now()->getTimestamp(), $this->retentionDays * self::DAY);
    }
}
