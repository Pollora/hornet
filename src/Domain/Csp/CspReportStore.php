<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Csp;

use Closure;

/**
 * Where the counts of the reports are kept, one set per site.
 *
 * @internal
 */
interface CspReportStore
{
    public function load(): CspTally;

    /**
     * Replaces the counts by what is made of them, one caller at a time: a browser sends the reports of a page all at once, and each
     * must find what the others wrote. An empty tally leaves nothing behind.
     *
     * @param  Closure(CspTally): CspTally  $change
     */
    public function update(Closure $change): CspTally;
}
