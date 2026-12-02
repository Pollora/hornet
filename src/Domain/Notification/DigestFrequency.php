<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Notification;

use DateTimeImmutable;
use DateTimeZone;

/**
 * How often a channel gets a summary of the site: once per calendar day, or once per ISO week, both in UTC.
 *
 * A calendar period, not a delay since the last one: the cron of a site never runs at the same second, and "24 hours after the
 * last summary" would skip a day each time an audit came a little early.
 *
 * @internal
 */
enum DigestFrequency: string
{
    case Daily = 'daily';
    case Weekly = 'weekly';

    /** The name of the day or week a moment falls in. */
    public function period(DateTimeImmutable $at): string
    {
        return $at->setTimezone(new DateTimeZone('UTC'))->format($this === self::Daily ? 'Y-m-d' : 'o-\WW');
    }
}
