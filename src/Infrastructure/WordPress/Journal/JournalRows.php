<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\WordPress\Journal;

use DateTimeImmutable;
use DateTimeZone;
use JsonException;
use Pollora\Hornet\Domain\Journal\Event;
use Pollora\Hornet\Domain\Journal\EventDetails;
use Pollora\Hornet\Domain\Journal\JournalQuery;
use Pollora\Hornet\Domain\Journal\Source;
use Pollora\Hornet\Domain\Scalar;
use Pollora\Hornet\Infrastructure\WordPress\Database;

/**
 * What the readers of a journal table share, one site or many: the conditions of a query, and a line turned into an event.
 *
 * @internal
 */
final class JournalRows
{
    /**
     * @return array{literal-string, list<string|int>} the WHERE clause, and the values that go in it
     */
    public static function where(JournalQuery $query): array
    {
        $wpdb = Database::connection();

        $clauses = [];
        $values = [];

        if ($query->type !== null && $query->type !== '') {
            if (str_ends_with($query->type, '.')) {
                $clauses[] = 'type LIKE %s';
                $values[] = $wpdb->esc_like($query->type).'%';
            } else {
                $clauses[] = 'type = %s';
                $values[] = $query->type;
            }
        }

        if ($query->source instanceof Source) {
            $clauses[] = 'source = %s';
            $values[] = $query->source->value;
        }

        if ($query->userId !== null) {
            $clauses[] = 'user_id = %d';
            $values[] = $query->userId;
        }

        if ($query->since instanceof DateTimeImmutable) {
            $clauses[] = 'occurred_at >= %s';
            $values[] = $query->since->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
        }

        return [$clauses === [] ? '' : 'WHERE '.implode(' AND ', $clauses), $values];
    }

    /**
     * @param  mixed  $row  one line as `$wpdb` gives it
     */
    public static function event(mixed $row): ?Event
    {
        if (! is_array($row)) {
            return null;
        }

        $source = is_string($row['source'] ?? null) ? Source::tryFrom($row['source']) : null;

        if (! $source instanceof Source || ! is_string($row['occurred_at'] ?? null) || ! is_string($row['type'] ?? null)) {
            return null;
        }

        try {
            $details = json_decode(is_string($row['details'] ?? null) ? $row['details'] : '[]', true, 4, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            $details = [];
        }

        return new Event(
            new DateTimeImmutable($row['occurred_at'], new DateTimeZone('UTC')),
            $row['type'],
            $source,
            Scalar::int($row['user_id'] ?? null),
            is_string($row['actor'] ?? null) ? $row['actor'] : '',
            is_string($row['subject'] ?? null) ? $row['subject'] : '',
            is_string($row['ip'] ?? null) ? $row['ip'] : '',
            EventDetails::clean(is_array($details) ? $details : []),
            Scalar::int($row['id'] ?? null),
        );
    }
}
