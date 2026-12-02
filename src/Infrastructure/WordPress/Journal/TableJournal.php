<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\WordPress\Journal;

use DateTimeImmutable;
use DateTimeZone;
use Pollora\Hornet\Domain\Exceptions\JournalException;
use Pollora\Hornet\Domain\Journal\Event;
use Pollora\Hornet\Domain\Journal\Journal;
use Pollora\Hornet\Domain\Journal\JournalQuery;
use Pollora\Hornet\Domain\Scalar;
use Pollora\Hornet\Infrastructure\WordPress\Database;
use wpdb;

/**
 * The journal, in its table. Every value goes through `$wpdb->prepare()` or `$wpdb->insert()`: nothing is built by hand.
 *
 * @internal
 */
final readonly class TableJournal implements Journal
{
    public function record(Event $event): void
    {
        // Something done to another site of a network (from its administration): that site may never have made its table
        if (is_multisite() && ms_is_switched()) {
            JournalSchema::ensure();
        }

        $wpdb = Database::connection();

        $done = $wpdb->insert(JournalSchema::table(), [
            'occurred_at' => $event->at->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s'),
            'type' => $event->type,
            'source' => $event->source->value,
            'user_id' => $event->userId,
            'actor' => $event->actor,
            'subject' => $event->subject,
            'ip' => $event->ip,
            'details' => (string) json_encode($event->details, JSON_UNESCAPED_SLASHES),
        ], ['%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s']);

        if ($done === false) {
            throw JournalException::notWritten();
        }
    }

    public function find(JournalQuery $query): array
    {
        $wpdb = Database::connection();

        [$where, $values] = JournalRows::where($query);

        $rows = $wpdb->get_results($wpdb->prepare('SELECT * FROM %i '.$where.' ORDER BY occurred_at DESC, id DESC LIMIT %d OFFSET %d', [JournalSchema::table(), ...$values, $query->limit, $query->offset]), ARRAY_A);
        self::assertRead($wpdb);

        return array_values(array_filter(array_map(JournalRows::event(...), is_array($rows) ? $rows : [])));
    }

    public function count(JournalQuery $query): int
    {
        $wpdb = Database::connection();

        [$where, $values] = JournalRows::where($query);

        $count = $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM %i '.$where, [JournalSchema::table(), ...$values]));
        self::assertRead($wpdb);

        return Scalar::int($count);
    }

    public function purgeBefore(DateTimeImmutable $cutoff): int
    {
        $wpdb = Database::connection();

        return $this->change($wpdb->prepare('DELETE FROM %i WHERE occurred_at < %s', JournalSchema::table(), $cutoff->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s')));
    }

    public function aboutUser(int $userId, int $limit, int $offset = 0): array
    {
        $wpdb = Database::connection();

        $rows = $wpdb->get_results($wpdb->prepare('SELECT * FROM %i WHERE user_id = %d OR subject = %s ORDER BY occurred_at DESC, id DESC LIMIT %d OFFSET %d', JournalSchema::table(), $userId, 'user:'.$userId, max(1, $limit), max(0, $offset)), ARRAY_A);
        self::assertRead($wpdb);

        return array_values(array_filter(array_map(JournalRows::event(...), is_array($rows) ? $rows : [])));
    }

    public function anonymizeUser(int $userId): int
    {
        $wpdb = Database::connection();

        $by = $this->change($wpdb->prepare("UPDATE %i SET user_id = 0, actor = '', ip = '' WHERE user_id = %d", JournalSchema::table(), $userId));
        // What was done to them: the number goes, the event stays
        $to = $this->change($wpdb->prepare('UPDATE %i SET subject = %s WHERE subject = %s', JournalSchema::table(), 'user:erased', 'user:'.$userId));

        return $by + $to;
    }

    /**
     * WordPress answers a refused query with nothing, as it does for an empty table: only `last_error` tells them apart.
     *
     * @throws JournalException
     */
    private static function assertRead(wpdb $wpdb): void
    {
        if ($wpdb->last_error !== '') {
            throw JournalException::notRead();
        }
    }

    /**
     * @param  string|null  $query  as `prepare()` gives it
     * @return int how many lines changed
     */
    private function change(?string $query): int
    {
        $changed = $query === null ? false : Database::connection()->query($query);

        return is_int($changed) ? $changed : 0;
    }
}
