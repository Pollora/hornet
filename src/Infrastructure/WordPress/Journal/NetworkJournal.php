<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\WordPress\Journal;

use Closure;
use DateInterval;
use Pollora\Hornet\Domain\Clock;
use Pollora\Hornet\Domain\Exceptions\InvalidSettingsException;
use Pollora\Hornet\Domain\Exceptions\JournalException;
use Pollora\Hornet\Domain\Journal\Event;
use Pollora\Hornet\Domain\Journal\JournalQuery;
use Pollora\Hornet\Domain\Scalar;
use Pollora\Hornet\Infrastructure\Config\JournalSettings;
use Pollora\Hornet\Infrastructure\WordPress\Database;

/**
 * The journals of the sites of a network, read together. Each site keeps its own table: this only reads them, one query at a time
 * (a `UNION` would not follow a database that is split between servers), and without switching to the sites.
 *
 * A site is read only when its own settings turn the journal on (a journal that is off is not purged any more), and only as far
 * back as its own retention. What is not read is said: sites past the limit, events past the depth, tables that cannot be read.
 *
 * @internal
 */
final readonly class NetworkJournal
{
    /** How many sites are read together. */
    public const int MAX_SITES = 100;

    /** How far down the merged list can be paged. */
    public const int MAX_DEPTH = 1000;

    /**
     * @param  Closure(int): JournalSettings  $settingsOf  the journal settings of a site, by its ID
     */
    public function __construct(
        private Clock $clock,
        private Closure $settingsOf,
    ) {}

    /**
     * @param  JournalQuery  $filter  what is wanted (type, source, account): its limit and offset are not used
     * @param  int  $site  one site, or 0 for all of them
     * @return array{events: list<array{int, Event}>, sites: array<int, string>, read: int, unreadable: list<int>, total: int, page: int, pages: int, capped: bool}
     *
     * @throws JournalException when the tables of the database cannot be listed
     */
    public function read(JournalQuery $filter, int $site, int $page, int $perPage): array
    {
        $unreadable = [];
        $retention = [];

        foreach ($this->journaled() as $id) {
            try {
                $settings = ($this->settingsOf)($id);
            } catch (InvalidSettingsException) {
                $unreadable[] = $id;

                continue;
            }

            if ($settings->enabled) {
                $retention[$id] = $settings->retentionDays;
            }
        }

        $perPage = max(1, min(100, $perPage));
        $deepest = intdiv(self::MAX_DEPTH, $perPage);
        $page = max(1, min($deepest, $page));
        $chosen = $site === 0 ? array_slice($retention, 0, self::MAX_SITES, true) : array_intersect_key($retention, [$site => true]);
        $events = [];
        $total = 0;
        $read = 0;

        foreach ($chosen as $id => $days) {
            $of = $this->of($id, $filter, $days, $page * $perPage);

            if ($of === null) {
                $unreadable[] = $id;

                continue;
            }

            [$newest, $count] = $of;
            $events = [...$events, ...array_map(static fn (Event $event): array => [$id, $event], $newest)];
            $total += $count;
            $read++;
        }

        // Newest first; the numbers of the events only compare within one site
        usort($events, static fn (array $a, array $b): int => [$b[1]->at, $a[0], $b[1]->id] <=> [$a[1]->at, $b[0], $a[1]->id]);
        $pages = max(1, (int) ceil($total / $perPage));

        return [
            'events' => array_slice($events, ($page - 1) * $perPage, $perPage),
            'sites' => $this->names(array_keys($retention)),
            'read' => $read,
            'unreadable' => $unreadable,
            'total' => $total,
            'page' => $page,
            'pages' => min($deepest, $pages),
            'capped' => $pages > $deepest,
        ];
    }

    /**
     * The sites of this network that have a journal table, by ID.
     *
     * @return list<int>
     *
     * @throws JournalException
     */
    private function journaled(): array
    {
        $wpdb = Database::connection();
        $prefix = $wpdb->get_blog_prefix(0);
        $found = $wpdb->get_col((string) $wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($prefix).'%hornet_journal'));

        if ($wpdb->last_error !== '') {
            throw JournalException::notRead();
        }

        $ids = [];

        // Exactly the table of a site: another WordPress may share the database under a prefix that starts the same
        foreach ($found as $table) {
            if (preg_match('/^'.preg_quote($prefix, '/').'(?:([1-9][0-9]*)_)?hornet_journal$/iD', Scalar::string($table), $match) === 1) {
                $ids[] = isset($match[1]) ? (int) $match[1] : 1;
            }
        }

        if ($ids === []) {
            return [];
        }

        // Archived and deleted sites are read too: what happened there happened
        $ours = array_map(Scalar::int(...), (array) get_sites(['fields' => 'ids', 'site__in' => $ids, 'network_id' => get_current_network_id(), 'number' => count($ids)]));
        sort($ours);

        return $ours;
    }

    /**
     * @return array{list<Event>, int}|null the newest events of one site and how many it holds, null when its table cannot be read
     */
    private function of(int $id, JournalQuery $filter, int $days, int $limit): ?array
    {
        $table = Database::connection()->get_blog_prefix($id).'hornet_journal';
        $since = $this->clock->now()->sub(new DateInterval('P'.$days.'D'));
        $query = new JournalQuery($filter->type, $filter->source, $filter->userId, $since);
        $count = $this->count($table, $query);
        $newest = $count === null ? null : $this->newest($table, $query, $limit);

        return $newest === null ? null : [$newest, (int) $count];
    }

    /**
     * WordPress answers a refused query with nothing, as it does for an empty table: only `last_error` tells them apart.
     */
    private function count(string $table, JournalQuery $query): ?int
    {
        $wpdb = Database::connection();
        [$where, $values] = JournalRows::where($query);
        $count = $wpdb->get_var((string) $wpdb->prepare('SELECT COUNT(*) FROM %i '.$where, [$table, ...$values]));

        return $wpdb->last_error === '' ? Scalar::int($count) : null;
    }

    /**
     * @return list<Event>|null null when the table cannot be read
     */
    private function newest(string $table, JournalQuery $query, int $limit): ?array
    {
        $wpdb = Database::connection();
        [$where, $values] = JournalRows::where($query);
        $rows = $wpdb->get_results((string) $wpdb->prepare('SELECT * FROM %i '.$where.' ORDER BY occurred_at DESC, id DESC LIMIT %d', [$table, ...$values, $limit]), ARRAY_A);

        return $wpdb->last_error === '' ? array_values(array_filter(array_map(JournalRows::event(...), is_array($rows) ? $rows : []))) : null;
    }

    /**
     * @param  list<int>  $ids
     * @return array<int, string> the address of each site, by ID
     */
    private function names(array $ids): array
    {
        $names = [];

        foreach ($ids as $id) {
            $site = get_site($id);
            $names[$id] = is_object($site) ? Scalar::string($site->domain).Scalar::string($site->path) : '#'.$id;
        }

        return $names;
    }
}
