<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\Hornet\Domain\Exceptions\InvalidSettingsException;
use Pollora\Hornet\Domain\Exceptions\JournalException;
use Pollora\Hornet\Domain\Journal\JournalQuery;
use Pollora\Hornet\Domain\Journal\Source;
use Pollora\Hornet\Infrastructure\Config\JournalSettings;
use Pollora\Hornet\Infrastructure\WordPress\Journal\NetworkJournal;
use Pollora\Hornet\Tests\Fixtures\FakeClock;
use Pollora\Hornet\Tests\Fixtures\FakeSite;
use Pollora\Hornet\Tests\Fixtures\FakeWpdb;

/*
 * The journals of a network read together. A real database is exercised by tests/E2E/run-multisite.sh.
 */

/** A database that refuses what is asked of the table of one site. */
final class RefusingWpdb extends FakeWpdb
{
    public string $refuse = '';

    public string $refuseRows = '';

    public function get_var(string $query): mixed
    {
        $this->failWith = $this->refuse !== '' && str_contains($query, $this->refuse) ? 'refused' : '';

        return parent::get_var($query);
    }

    public function get_results(string $query, string $output = 'OBJECT'): mixed
    {
        $this->failWith = $this->refuseRows !== '' && str_contains($query, $this->refuseRows) ? 'refused' : '';

        return parent::get_results($query, $output);
    }
}

beforeEach(function (): void {
    FakeSite::install()->multisite = true;
    $this->db = $GLOBALS['wpdb'] = new RefusingWpdb;
    /** @var array<int, array{enabled?: bool, retention_days?: int}|string> the journal settings of each site */
    $this->settings = [];
    $this->others = [];

    Functions\when('get_current_network_id')->justReturn(7);
    Functions\when('get_sites')->alias(function (array $args): array {
        $this->asked = $args;

        return array_values(array_diff($args['site__in'], $this->others));
    });
    Functions\when('get_site')->alias(static fn (int $id): ?object => $id === 99 ? null : (object) ['domain' => 'a.test', 'path' => $id === 1 ? '/' : "/site{$id}/"]);
});

function networkJournal(object $test): NetworkJournal
{
    return new NetworkJournal(new FakeClock('2026-11-25 10:00:00'), static function (int $site) use ($test): JournalSettings {
        $of = $test->settings[$site] ?? ['enabled' => true];

        return is_string($of) ? throw InvalidSettingsException::invalid('journal', $of) : JournalSettings::fromArray($of);
    });
}

/** @return array<string, string> */
function networkRow(int $id, string $at): array
{
    return ['id' => (string) $id, 'occurred_at' => $at, 'type' => 'login.success', 'source' => 'web', 'user_id' => '3', 'actor' => 'ana', 'subject' => 'user:3', 'ip' => '', 'details' => '{}'];
}

/** @param array<int, array<int, array<string, string>>> $sites the rows each site answers with */
function answerNetwork(object $test, array $tables, array $sites): void
{
    $test->db->answers = [$tables];

    foreach ($sites as $rows) {
        array_push($test->db->answers, (string) count($rows), $rows);
    }
}

it('lists the journal tables of its own prefix only, and reads those of the sites of this network', function (): void {
    $this->others = [4];
    answerNetwork($this, ['wp_hornet_journal', 'wp_3_hornet_journal', 'wp_4_hornet_journal', 'wp_staging_hornet_journal', 'wp_0_hornet_journal', 'wp_05_hornet_journal', 'wp_6_hornet_journal_old'], [[], []]);

    $view = networkJournal($this)->read(new JournalQuery, 0, 1, 25);

    expect($this->db->ran[0])->toBe("SHOW TABLES LIKE 'wp\\\\_%hornet_journal'")
        ->and($this->asked)->toBe(['fields' => 'ids', 'site__in' => [1, 3, 4], 'network_id' => 7, 'number' => 3])
        ->and($view['sites'])->toBe([1 => 'a.test/', 3 => 'a.test/site3/'])
        ->and($view['read'])->toBe(2)
        ->and($this->db->ran[1])->toStartWith('SELECT COUNT(*) FROM `wp_hornet_journal` ')
        ->and($this->db->ran[3])->toStartWith('SELECT COUNT(*) FROM `wp_3_hornet_journal` ');
});

it('merges the sites, the newest first, and says which site each event is from', function (): void {
    answerNetwork($this, ['wp_2_hornet_journal', 'wp_3_hornet_journal'], [
        [networkRow(9, '2026-11-25 09:00:00'), networkRow(2, '2026-11-25 07:00:00'), networkRow(1, '2026-11-25 07:00:00')],
        [networkRow(5, '2026-11-25 08:00:00'), networkRow(4, '2026-11-25 07:00:00')],
    ]);

    $view = networkJournal($this)->read(new JournalQuery, 0, 1, 25);

    expect(array_map(static fn (array $of): array => [$of[0], $of[1]->id], $view['events']))->toBe([[2, 9], [3, 5], [2, 2], [2, 1], [3, 4]])
        ->and($view['total'])->toBe(5)
        ->and($view['pages'])->toBe(1)
        ->and($view['capped'])->toBeFalse();
});

it('asks each site for as many events as the page needs, with the filters, as far back as its own retention', function (): void {
    $this->settings = [2 => ['enabled' => true, 'retention_days' => 1], 3 => ['enabled' => true, 'retention_days' => 30]];
    answerNetwork($this, ['wp_2_hornet_journal', 'wp_3_hornet_journal'], [[networkRow(1, '2026-11-25 09:00:00')], [networkRow(2, '2026-11-25 08:00:00')]]);

    $view = networkJournal($this)->read(new JournalQuery('login.', Source::Web, 3), 0, 2, 1);

    expect($this->db->ran[2])->toBe("SELECT * FROM `wp_2_hornet_journal` WHERE type LIKE 'login.%' AND source = 'web' AND user_id = 3 AND occurred_at >= '2026-11-24 10:00:00' ORDER BY occurred_at DESC, id DESC LIMIT 2")
        ->and($this->db->ran[4])->toContain("occurred_at >= '2026-10-26 10:00:00'")
        ->and($view['page'])->toBe(2)
        ->and($view['pages'])->toBe(2)
        ->and($view['events'])->toHaveCount(1)
        ->and($view['events'][0][0])->toBe(3);
});

it('does not read the table of a site that turned its journal off, nor list it', function (): void {
    $this->settings = [2 => ['enabled' => false]];
    answerNetwork($this, ['wp_2_hornet_journal', 'wp_3_hornet_journal'], [[]]);

    $view = networkJournal($this)->read(new JournalQuery, 0, 1, 25);

    expect($view['sites'])->toBe([3 => 'a.test/site3/'])
        ->and($view['read'])->toBe(1)
        ->and(implode(' ', $this->db->ran))->not->toContain('wp_2_hornet_journal');
});

it('names a site whose settings or table cannot be read, and shows the others', function (string $refuse, string $refuseRows): void {
    $this->settings = [2 => 'a broken array'];
    $this->db->refuse = $refuse;
    $this->db->refuseRows = $refuseRows;
    $this->db->answers = [['wp_2_hornet_journal', 'wp_3_hornet_journal', 'wp_4_hornet_journal']];
    array_push($this->db->answers, ...($refuse !== '' ? [null, '1', [networkRow(1, '2026-11-25 09:00:00')]] : ['1', null, '1', [networkRow(1, '2026-11-25 09:00:00')]]));

    $view = networkJournal($this)->read(new JournalQuery, 0, 1, 25);

    expect($view['unreadable'])->toBe([2, 3])
        ->and($view['read'])->toBe(1)
        ->and($view['total'])->toBe(1)
        ->and($view['events'][0][0])->toBe(4);
})->with([
    'a count that is refused' => ['wp_3_', ''],
    'rows that are refused' => ['', 'wp_3_'],
]);

it('says so when the tables cannot be listed: it would pass for a network with no journal', function (): void {
    $this->db->failWith = 'refused';

    networkJournal($this)->read(new JournalQuery, 0, 1, 25);
})->throws(JournalException::class, 'could not be read');

it('holds nothing when no site has a journal table', function (): void {
    $this->db->answers = [[]];

    $view = networkJournal($this)->read(new JournalQuery, 0, 3, 25);

    expect($view)->toMatchArray(['events' => [], 'sites' => [], 'read' => 0, 'total' => 0, 'page' => 3, 'pages' => 1, 'capped' => false])
        ->and($this->db->ran)->toHaveCount(1);
});

it('reads one site when it is asked for, and none that is not one with a journal', function (int $site, array $read): void {
    answerNetwork($this, ['wp_2_hornet_journal', 'wp_3_hornet_journal'], [[networkRow(1, '2026-11-25 09:00:00')]]);

    $view = networkJournal($this)->read(new JournalQuery, $site, 1, 25);

    expect(array_map(static fn (array $of): int => $of[0], $view['events']))->toBe($read)
        ->and($view['sites'])->toHaveCount(2);
})->with([
    'the third' => [3, [3]],
    'another' => [9, []],
]);

it('reads no more sites together than its limit, and says how many there are', function (int $sites, int $read): void {
    $this->db->answers = [array_map(static fn (int $id): string => "wp_{$id}_hornet_journal", range(2, $sites + 1))];

    $view = networkJournal($this)->read(new JournalQuery, 0, 1, 25);

    expect($view['read'])->toBe($read)->and($view['sites'])->toHaveCount($sites);
})->with([
    'at the limit' => [100, 100],
    'one over' => [101, 100],
]);

it('reads a site past the limit when it is the one asked for', function (): void {
    $this->db->answers = [array_map(static fn (int $id): string => "wp_{$id}_hornet_journal", range(2, 102))];

    expect(networkJournal($this)->read(new JournalQuery, 102, 1, 25)['read'])->toBe(1);
});

it('does not page deeper than its limit, and says that it stopped there', function (int $held, int $page, int $perPage, int $gotPage, int $pages, bool $capped, int $limit): void {
    $this->db->answers = [['wp_2_hornet_journal'], (string) $held, []];

    $view = networkJournal($this)->read(new JournalQuery, 0, $page, $perPage);

    expect([$view['page'], $view['pages'], $view['capped']])->toBe([$gotPage, $pages, $capped])
        ->and($this->db->ran[2])->toEndWith('LIMIT '.$limit);
})->with([
    'the last page within the depth' => [1000, 40, 25, 40, 40, false, 1000],
    'more than the depth holds' => [1001, 41, 25, 40, 40, true, 1000],
    'a page before the first' => [10, 0, 25, 1, 1, false, 25],
    'too many a page' => [200, 1, 500, 1, 2, false, 100],
    'none a page' => [3, 1, 0, 1, 3, false, 1],
]);

it('names a site that WordPress no longer knows by its number', function (): void {
    $this->db->answers = [['wp_99_hornet_journal'], '0', []];

    expect(networkJournal($this)->read(new JournalQuery, 0, 1, 25)['sites'])->toBe([99 => '#99']);
});
