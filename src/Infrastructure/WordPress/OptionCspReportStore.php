<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\WordPress;

use Closure;
use JsonException;
use Pollora\Hornet\Domain\Csp\CspReportStore;
use Pollora\Hornet\Domain\Csp\CspTally;

/**
 * The counts of the reports, in one option of the site (not loaded on every page), as JSON. It goes with the site when the site is
 * deleted from a network.
 *
 * A change is made under a lock of the database (`GET_LOCK`, which MySQL and MariaDB let go by themselves when the connection ends).
 * When it cannot be had in time, the change is made all the same: a count may then be lost, which is better than every report of a busy
 * moment.
 *
 * @internal
 */
final readonly class OptionCspReportStore implements CspReportStore
{
    public const string OPTION = 'hornet_csp_reports';

    /** The lock of a site: a database server holds the locks of every database, so its name and that of the options table make it. */
    private const string LOCK = "CONCAT('hornet_csp_', MD5(CONCAT(DATABASE(), '.', %s)))";

    /** How long a change waits for the others, in seconds. */
    private const int WAIT = 2;

    public function load(): CspTally
    {
        $stored = get_option(self::OPTION, '');

        if (! is_string($stored) || $stored === '') {
            return CspTally::empty();
        }

        try {
            return CspTally::fromArray(json_decode($stored, true, 6, JSON_THROW_ON_ERROR));
        } catch (JsonException) {
            return CspTally::empty();
        }
    }

    public function update(Closure $change): CspTally
    {
        $database = Database::connection();
        $held = (string) $database->get_var((string) $database->prepare('SELECT GET_LOCK('.self::LOCK.', %d)', $database->options, self::WAIT)) === '1';

        try {
            // What this request read before the lock may be older than what another wrote since
            wp_cache_delete(self::OPTION, 'options');
            wp_cache_delete('notoptions', 'options');

            $tally = $change($this->load());
            $this->save($tally);

            return $tally;
        } finally {
            if ($held) {
                $database->query((string) $database->prepare('SELECT RELEASE_LOCK('.self::LOCK.')', $database->options));
            }
        }
    }

    private function save(CspTally $tally): void
    {
        if ($tally->isEmpty()) {
            delete_option(self::OPTION);

            return;
        }

        $json = json_encode($tally->toArray(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

        add_option(self::OPTION, $json, '', false);
        update_option(self::OPTION, $json);
    }
}
