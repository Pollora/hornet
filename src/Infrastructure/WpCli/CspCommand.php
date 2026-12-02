<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\WpCli;

use Closure;
use Pollora\Hornet\Application\Csp\CspReports;
use Pollora\Hornet\Domain\Csp\CspCount;
use Pollora\Hornet\Domain\Scalar;

/**
 * Read the counts of the reports of the Content-Security-Policy, or empty them.
 *
 * @internal
 */
final readonly class CspCommand
{
    private const array FORMATS = ['table', 'json', 'csv', 'yaml'];

    /**
     * @param  Closure(): CspReports  $reports  built when a command runs
     * @param  Closure(): bool  $collecting  whether the settings ask for the reports
     */
    public function __construct(
        private Closure $reports,
        private Closure $collecting,
        private Output $output,
    ) {}

    /**
     * List what browsers reported, counted by directive and refused source, the most reported first.
     *
     * Anybody can send a report: these are hints, not proof.
     *
     * ## OPTIONS
     *
     * [--format=<format>]
     * : table, json, csv or yaml.
     * ---
     * default: table
     * ---
     *
     * ## EXAMPLES
     *
     *     wp hornet csp list
     *     wp hornet csp list --url=https://example.com/other-site/
     *
     * @param  list<string>  $args
     * @param  array<string, mixed>  $assoc
     */
    public function list(array $args = [], array $assoc = []): void
    {
        $format = Scalar::string($assoc['format'] ?? 'table');

        if (! in_array($format, self::FORMATS, true)) {
            $this->output->error(sprintf('Unknown format "%s": use %s.', $format, implode(', ', self::FORMATS)));

            return;
        }

        $collecting = ($this->collecting)();
        $tally = ($this->reports)()->current();

        // Only in the table: a script reads the other formats
        if ($format === 'table') {
            if (! $collecting) {
                $this->output->warning('Reports are not collected: set headers.csp.collect_reports to true.');
            }

            if ($tally->discarded > 0) {
                $this->output->warning(sprintf('The list is full: %d reports of other kinds were left out of it.', $tally->discarded));
            }
        }

        if ($tally->counts() === [] && $format === 'table') {
            $this->output->line('No report is counted.');

            return;
        }

        $this->output->items(array_map(static fn (CspCount $one): array => [
            'directive' => $one->violation->directive,
            'blocked' => $one->violation->blocked,
            'count' => (string) $one->count,
            'first seen (UTC)' => gmdate('Y-m-d H:i', $one->firstSeen),
            'last seen (UTC)' => gmdate('Y-m-d H:i', $one->lastSeen),
        ], $tally->counts()), ['directive', 'blocked', 'count', 'first seen (UTC)', 'last seen (UTC)'], $format);
    }

    /**
     * Forget every count.
     *
     * ## OPTIONS
     *
     * [--yes]
     * : Say that you mean it. Without it the command only says what it would do.
     *
     * ## EXAMPLES
     *
     *     wp hornet csp clear --yes
     *
     * @param  list<string>  $args
     * @param  array<string, mixed>  $assoc
     */
    public function clear(array $args = [], array $assoc = []): void
    {
        if (! array_key_exists('yes', $assoc)) {
            $this->output->error('This forgets every count of the reports. Run it again with --yes if you mean it.');

            return;
        }

        ($this->reports)()->clear();
        $this->output->success('The counts of the reports were forgotten.');
    }
}
