<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\WordPress;

use Closure;
use Pollora\Hornet\Application\Csp\CspReportCollector;
use Pollora\Hornet\Application\Csp\CspReports;

/**
 * Receives the reports of the Content-Security-Policy when the owner asked for them, and forgets the old counts once a day, asked for or
 * not: what was kept before collection was turned off goes too.
 *
 * The endpoint answers early, on `init`: before the query, the theme and the REST API, so that closing the API to visitors does not
 * close it and nothing else reads the body. It never looks at who is logged in, and its answer has no body.
 *
 * @internal
 */
final readonly class CspReportModule implements Module
{
    /**
     * @param  CspReportCollector|null  $collector  null when collection is off: the address then answers as any page of the site
     * @param  Closure(): string  $network  who is asking, as the shortened address
     * @param  Closure(int): void  $answer  sends the status and ends the request
     * @param  Closure(int): string  $body  reads at most that many bytes of the body of the request
     */
    public function __construct(
        private CspReports $reports,
        private ?CspReportCollector $collector,
        private Closure $network,
        private Closure $answer,
        private Closure $body,
    ) {}

    public function register(HookRegistrar $hooks): void
    {
        // The daily clean-up WordPress already plans on every site
        $hooks->addAction('wp_scheduled_delete', $this->purge(...));

        if ($this->collector instanceof CspReportCollector) {
            $hooks->addAction('init', $this->receive(...), 0);
        }
    }

    public function purge(): void
    {
        $this->reports->current();
    }

    public function receive(): void
    {
        if (! $this->collector instanceof CspReportCollector || ! isset($_GET[CspReportEndpoint::PARAMETER])) {
            return;
        }

        $method = $_SERVER['REQUEST_METHOD'] ?? null;
        $type = $_SERVER['CONTENT_TYPE'] ?? null;
        $length = $_SERVER['CONTENT_LENGTH'] ?? null;

        $status = $this->collector->collect(
            is_string($method) ? $method : '',
            is_string($type) ? $type : '',
            is_string($length) && ctype_digit($length) ? (int) $length : null,
            $this->body,
            $this->network,
        );

        if ($status === 405) {
            header('Allow: POST');
        }

        ($this->answer)($status);
    }
}
