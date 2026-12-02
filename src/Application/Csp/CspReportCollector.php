<?php

declare(strict_types=1);

namespace Pollora\Hornet\Application\Csp;

use Closure;
use Pollora\Hornet\Application\Journal\Decision;
use Pollora\Hornet\Application\Journal\FloodGuard;
use Pollora\Hornet\Domain\Csp\CspReportFormat;
use Pollora\Hornet\Domain\Csp\CspReportParser;

/**
 * Takes in a request of reports. Anybody can send one, without logging in, so each step costs as little as possible to refuse: the method,
 * the media type and the declared length first, which write nothing; then the flood limits; only then the body, read up to a hard cap and
 * parsed when it holds in it.
 *
 * @internal
 */
final readonly class CspReportCollector
{
    /** The largest body read, in bytes. Each report repeats the whole policy, and the Reporting API sends several at once. */
    public const int MAX_BODY = 65536;

    /** Requests taken from one network in a window, and from everybody in an hour. */
    public const int PER_NETWORK = 60;

    public const int WINDOW = 600;

    public const int PER_HOUR = 600;

    public function __construct(
        private CspReports $reports,
        private FloodGuard $guard,
    ) {}

    /**
     * @param  int|null  $declaredLength  the length the request announces, when it does
     * @param  Closure(int): string  $body  reads at most that many bytes of the body
     * @param  Closure(): string  $network  who is asking, as the shortened address: empty when it is not known
     * @return int the HTTP status to answer
     */
    public function collect(string $method, string $contentType, ?int $declaredLength, Closure $body, Closure $network): int
    {
        if ($method !== 'POST') {
            return 405;
        }

        $format = CspReportFormat::fromContentType($contentType);

        if (! $format instanceof CspReportFormat) {
            return 415;
        }

        if ($declaredLength !== null && $declaredLength > self::MAX_BODY) {
            return 413;
        }

        if ($this->guard->decide($network()) !== Decision::Write) {
            return 429;
        }

        // One byte past the cap tells a body that is too long, whatever it announced
        $raw = $body(self::MAX_BODY + 1);

        if (strlen($raw) > self::MAX_BODY) {
            return 413;
        }

        $violations = CspReportParser::parse($format, $raw);

        if ($violations === null) {
            return 400;
        }

        $this->reports->record($violations);

        return 204;
    }
}
