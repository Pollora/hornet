<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Csp;

/**
 * The two ways a browser sends a report of a Content-Security-Policy, by the media type of the request.
 *
 * @internal
 */
enum CspReportFormat: string
{
    /** What `report-uri` sends: one report. */
    case ReportUri = 'application/csp-report';

    /** What the Reporting API (`report-to`) sends: a list of reports of any kind. */
    case ReportingApi = 'application/reports+json';

    public static function fromContentType(string $contentType): ?self
    {
        return self::tryFrom(strtolower(trim(explode(';', $contentType, 2)[0])));
    }
}
