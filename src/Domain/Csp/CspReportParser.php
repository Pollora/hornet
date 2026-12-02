<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Csp;

use JsonException;

/**
 * Reads the body of a request of reports. The caller bounds its size before it gets here.
 *
 * @internal
 */
final class CspReportParser
{
    /** How many reports of one request are read. What follows is left. */
    public const int MAX_REPORTS = 50;

    private const int DEPTH = 8;

    /**
     * @return list<CspViolation>|null null when the body is not what its format says; an empty list when it holds nothing to count
     */
    public static function parse(CspReportFormat $format, string $body): ?array
    {
        try {
            $data = json_decode($body, true, self::DEPTH, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }

        if (! is_array($data)) {
            return null;
        }

        if ($format === CspReportFormat::ReportUri) {
            $report = $data['csp-report'] ?? null;

            if (! is_array($report)) {
                return null;
            }

            $violation = CspViolation::fromReport($report['effective-directive'] ?? $report['violated-directive'] ?? null, $report['blocked-uri'] ?? null);

            return $violation instanceof CspViolation ? [$violation] : [];
        }

        if (! array_is_list($data)) {
            return null;
        }

        $violations = [];

        foreach (array_slice($data, 0, self::MAX_REPORTS) as $report) {
            if (! is_array($report) || ($report['type'] ?? null) !== 'csp-violation' || ! is_array($report['body'] ?? null)) {
                continue;
            }

            $violation = CspViolation::fromReport($report['body']['effectiveDirective'] ?? null, $report['body']['blockedURL'] ?? null);

            if ($violation instanceof CspViolation) {
                $violations[] = $violation;
            }
        }

        return $violations;
    }
}
