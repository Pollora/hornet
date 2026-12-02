<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Http;

use Pollora\Hornet\Domain\Exceptions\InvalidSettingsException;

/**
 * A Content-Security-Policy, in report-only mode (the browser reports what it would block and blocks nothing) or enforced.
 *
 * Report-only is the way in: a policy written blind breaks a site. The dashboard is left out unless `admin` is set: the
 * block editor and TinyMCE need inline styles and scripts that a strict policy refuses.
 *
 * @internal
 */
final readonly class ContentSecurityPolicy
{
    /** The name `report-to` and `Reporting-Endpoints` share. */
    private const string GROUP = 'hornet-csp';

    private const string ELSEWHERE = "false while 'report_uri', or a report-uri or report-to directive of the policy, sends the reports elsewhere";

    public string $policy;

    /**
     * @throws InvalidSettingsException
     */
    public function __construct(
        public bool $enforce,
        string $policy,
        ?string $reportUri = null,
        public bool $admin = false,
        public bool $collectReports = false,
        public int $reportRetentionDays = 30,
    ) {
        $policy = rtrim(HeaderText::check('headers.csp.policy', $policy), "; \t");

        if ($reportUri !== null) {
            $uri = HeaderText::check('headers.csp.report_uri', $reportUri);
            $parts = parse_url($uri);

            if (! is_array($parts) || ($parts['scheme'] ?? '') !== 'https' || ($parts['host'] ?? '') === '' || str_contains($uri, ';') || str_contains($uri, ' ')) {
                throw InvalidSettingsException::invalid('headers.csp.report_uri', 'an https address');
            }

            if (! str_contains($policy, 'report-uri')) {
                $policy .= '; report-uri '.$uri;
            }
        }

        if ($reportRetentionDays < 1 || $reportRetentionDays > 90) {
            throw InvalidSettingsException::invalid('headers.csp.report_retention_days', 'a number of days, from 1 to 90');
        }

        // A browser obeys the first `report-uri` only, and `report-to` over it: another one would leave the collection empty without a word
        if ($collectReports && ($reportUri !== null || preg_match('/(?:^|;)\s*report-(?:uri|to)(?=[\s;]|\z)/i', $policy) === 1)) {
            throw InvalidSettingsException::invalid('headers.csp.collect_reports', self::ELSEWHERE);
        }

        $this->policy = $policy;
    }

    /**
     * The headers of the policy. When the reports are collected, the policy says where to send them: with `report-uri` always, and over
     * HTTPS with the Reporting API too (`report-to` and its `Reporting-Endpoints`), which a browser that knows it prefers.
     *
     * @param  bool  $secure  whether the request came over HTTPS
     * @param  string|null  $reportAt  the address that collects the reports
     * @return array<string, string>
     */
    public function headers(bool $secure, ?string $reportAt = null): array
    {
        if (! $this->collectReports || $reportAt === null) {
            return [$this->header() => $this->policy];
        }

        $policy = $this->policy.'; report-uri '.$reportAt;

        return $secure
            ? [$this->header() => $policy.'; report-to '.self::GROUP, 'Reporting-Endpoints' => self::GROUP.'="'.$reportAt.'"']
            : [$this->header() => $policy];
    }

    public function header(): string
    {
        return $this->enforce ? 'Content-Security-Policy' : 'Content-Security-Policy-Report-Only';
    }
}
