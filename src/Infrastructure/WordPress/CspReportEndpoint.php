<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\WordPress;

/**
 * The address browsers send the reports to: the home page of the site, with a query parameter. It is a path, not a full address, so that
 * the reports go to the host the visitor is on.
 *
 * It is not a route of the REST API: WordPress would read and decode the whole body of a JSON request before any code of Hornet could
 * refuse it for its size.
 *
 * @internal
 */
final class CspReportEndpoint
{
    public const string PARAMETER = 'hornet-csp-report';

    /**
     * @return string|null null when there is no WordPress to ask, or its path holds what cannot be written in a header
     */
    public static function address(): ?string
    {
        if (! function_exists('home_url')) {
            return null;
        }

        $path = parse_url(home_url('/'), PHP_URL_PATH);
        // One slash at the start: two would name another host
        $path = '/'.ltrim(is_string($path) ? $path : '', '/');

        return preg_match('#^[A-Za-z0-9._~!$&\'()*+=:@%/-]+\z#', $path) === 1 ? $path.'?'.self::PARAMETER.'=1' : null;
    }
}
