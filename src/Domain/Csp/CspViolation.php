<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Csp;

/**
 * What one report of a Content-Security-Policy is reduced to: the directive that was broken, and the kind of source it refused.
 *
 * A report is written by whoever sends it, so nothing of it is kept as it came. The directive is one of a fixed list. The source is a
 * keyword, a scheme of a fixed list, or the origin of an address (scheme, host name, port): never a path, a query string, a fragment or
 * the credentials of an address, and never an IP address. Only characters that are checked here are kept, so none can be a control
 * character, a terminal sequence or markup.
 *
 * @internal
 */
final readonly class CspViolation
{
    private const array DIRECTIVES = [
        'base-uri', 'child-src', 'connect-src', 'default-src', 'fenced-frame-src', 'font-src', 'form-action', 'frame-ancestors', 'frame-src',
        'img-src', 'manifest-src', 'media-src', 'navigate-to', 'object-src', 'prefetch-src', 'require-trusted-types-for', 'sandbox',
        'script-src', 'script-src-attr', 'script-src-elem', 'style-src', 'style-src-attr', 'style-src-elem', 'trusted-types', 'webrtc', 'worker-src',
    ];

    private const array KEYWORDS = ['eval', 'inline', 'other', 'self', 'trusted-types-policy', 'trusted-types-sink', 'unknown', 'wasm-eval'];

    /** Schemes of which only the name is kept: what follows may be the data itself, or tell which extension a visitor has. */
    private const array SCHEMES = ['about', 'android-app', 'blob', 'chrome', 'chrome-extension', 'data', 'file', 'filesystem', 'ios-app', 'mediastream', 'moz-extension', 'safari-extension', 'safari-web-extension'];

    private const array DEFAULT_PORTS = ['http' => 80, 'https' => 443, 'ws' => 80, 'wss' => 443];

    private function __construct(
        public string $directive,
        public string $blocked,
    ) {}

    /**
     * @param  mixed  $directive  the directive as the report names it, followed or not by its sources
     * @param  mixed  $blocked  what was refused: an address, a keyword, nothing
     * @return self|null null when the directive is not one of a Content-Security-Policy
     */
    public static function fromReport(mixed $directive, mixed $blocked): ?self
    {
        if (! is_string($directive)) {
            return null;
        }

        $name = strtolower(explode(' ', $directive, 2)[0]);

        return in_array($name, self::DIRECTIVES, true) ? new self($name, self::source($blocked)) : null;
    }

    private static function source(mixed $blocked): string
    {
        if (! is_string($blocked) || $blocked === '') {
            return 'unknown';
        }

        $value = strtolower($blocked);

        if (in_array($value, self::KEYWORDS, true)) {
            return $value;
        }

        $scheme = explode(':', $value, 2)[0];

        if (in_array($scheme, self::SCHEMES, true)) {
            return $scheme.':';
        }

        return isset(self::DEFAULT_PORTS[$scheme]) ? self::origin($value) : 'other';
    }

    /**
     * @param  string  $address  in lower case, starting with a scheme of {@see self::DEFAULT_PORTS}
     */
    private static function origin(string $address): string
    {
        // parse_url() would quietly turn a control character into `_`
        if (preg_match('/[\x00-\x20\x7f]/', $address) === 1) {
            return 'other';
        }

        $parts = parse_url($address);

        if (! is_array($parts) || ! isset($parts['scheme'], $parts['host'])) {
            return 'other';
        }

        $host = $parts['host'];

        // An address in numbers, IPv6 between brackets, IPv4 however it is written: that it was one is enough
        if (str_starts_with($host, '[') || preg_match('/(?:^|\.)(?:\d+|0x[0-9a-f]*)\.?\z/', $host) === 1) {
            $host = '[ip]';
        } elseif (strlen($host) > 253 || preg_match('/^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?\z/', $host) !== 1) {
            return 'other';
        }

        $port = $parts['port'] ?? null;

        return $parts['scheme'].'://'.$host.($port === null || $port === self::DEFAULT_PORTS[$parts['scheme']] ? '' : ':'.$port);
    }
}
