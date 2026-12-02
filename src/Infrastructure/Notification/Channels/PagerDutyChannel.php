<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\Notification\Channels;

use Pollora\Hornet\Domain\Audit\Severity;
use Pollora\Hornet\Domain\Exceptions\TransportException;
use Pollora\Hornet\Domain\Notification\Alert;
use Pollora\Hornet\Domain\Notification\Channel;
use Pollora\Hornet\Domain\Notification\Delivery;
use Pollora\Hornet\Domain\Notification\HttpClient;
use Pollora\Hornet\Domain\Notification\Notification;
use Pollora\Hornet\Domain\Notification\Secret;
use Pollora\Hornet\Infrastructure\Notification\Text;

/**
 * PagerDuty, Events API v2: one `trigger` event per finding, so that each has its own incident.
 *
 * The `dedup_key` is made of the site's address and of the check, never of the severity or the text: a finding that is told
 * again, or that gets worse, joins the alert that is open instead of opening another. It also makes sending a whole message
 * again harmless, which is what a retry does. PagerDuty answers 202; 429 and 5xx can pass, 400 cannot.
 *
 * Hornet does not resolve incidents: an audit may run where a check sees less (the command line has its own PHP), and a check
 * that passes there is no proof. The only exception is its own test message, which is resolved as soon as it is accepted.
 *
 * @internal
 */
final readonly class PagerDutyChannel implements Channel
{
    private const string US = 'https://events.pagerduty.com/v2/enqueue';

    private const string EU = 'https://events.eu.pagerduty.com/v2/enqueue';

    private const int SUMMARY = 1024;

    private const int DETAILS = 20;

    private const int LINE = 500;

    public function __construct(
        private string $name,
        private Severity $minSeverity,
        private HttpClient $http,
        private Secret $routingKey,
        private bool $eu,
    ) {}

    public function name(): string
    {
        return $this->name;
    }

    public function minSeverity(): Severity
    {
        return $this->minSeverity;
    }

    public function send(Notification $notification): Delivery
    {
        $refused = null;

        foreach ($notification->alerts as $alert) {
            $delivery = $this->tell($notification, $alert);

            // A service that is down or asks to slow down: stop here, the whole message comes again
            if ($delivery->retryable) {
                return $delivery;
            }

            // One event that is refused must not keep the others from being told
            if (! $delivery->delivered) {
                $refused ??= $delivery;
            }
        }

        return $refused ?? Delivery::delivered();
    }

    private function tell(Notification $notification, Alert $alert): Delivery
    {
        $test = $alert->key === Alert::TEST;
        // Each test has its own key: it must never touch the incident of a finding, nor the one of another test
        $key = 'hornet:'.self::site($notification->siteUrl).':'.($test ? Alert::TEST.':'.$notification->id : $alert->about());
        $source = (string) parse_url($notification->siteUrl, PHP_URL_HOST);
        $event = [
            'event_action' => 'trigger',
            'dedup_key' => Text::truncate($key, 255),
            'payload' => [
                'summary' => Text::truncate('['.Text::clean($notification->siteName).'] '.Text::clean($alert->title), self::SUMMARY),
                'source' => $source !== '' ? $source : Text::clean($notification->siteName),
                'severity' => self::severity($alert->severity),
                'custom_details' => [
                    'site' => Text::clean($notification->siteUrl),
                    'about' => $alert->about(),
                    'severity' => $alert->severity->value,
                    'details' => array_map(static fn (string $line): string => Text::truncate(Text::clean($line), self::LINE), array_slice($alert->details, 0, self::DETAILS)),
                    'fix' => $alert->fix === null ? null : Text::truncate(Text::clean($alert->fix), self::LINE),
                ],
            ],
        ];

        if ($source !== '') {
            $event['links'] = [['href' => Text::clean($notification->siteUrl), 'text' => Text::clean($notification->siteName)]];
        }

        $delivery = $this->post($event);

        if (! $test || ! $delivery->delivered) {
            return $delivery;
        }

        $resolved = $this->post(['event_action' => 'resolve', 'dedup_key' => $event['dedup_key']]);

        return $resolved->delivered ? $resolved : Delivery::failed('The test incident was opened but could not be resolved, close it in PagerDuty. '.$resolved->reason);
    }

    /**
     * @param  array<string, mixed>  $event
     */
    private function post(array $event): Delivery
    {
        $body = json_encode(['routing_key' => $this->routingKey->reveal(), ...$event], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);

        try {
            $response = $this->http->post(Secret::of($this->eu ? self::EU : self::US), ['Content-Type' => 'application/json'], $body);
        } catch (TransportException $transportException) {
            return Delivery::retry($transportException->getMessage());
        }

        return Delivery::fromStatus($response->status, $response->retryAfter);
    }

    /**
     * A short name for the site, so that sites that share a routing key keep their own incidents. The scheme and a closing
     * slash are left out: the cron and a visitor's request do not always agree on them.
     */
    private static function site(string $url): string
    {
        return substr(hash('sha256', strtolower(rtrim((string) preg_replace('#\A[a-z]+://#i', '', $url), '/'))), 0, 16);
    }

    private static function severity(Severity $severity): string
    {
        return match ($severity) {
            Severity::Critical => 'critical',
            Severity::High => 'error',
            Severity::Medium => 'warning',
            Severity::Low, Severity::Info => 'info',
        };
    }
}
