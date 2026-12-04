<?php

declare(strict_types=1);

use Pollora\Hornet\Domain\Audit\Severity;
use Pollora\Hornet\Domain\Exceptions\InvalidSettingsException;
use Pollora\Hornet\Domain\Exceptions\TransportException;
use Pollora\Hornet\Domain\Notification\Alert;
use Pollora\Hornet\Domain\Notification\HttpResponse;
use Pollora\Hornet\Domain\Notification\Notification;
use Pollora\Hornet\Domain\Notification\Secret;
use Pollora\Hornet\Infrastructure\Config\ChannelType;
use Pollora\Hornet\Infrastructure\Config\NotificationSettings;
use Pollora\Hornet\Infrastructure\Notification\ChannelFactory;
use Pollora\Hornet\Infrastructure\Notification\Channels\PagerDutyChannel;
use Pollora\Hornet\Tests\Fixtures\ArraySecrets;
use Pollora\Hornet\Tests\Fixtures\FakeClock;
use Pollora\Hornet\Tests\Fixtures\FakeHttpClient;
use Pollora\Hornet\Tests\Fixtures\FakeMailer;
use Pollora\Hornet\Tests\Fixtures\Samples;

/** Made at run time: a literal that looks like a key would be taken for one by the secret scanner. */
function routingKey(): string
{
    return str_repeat('r', 32);
}

function pagerDuty(FakeHttpClient $http, bool $eu = false): PagerDutyChannel
{
    return new PagerDutyChannel('on-call', Severity::High, $http, Secret::of(routingKey()), $eu);
}

/**
 * @param  list<Alert>  $alerts
 */
function incident(array $alerts, string $url = 'https://example.com', string $name = 'My site', string $id = 'abcdef0123456789'): Notification
{
    return new Notification($id, $name, $url, $alerts, new DateTimeImmutable('2026-11-25 10:00:00 UTC'));
}

/**
 * @return list<array<string, mixed>>
 */
function events(FakeHttpClient $http): array
{
    return array_map(static fn (array $post): array => (array) json_decode($post['body'], true, 512, JSON_THROW_ON_ERROR), $http->posts);
}

/**
 * @return list<HttpResponse>
 */
function accepted(int $times): array
{
    return array_fill(0, $times, new HttpResponse(202));
}

it('is a name and a severity', function (): void {
    $channel = pagerDuty(new FakeHttpClient);

    expect($channel->name())->toBe('on-call')->and($channel->minSeverity())->toBe(Severity::High);
});

it('triggers one event per finding, as the Events API v2 asks', function (): void {
    $http = new FakeHttpClient;
    $http->answers = accepted(2);

    $delivery = pagerDuty($http)->send(incident([
        new Alert('finding:salts:critical', Severity::Critical, 'Salts are missing.', ['AUTH_KEY'], 'Generate them.'),
        new Alert('finding:https:high', Severity::High, 'No HTTPS.'),
    ]));
    $site = substr(hash('sha256', 'example.com'), 0, 16);

    expect($delivery->delivered)->toBeTrue()
        ->and($http->posts)->toHaveCount(2)
        ->and($http->posts[0]['url'])->toBe('https://events.pagerduty.com/v2/enqueue')
        ->and($http->posts[0]['headers'])->toBe(['Content-Type' => 'application/json'])
        ->and($http->posts[0]['private'])->toBeFalse()
        ->and(events($http)[0])->toBe([
            'routing_key' => routingKey(),
            'event_action' => 'trigger',
            'dedup_key' => 'hornet:'.$site.':finding:salts',
            'payload' => [
                'summary' => '[My site] Salts are missing.',
                'source' => 'example.com',
                'severity' => 'critical',
                'custom_details' => ['site' => 'https://example.com', 'about' => 'finding:salts', 'severity' => 'critical', 'details' => ['AUTH_KEY'], 'fix' => 'Generate them.'],
            ],
            'links' => [['href' => 'https://example.com', 'text' => 'My site']],
        ])
        ->and(events($http)[1]['dedup_key'])->toBe('hornet:'.$site.':finding:https')
        ->and(events($http)[1]['payload']['custom_details']['fix'])->toBeNull();
});

it('says the severity in the words of PagerDuty', function (Severity $severity, string $word): void {
    $http = new FakeHttpClient;
    pagerDuty($http)->send(incident([new Alert('finding:x:'.$severity->value, $severity, 't')]));

    expect(events($http)[0]['payload']['severity'])->toBe($word);
})->with([[Severity::Critical, 'critical'], [Severity::High, 'error'], [Severity::Medium, 'warning'], [Severity::Low, 'info'], [Severity::Info, 'info']]);

describe('dedup_key', function (): void {
    function dedup(Alert $alert, string $url = 'https://example.com'): string
    {
        $http = new FakeHttpClient;
        pagerDuty($http)->send(incident([$alert], $url));

        return (string) events($http)[0]['dedup_key'];
    }

    it('stays the same when a finding gets worse or says something else', function (): void {
        expect(dedup(new Alert('finding:salts:high', Severity::High, 'one')))
            ->toBe(dedup(new Alert('finding:salts:critical', Severity::Critical, 'two', ['more'])));
    });

    it('is the same from the cron and from a page, whatever the scheme, the case or a closing slash', function (): void {
        $alert = Samples::alert();

        expect(dedup($alert, 'http://Example.com/'))->toBe(dedup($alert, 'https://example.com'));
    });

    it('differs between two sites that share a routing key, and between two checks', function (): void {
        expect(dedup(Samples::alert(), 'https://example.com/a'))->not->toBe(dedup(Samples::alert(), 'https://example.com/b'))
            ->and(dedup(Samples::alert('finding:a:high', Severity::High)))->not->toBe(dedup(Samples::alert('finding:b:high', Severity::High)));
    });

    it('never holds more than PagerDuty takes', function (): void {
        expect(mb_strlen(dedup(new Alert(str_repeat('k', 600), Severity::High, 't'))))->toBe(255);
    });
});

it('names the source after the site when its address has no host, and links nowhere', function (): void {
    $http = new FakeHttpClient;
    pagerDuty($http)->send(incident([Samples::alert()], '', "My\x07site"));

    expect(events($http)[0]['payload']['source'])->toBe('My site')->and(events($http)[0])->not->toHaveKey('links');
});

it('cleans and cuts what comes from the site', function (): void {
    $http = new FakeHttpClient;
    $long = str_repeat('x', 2000);
    pagerDuty($http)->send(incident([new Alert('finding:x:high', Severity::High, "a\x07".$long, array_fill(0, 30, "b\u{202E}".$long), "c\n".$long)], "https://example.com/\u{202E}", "n\x07m"));
    $event = events($http)[0];
    $details = $event['payload']['custom_details'];

    expect($event['payload']['summary'])->toStartWith('[n m] a x')->and(mb_strlen($event['payload']['summary']))->toBe(1024)
        ->and($details['details'])->toHaveCount(20)->and($details['details'][0])->toStartWith('b x')->and(mb_strlen($details['details'][0]))->toBe(500)
        ->and($details['fix'])->toStartWith('c x')->and(mb_strlen($details['fix']))->toBe(500)
        ->and($details['site'])->toBe('https://example.com/')
        ->and($event['links'][0])->toBe(['href' => 'https://example.com/', 'text' => 'n m']);
});

it('writes the event as readable JSON, and survives a byte that is not UTF-8 in a key', function (): void {
    $http = new FakeHttpClient;
    pagerDuty($http)->send(incident([new Alert("finding:x\xB1:high", Severity::High, 'Une clé manque.')], 'https://example.com/a'));

    expect($http->posts[0]['body'])->toContain('https://example.com/a')->toContain('Une clé manque.')->toContain("finding:x\u{FFFD}");
});

describe('answers', function (): void {
    function two(): Notification
    {
        return incident([Samples::alert('finding:a:high', Severity::High), Samples::alert('finding:b:high', Severity::High)]);
    }

    it('stops at a service that can come back, and says so', function (HttpResponse|TransportException $answer, ?int $wait): void {
        $http = new FakeHttpClient;
        $http->answers = [$answer];

        $delivery = pagerDuty($http)->send(two());

        expect($delivery->retryable)->toBeTrue()->and($delivery->retryAfter)->toBe($wait)->and($delivery->reason)->not->toContain(routingKey())
            ->and($http->posts)->toHaveCount(1);
    })->with([
        'too many events' => [new HttpResponse(429, 90), 90],
        'a server error' => [new HttpResponse(503), null],
        'no answer' => [new TransportException('The request failed (http_request_failed).'), null],
    ]);

    it('tells the other findings when one is refused, and reports the refusal', function (): void {
        $http = new FakeHttpClient;
        $http->answers = [new HttpResponse(400), new HttpResponse(202)];

        $delivery = pagerDuty($http)->send(two());

        expect($delivery->delivered)->toBeFalse()->and($delivery->retryable)->toBeFalse()->and($delivery->reason)->toContain('HTTP 400')->not->toContain(routingKey())
            ->and($http->posts)->toHaveCount(2);
    });

    it('keeps the first of two refusals', function (): void {
        $http = new FakeHttpClient;
        $http->answers = [new HttpResponse(400), new HttpResponse(403)];

        expect(pagerDuty($http)->send(two())->reason)->toContain('HTTP 400');
    });
});

describe('test message', function (): void {
    function testMessage(string $id = 'abcdef0123456789'): Notification
    {
        return incident([new Alert(Alert::TEST, Severity::Info, 'This is a test.')], id: $id);
    }

    it('opens an incident of its own and resolves it at once', function (): void {
        $http = new FakeHttpClient;
        $http->answers = accepted(2);

        $delivery = pagerDuty($http)->send(testMessage());
        [$trigger, $resolve] = events($http);

        expect($delivery->delivered)->toBeTrue()
            ->and($trigger['event_action'])->toBe('trigger')->and($trigger['dedup_key'])->toEndWith(':test:abcdef0123456789')
            ->and($resolve)->toBe(['routing_key' => routingKey(), 'event_action' => 'resolve', 'dedup_key' => $trigger['dedup_key']]);
    });

    it('resolves nothing when the incident was refused', function (): void {
        $http = new FakeHttpClient;
        $http->answers = [new HttpResponse(400)];

        expect(pagerDuty($http)->send(testMessage())->delivered)->toBeFalse()->and($http->posts)->toHaveCount(1);
    });

    it('says that the incident stays open when it could not be resolved', function (int $status): void {
        $http = new FakeHttpClient;
        $http->answers = [new HttpResponse(202), new HttpResponse($status)];

        $delivery = pagerDuty($http)->send(testMessage());

        expect($delivery->delivered)->toBeFalse()->and($delivery->retryable)->toBeFalse()
            ->and($delivery->reason)->toStartWith('The test incident was opened but could not be resolved, close it in PagerDuty. ')->toContain('HTTP '.$status);
    })->with([400, 500]);

    it('never resolves the incident of a finding', function (): void {
        $http = new FakeHttpClient;
        pagerDuty($http)->send(incident([Samples::alert()]));

        expect(array_column(events($http), 'event_action'))->toBe(['trigger']);
    });
});

describe('settings', function (): void {
    function onCall(array $channel): NotificationSettings
    {
        return NotificationSettings::fromArray(['channels' => ['on-call' => ['type' => 'pagerduty', ...$channel]]], new ArraySecrets(['HORNET_PD' => routingKey()]));
    }

    it('hears only what is high unless told otherwise, and takes the key from the environment', function (): void {
        $spec = onCall(['routing_key' => ['env' => 'HORNET_PD']])->channels[0];

        expect($spec->type)->toBe(ChannelType::PagerDuty)->and($spec->minSeverity)->toBe(Severity::High)->and($spec->digest)->toBeNull()
            ->and($spec->options['routing_key'])->toBeInstanceOf(Secret::class)->and($spec->options['routing_key']->reveal())->toBe(routingKey())
            ->and(onCall(['routing_key' => 'k', 'min_severity' => 'medium'])->channels[0]->minSeverity)->toBe(Severity::Medium)
            ->and(onCall(['routing_key' => 'k', 'digest' => 'off'])->channels[0]->digest)->toBeNull();
    });

    it('leaves the other channels at medium', function (): void {
        foreach (ChannelType::cases() as $type) {
            expect($type->defaultSeverity())->toBe($type === ChannelType::PagerDuty ? Severity::High : Severity::Medium)
                ->and($type->takesDigest())->toBe($type !== ChannelType::PagerDuty);
        }
    });

    it('sets the channel aside while its key is not set', function (): void {
        $settings = onCall(['routing_key' => ['env' => 'HORNET_NOPE']]);

        expect($settings->channels)->toBe([])->and($settings->unavailable[0]->name)->toBe('on-call')
            ->and($settings->unavailable[0]->reason->render(null))->toContain('HORNET_NOPE');
    });

    it('refuses what it cannot use', function (array $channel, string $message): void {
        expect(fn () => onCall($channel))->toThrow(InvalidSettingsException::class, $message);
    })->with([
        'no key' => [[], 'routing_key'],
        'a region that is not a flag' => [['routing_key' => 'k', 'eu' => 'yes'], '"eu" must be true or false'],
        'a digest' => [['routing_key' => 'k', 'digest' => 'weekly'], 'takes no "digest"'],
    ]);

    it('builds the channel of its region', function (array $channel, string $address): void {
        $http = new FakeHttpClient;
        $built = (new ChannelFactory($http, new FakeMailer, new FakeClock))->channel(onCall(['routing_key' => ['env' => 'HORNET_PD'], ...$channel])->channels[0]);
        $built->send(Samples::notification());

        expect($built)->toBeInstanceOf(PagerDutyChannel::class)->and($http->posts[0]['url'])->toBe($address)->and(events($http)[0]['routing_key'])->toBe(routingKey());
    })->with([
        'the United States' => [[], 'https://events.pagerduty.com/v2/enqueue'],
        'said not to be Europe' => [['eu' => false], 'https://events.pagerduty.com/v2/enqueue'],
        'Europe' => [['eu' => true], 'https://events.eu.pagerduty.com/v2/enqueue'],
    ]);
});
