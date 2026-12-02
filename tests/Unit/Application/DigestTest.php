<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\Hornet\Application\Auditor;
use Pollora\Hornet\Application\DefaultChecks;
use Pollora\Hornet\Application\Notification\ChannelInfo;
use Pollora\Hornet\Application\Notification\ChannelOutcome;
use Pollora\Hornet\Application\Notification\ChannelStatus;
use Pollora\Hornet\Application\Notification\Digester;
use Pollora\Hornet\Application\Notification\NotificationService;
use Pollora\Hornet\Application\Notification\Notifier;
use Pollora\Hornet\Domain\Audit\Finding;
use Pollora\Hornet\Domain\Audit\Report;
use Pollora\Hornet\Domain\Audit\Severity;
use Pollora\Hornet\Domain\Exceptions\InvalidSettingsException;
use Pollora\Hornet\Domain\Notification\Alert;
use Pollora\Hornet\Domain\Notification\Backoff;
use Pollora\Hornet\Domain\Notification\Delivery;
use Pollora\Hornet\Domain\Notification\DigestFrequency;
use Pollora\Hornet\Domain\Notification\DigestRecord;
use Pollora\Hornet\Domain\Notification\DigestSummary;
use Pollora\Hornet\Domain\Notification\Notification;
use Pollora\Hornet\Domain\Notification\Secret;
use Pollora\Hornet\Infrastructure\Config\NotificationSettings;
use Pollora\Hornet\Infrastructure\Config\Settings;
use Pollora\Hornet\Infrastructure\Notification\Channels\WebhookChannel;
use Pollora\Hornet\Infrastructure\Notification\NotificationFactory;
use Pollora\Hornet\Infrastructure\Notification\Text;
use Pollora\Hornet\Infrastructure\WordPress\Admin\SettingsView;
use Pollora\Hornet\Infrastructure\WordPress\OptionDigestState;
use Pollora\Hornet\Infrastructure\WpCli\NotifyCommand;
use Pollora\Hornet\Tests\Fixtures\ArrayLock;
use Pollora\Hornet\Tests\Fixtures\ArraySecrets;
use Pollora\Hornet\Tests\Fixtures\FakeChannel;
use Pollora\Hornet\Tests\Fixtures\FakeClock;
use Pollora\Hornet\Tests\Fixtures\FakeEnvironment;
use Pollora\Hornet\Tests\Fixtures\FakeHttpClient;
use Pollora\Hornet\Tests\Fixtures\FakeMailer;
use Pollora\Hornet\Tests\Fixtures\FakeSite;
use Pollora\Hornet\Tests\Fixtures\InMemoryDigestState;
use Pollora\Hornet\Tests\Fixtures\InMemoryNotificationState;
use Pollora\Hornet\Tests\Fixtures\InMemoryRetryQueue;
use Pollora\Hornet\Tests\Fixtures\RecordingOutput;

/** The parts of a digester, kept at hand. */
function summaries(DigestFrequency $frequency = DigestFrequency::Weekly, int $rateLimit = 20, ?FakeChannel $channel = null): object
{
    $channel ??= new FakeChannel('team', Severity::Critical);
    $clock = new FakeClock('2026-11-25 10:00:00');
    $told = new InMemoryNotificationState;
    $queue = new InMemoryRetryQueue;
    $state = new InMemoryDigestState;
    $ids = static fn (): string => 'abcdef0123456789';
    $notifier = new Notifier([$channel], $told, $queue, $clock, new Backoff, 86400, $rateLimit, $ids);

    return (object) ['channel' => $channel, 'clock' => $clock, 'told' => $told, 'queue' => $queue, 'state' => $state, 'notifier' => $notifier, 'digester' => new Digester(['team' => $frequency], $notifier, $state, $clock, $ids)];
}

/**
 * @param  list<Finding>  $findings
 * @return list<ChannelOutcome>
 */
function sum(object $kit, array $findings): array
{
    return $kit->digester->dispatch(new Report($findings), 'My site', 'https://example.com');
}

function open(string $id, Severity $severity = Severity::Low): Finding
{
    return Finding::fail($id, $severity, 'Problem '.$id.'.', ['a detail'], 'a fix');
}

/**
 * @return list<string>
 */
function titles(Notification $notification): array
{
    return array_map(static fn (Alert $alert): string => $alert->title, $notification->alerts);
}

describe('frequency', function (): void {
    it('names the day and the ISO week of a moment, in UTC', function (): void {
        $late = new DateTimeImmutable('2027-01-01 00:30:00', new DateTimeZone('Europe/Paris'));

        expect(DigestFrequency::Daily->period($late))->toBe('2026-12-31')
            ->and(DigestFrequency::Weekly->period($late))->toBe('2026-W53')
            ->and(DigestFrequency::Weekly->period(new DateTimeImmutable('2027-01-04 00:00:00 UTC')))->toBe('2027-W01');
    });
});

describe('digester', function (): void {
    it('sends every open finding the first time, whatever the severity of the channel, without calling anything new', function (): void {
        $kit = summaries();

        $outcomes = sum($kit, [open('a'), open('b', Severity::High), Finding::pass('c', 'fine'), open('d')->ignoredFor('Known.'), Finding::unknown('e', 'cannot tell')]);
        $sent = $kit->channel->sent[0];

        expect($outcomes)->toHaveCount(1)->and($outcomes[0]->status)->toBe(ChannelStatus::Sent)->and($outcomes[0]->digest)->toBeTrue()->and($outcomes[0]->alerts)->toBe(2)->and($outcomes[0]->reason)->toBe('')
            ->and(titles($sent))->toBe(['Problem b.', 'Problem a.'])
            ->and($sent->alerts[0]->key)->toBe('finding:b:high')->and($sent->alerts[0]->details)->toBe([])->and($sent->alerts[0]->fix)->toBeNull()
            ->and($sent->siteName)->toBe('My site')->and($sent->siteUrl)->toBe('https://example.com')->and($sent->id)->toBe('abcdef0123456789')
            ->and($sent->digest->frequency)->toBe(DigestFrequency::Weekly)->and($sent->digest->since)->toBeNull()
            ->and($sent->digest->new)->toBe(0)->and($sent->digest->resolved)->toBe([])->and($sent->digest->unverified)->toBe(1)
            ->and($kit->state->records['team']->open)->toBe(['b', 'a'])
            ->and($kit->state->records['team']->sentAt)->toEqual($kit->clock->now());
    });

    it('leaves what the immediate alerts remember alone, and counts in the hour', function (): void {
        $kit = summaries();
        sum($kit, [open('a')]);

        expect($kit->told->told)->toBe([])->and($kit->told->sent['team'])->toHaveCount(1)->and($kit->queue->items)->toBe([]);
    });

    it('is sent once a period, then says what changed', function (DigestFrequency $frequency, string $sameperiod, string $next): void {
        $kit = summaries($frequency);
        sum($kit, [open('stays'), open('goes')]);
        $first = $kit->clock->now();

        $kit->clock->advance($sameperiod);
        expect(sum($kit, [open('stays')]))->toBe([]);

        $kit->clock->advance($next);
        sum($kit, [open('stays'), Finding::pass('goes', 'It is fine now.'), open('fresh')]);
        $sent = $kit->channel->sent[1];

        expect(titles($sent))->toBe(['New: Problem fresh.', 'Problem stays.'])
            ->and($sent->digest->new)->toBe(1)->and($sent->digest->since)->toEqual($first)
            ->and($sent->digest->resolved)->toBe(['It is fine now.']);
    })->with([
        'daily' => [DigestFrequency::Daily, 'PT13H', 'PT1H'],
        'weekly: from a Wednesday to Monday' => [DigestFrequency::Weekly, 'P4D', 'P1D'],
    ]);

    it('sends the summary of a channel that is due after one that is not', function (): void {
        $daily = new FakeChannel('daily');
        $weekly = new FakeChannel('weekly');
        $clock = new FakeClock('2026-11-25 10:00:00');
        $ids = static fn (): string => 'abcdef0123456789';
        $notifier = new Notifier([$weekly, $daily], new InMemoryNotificationState, new InMemoryRetryQueue, $clock, new Backoff, 86400, 20, $ids);
        $digester = new Digester(['weekly' => DigestFrequency::Weekly, 'daily' => DigestFrequency::Daily], $notifier, new InMemoryDigestState, $clock, $ids);
        $digester->dispatch(new Report([open('a')]), 's', 'u');
        $clock->advance('P1D');

        expect($digester->dispatch(new Report([open('a')]), 's', 'u'))->toHaveCount(1)->and($daily->sent)->toHaveCount(2)->and($weekly->sent)->toHaveCount(1);
    });

    it('claims nothing about a check that could not run, and keeps it in mind', function (): void {
        $kit = summaries(DigestFrequency::Daily);
        sum($kit, [open('a'), open('gone'), open('aside')]);
        $kit->clock->advance('P1D');
        sum($kit, [Finding::unknown('a', 'cannot tell'), open('aside')->ignoredFor('Known.')]);

        expect($kit->channel->sent[1]->digest->resolved)->toBe([])->and($kit->channel->sent[1]->alerts)->toBe([])
            ->and($kit->state->records['team']->open)->toBe(['a']);

        $kit->clock->advance('P1D');
        sum($kit, [open('a')]);

        expect(titles($kit->channel->sent[2]))->toBe(['Problem a.']);
    });

    it('is built again at the next run when it did not go through', function (Delivery $failure): void {
        $channel = new FakeChannel('team');
        $channel->answers = [$failure];
        $kit = summaries(channel: $channel);

        $outcome = sum($kit, [open('a')])[0];

        expect($outcome->status)->toBe(ChannelStatus::Failed)->and($outcome->reason)->toBe('no.')->and($outcome->digest)->toBeTrue()
            ->and($kit->state->records)->toBe([])->and($kit->queue->items)->toBe([])->and($kit->told->sent)->toBe([])
            ->and(sum($kit, [open('a')])[0]->status)->toBe(ChannelStatus::Sent);
    })->with([Delivery::retry('no.', 60), Delivery::failed('no.')]);

    it('waits when the channel got its share for the hour', function (): void {
        $kit = summaries(rateLimit: 1);
        $kit->told->recordSent('team', $kit->clock->now());

        $outcome = sum($kit, [open('a')])[0];

        expect($outcome->status)->toBe(ChannelStatus::RateLimited)->and($outcome->alerts)->toBe(1)->and($outcome->digest)->toBeTrue()
            ->and($kit->channel->sent)->toBe([])->and($kit->state->records)->toBe([]);
    });

    it('says when it is asked for a channel that does not exist', function (): void {
        $outcome = summaries()->notifier->post('nobody', new Notification('i', 's', 'u', [], new DateTimeImmutable));

        expect($outcome->status)->toBe(ChannelStatus::Failed)->and($outcome->reason)->toBe('No channel is named "nobody".')->and($outcome->digest)->toBeTrue()->and($outcome->alerts)->toBe(0);
    });
});

describe('message', function (): void {
    /**
     * @param  list<Alert>  $alerts
     * @param  list<string>  $resolved
     */
    function digestOf(array $alerts, array $resolved = [], int $unverified = 0, ?string $since = '2026-11-18 10:00:00 UTC', int $new = 1): Notification
    {
        return new Notification('i', 'My site', 'https://example.com', $alerts, new DateTimeImmutable('2026-11-25 10:00:00 UTC'), new DigestSummary(DigestFrequency::Weekly, $since === null ? null : new DateTimeImmutable($since), $new, $resolved, $unverified));
    }

    it('counts in its subject', function (): void {
        expect(digestOf([new Alert('k', Severity::Low, 't')], ['a', 'b'])->subject())->toBe('[Hornet] My site: weekly security summary, 1 open finding (1 new, 2 now passing)')
            ->and(digestOf([], new: 0)->subject())->toBe('[Hornet] My site: weekly security summary, 0 open findings (0 new, 0 now passing)')
            ->and(digestOf([])->severity())->toBe(Severity::Info);
    });

    it('says that nothing is open', function (): void {
        expect(Text::lines(digestOf([], since: null)))->toBe(['First summary.', 'No open finding.']);
    });

    it('lists one line per finding, the most serious first, then what passes again and what was not verified', function (): void {
        $lines = Text::lines(digestOf([new Alert('a', Severity::Low, 'low', ['hidden'], 'hidden'), new Alert('b', Severity::High, 'New: high')], ["now\x07fine"], 2));

        expect($lines)->toBe(['Changes since 2026-11-18.', '[HIGH] New: high', '[LOW] low', 'Now passing: now fine', 'Checks that could not be verified: 2.']);
    });

    it('says that one check was not verified', function (): void {
        expect(Text::lines(digestOf([], unverified: 1)))->toContain('Checks that could not be verified: 1.');
    });

    it('stays short however much there is to say', function (): void {
        $long = str_repeat('x', 400);
        $lines = Text::lines(digestOf(array_fill(0, 27, new Alert('k', Severity::Low, $long)), array_fill(0, 8, $long)), 500);

        expect($lines)->toHaveCount(1 + 25 + 1 + 5 + 1)
            ->and($lines[26])->toBe('… and 2 more.')->and($lines[32])->toBe('… and 3 more now passing.')
            ->and(mb_strlen($lines[1]))->toBe(150 + mb_strlen('[LOW] '))->and(mb_strlen($lines[27]))->toBe(150 + mb_strlen('Now passing: '))
            ->and(mb_strlen(Text::lines(digestOf([new Alert('k', Severity::Low, $long)]), 80)[1]))->toBe(80 + mb_strlen('[LOW] '));
    });

    it('counts nothing more when everything is listed', function (): void {
        $lines = Text::lines(digestOf(array_fill(0, 25, new Alert('k', Severity::Low, 't')), array_fill(0, 5, 'r')));

        expect($lines)->toHaveCount(31)->and(implode("\n", $lines))->not->toContain('more');
    });

    it('is told apart from an alert on a webhook', function (): void {
        $http = new FakeHttpClient;
        $channel = new WebhookChannel('w', Severity::Low, $http, Secret::of('https://example.com/in'), Secret::of('k'), new FakeClock, false);
        $channel->send(digestOf([], ['fine'], 3));

        expect($http->lastJson())->toMatchArray(['event' => 'hornet.digest', 'alerts' => [], 'digest' => ['frequency' => 'weekly', 'since' => '2026-11-18T10:00:00+00:00', 'new' => 1, 'resolved' => ['fine'], 'unverified' => 3]]);

        $channel->send(digestOf([new Alert('finding:a:low', Severity::Low, 't')], since: null));
        expect($http->lastJson()['digest']['since'])->toBeNull()->and($http->lastJson()['alerts'])->toBe([['key' => 'finding:a:low', 'severity' => 'low', 'title' => 't', 'details' => [], 'fix' => null]]);

        $channel->send(new Notification('i', 's', 'u', [new Alert('k', Severity::Low, 't')], new DateTimeImmutable));
        expect($http->lastJson())->toMatchArray(['event' => 'hornet.alert'])->not->toHaveKey('digest');
    });
});

describe('settings and wiring', function (): void {
    function team(mixed $digest = null): array
    {
        return ['channels' => ['team' => ['type' => 'mail', 'to' => 'a@example.com', ...$digest === null ? [] : ['digest' => $digest]]]];
    }

    it('is off unless a channel asks', function (): void {
        $read = static fn (array $config): ?DigestFrequency => NotificationSettings::fromArray($config, new ArraySecrets)->channels[0]->digest;

        expect($read(team()))->toBeNull()->and($read(team('off')))->toBeNull()->and($read(team('daily')))->toBe(DigestFrequency::Daily)->and($read(team('weekly')))->toBe(DigestFrequency::Weekly);
    });

    it('refuses a frequency it does not know', function (mixed $value): void {
        expect(fn () => NotificationSettings::fromArray(team($value), new ArraySecrets))->toThrow(InvalidSettingsException::class, 'its "digest" must be off, daily or weekly.');
    })->with(['monthly', true, 7]);

    function wired(array $config, InMemoryDigestState $state, FakeMailer $mailer): NotificationService
    {
        $factory = new NotificationFactory(new FakeHttpClient, $mailer, new FakeClock, new InMemoryNotificationState, new InMemoryRetryQueue, new ArrayLock, $state);

        return $factory->service(Settings::fromArray(['notifications' => $config]), new FakeEnvironment(xmlRpc: true), 'My site', 'https://example.com', new Auditor(DefaultChecks::all()));
    }

    it('sends the summary with the run of the audit, after the alerts', function (): void {
        FakeSite::install();
        $state = new InMemoryDigestState;
        $mailer = new FakeMailer;
        $service = wired(team('weekly'), $state, $mailer);

        $outcomes = $service->run()->outcomes;

        expect($outcomes)->toHaveCount(2)->and($outcomes[0]->digest)->toBeFalse()->and($outcomes[1]->digest)->toBeTrue()
            ->and($mailer->mails)->toHaveCount(2)->and($state->records)->toHaveKey('team')
            ->and($service->channels()[0]->digest)->toBe('weekly')
            ->and($service->run()->outcomes)->toHaveCount(1);
    });

    it('changes nothing where no summary is asked for', function (): void {
        FakeSite::install();
        $state = new InMemoryDigestState;
        $service = wired(team(), $state, new FakeMailer);

        expect($service->run()->outcomes)->toHaveCount(1)->and($state->records)->toBe([])->and($service->channels()[0]->digest)->toBeNull();
    });

    it('shows on the command line which line is a summary, and which channel has one', function (): void {
        $kit = summaries();
        $service = new NotificationService(new Auditor(DefaultChecks::all()), new FakeEnvironment(xmlRpc: true), $kit->notifier, new ArrayLock, $kit->queue, 'My site', 'https://example.com', [new ChannelInfo('team', 'mail', Severity::Critical, 'weekly'), new ChannelInfo('chat', 'slack', Severity::High)], null, $kit->digester);
        $output = new RecordingOutput;
        $command = new NotifyCommand(fn () => $service, $output);

        $command->run();
        $command->status();

        expect(implode("\n", $output->lines))->toContain('team                 sent summary (')
            ->and($output->rows)->toBe([['channel' => 'team', 'type' => 'mail', 'min_severity' => 'critical', 'digest' => 'weekly'], ['channel' => 'chat', 'type' => 'slack', 'min_severity' => 'high', 'digest' => 'off']]);
    });

    it('shows in the settings of the screen', function (): void {
        Functions\when('translate')->returnArg(1);
        $row = static function (array $notifications): array {
            return array_values(array_filter(SettingsView::build(Settings::fromArray(['notifications' => $notifications])), static fn (array $row): bool => $row['key'] === 'notifications.digest'))[0];
        };

        expect($row(team()))->toMatchArray(['group' => 'Notifications', 'label' => 'Periodic summary', 'on' => false, 'detail' => ''])
            ->and($row(team('daily')))->toMatchArray(['on' => true, 'detail' => '1 channel']);
    });
});

describe('what the last summary was', function (): void {
    beforeEach(function (): void {
        $this->site = FakeSite::install();
    });

    it('is kept for each channel, in an option that no page loads', function (): void {
        $state = new OptionDigestState;
        $at = new DateTimeImmutable('2026-11-25 10:00:00', new DateTimeZone('UTC'));

        expect($state->last('team'))->toBeNull();

        $state->record('team', new DigestRecord($at, ['a', 'b']));
        $state->record('other', new DigestRecord($at, []));

        expect($state->last('team')?->open)->toBe(['a', 'b'])->and($state->last('team')?->sentAt->format('c'))->toBe('2026-11-25T10:00:00+00:00')
            ->and($state->last('other')?->open)->toBe([])
            ->and($this->site->autoload['hornet_digest_state'])->toBeFalse();
    });

    it('is forgotten when what is stored is damaged', function (mixed $stored): void {
        $this->site->options['hornet_digest_state'] = $stored;

        expect((new OptionDigestState)->last('team'))->toBeNull();
    })->with([
        'not an array' => ['nonsense'],
        'an entry that is not one' => [['team' => 'x']],
        'no time' => [['team' => ['open' => []]]],
        'a time as text' => [['team' => ['at' => '1', 'open' => []]]],
        'no list' => [['team' => ['at' => 1]]],
    ]);

    it('keeps only the names of checks', function (): void {
        $this->site->options['hornet_digest_state'] = ['team' => ['at' => 0, 'open' => [3 => 'a', 4 => 5]]];

        expect((new OptionDigestState)->last('team')?->open)->toBe(['a']);
    });
});
