<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\WordPress\Admin;

use Pollora\Hornet\Application\Admin\StatusView;
use Pollora\Hornet\Application\Audit\SetAsideService;
use Pollora\Hornet\Application\Csp\CspReports;
use Pollora\Hornet\Application\Journal\JournalRecorder;
use Pollora\Hornet\Application\Notification\ChannelStatus;
use Pollora\Hornet\Application\Scan\ScanJob;
use Pollora\Hornet\Domain\Audit\Check;
use Pollora\Hornet\Domain\Audit\Component;
use Pollora\Hornet\Domain\Audit\Environment;
use Pollora\Hornet\Domain\Audit\Finding;
use Pollora\Hornet\Domain\Audit\SetAside;
use Pollora\Hornet\Domain\Csp\CspCount;
use Pollora\Hornet\Domain\Exceptions\InvalidSettingsException;
use Pollora\Hornet\Domain\Exceptions\JournalException;
use Pollora\Hornet\Domain\Exceptions\SetAsideException;
use Pollora\Hornet\Domain\I18n\Message;
use Pollora\Hornet\Domain\Journal\Event;
use Pollora\Hornet\Domain\Journal\EventTypes;
use Pollora\Hornet\Domain\Journal\JournalQuery;
use Pollora\Hornet\Domain\Journal\Source;
use Pollora\Hornet\Domain\Scan\ScanSnapshot;
use Pollora\Hornet\Domain\Scan\ScanState;
use Pollora\Hornet\Infrastructure\Clock\SystemClock;
use Pollora\Hornet\Infrastructure\Config\ChannelSpec;
use Pollora\Hornet\Infrastructure\Config\JournalSettings;
use Pollora\Hornet\Infrastructure\Config\Settings;
use Pollora\Hornet\Infrastructure\Config\SettingsLoader;
use Pollora\Hornet\Infrastructure\Notification\NotificationFactory;
use Pollora\Hornet\Infrastructure\WordPress\AuditorFactory;
use Pollora\Hornet\Infrastructure\WordPress\I18n\WpTranslator;
use Pollora\Hornet\Infrastructure\WordPress\Journal\NetworkJournal;
use Pollora\Hornet\Infrastructure\WordPress\Journal\TableJournal;
use Pollora\Hornet\Infrastructure\WordPress\OptionCspReportStore;
use Pollora\Hornet\Infrastructure\WordPress\OptionScanStore;
use Pollora\Hornet\Infrastructure\WordPress\OptionSetAsideStore;
use Pollora\Hornet\Infrastructure\WordPress\ScanModule;
use Pollora\Hornet\Infrastructure\WordPress\ScannerFactory;

/**
 * What the screen asks of the site, in one place: where it stands, the journal, setting a finding aside, a test message.
 *
 * The routes check who is asking; this does the work. It reads and writes nothing of the site's settings.
 *
 * @internal
 *
 * @phpstan-import-type FindingRow from StatusView
 */
final readonly class AdminBackend
{
    public function __construct(
        private Settings $settings,
        private Environment $environment,
        private ScanJob $job,
        private ?JournalRecorder $recorder,
    ) {}

    /**
     * The audit, the last scan, the settings, the channels. It runs the audit, which is not instant.
     *
     * @return array{counts: array<string, int>, score: array<string, mixed>, worst: ?string, findings: list<FindingRow>, scan: array<string, mixed>, settings: mixed, channels: list<array{name: string, type: string, min_severity: string}>, network: bool, journal: array{enabled: bool, retention_days: int}, csp: array{collect: bool, retention_days: int, discarded: int, entries: list<array{directive: string, blocked: string, count: int, first_seen: int, last_seen: int}>}}
     */
    public function status(): array
    {
        $auditor = AuditorFactory::forWordPress($this->settings);
        $labels = [];

        foreach ($auditor->checks() as $check) {
            $labels[$check->id()] = $check->label();
        }

        $view = StatusView::build($auditor->run($this->environment), $labels, (new OptionScanStore)->last(), $this->state(), (new SystemClock)->now(), ScannerFactory::forWordPress($this->settings)?->tasks() ?? [], (new OptionSetAsideStore)->all(), array_keys($this->settings->ignored), WpTranslator::forPackage());

        return [
            ...$view,
            'scan' => [...$view['scan'], ...$this->cron()],
            'settings' => SettingsView::build($this->settings, WpTranslator::forPackage(), $this->environment->isActive(Component::PortcullisAccounts)),
            // By name and kind only: where a channel goes is a secret
            'channels' => array_map(static fn (ChannelSpec $channel): array => ['name' => $channel->name, 'type' => $channel->type->value, 'min_severity' => $channel->minSeverity->value], $this->settings->notifications->channels),
            'network' => is_multisite(),
            'journal' => ['enabled' => $this->settings->journal->enabled, 'retention_days' => $this->settings->journal->retentionDays],
            'csp' => $this->cspReports(),
        ];
    }

    /**
     * What browsers reported of the Content-Security-Policy of this site, counted.
     *
     * @return array{collect: bool, retention_days: int, discarded: int, entries: list<array{directive: string, blocked: string, count: int, first_seen: int, last_seen: int}>}
     */
    private function cspReports(): array
    {
        $reports = new CspReports(new OptionCspReportStore, new SystemClock, $this->settings->headers->csp->reportRetentionDays ?? 30);
        $tally = $reports->current();

        return [
            'collect' => $this->settings->headers->collectsReports(),
            'retention_days' => $reports->retentionDays,
            'discarded' => $tally->discarded,
            'entries' => array_map(static fn (CspCount $one): array => $one->toArray(), $tally->counts()),
        ];
    }

    /**
     * One page of the journal, the newest first.
     *
     * @param  array{type?: string, source?: string, user?: int, page?: int, per_page?: int}  $params
     * @return array<string, mixed>
     */
    public function journal(array $params): array
    {
        if (! $this->settings->journal->enabled) {
            return ['enabled' => false, 'events' => [], 'total' => 0, 'page' => 1, 'pages' => 1, 'types' => EventTypes::groups()];
        }

        $perPage = max(1, min(100, (int) ($params['per_page'] ?? 25)));
        $page = max(1, (int) ($params['page'] ?? 1));
        $type = isset($params['type']) && $params['type'] !== '' ? $params['type'] : null;
        $source = isset($params['source']) && $params['source'] !== '' ? Source::tryFrom($params['source']) : null;
        $user = isset($params['user']) && (int) $params['user'] > 0 ? (int) $params['user'] : null;
        $journal = new TableJournal;
        $total = $journal->count(new JournalQuery($type, $source, $user));
        $events = $journal->find(new JournalQuery($type, $source, $user, null, $perPage, ($page - 1) * $perPage));

        return [
            'enabled' => true,
            'events' => array_map(static fn (Event $event): array => $event->toArray(), $events),
            'total' => $total,
            'page' => $page,
            'pages' => max(1, (int) ceil($total / $perPage)),
            'types' => EventTypes::groups(),
            'retention_days' => $this->settings->journal->retentionDays,
        ];
    }

    /**
     * One page of the journals of the sites of a network, read together, the newest first. Whether a site keeps a journal is
     * its own setting: the one of the site that serves this request says nothing of the others.
     *
     * @param  array{type?: string, source?: string, user?: int, site?: int, page?: int, per_page?: int}  $params
     * @return array<string, mixed>
     *
     * @throws JournalException
     * @throws InvalidSettingsException
     */
    public function networkJournal(array $params): array
    {
        $type = isset($params['type']) && $params['type'] !== '' ? $params['type'] : null;
        $source = isset($params['source']) && $params['source'] !== '' ? Source::tryFrom($params['source']) : null;
        $user = isset($params['user']) && (int) $params['user'] > 0 ? (int) $params['user'] : null;

        $view = (new NetworkJournal(new SystemClock, static fn (int $site): JournalSettings => SettingsLoader::load($site)->journal))
            ->read(new JournalQuery($type, $source, $user), max(0, (int) ($params['site'] ?? 0)), (int) ($params['page'] ?? 1), (int) ($params['per_page'] ?? 25));

        return [
            ...$view,
            // Off everywhere is said as such: it is not a journal that holds nothing
            'enabled' => $this->settings->journal->enabled || $view['sites'] !== [] || $view['unreadable'] !== [],
            'events' => array_map(static fn (array $of): array => [...$of[1]->toArray(), 'site' => $of[0]], $view['events']),
            'sites' => array_map(static fn (int $id, string $name): array => ['id' => $id, 'name' => $name], array_keys($view['sites']), $view['sites']),
            'unreadable' => array_map(static fn (int $id): string => $view['sites'][$id] ?? '#'.$id, $view['unreadable']),
            'types' => EventTypes::groups(),
        ];
    }

    /**
     * What the screen needs to say why a scan does not start: whether the task that was asked for is overdue, and who should run it.
     *
     * @return array{overdue: bool, cron: array{disabled: bool, url: string}}
     */
    private function cron(): array
    {
        $at = wp_next_scheduled(ScanModule::NOW_HOOK);

        return [
            'overdue' => is_int($at) && $at < time() - 75 && ! $this->scannedSince($at),
            'cron' => ['disabled' => defined('DISABLE_WP_CRON') && DISABLE_WP_CRON, 'url' => site_url('wp-cron.php')],
        ];
    }

    /**
     * Where the scan stands. A scan that was waiting and that another way answered (`wp hornet scan`) is not waited for any more:
     * its event may stay in the cron for ever, on the very sites where nothing runs it.
     */
    public function state(): ScanState
    {
        $state = $this->job->state();

        return $state->status === ScanState::QUEUED && $this->scannedSince($state->since) ? ScanState::idle() : $state;
    }

    private function scannedSince(int $moment): bool
    {
        $last = (new OptionScanStore)->last();

        return $last instanceof ScanSnapshot && $last->at->getTimestamp() >= $moment;
    }

    /**
     * Asks for a scan, which the cron runs: it does not wait for it.
     *
     * @return array{queued: bool, reason?: string, state: array<string, mixed>}
     */
    public function requestScan(): array
    {
        if ($this->state()->isActive(time())) {
            return ['queued' => false, 'reason' => Message::of('A scan is already in progress.')->render(WpTranslator::forPackage()), 'state' => $this->state()->toArray()];
        }

        $this->job->queued();
        wp_schedule_single_event(time(), ScanModule::NOW_HOOK);
        // The cron is started now rather than at the next visit; with DISABLE_WP_CRON the system cron picks the event up
        spawn_cron();

        return ['queued' => true, 'state' => ScanState::fromArray($this->job->state()->toArray())->toArray()];
    }

    /**
     * @throws SetAsideException
     */
    public function setAside(string $check, string $reason, string $via = ''): SetAside
    {
        $user = wp_get_current_user();

        return $this->service($via)->setAside($check, $reason, $user->ID, $user->user_login);
    }

    /**
     * @throws SetAsideException
     */
    public function restore(string $check, string $via = ''): void
    {
        $this->service($via)->restore($check);
    }

    /**
     * @return array{status: string, reason: string}|null null when there is no such channel
     */
    public function testChannel(string $name): ?array
    {
        foreach ($this->settings->notifications->unavailable as $channel) {
            if ($channel->name === $name) {
                return ['status' => ChannelStatus::Failed->value, 'reason' => $channel->reason->render(WpTranslator::forPackage())];
            }
        }

        if (! in_array($name, array_map(static fn (ChannelSpec $channel): string => $channel->name, $this->settings->notifications->channels), true)) {
            return null;
        }

        $outcome = NotificationFactory::forWordPress()->service($this->settings, $this->environment, get_bloginfo('name'), home_url())->test($name);

        return ['status' => $outcome->status->value, 'reason' => $outcome->reason];
    }

    private function service(string $via = ''): SetAsideService
    {
        $auditor = AuditorFactory::forWordPress($this->settings);

        return new SetAsideService(
            new OptionSetAsideStore,
            new SystemClock,
            static fn (): array => array_map(static fn (Check $check): string => $check->id(), $auditor->checks()),
            fn (): array => array_map(static fn (Finding $finding): string => $finding->checkId, $auditor->run($this->environment)->open()),
            fn (): array => array_keys($this->settings->ignored),
            fn (string $type, string $subject, array $details): bool => $this->recorder?->record($type, $subject, $via === '' ? $details : [...$details, 'via' => $via]) ?? false,
        );
    }
}
