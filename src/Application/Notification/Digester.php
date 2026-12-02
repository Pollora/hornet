<?php

declare(strict_types=1);

namespace Pollora\Hornet\Application\Notification;

use Closure;
use Pollora\Hornet\Application\I18n\FindingTranslator;
use Pollora\Hornet\Domain\Audit\Finding;
use Pollora\Hornet\Domain\Audit\Outcome;
use Pollora\Hornet\Domain\Audit\Report;
use Pollora\Hornet\Domain\Clock;
use Pollora\Hornet\Domain\I18n\Translator;
use Pollora\Hornet\Domain\Notification\Alert;
use Pollora\Hornet\Domain\Notification\DigestFrequency;
use Pollora\Hornet\Domain\Notification\DigestRecord;
use Pollora\Hornet\Domain\Notification\DigestState;
use Pollora\Hornet\Domain\Notification\DigestSummary;
use Pollora\Hornet\Domain\Notification\Notification;

/**
 * The periodic summary of a channel: every open finding, whatever the channel's severity and cooldown, with what is new and
 * what passes again since the last one.
 *
 * It rides on the audit: the first run of a new day or week sends it. It is never queued: a summary that does not go through is
 * built again, from fresh findings, at the next run. It changes nothing in what the immediate alerts remember.
 *
 * @internal
 */
final readonly class Digester
{
    /**
     * @param  array<string, DigestFrequency>  $channels  the channels that want a summary, by name
     * @param  Closure(): string  $ids  makes the identifier of a message
     */
    public function __construct(
        private array $channels,
        private Notifier $notifier,
        private DigestState $state,
        private Clock $clock,
        private Closure $ids,
        private ?Translator $translator = null,
    ) {}

    /**
     * Sends the summaries that are due.
     *
     * @return list<ChannelOutcome> one per channel whose summary was due
     */
    public function dispatch(Report $report, string $siteName, string $siteUrl): array
    {
        $outcomes = [];
        $now = $this->clock->now();

        foreach ($this->channels as $channel => $frequency) {
            $last = $this->state->last($channel);

            if ($last instanceof DigestRecord && $frequency->period($last->sentAt) === $frequency->period($now)) {
                continue;
            }

            $outcomes[] = $this->summarise($channel, $frequency, $last, $report, $siteName, $siteUrl);
        }

        return $outcomes;
    }

    private function summarise(string $channel, DigestFrequency $frequency, ?DigestRecord $last, Report $report, string $siteName, string $siteUrl): ChannelOutcome
    {
        $now = $this->clock->now();
        $before = $last->open ?? [];
        $new = [];
        $known = [];
        $open = [];

        foreach ($report->open() as $finding) {
            $open[] = $finding->checkId;

            if ($last instanceof DigestRecord && ! in_array($finding->checkId, $before, true)) {
                $new[] = $this->alert($finding, 'New: ');
            } else {
                $known[] = $this->alert($finding, '');
            }
        }

        $resolved = [];

        foreach ($before as $id) {
            $finding = $report->find($id);

            if ($finding?->outcome === Outcome::Pass) {
                $resolved[] = FindingTranslator::summary($finding, $this->translator);
            } elseif ($finding?->outcome === Outcome::Unknown) {
                // Not verified is not gone: it stays in mind until the check gives a verdict again
                $open[] = $id;
            }
        }

        $summary = new DigestSummary($frequency, $last?->sentAt, count($new), $resolved, $report->counts()['unknown']);
        $outcome = $this->notifier->post($channel, new Notification(($this->ids)(), $siteName, $siteUrl, [...$new, ...$known], $now, $summary));

        if ($outcome->status === ChannelStatus::Sent) {
            $this->state->record($channel, new DigestRecord($now, $open));
        }

        return $outcome;
    }

    /** One line of the summary: the details and the fix stay in the immediate alert and on the screen. */
    private function alert(Finding $finding, string $mark): Alert
    {
        return new Alert('finding:'.$finding->checkId.':'.$finding->severity->value, $finding->severity, $mark.FindingTranslator::summary($finding, $this->translator));
    }
}
