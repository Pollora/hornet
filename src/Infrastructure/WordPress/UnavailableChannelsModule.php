<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\WordPress;

use Pollora\Hornet\Domain\I18n\Message;
use Pollora\Hornet\Domain\I18n\Translator;
use Pollora\Hornet\Infrastructure\Config\UnavailableChannel;

/**
 * A notification channel whose secret is missing is left out while the rest of Hornet stays on: that must not stay quiet.
 *
 * Attached whether or not the Site Health tests of the audit are on: nothing else says that nobody is being told.
 *
 * @internal
 */
final readonly class UnavailableChannelsModule implements Module
{
    /**
     * @param  list<UnavailableChannel>  $channels
     */
    public function __construct(
        private array $channels,
        private ?Translator $translator = null,
    ) {}

    public function register(HookRegistrar $hooks): void
    {
        $hooks->addFilter('site_status_tests', $this->tests(...));
    }

    /**
     * @param  array<string, mixed>  $tests
     * @return array<string, mixed>
     */
    public function tests(array $tests): array
    {
        $direct = is_array($tests['direct'] ?? null) ? $tests['direct'] : [];
        $direct['hornet_notification_channels'] = [
            'label' => 'Hornet: '.Message::of('Notification channels')->render($this->translator),
            'test' => $this->result(...),
        ];
        $tests['direct'] = $direct;

        return $tests;
    }

    /**
     * @return array<string, mixed>
     */
    public function result(): array
    {
        $count = count($this->channels);
        $lines = array_map(
            fn (UnavailableChannel $channel): string => '<li>'.esc_html($channel->name.': '.$channel->reason->render($this->translator)).'</li>',
            $this->channels,
        );

        return [
            'label' => Message::plural('Hornet cannot use %d notification channel', 'Hornet cannot use %d notification channels', $count, $count)->render($this->translator),
            'status' => 'critical',
            'badge' => ['label' => Message::of('Security')->render($this->translator), 'color' => 'red'],
            'description' => '<p>'.esc_html(Message::of('Nothing is sent there until the missing value is back. The rest of Hornet is not affected.')->render($this->translator)).'</p><ul>'.implode('', $lines).'</ul>',
            'actions' => '',
            'test' => 'hornet_notification_channels',
        ];
    }
}
