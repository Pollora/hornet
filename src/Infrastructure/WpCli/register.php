<?php

declare(strict_types=1);

use Pollora\Hornet\Application\Csp\CspReports;
use Pollora\Hornet\Application\Login\Unlocker;
use Pollora\Hornet\Application\Notification\NotificationService;
use Pollora\Hornet\Application\Scan\Scanner;
use Pollora\Hornet\Domain\Audit\Report;
use Pollora\Hornet\Domain\Journal\Journal;
use Pollora\Hornet\Infrastructure\Clock\SystemClock;
use Pollora\Hornet\Infrastructure\Config\SettingsLoader;
use Pollora\Hornet\Infrastructure\Login\TransientAttemptStore;
use Pollora\Hornet\Infrastructure\Notification\NotificationFactory;
use Pollora\Hornet\Infrastructure\WordPress\AuditorFactory;
use Pollora\Hornet\Infrastructure\WordPress\Journal\JournalSchema;
use Pollora\Hornet\Infrastructure\WordPress\Journal\TableJournal;
use Pollora\Hornet\Infrastructure\WordPress\NetworkScan;
use Pollora\Hornet\Infrastructure\WordPress\OptionCspReportStore;
use Pollora\Hornet\Infrastructure\WordPress\ScannerFactory;
use Pollora\Hornet\Infrastructure\WordPress\WordPressEnvironment;
use Pollora\Hornet\Infrastructure\WpCli\CspCommand;
use Pollora\Hornet\Infrastructure\WpCli\HornetCommand;
use Pollora\Hornet\Infrastructure\WpCli\JournalCommand;
use Pollora\Hornet\Infrastructure\WpCli\NotifyCommand;
use Pollora\Hornet\Infrastructure\WpCli\ScanCommand;
use Pollora\Hornet\Infrastructure\WpCli\ServerConfigCommand;
use Pollora\Hornet\Infrastructure\WpCli\UnlockCommand;
use Pollora\Hornet\Infrastructure\WpCli\WpCliOutput;

/*
 * Loaded by Composer's `autoload.files`: it declares `wp hornet` when the
 * process is WP-CLI, and does nothing anywhere else.
 *
 * A classic install requires the autoloader at the top of wp-config.php: nothing of
 * WordPress exists then. Everything that needs it goes inside a closure.
 */

// @codeCoverageIgnoreStart
if (defined('WP_CLI') && WP_CLI && class_exists('WP_CLI')) {
    WP_CLI::add_command('hornet', new HornetCommand(
        static function (): Report {
            $settings = SettingsLoader::load(get_current_blog_id());

            return AuditorFactory::forWordPress($settings)->run(new WordPressEnvironment($settings));
        },
        new WpCliOutput,
    ));

    WP_CLI::add_command('hornet notify', new NotifyCommand(
        static function (): ?NotificationService {
            $settings = SettingsLoader::load(get_current_blog_id());

            return $settings->notifications->channels === [] && $settings->notifications->unavailable === []
                ? null
                : NotificationFactory::forWordPress()->service($settings, new WordPressEnvironment($settings), get_bloginfo('name'), home_url());
        },
        new WpCliOutput,
    ));

    WP_CLI::add_command('hornet scan', new ScanCommand(
        static function (): ?Scanner {
            $settings = SettingsLoader::load(get_current_blog_id());

            // The scan asks WordPress.org: it does nothing while Hornet is off
            return $settings->enabled ? ScannerFactory::forWordPress($settings) : null;
        },
        new WpCliOutput,
        NetworkScan::refusal(...),
    ));

    WP_CLI::add_command('hornet journal', new JournalCommand(
        static fn (): Journal => new TableJournal,
        JournalSchema::drop(...),
        static fn (): int => SettingsLoader::load(get_current_blog_id())->journal->retentionDays,
        new SystemClock,
        new WpCliOutput,
    ));

    WP_CLI::add_command('hornet csp', new CspCommand(
        static fn (): CspReports => new CspReports(new OptionCspReportStore, new SystemClock, SettingsLoader::load(get_current_blog_id())->headers->csp->reportRetentionDays ?? 30),
        static fn (): bool => SettingsLoader::load(get_current_blog_id())->headers->collectsReports(),
        new WpCliOutput,
    ));

    WP_CLI::add_command('hornet server-config', new ServerConfigCommand(
        static fn (): string => (string) parse_url(wp_get_upload_dir()['baseurl'], PHP_URL_PATH),
        new WpCliOutput,
    ));

    WP_CLI::add_command('hornet unlock', new UnlockCommand(
        // Built when the command runs: WordPress, and its salts, are not loaded yet
        static fn (): Unlocker => new Unlocker(new TransientAttemptStore, wp_salt('auth').'hornet-login'),
        new WpCliOutput,
    ));
}

// @codeCoverageIgnoreEnd
