<?php

declare(strict_types=1);

namespace Pollora\Hornet\Application;

use Pollora\Hornet\Application\Scan\AbandonedPluginsTask;
use Pollora\Hornet\Application\Scan\ComposerVulnerabilitiesTask;
use Pollora\Hornet\Application\Scan\CoreIntegrityTask;
use Pollora\Hornet\Application\Scan\DatabaseScriptsTask;
use Pollora\Hornet\Application\Scan\ExposedFilesTask;
use Pollora\Hornet\Application\Scan\KnownVulnerabilitiesTask;
use Pollora\Hornet\Application\Scan\PluginIntegrityTask;
use Pollora\Hornet\Application\Scan\PostQuantumTlsTask;
use Pollora\Hornet\Application\Scan\SecurityHeadersTask;
use Pollora\Hornet\Application\Scan\SuspiciousFilesTask;
use Pollora\Hornet\Domain\Audit\Check;
use Pollora\Hornet\Domain\Audit\Checks\AdminAccountCheck;
use Pollora\Hornet\Domain\Audit\Checks\ApplicationPasswordsCheck;
use Pollora\Hornet\Domain\Audit\Checks\ConfigPermissionsCheck;
use Pollora\Hornet\Domain\Audit\Checks\DebugModeCheck;
use Pollora\Hornet\Domain\Audit\Checks\DormantAdministratorsCheck;
use Pollora\Hornet\Domain\Audit\Checks\FileEditorCheck;
use Pollora\Hornet\Domain\Audit\Checks\FileModsCheck;
use Pollora\Hornet\Domain\Audit\Checks\HttpsCheck;
use Pollora\Hornet\Domain\Audit\Checks\InactiveExtensionsCheck;
use Pollora\Hornet\Domain\Audit\Checks\LaravelDebugbarCheck;
use Pollora\Hornet\Domain\Audit\Checks\LaravelKeyCheck;
use Pollora\Hornet\Domain\Audit\Checks\LoginProtectionCheck;
use Pollora\Hornet\Domain\Audit\Checks\NewAdministratorsCheck;
use Pollora\Hornet\Domain\Audit\Checks\OpenRegistrationCheck;
use Pollora\Hornet\Domain\Audit\Checks\PhpErrorDisplayCheck;
use Pollora\Hornet\Domain\Audit\Checks\PhpVersionCheck;
use Pollora\Hornet\Domain\Audit\Checks\SaltsCheck;
use Pollora\Hornet\Domain\Audit\Checks\ScanResultCheck;
use Pollora\Hornet\Domain\Audit\Checks\TwoFactorCheck;
use Pollora\Hornet\Domain\Audit\Checks\TwoFactorCoverageCheck;
use Pollora\Hornet\Domain\Audit\Checks\UpdatesCheck;
use Pollora\Hornet\Domain\Audit\Checks\UserEnumerationCheck;
use Pollora\Hornet\Domain\Audit\Checks\WordPressUpdateCheck;
use Pollora\Hornet\Domain\Audit\Checks\XmlRpcCheck;
use Pollora\Hornet\Domain\Audit\LaravelApplication;
use Pollora\Hornet\Domain\I18n\Message;

/**
 * The checks that ship with the package, in the order a person should read them: the configuration first, then the accounts.
 *
 * @internal
 */
final class DefaultChecks
{
    /**
     * @param  LaravelApplication|null  $application  the Laravel application around WordPress (Pollora): its checks exist only then
     * @param  bool  $packages  whether the owner opted in to the lookup of the Composer packages
     * @param  bool  $userEnumeration  whether `hardening.user_enumeration` is on, which the check mentions when Portcullis makes it moot
     * @return list<Check>
     */
    public static function all(bool $vulnerabilities = false, ?LaravelApplication $application = null, bool $packages = false, bool $userEnumeration = false): array
    {
        return [
            new SaltsCheck,
            new DebugModeCheck($application),
            // Laravel turns the display of PHP errors off itself: on Pollora its own checks take that place
            ...($application instanceof LaravelApplication ? [new LaravelKeyCheck($application), new LaravelDebugbarCheck($application)] : [new PhpErrorDisplayCheck]),
            new HttpsCheck,
            new FileEditorCheck,
            new FileModsCheck,
            new ConfigPermissionsCheck,
            new PhpVersionCheck,
            new WordPressUpdateCheck,
            UpdatesCheck::plugins(),
            UpdatesCheck::themes(),
            InactiveExtensionsCheck::plugins(),
            InactiveExtensionsCheck::themes(),
            new XmlRpcCheck,
            new UserEnumerationCheck($userEnumeration),
            new AdminAccountCheck,
            new OpenRegistrationCheck,
            new LoginProtectionCheck,
            new TwoFactorCheck,
            new TwoFactorCoverageCheck,
            new ApplicationPasswordsCheck,
            new NewAdministratorsCheck,
            new DormantAdministratorsCheck,
            // What the last scan found: the audit reads it and never scans
            new ScanResultCheck(CoreIntegrityTask::ID, Message::mark('WordPress core files')),
            new ScanResultCheck(PluginIntegrityTask::ID, Message::mark('Plugin files')),
            new ScanResultCheck(AbandonedPluginsTask::ID, Message::mark('Closed or abandoned plugins')),
            new ScanResultCheck(PluginIntegrityTask::THEMES_ID, Message::mark('Theme files')),
            new ScanResultCheck(SuspiciousFilesTask::ID, Message::mark('Suspicious files')),
            new ScanResultCheck(DatabaseScriptsTask::ID, Message::mark('Scripts in the database')),
            new ScanResultCheck(ExposedFilesTask::ID, Message::mark('Files given away by the site')),
            new ScanResultCheck(SecurityHeadersTask::ID, Message::mark('Security headers')),
            new ScanResultCheck(PostQuantumTlsTask::ID, Message::mark('Post-quantum key exchange')),
            // Only when the owner opted in: without it the scan never asks, and the check would be "not scanned" for ever
            ...($vulnerabilities ? [new ScanResultCheck(KnownVulnerabilitiesTask::ID, Message::mark('Known vulnerabilities'))] : []),
            ...($packages ? [new ScanResultCheck(ComposerVulnerabilitiesTask::ID, Message::mark('Known vulnerabilities in Composer packages'))] : []),
        ];
    }
}
