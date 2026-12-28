<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\Hornet\Application\Journal\FloodGuard;
use Pollora\Hornet\Application\Journal\JournalRecorder;
use Pollora\Hornet\Domain\Audit\Checks\TwoFactorCheck;
use Pollora\Hornet\Domain\Audit\Checks\TwoFactorCoverageCheck;
use Pollora\Hornet\Domain\Audit\Component;
use Pollora\Hornet\Domain\Audit\Outcome;
use Pollora\Hornet\Domain\Journal\Event;
use Pollora\Hornet\Infrastructure\Config\AccountSettings;
use Pollora\Hornet\Infrastructure\Config\Settings;
use Pollora\Hornet\Infrastructure\WordPress\Journal\TwoFactorJournalModule;
use Pollora\Hornet\Infrastructure\WordPress\TwoFactorEnrollment;
use Pollora\Hornet\Infrastructure\WordPress\TwoFactorGateModule;
use Pollora\Hornet\Infrastructure\WordPress\WordPressEnvironment;
use Pollora\Hornet\Tests\Fixtures\FakeClock;
use Pollora\Hornet\Tests\Fixtures\FakeEnvironment;
use Pollora\Hornet\Tests\Fixtures\FakeRequestContext;
use Pollora\Hornet\Tests\Fixtures\InMemoryJournal;
use Pollora\Hornet\Tests\Fixtures\InMemoryWindowCounter;
use Pollora\Hornet\Tests\Fixtures\MutationWordPressHooks;
use Pollora\Portcullis\TwoFactor;

function portcullisOn(array $enrolled = [], array $required = []): void
{
    TwoFactor::$enabled = true;
    TwoFactor::$enrolled = $enrolled;
    TwoFactor::$requiredRoles = $required;
}

function portcullisGate(array $roles, array &$sent): TwoFactorGateModule
{
    return new TwoFactorGateModule(
        AccountSettings::fromConfig(['two_factor' => ['require_roles' => $roles]]),
        new TwoFactorEnrollment,
        new FakeClock,
        static function (string $url) use (&$sent): void {
            $sent[] = $url;
        },
        static fn (): object => (object) ['ID' => 7, 'roles' => ['editor']],
    );
}

beforeEach(function (): void {
    Functions\when('is_multisite')->justReturn(false);
    Functions\when('wp_doing_ajax')->justReturn(false);
    Functions\when('wp_doing_cron')->justReturn(false);
    Functions\when('admin_url')->alias(static fn (string $path = ''): string => 'https://example.com/wp-admin/'.$path);
    Functions\when('esc_url')->returnArg();
});

it('counts an account enrolled in Portcullis only while Portcullis asks for the factor', function (): void {
    TwoFactor::$enrolled = [7];

    expect((new TwoFactorEnrollment)->enrolled(7))->toBeFalse();

    portcullisOn([7]);

    expect((new TwoFactorEnrollment)->enrolled(7))->toBeTrue()
        ->and((new TwoFactorEnrollment)->enrolled(8))->toBeFalse()
        ->and((new TwoFactorEnrollment)->available())->toBeTrue();
});

it('leaves the roles Portcullis requires to Portcullis', function (): void {
    portcullisOn(required: ['editor']);
    $sent = [];

    portcullisGate(['editor'], $sent)->gate();

    expect($sent)->toBe([]);
});

it('keeps covering a role Portcullis does not require, and sends it to the setup of Portcullis', function (): void {
    portcullisOn(required: ['administrator']);
    $sent = [];

    $gate = portcullisGate(['editor'], $sent);
    $gate->gate();
    ob_start();
    $gate->notice();
    $notice = (string) ob_get_clean();

    expect($sent)->toBe(['https://example.com/wp-login.php?action=portcullis_security'])
        ->and($notice)->toContain('Your role must set up two-factor authentication. <a href="https://example.com/wp-login.php?action=portcullis_security">')
        ->not->toContain('below');
});

it('lets in who has set the factor up in Portcullis', function (): void {
    portcullisOn([7]);
    $sent = [];

    portcullisGate(['editor'], $sent)->gate();

    expect($sent)->toBe([]);
});

it('knows whether Portcullis asks for the factor, and which roles only Hornet requires', function (): void {
    $environment = new WordPressEnvironment(Settings::fromArray(['two_factor' => ['require_roles' => ['editor', 'shop_manager']]]));

    expect($environment->isActive(Component::PortcullisTwoFactor))->toBeFalse()
        ->and($environment->twoFactorRolesRequiredByHornetOnly())->toBe([]);

    portcullisOn(required: ['editor']);

    expect($environment->isActive(Component::PortcullisTwoFactor))->toBeTrue()
        ->and($environment->twoFactorRolesRequiredByHornetOnly())->toBe(['shop_manager'])
        ->and((new WordPressEnvironment)->twoFactorRolesRequiredByHornetOnly())->toBe([]);
});

it('looks for accounts without a factor among the roles of both', function (array $config, array $required, array $roles): void {
    $query = null;
    Functions\when('get_users')->alias(function (array $arguments) use (&$query): array {
        $query = $arguments;

        return ['1', '2'];
    });
    portcullisOn([2], $required);

    expect((new WordPressEnvironment(Settings::fromArray($config)))->usersWithoutTwoFactor())->toBe([1])
        ->and($query['role__in'])->toBe($roles);
})->with([
    'those of Portcullis' => [[], ['editor'], ['editor']],
    'each once' => [['two_factor' => ['require_roles' => ['editor', 'author']]], ['editor', 'shop_manager'], ['editor', 'author', 'shop_manager']],
    'the administrators when neither names any' => [[], [], ['administrator']],
]);

it('passes the check with Portcullis, unless some roles are still required by Hornet only', function (): void {
    $on = (new TwoFactorCheck)->run(new FakeEnvironment(active: [Component::PortcullisTwoFactor]));
    $left = (new TwoFactorCheck)->run(new FakeEnvironment(active: [Component::PortcullisTwoFactor], rolesRequiredByHornetOnly: ['editor', 'author']));

    expect($on->outcome)->toBe(Outcome::Pass)->and($on->summary)->toBe('Portcullis asks for a second factor.')
        ->and($left->outcome)->toBe(Outcome::Fail)
        ->and($left->summary)->toBe('Some roles are required to use a second factor by Hornet only: editor, author.')
        ->and($left->fix)->toContain('two_factor.require_roles');
});

it('proposes Portcullis when no second factor is asked', function (array $active, string $fix): void {
    $finding = (new TwoFactorCheck)->run(new FakeEnvironment(active: $active));

    expect($finding->outcome)->toBe(Outcome::Fail)->and($finding->summary)->toBe('No second factor is asked at sign-in.')->and($finding->fix)->toStartWith($fix);
})->with([
    'installed' => [[Component::Portcullis], 'Turn on two-factor authentication'],
    'not installed' => [[], 'Install pollora/portcullis 2.3 or later'],
]);

it('says where Portcullis requires the factor when accounts lack one', function (): void {
    $finding = (new TwoFactorCoverageCheck)->run(new FakeEnvironment(active: [Component::PortcullisTwoFactor], withoutTwoFactor: [3]));

    expect($finding->fix)->toContain('Settings › Secure login')->not->toContain('require_roles');
});

it('journals what Portcullis reports', function (): void {
    $user = new WP_User;
    $user->ID = 12;
    $user->user_login = 'marie';
    Functions\when('get_user_by')->alias(static fn (string $field, mixed $value): mixed => $value === 12 ? $user : false);
    $journal = new InMemoryJournal;
    $module = new TwoFactorJournalModule(new JournalRecorder($journal, new FakeRequestContext, new FakeClock), new FloodGuard(new InMemoryWindowCounter), static fn (): string => '');
    $hooks = MutationWordPressHooks::of($module);

    $hooks->fire('pollora/portcullis/second_factor_passed', 12, 'recovery_code');
    $hooks->fire('pollora/portcullis/second_factor_passed', 12, 'passkey');
    $hooks->fire('pollora/portcullis/second_factor_passed', 99, 'totp');
    $hooks->fire('pollora/portcullis/second_factor_passed', 'nobody', 'totp');
    $hooks->fire('pollora/portcullis/second_factor_failed', 12);
    $hooks->fire('pollora/portcullis/second_factor_failed', 12, 'passkey');
    $hooks->fire('pollora/portcullis/second_factor_failed', null);
    $hooks->fire('pollora/portcullis/second_factor_enabled', 12, 'acme-key');
    $hooks->fire('pollora/portcullis/second_factor_enabled', 12, 'passkey');
    $hooks->fire('pollora/portcullis/second_factor_disabled', 12);
    $hooks->fire('pollora/portcullis/second_factor_disabled', 0);

    expect(array_map(static fn (Event $event): array => [$event->type, $event->subject, $event->details], $journal->events))->toBe([
        ['login.second_factor_passed', 'user:12', ['method' => 'backup_codes']],
        ['login.second_factor_passed', 'user:12', ['method' => 'passkey']],
        ['login.second_factor_failed', 'user:12', ['reason' => 'portcullis_code']],
        ['login.second_factor_failed', 'user:12', ['reason' => 'portcullis_passkey']],
        ['user.second_factor_enabled', 'user:12', ['method' => 'other']],
        ['user.second_factor_enabled', 'user:12', ['method' => 'passkey']],
        ['user.second_factor_disabled', 'user:12', ['method' => 'portcullis']],
    ])->and($journal->events[0]->actor)->toBe('marie');
});
