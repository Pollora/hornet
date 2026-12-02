<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\Hornet\Domain\Exceptions\InvalidSettingsException;
use Pollora\Hornet\Domain\Http\ContentSecurityPolicy;
use Pollora\Hornet\Domain\Http\Context;
use Pollora\Hornet\Domain\Http\SecurityHeaders;
use Pollora\Hornet\Infrastructure\Config\Settings;
use Pollora\Hornet\Infrastructure\Pollora\SecurityHeadersMiddleware;
use Pollora\Hornet\Infrastructure\WordPress\HeadersModule;
use Pollora\Hornet\Tests\Fixtures\SentHeaders;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

const REPORT_AT = '/?hornet-csp-report=1';

const ENDPOINT = 'hornet-csp="/?hornet-csp-report=1"';

function collecting(bool $enforce = false, bool $admin = false): SecurityHeaders
{
    return new SecurityHeaders(csp: new ContentSecurityPolicy($enforce, "default-src 'self'", admin: $admin, collectReports: true));
}

function cspSettings(array $csp): ?ContentSecurityPolicy
{
    return Settings::fromArray(['headers' => ['csp' => ['policy' => "default-src 'self'", ...$csp]]])->headers->csp;
}

it('is off, and keeps thirty days, unless the settings say otherwise', function (): void {
    expect(cspSettings([])->collectReports)->toBeFalse()
        ->and(cspSettings([])->reportRetentionDays)->toBe(30)
        ->and(cspSettings(['collect_reports' => true])->collectReports)->toBeTrue()
        ->and(cspSettings(['report_retention_days' => 1])->reportRetentionDays)->toBe(1)
        ->and(cspSettings(['report_retention_days' => 90])->reportRetentionDays)->toBe(90)
        ->and((new SecurityHeaders(true))->collectsReports())->toBeFalse()
        ->and(collecting()->collectsReports())->toBeTrue();
});

it('refuses a setting it cannot follow', function (array $csp, string $key): void {
    expect(fn () => cspSettings($csp))->toThrow(InvalidSettingsException::class, $key);
})->with([
    'collection in text' => [['collect_reports' => 'yes'], 'headers.csp'],
    'a retention in text' => [['report_retention_days' => '30'], 'headers.csp'],
    'no day' => [['report_retention_days' => 0], 'report_retention_days'],
    'too many days' => [['report_retention_days' => 91], 'report_retention_days'],
    'another address too' => [['collect_reports' => true, 'report_uri' => 'https://reports.example.com/x'], 'collect_reports'],
    'a report-uri in the policy' => [['collect_reports' => true, 'policy' => "default-src 'self'; report-uri /elsewhere"], 'collect_reports'],
    'a report-to in the policy' => [['collect_reports' => true, 'policy' => "REPORT-TO default; default-src 'self'"], 'collect_reports'],
    'a bare report-uri' => [['collect_reports' => true, 'policy' => "default-src 'self';report-uri;img-src *"], 'collect_reports'],
]);

it('takes a policy that only looks as if it sent reports elsewhere', function (): void {
    expect(cspSettings(['collect_reports' => true, 'policy' => 'img-src https://report-uri.example.com'])->collectReports)->toBeTrue();
});

it('leaves a policy that sends its reports elsewhere alone when nothing is collected', function (): void {
    expect(cspSettings(['policy' => "default-src 'self'; report-to default"])->policy)->toBe("default-src 'self'; report-to default");
});

it('says where to report with report-uri over plain http', function (): void {
    expect(collecting()->for(Context::Front, false, REPORT_AT))->toBe(['Content-Security-Policy-Report-Only' => "default-src 'self'; report-uri ".REPORT_AT]);
});

it('adds the Reporting API over HTTPS', function (): void {
    expect(collecting(true)->for(Context::Front, true, REPORT_AT))->toBe([
        'Content-Security-Policy' => "default-src 'self'; report-uri ".REPORT_AT.'; report-to hornet-csp',
        'Reporting-Endpoints' => ENDPOINT,
    ]);
});

it('adds nothing when there is no address, no collection, or no policy for the place', function (): void {
    $off = new SecurityHeaders(csp: new ContentSecurityPolicy(false, "default-src 'self'"));

    expect(collecting()->for(Context::Front, true))->toBe(['Content-Security-Policy-Report-Only' => "default-src 'self'"])
        ->and($off->for(Context::Front, true, REPORT_AT))->toBe(['Content-Security-Policy-Report-Only' => "default-src 'self'"])
        ->and(collecting()->for(Context::Admin, true, REPORT_AT))->toBe([])
        ->and(collecting(admin: true)->for(Context::Admin, true, REPORT_AT))->toHaveKey('Reporting-Endpoints');
});

it('sends the directive from WordPress with the address of the site', function (): void {
    Functions\when('is_ssl')->justReturn(false);
    Functions\when('home_url')->justReturn('https://example.com/two/');

    expect((new HeadersModule(collecting()))->front([]))->toBe(['Content-Security-Policy-Report-Only' => "default-src 'self'; report-uri /two/".substr(REPORT_AT, 1)]);
});

it('does not ask where the site is when nothing is collected', function (): void {
    Functions\when('is_ssl')->justReturn(true);
    $asked = false;
    $module = new HeadersModule(new SecurityHeaders(csp: new ContentSecurityPolicy(false, "default-src 'self'")), static function () use (&$asked): string {
        $asked = true;

        return REPORT_AT;
    });

    expect($module->front([]))->toBe(['Content-Security-Policy-Report-Only' => "default-src 'self'"])->and($asked)->toBeFalse();
});

it('joins the endpoints another already names for the public site', function (): void {
    Functions\when('is_ssl')->justReturn(true);
    $module = new HeadersModule(collecting(), static fn (): string => REPORT_AT);

    expect($module->front(['Reporting-Endpoints' => 'default="/r"'])['Reporting-Endpoints'])->toBe('default="/r", '.ENDPOINT)
        ->and($module->front([])['Reporting-Endpoints'])->toBe(ENDPOINT);
});

it('adds its headers to the others in the dashboard', function (): void {
    Functions\when('is_ssl')->justReturn(true);
    $module = new HeadersModule(collecting(admin: true), static fn (): string => REPORT_AT);
    (new ReflectionMethod($module, 'send'))->invoke($module, Context::Admin);

    expect(SentHeaders::$sent)->toBe([
        ["Content-Security-Policy-Report-Only: default-src 'self'; report-uri ".REPORT_AT.'; report-to hornet-csp', false],
        ['Reporting-Endpoints: '.ENDPOINT, false],
    ]);
});

describe('on a Laravel response', function (): void {
    beforeEach(function (): void {
        $this->handle = static fn (array $sent = [], array $own = [], ?SecurityHeaders $headers = null): Response => (new SecurityHeadersMiddleware($headers ?? collecting(), static fn (): array => $sent, static fn (): string => REPORT_AT))
            ->handle(Request::create('https://example.com/'), static fn (): Response => new Response('ok', 200, $own));
    });

    it('sends the directive and its endpoint', function (): void {
        $response = ($this->handle)();

        expect($response->headers->get('Content-Security-Policy-Report-Only'))->toContain('report-uri '.REPORT_AT)->toContain('report-to hornet-csp')
            ->and($response->headers->get('Reporting-Endpoints'))->toBe(ENDPOINT);
    });

    it('joins the endpoints the application names', function (): void {
        expect(($this->handle)(own: ['Reporting-Endpoints' => 'default="/r"'])->headers->get('Reporting-Endpoints'))->toBe('default="/r", '.ENDPOINT);
    });

    it('adds no endpoint when its policy is not added', function (): void {
        expect(($this->handle)(sent: ['Content-Security-Policy-Report-Only'])->headers->has('Reporting-Endpoints'))->toBeFalse();
    });

    it('adds no endpoint for a policy that collects nothing', function (): void {
        expect(($this->handle)(headers: new SecurityHeaders(true, csp: new ContentSecurityPolicy(false, "default-src 'self'")))->headers->has('Reporting-Endpoints'))->toBeFalse();
    });

    it('asks WordPress for the address when it is not told', function (): void {
        Functions\when('home_url')->justReturn('https://example.com/');
        $response = (new SecurityHeadersMiddleware(collecting(), static fn (): array => []))->handle(Request::create('http://example.com/'), static fn (): Response => new Response('ok'));

        expect($response->headers->get('Content-Security-Policy-Report-Only'))->toBe("default-src 'self'; report-uri ".REPORT_AT);
    });
});
