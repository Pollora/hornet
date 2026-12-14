<?php

declare(strict_types=1);

use Pollora\Hornet\Application\Scan\PostQuantumTlsTask;
use Pollora\Hornet\Domain\Audit\Finding;
use Pollora\Hornet\Domain\Audit\Outcome;
use Pollora\Hornet\Domain\Audit\Severity;
use Pollora\Hornet\Domain\Tls\TlsAnswer;
use Pollora\Hornet\Domain\Tls\TlsGroup;
use Pollora\Hornet\Tests\Fixtures\FakeTlsProbe;

function tlsFinding(array $answers, string $home = 'https://example.com/', bool $production = true, ?FakeTlsProbe &$probe = null): Finding
{
    $probe = new FakeTlsProbe;
    $probe->answers = $answers;

    return (new PostQuantumTlsTask($probe, $home, $production))->run(null, false)->finding;
}

it('passes a site that accepts the hybrid group, asked once on the home address alone', function (): void {
    $finding = tlsFinding([TlsAnswer::Accepted], 'https://www.example.com/blog/', probe: $probe);

    expect($finding->checkId)->toBe('post-quantum-tls')
        ->and($finding->outcome)->toBe(Outcome::Pass)
        ->and($finding->summary)->toContain('accepts')
        ->and($probe->asked)->toBe([['www.example.com', 443, TlsGroup::X25519MLKEM768]]);
});

it('asks the port of the home address', function (): void {
    tlsFinding([TlsAnswer::Accepted], 'HTTPS://example.com:8443/', probe: $probe);

    expect($probe->asked)->toBe([['example.com', 8443, TlsGroup::X25519MLKEM768]]);
});

it('fails as advice a site that takes the classic group and not the hybrid one', function (): void {
    $finding = tlsFinding([TlsAnswer::Refused, TlsAnswer::Accepted], probe: $probe);

    expect($finding->outcome)->toBe(Outcome::Fail)
        ->and($finding->severity)->toBe(Severity::Info)
        ->and($finding->summary)->toContain('does not accept')
        ->and($finding->fix)->toContain('CDN')
        ->and(array_column($probe->asked, 2))->toBe([TlsGroup::X25519MLKEM768, TlsGroup::X25519]);
});

it('says it does not know, and why', function (array $answers, string $reason, int $asked): void {
    $finding = tlsFinding($answers, probe: $probe);

    expect($finding->outcome)->toBe(Outcome::Unknown)
        ->and($finding->summary)->toContain($reason)
        ->and($probe->asked)->toHaveCount($asked);
})->with([
    'no connection' => [[TlsAnswer::Unreachable], 'No connection', 1],
    'an unclear answer' => [[TlsAnswer::Unclear], 'no TLS 1.3', 1],
    'the classic group refused too' => [[TlsAnswer::Refused, TlsAnswer::Refused], 'no TLS 1.3', 2],
    'the control unclear' => [[TlsAnswer::Refused, TlsAnswer::Unclear], 'no TLS 1.3', 2],
    'the control unreachable' => [[TlsAnswer::Refused, TlsAnswer::Unreachable], 'no TLS 1.3', 2],
]);

it('asks nothing of a site it does not judge', function (string $home, bool $production, Outcome $outcome): void {
    expect(tlsFinding([], $home, $production, $probe)->outcome)->toBe($outcome)
        ->and($probe->asked)->toBe([]);
})->with([
    'not in production' => ['https://example.com/', false, Outcome::Pass],
    'over http' => ['http://example.com/', true, Outcome::Unknown],
    'no address' => ['', true, Outcome::Unknown],
    'no host' => ['https:///path', true, Outcome::Unknown],
    'not an address' => ['https://', true, Outcome::Unknown],
]);
