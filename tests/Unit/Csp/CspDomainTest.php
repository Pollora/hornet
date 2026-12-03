<?php

declare(strict_types=1);

use Pollora\Hornet\Domain\Csp\CspCount;
use Pollora\Hornet\Domain\Csp\CspReportFormat;
use Pollora\Hornet\Domain\Csp\CspReportParser;
use Pollora\Hornet\Domain\Csp\CspTally;
use Pollora\Hornet\Domain\Csp\CspViolation;

function violation(string $blocked = 'inline', string $directive = 'script-src'): CspViolation
{
    return CspViolation::fromReport($directive, $blocked) ?? throw new LogicException('not a violation');
}

/**
 * @return list<array{string, string}>
 */
function pairs(CspTally $tally): array
{
    return array_map(static fn (CspCount $one): array => [$one->violation->blocked, $one->count], $tally->counts());
}

it('keeps the origin of a refused address, and nothing that follows or precedes the host', function (string $blocked, string $kept): void {
    expect(violation($blocked)->blocked)->toBe($kept);
})->with([
    'a path and a query' => ['https://cdn.example.com/lib/app.js?token=abc#frag', 'https://cdn.example.com'],
    'credentials' => ['https://jane:secret@cdn.example.com/x', 'https://cdn.example.com'],
    'a default port' => ['https://cdn.example.com:443/x', 'https://cdn.example.com'],
    'another default port' => ['http://cdn.example.com:80', 'http://cdn.example.com'],
    'a port of its own' => ['https://cdn.example.com:8443/x', 'https://cdn.example.com:8443'],
    'a web socket' => ['wss://live.example.com:443/socket?id=1', 'wss://live.example.com'],
    'a plain web socket' => ['ws://live.example.com:80/', 'ws://live.example.com'],
    'capitals' => ['HTTPS://CDN.Example.COM/X', 'https://cdn.example.com'],
    'an origin alone' => ['https://cdn.example.com', 'https://cdn.example.com'],
    'a name with a final dot' => ['https://example.com./x', 'https://example.com.'],
    'a number that is not the last label' => ['https://1.example.com/x', 'https://1.example.com'],
    'an IPv4 address' => ['http://192.168.1.20/printer', 'http://[ip]'],
    'an IPv4 address and a port' => ['http://203.0.113.7:8080/', 'http://[ip]:8080'],
    'an IPv4 address in one number' => ['http://3405803783/', 'http://[ip]'],
    'an IPv4 address in hexadecimal' => ['http://0xcb007107/', 'http://[ip]'],
    'an IPv4 address with a final dot' => ['http://203.0.113.7./', 'http://[ip]'],
    'an IPv6 address' => ['http://[2001:db8::7]/x', 'http://[ip]'],
    'what the store writes for an address' => ['http://[ip]', 'http://[ip]'],
    'a keyword' => ['inline', 'inline'],
    'eval' => ['eval', 'eval'],
    'wasm' => ['wasm-eval', 'wasm-eval'],
    'itself' => ['self', 'self'],
    'a trusted types policy' => ['trusted-types-policy', 'trusted-types-policy'],
    'a trusted types sink' => ['trusted-types-sink', 'trusted-types-sink'],
    'data, as a keyword' => ['data', 'data:'],
    'data with its content' => ['data:text/html;base64,PHNjcmlwdD4=', 'data:'],
    'a blob' => ['blob:https://example.com/550e8400', 'blob:'],
    'the extension of a visitor' => ['chrome-extension://abcdefgh/inject.js', 'chrome-extension:'],
    'nothing' => ['', 'unknown'],
    'a scheme nobody listed' => ['jane.doe:whatever', 'other'],
    'markup' => ['<script>alert(1)</script>', 'other'],
    'markup as a host' => ['https://<img src=x>/', 'other'],
    'a terminal sequence in a host' => ["https://a\x1b[31mred.example.com/", 'other'],
    'a line break' => ["https://example.com/\nnext", 'other'],
    'a space' => ['https://example.com/a b', 'other'],
    'a delete character' => ["https://example.com/\x7f", 'other'],
    'letters that are not ASCII' => ['https://exämple.com/', 'other'],
    'an empty label' => ['https://a..example.com/', 'other'],
    'no host' => ['https:/path', 'other'],
    'a port out of range' => ['https://example.com:99999/', 'other'],
    'a relative address' => ['/wp-content/app.js?user=7', 'other'],
]);

it('keeps a host name of 253 characters and no longer one', function (): void {
    $label = str_repeat('a', 62);
    $host = $label.'.'.$label.'.'.$label.'.'.str_repeat('b', 64);

    expect(strlen($host))->toBe(253)
        ->and(violation('https://'.$host)->blocked)->toBe('https://'.$host)
        ->and(violation('https://'.$host.'b')->blocked)->toBe('other');
});

it('takes a source that is not a string as unknown', function (mixed $blocked): void {
    expect(CspViolation::fromReport('img-src', $blocked)?->blocked)->toBe('unknown');
})->with([null, 12, [['https://example.com']]]);

it('reads the directive, with or without its sources, and only those of a policy', function (mixed $directive, ?string $kept): void {
    expect(CspViolation::fromReport($directive, 'inline')?->directive)->toBe($kept);
})->with([
    'a name' => ['script-src-elem', 'script-src-elem'],
    'a name and its sources' => ["style-src 'self' https://example.com", 'style-src'],
    'capitals' => ['IMG-SRC', 'img-src'],
    'an invented one' => ['evil-src', null],
    'markup' => ['<b>', null],
    'nothing' => ['', null],
    'not a string' => [['script-src'], null],
    'none' => [null, null],
]);

it('tells the two formats by the media type', function (string $type, ?CspReportFormat $format): void {
    expect(CspReportFormat::fromContentType($type))->toBe($format);
})->with([
    ['application/csp-report', CspReportFormat::ReportUri],
    ['Application/CSP-Report; charset=utf-8', CspReportFormat::ReportUri],
    [' application/reports+json ', CspReportFormat::ReportingApi],
    ['application/json', null],
    ['text/plain', null],
    ['application/csp-reportx', null],
    ['', null],
]);

it('reads a report of report-uri, and prefers the effective directive', function (): void {
    $body = json_encode(['csp-report' => [
        'document-uri' => 'https://example.com/account?reset=abc', 'effective-directive' => 'script-src-elem', 'violated-directive' => 'script-src',
        'blocked-uri' => 'https://cdn.example.net/a.js?x=1', 'script-sample' => 'var password', 'original-policy' => "default-src 'self'",
    ]]);
    $read = CspReportParser::parse(CspReportFormat::ReportUri, (string) $body);

    expect($read)->toHaveCount(1)
        ->and($read[0]->directive)->toBe('script-src-elem')
        ->and($read[0]->blocked)->toBe('https://cdn.example.net');
});

it('falls back on the violated directive', function (): void {
    $read = CspReportParser::parse(CspReportFormat::ReportUri, '{"csp-report":{"violated-directive":"img-src \'self\'","blocked-uri":"data"}}');

    expect($read[0]->directive)->toBe('img-src')->and($read[0]->blocked)->toBe('data:');
});

it('reads the violations of a Reporting API list and leaves the rest', function (): void {
    $body = json_encode([
        ['type' => 'deprecation', 'body' => ['effectiveDirective' => 'img-src']],
        ['type' => 'csp-violation', 'user_agent' => 'Browser', 'body' => ['effectiveDirective' => 'img-src', 'blockedURL' => 'https://img.example.net/p.png', 'sample' => 'x']],
        ['type' => 'csp-violation', 'body' => 'no'],
        ['type' => 'csp-violation', 'body' => ['effectiveDirective' => 'nope']],
        'text',
        ['type' => 'csp-violation', 'body' => ['effectiveDirective' => 'font-src', 'blockedURL' => 'inline']],
    ]);
    $read = CspReportParser::parse(CspReportFormat::ReportingApi, (string) $body);

    expect(array_map(static fn (CspViolation $one): string => $one->directive.' '.$one->blocked, $read))->toBe(['img-src https://img.example.net', 'font-src inline']);
});

it('reads the first fifty reports of a request and no more', function (int $sent, int $read): void {
    $report = ['type' => 'csp-violation', 'body' => ['effectiveDirective' => 'img-src', 'blockedURL' => 'inline']];

    expect(CspReportParser::parse(CspReportFormat::ReportingApi, (string) json_encode(array_fill(0, $sent, $report))))->toHaveCount($read);
})->with([[50, 50], [51, 50]]);

it('refuses a body that is not what its format says', function (CspReportFormat $format, string $body): void {
    expect(CspReportParser::parse($format, $body))->toBeNull();
})->with([
    'not JSON' => [CspReportFormat::ReportUri, '{"csp-report":'],
    'a text' => [CspReportFormat::ReportUri, '"csp-report"'],
    'no report' => [CspReportFormat::ReportUri, '{"other":{}}'],
    'a report that is not an object' => [CspReportFormat::ReportUri, '{"csp-report":"x"}'],
    'nested too deep' => [CspReportFormat::ReportUri, '{"csp-report":{"a":[[[[[[[[1]]]]]]]]}}'],
    'an object where a list is expected' => [CspReportFormat::ReportingApi, '{"type":"csp-violation"}'],
    'a number' => [CspReportFormat::ReportingApi, '7'],
    'nothing' => [CspReportFormat::ReportingApi, ''],
]);

it('has nothing to count in a report of an unknown directive', function (): void {
    expect(CspReportParser::parse(CspReportFormat::ReportUri, '{"csp-report":{"effective-directive":"x"}}'))->toBe([])
        ->and(CspReportParser::parse(CspReportFormat::ReportingApi, '[]'))->toBe([]);
});

it('counts the same violation in one place, and keeps when it was first and last seen', function (): void {
    $tally = CspTally::empty()->with(violation(), 100)->with(violation(), 160)->with(violation('inline', 'style-src'), 170);

    expect($tally->toArray()['entries'])->toBe([
        ['directive' => 'script-src', 'blocked' => 'inline', 'count' => 2, 'first_seen' => 100, 'last_seen' => 160],
        ['directive' => 'style-src', 'blocked' => 'inline', 'count' => 1, 'first_seen' => 170, 'last_seen' => 170],
    ]);
});

it('tells apart two sources of one directive', function (): void {
    expect(pairs(CspTally::empty()->with(violation('eval'), 2)->with(violation('inline'), 1)))->toBe([['eval', 1], ['inline', 1]]);
});

it('says that a single report was left out, as long as the retention', function (): void {
    $tally = fullTally()->with(violation('https://a.example.com'), 200);
    $stored = CspTally::fromArray(['discarded' => 1, 'discarded_since' => 5]);

    expect($tally->discarded)->toBe(1)
        ->and($tally->at(299, 100)->discarded)->toBe(1)
        ->and($stored->discarded)->toBe(1)
        ->and(CspTally::fromArray(['discarded' => 0, 'discarded_since' => 5])->toArray()['discarded_since'])->toBe(0);
});

it('lists the most reported first, then the latest', function (): void {
    $tally = CspTally::empty()->with(violation('eval'), 1)->with(violation('data'), 2)->with(violation('inline'), 3)->with(violation('inline'), 4);

    expect(pairs($tally))->toBe([['inline', 2], ['data:', 1], ['eval', 1]]);
});

it('forgets a count a retention after its first report, however often it came back', function (): void {
    $tally = CspTally::empty()->with(violation(), 1000)->with(violation(), 1099);

    expect(pairs($tally->at(1099, 100)))->toBe([['inline', 2]])
        ->and($tally->at(1100, 100)->isEmpty())->toBeTrue();
});

/**
 * A list at its limit: a hundred kinds, the n-th reported at the moment n.
 */
function fullTally(int $each = 1): CspTally
{
    $tally = CspTally::empty();

    for ($n = 1; $n <= CspTally::MAX_ENTRIES; $n++) {
        for ($i = 0; $i < $each; $i++) {
            $tally = $tally->with(violation("https://h{$n}.example.com"), $n);
        }
    }

    return $tally;
}

it('holds a hundred kinds and no more', function (): void {
    $full = fullTally();
    $over = $full->with(violation('https://new.example.com'), 500);
    $blocked = array_column($over->toArray()['entries'], 'blocked');

    expect(CspTally::MAX_ENTRIES)->toBe(100)
        ->and($full->counts())->toHaveCount(100)
        ->and($full->discarded)->toBe(0)
        ->and($over->counts())->toHaveCount(100)
        ->and($over->discarded)->toBe(1)
        ->and($blocked)->toContain('https://new.example.com', 'https://h2.example.com')->not->toContain('https://h1.example.com');
});

it('counts a kind it already holds without pushing any out', function (): void {
    $tally = fullTally()->with(violation('https://h1.example.com'), 500);

    expect($tally->discarded)->toBe(0)->and($tally->counts())->toHaveCount(100)->and(pairs($tally)[0])->toBe(['https://h1.example.com', 2]);
});

it('pushes out the least reported, so that what comes back often stays', function (): void {
    $tally = fullTally(3);
    // One kind reported once among kinds reported three times is the one to leave, although it is the latest
    $tally = $tally->with(violation('https://rare.example.com'), 500)->with(violation('https://next.example.com'), 501);
    $blocked = array_column($tally->toArray()['entries'], 'blocked');

    expect($blocked)->toContain('https://next.example.com', 'https://h2.example.com')->not->toContain('https://rare.example.com', 'https://h1.example.com')
        ->and($tally->discarded)->toBe(4);
});

it('says what was left out for the retention, counted from the first one left out', function (): void {
    $tally = fullTally()->with(violation('https://a.example.com'), 200)->with(violation('https://b.example.com'), 250);

    expect($tally->discarded)->toBe(2)
        ->and($tally->toArray()['discarded_since'])->toBe(200)
        ->and($tally->at(299, 100)->discarded)->toBe(2)
        ->and($tally->at(300, 100)->discarded)->toBe(0)
        ->and($tally->at(300, 100)->toArray()['discarded_since'])->toBe(0);
});

it('reads back what it wrote', function (): void {
    $tally = fullTally()->with(violation('https://a.example.com'), 200);

    expect(CspTally::fromArray($tally->toArray())->toArray())->toBe($tally->toArray());
});

it('leaves out of a stored list what it could not have written', function (array $entry): void {
    $good = ['directive' => 'img-src', 'blocked' => 'inline', 'count' => 1, 'first_seen' => 1, 'last_seen' => 2];

    expect(CspTally::fromArray(['entries' => [[...$good, ...$entry], 'text']])->counts())->toBe([]);
})->with([
    'markup in the source' => [['blocked' => '<script>']],
    'an address with a query' => [['blocked' => 'https://example.com/?a=1']],
    'a directive with sources' => [['directive' => "img-src 'self'"]],
    'an unknown directive' => [['directive' => 'x']],
    'no source' => [['blocked' => null]],
    'a count of none' => [['count' => 0]],
    'a count in text' => [['count' => '3']],
    'a first moment in text' => [['first_seen' => '1']],
    'no last moment' => [['last_seen' => null]],
]);

it('reads a damaged list as empty, and never more than a hundred kinds', function (): void {
    $entries = fullTally()->toArray()['entries'];
    $entries[] = ['directive' => 'img-src', 'blocked' => 'inline', 'count' => 1, 'first_seen' => 1, 'last_seen' => 1];

    expect(CspTally::fromArray('x')->isEmpty())->toBeTrue()
        ->and(CspTally::fromArray(['entries' => 'x', 'discarded' => 3])->isEmpty())->toBeTrue()
        ->and(CspTally::fromArray(['discarded' => -1, 'discarded_since' => 5])->isEmpty())->toBeTrue()
        ->and(CspTally::fromArray(['discarded' => 3, 'discarded_since' => 5])->discarded)->toBe(3)
        ->and(CspTally::fromArray(['discarded' => 3, 'discarded_since' => 5])->isEmpty())->toBeFalse()
        ->and(CspTally::fromArray(['entries' => $entries])->counts())->toHaveCount(100);
});

it('reads what WebKit posts to report-uri: one report of the Reporting API, sent as a CSP report', function (): void {
    // As sent by WebKit 27.2 for a policy with both report-uri and report-to
    $body = '{"type":"csp-violation","url":"https://example.test/page","body":{"documentURL":"https://example.test/page","disposition":"report","referrer":"","effectiveDirective":"script-src-elem","blockedURL":"inline","originalPolicy":"default-src \'self\'","statusCode":200,"sample":""}}';

    expect(CspReportParser::parse(CspReportFormat::ReportUri, $body))->toEqual([violation('inline', 'script-src-elem')]);
});

it('still refuses a report-uri body that is neither form', function (string $body): void {
    expect(CspReportParser::parse(CspReportFormat::ReportUri, $body))->toBeNull();
})->with([
    'another type of report' => ['{"type":"deprecation","body":{"effectiveDirective":"img-src","blockedURL":"inline"}}'],
    'no body' => ['{"type":"csp-violation"}'],
    'a body that is not an object' => ['{"type":"csp-violation","body":"inline"}'],
    'nothing known' => ['{"effectiveDirective":"img-src"}'],
]);
