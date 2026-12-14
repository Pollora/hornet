<?php

declare(strict_types=1);

use Pollora\Hornet\Domain\Tls\TlsAnswer;
use Pollora\Hornet\Domain\Tls\TlsGroup;
use Pollora\Hornet\Infrastructure\Scan\SocketTlsProbe;
use Pollora\Hornet\Tests\Fixtures\TlsRecords;

// The real probe against a real socket: tests/Fixtures/tls-server.php answers on this machine.
function probeAgainst(string $answer, string $mode = 'close', float $timeout = 2.0): TlsAnswer
{
    $server = proc_open([PHP_BINARY, dirname(__DIR__, 2).'/Fixtures/tls-server.php', bin2hex($answer), $mode], [1 => ['pipe', 'w']], $pipes);
    $port = (int) fgets($pipes[1]);

    try {
        return (new SocketTlsProbe($timeout))->offer('127.0.0.1', $port, TlsGroup::X25519MLKEM768);
    } finally {
        proc_terminate($server);
        proc_close($server);
    }
}

it('reads the answer of a server', function (string $answer, string $mode, TlsAnswer $expected): void {
    expect(probeAgainst($answer, $mode))->toBe($expected);
})->with([
    'a retry' => [TlsRecords::retry(), 'close', TlsAnswer::Accepted],
    'a retry that arrives byte by byte' => [substr(TlsRecords::retry(), 0, 5).substr(TlsRecords::retry(), 5), 'hang', TlsAnswer::Accepted],
    'a refusal' => [(string) hex2bin(TlsRecords::HANDSHAKE_FAILURE), 'close', TlsAnswer::Refused],
    'silence, then the end' => ['', 'close', TlsAnswer::Unclear],
    'a cut answer' => [substr(TlsRecords::retry(), 0, 20), 'close', TlsAnswer::Unclear],
    'not TLS' => ["HTTP/1.1 400 Bad Request\r\n\r\n", 'close', TlsAnswer::Unclear],
]);

it('gives up on a server that says nothing, or too slowly, within its time', function (string $answer, string $mode): void {
    $start = microtime(true);

    expect(probeAgainst($answer, $mode, 0.5))->toBe(TlsAnswer::Unclear)
        ->and(microtime(true) - $start)->toBeLessThan(2.5);
})->with([
    'silent' => ['', 'hang'],
    'a byte at a time' => [TlsRecords::retry(), 'slow'],
]);

it('says it could not connect', function (): void {
    $server = stream_socket_server('tcp://127.0.0.1:0');
    $port = (int) substr((string) strrchr((string) stream_socket_get_name($server, false), ':'), 1);
    fclose($server);

    expect((new SocketTlsProbe(1.0))->offer('127.0.0.1', $port, TlsGroup::X25519))->toBe(TlsAnswer::Unreachable);
});

it('connects to nothing for a host that is not a name nor an address', function (string $host): void {
    expect((new SocketTlsProbe(1.0))->offer($host, 443, TlsGroup::X25519))->toBe(TlsAnswer::Unreachable);
})->with(['', 'exam ple.com', 'example.com/path', 'user@example.com', '127.0.0.1:80', "example.com\n", '[::1]:80']);
