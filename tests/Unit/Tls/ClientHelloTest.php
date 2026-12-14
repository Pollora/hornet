<?php

declare(strict_types=1);

use Pollora\Hornet\Domain\Tls\ClientHello;
use Pollora\Hornet\Domain\Tls\TlsGroup;

/** The extensions of a ClientHello by type, after checking every length that wraps them. */
function helloExtensions(string $record): array
{
    $length = static fn (int $at, int $bytes = 2): int => (int) hexdec(bin2hex(substr($record, $at, $bytes)));

    expect(substr($record, 0, 3))->toBe("\x16\x03\x01")
        ->and($length(3))->toBe(strlen($record) - 5)
        ->and($record[5])->toBe("\x01")
        ->and($length(6, 3))->toBe(strlen($record) - 9)
        ->and(substr($record, 9, 2))->toBe("\x03\x03")
        ->and($record[43])->toBe("\x20")
        // the three suites of TLS 1.3, and no compression
        ->and(bin2hex(substr($record, 76, 10)))->toBe('00061301130213030100')
        ->and($length(86))->toBe(strlen($record) - 88);

    $extensions = [];

    for ($at = 88; $at < strlen($record); $at += 4 + $length($at + 2)) {
        $extensions[$length($at)] = bin2hex(substr($record, $at + 4, $length($at + 2)));
    }

    return $extensions;
}

it('offers TLS 1.3 alone, one group, and no key for it', function (TlsGroup $group, string $hex): void {
    $extensions = helloExtensions(ClientHello::record('example.com', $group));

    expect($extensions)->toBe([
        0 => '000e00000b'.bin2hex('example.com'),
        10 => '0002'.$hex,
        13 => '000e0403050308040805080608070401',
        43 => '020304',
        51 => '0000',
    ]);
})->with([[TlsGroup::X25519MLKEM768, '11ec'], [TlsGroup::X25519, '001d']]);

it('announces a name, without its last dot, and never an address', function (): void {
    expect(helloExtensions(ClientHello::record('example.com.', TlsGroup::X25519))[0])->toEndWith(bin2hex('example.com'))
        ->and(helloExtensions(ClientHello::record('192.0.2.1', TlsGroup::X25519)))->not->toHaveKey(0)
        ->and(helloExtensions(ClientHello::record('[2001:db8::1]', TlsGroup::X25519)))->not->toHaveKey(0);
});

it('draws a new random each time', function (): void {
    expect(ClientHello::record('example.com', TlsGroup::X25519))->not->toBe(ClientHello::record('example.com', TlsGroup::X25519));
});
