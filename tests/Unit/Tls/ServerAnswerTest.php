<?php

declare(strict_types=1);

use Pollora\Hornet\Domain\Tls\ServerAnswer;
use Pollora\Hornet\Domain\Tls\TlsAnswer;
use Pollora\Hornet\Domain\Tls\TlsGroup;
use Pollora\Hornet\Tests\Fixtures\TlsRecords;

const HYBRID_EXTENSIONS = '002b00020304'.'0033000211ec';

it('takes a HelloRetryRequest that names the group offered for a yes', function (TlsGroup $group): void {
    expect(ServerAnswer::read(TlsRecords::retry($group->value), $group))->toBe(TlsAnswer::Accepted);
})->with([TlsGroup::X25519MLKEM768, TlsGroup::X25519]);

it('reads the extensions in any order, and a record that carries more than the message', function (): void {
    $swapped = TlsRecords::hello(TlsRecords::RETRY, '0033000211ec'.'002b00020304', '');
    $longer = TlsRecords::record(bin2hex(substr(TlsRecords::retry(), 5)).'0800000000');

    expect(ServerAnswer::read($swapped, TlsGroup::X25519MLKEM768))->toBe(TlsAnswer::Accepted)
        ->and(ServerAnswer::read($longer, TlsGroup::X25519MLKEM768))->toBe(TlsAnswer::Accepted);
});

it('reads an empty extension that comes last', function (): void {
    $record = TlsRecords::hello(TlsRecords::RETRY, HYBRID_EXTENSIONS.'ffff0000');

    expect(ServerAnswer::read($record, TlsGroup::X25519MLKEM768))->toBe(TlsAnswer::Accepted);
});

it('takes the alerts that turn an offer down for a no', function (string $alert): void {
    expect(ServerAnswer::read((string) hex2bin($alert), TlsGroup::X25519MLKEM768))->toBe(TlsAnswer::Refused);
})->with([
    'handshake_failure' => [TlsRecords::HANDSHAKE_FAILURE],
    'illegal_parameter' => ['1503030002022f'],
    'insufficient_security' => ['15030300020247'],
]);

it('tells nothing from an answer that is not a clear yes or no', function (string $record): void {
    expect(ServerAnswer::read($record, TlsGroup::X25519MLKEM768))->toBe(TlsAnswer::Unclear);
})->with([
    'nothing' => [''],
    'not TLS' => ["HTTP/1.1 400 Bad Request\r\n\r\n"],
    'a header alone' => [(string) hex2bin('1603030058')],
    'another alert, of a server limited to TLS 1.2' => [(string) hex2bin(TlsRecords::PROTOCOL_VERSION)],
    'an internal error' => [(string) hex2bin('15030300020250')],
    'an alert of one byte' => [(string) hex2bin('150303000128')],
    'an alert of three bytes' => [(string) hex2bin('1503030003022800')],
    'an empty alert' => [(string) hex2bin('1503030000')],
    'another kind of record' => [TlsRecords::record('0228', '170303')],
    'another protocol version' => [TlsRecords::record('0228', '150203')],
    'a record cut short' => [substr(TlsRecords::retry(), 0, -1)],
    'a record with bytes too many' => [TlsRecords::retry().'x'],
    'a length over the limit of TLS' => [(string) hex2bin('1603034001').str_repeat('a', 16385)],
    'a ServerHello of TLS 1.2' => [TlsRecords::hello(str_repeat('11', 32), 'ff01000100')],
    'a ServerHello that is not a retry' => [TlsRecords::hello(str_repeat('11', 32), HYBRID_EXTENSIONS)],
    'another group' => [TlsRecords::retry(0x0017)],
    'another message than a ServerHello' => [TlsRecords::hello(TlsRecords::RETRY, HYBRID_EXTENSIONS, type: 11)],
    'a message longer than the record' => [TlsRecords::hello(TlsRecords::RETRY, HYBRID_EXTENSIONS, messageLength: 5000)],
    'a message shorter than its content' => [TlsRecords::hello(TlsRecords::RETRY, HYBRID_EXTENSIONS, messageLength: 40)],
    'a session id of 33 bytes' => [TlsRecords::hello(TlsRecords::RETRY, HYBRID_EXTENSIONS, str_repeat('ab', 33))],
    'a message that stops in the random' => [TlsRecords::record('020000220303'.substr(TlsRecords::RETRY, 0, 60))],
    'a message that stops after the random' => [TlsRecords::record('020000230303'.TlsRecords::RETRY.'20')],
    'extensions longer than said' => [TlsRecords::hello(TlsRecords::RETRY, HYBRID_EXTENSIONS, extensionsLength: 6)],
    'extensions shorter than said' => [TlsRecords::hello(TlsRecords::RETRY, HYBRID_EXTENSIONS, extensionsLength: 400)],
    'an extension that overflows' => [TlsRecords::hello(TlsRecords::RETRY, '002b00020304'.'0033ffff11ec')],
    'bytes left after the extensions' => [TlsRecords::hello(TlsRecords::RETRY, HYBRID_EXTENSIONS.'0000')],
    'no supported_versions' => [TlsRecords::hello(TlsRecords::RETRY, '0033000211ec')],
    'another version than TLS 1.3' => [TlsRecords::hello(TlsRecords::RETRY, '002b00020303'.'0033000211ec')],
    'no key_share' => [TlsRecords::hello(TlsRecords::RETRY, '002b00020304')],
    'the same extension twice' => [TlsRecords::hello(TlsRecords::RETRY, '002b00020304'.'0033000200170033000211ec')],
    'a key_share with a key in it' => [TlsRecords::hello(TlsRecords::RETRY, '002b00020304'.'0033000411ec0000')],
]);

it('says how long a record is from its header, within the limit of TLS', function (string $header, ?int $length): void {
    expect(ServerAnswer::length((string) hex2bin($header)))->toBe($length);
})->with([
    ['1603030058', 88], ['1503030002', 2], ['1603034000', 16384], ['1603030001', 1],
    ['1603034001', null], ['1603030000', null], ['1703030002', null], ['1602030002', null], ['16030300', null], ['160303000200', null],
]);

it('never fails on bytes a stranger chose', function (): void {
    $record = TlsRecords::retry();

    for ($at = 0; $at < strlen($record); $at++) {
        foreach (["\x00", "\x7f", "\xff"] as $byte) {
            ServerAnswer::read(substr_replace($record, $byte, $at, 1), TlsGroup::X25519MLKEM768);
        }

        expect(ServerAnswer::read(substr($record, 0, $at), TlsGroup::X25519MLKEM768))->toBe(TlsAnswer::Unclear);
    }
});
