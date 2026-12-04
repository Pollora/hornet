<?php

declare(strict_types=1);

use Pollora\Hornet\Application\Auditor;
use Pollora\Hornet\Application\DefaultChecks;
use Pollora\Hornet\Application\Notification\ChannelInfo;
use Pollora\Hornet\Application\Notification\NotificationService;
use Pollora\Hornet\Application\Notification\Notifier;
use Pollora\Hornet\Domain\Audit\Severity;
use Pollora\Hornet\Domain\Exceptions\InvalidSettingsException;
use Pollora\Hornet\Domain\Notification\Backoff;
use Pollora\Hornet\Domain\Notification\Delivery;
use Pollora\Hornet\Domain\Notification\QueuedDelivery;
use Pollora\Hornet\Infrastructure\WpCli\NotifyCommand;
use Pollora\Hornet\Tests\Fixtures\ArrayLock;
use Pollora\Hornet\Tests\Fixtures\FakeChannel;
use Pollora\Hornet\Tests\Fixtures\FakeClock;
use Pollora\Hornet\Tests\Fixtures\FakeEnvironment;
use Pollora\Hornet\Tests\Fixtures\InMemoryNotificationState;
use Pollora\Hornet\Tests\Fixtures\InMemoryRetryQueue;
use Pollora\Hornet\Tests\Fixtures\RecordingOutput;
use Pollora\Hornet\Tests\Fixtures\Samples;

function notifyCommand(FakeChannel $channel, RecordingOutput $output, ?ArrayLock $lock = null, ?InMemoryRetryQueue $queue = null): NotifyCommand
{
    $queue ??= new InMemoryRetryQueue;
    $service = new NotificationService(
        new Auditor(DefaultChecks::all()),
        new FakeEnvironment(xmlRpc: true),
        new Notifier([$channel], new InMemoryNotificationState, $queue, new FakeClock, new Backoff, 86400, 20, static fn (): string => 'abcdef0123456789'),
        $lock ?? new ArrayLock,
        $queue,
        'S',
        'u',
        [new ChannelInfo('chat', 'slack', Severity::Medium)],
    );

    return new NotifyCommand(fn () => $service, $output);
}

it('runs an audit and says what each channel got', function (): void {
    $output = new RecordingOutput;
    notifyCommand(new FakeChannel, $output)->run();

    expect($output->lines[0])->toContain('chat')->toContain('sent')->toContain('alert')->and($output->successes)->toBe(['Done.']);
});

it('says so when another run is in progress', function (): void {
    $lock = new ArrayLock;
    $lock->held = true;
    $output = new RecordingOutput;
    notifyCommand(new FakeChannel, $output, $lock)->run();

    expect($output->warnings[0])->toContain('Another run is in progress');
});

it('fails when a channel could not be told', function (): void {
    $channel = new FakeChannel;
    $channel->answers = [Delivery::failed('The service refused the message (HTTP 404).')];

    expect(fn () => notifyCommand($channel, new RecordingOutput)->run())->toThrow(RuntimeException::class, 'At least one channel failed.');
});

it('sends a test message', function (): void {
    $output = new RecordingOutput;
    $channel = new FakeChannel;
    notifyCommand($channel, $output)->test(['chat']);

    expect($output->successes[0])->toBe('The test message reached "chat".')->and($channel->sent)->toHaveCount(1);
});

it('fails a test that did not go through, and asks for a channel name', function (): void {
    $channel = new FakeChannel;
    $channel->answers = [Delivery::failed('The service refused the message (HTTP 403).')];

    expect(fn () => notifyCommand($channel, new RecordingOutput)->test(['chat']))->toThrow(RuntimeException::class, 'HTTP 403')
        ->and(fn () => notifyCommand(new FakeChannel, new RecordingOutput)->test([]))->toThrow(RuntimeException::class, 'Usage');
});

it('lists the channels without any address, and the queue', function (): void {
    $output = new RecordingOutput;
    notifyCommand(new FakeChannel, $output)->status();

    expect($output->rows)->toBe([['channel' => 'chat', 'type' => 'slack', 'min_severity' => 'medium']])->and($output->lines[0])->toBe('0 message(s) waiting for another attempt.');
});

it('tries the waiting messages again', function (): void {
    $output = new RecordingOutput;
    notifyCommand(new FakeChannel, $output)->retry();

    expect($output->successes)->toBe(['Nothing was due.']);
});

it('says why when there is nothing to run: no channel, or wrong settings', function (): void {
    expect(fn () => (new NotifyCommand(fn () => null, new RecordingOutput))->status())->toThrow(RuntimeException::class, 'No notification channel is configured')
        ->and(fn () => (new NotifyCommand(fn () => throw InvalidSettingsException::channel('x', 'bad.'), new RecordingOutput))->run())->toThrow(RuntimeException::class, 'channel "x"');
});

/**
 * A service with one channel that works and one whose variable is not there.
 */
function notifyWithAwayChannel(RecordingOutput $output, FakeChannel $channel, InMemoryRetryQueue $queue): NotifyCommand
{
    $clock = new FakeClock;
    $service = new NotificationService(
        new Auditor(DefaultChecks::all()),
        new FakeEnvironment(xmlRpc: true),
        new Notifier([$channel], new InMemoryNotificationState, $queue, $clock, new Backoff, 86400, 20, static fn (): string => 'abcdef0123456789', ['on-call']),
        new ArrayLock,
        $queue,
        'S',
        'u',
        [new ChannelInfo('chat', 'slack', Severity::Medium)],
        unavailable: ['on-call' => 'The environment variable "KEY" that holds "routing_key" is not set.'],
    );

    return new NotifyCommand(fn () => $service, $output);
}

it('lists a channel that cannot be used, with the reason', function (): void {
    $output = new RecordingOutput;
    notifyWithAwayChannel($output, new FakeChannel, new InMemoryRetryQueue)->status();

    expect($output->warnings)->toBe(['"on-call" cannot be used. The environment variable "KEY" that holds "routing_key" is not set.']);
});

it('says why the test of such a channel fails, and still tests the others', function (): void {
    $channel = new FakeChannel;
    $command = notifyWithAwayChannel(new RecordingOutput, $channel, new InMemoryRetryQueue);

    expect(fn () => $command->test(['on-call']))->toThrow(RuntimeException::class, 'The test message to "on-call" failed: The environment variable "KEY"')
        ->and($channel->sent)->toBe([]);

    $command->test(['chat']);

    expect($channel->sent)->toHaveCount(1);
});

it('tells the other channels, then ends in an error for the one that cannot be used', function (): void {
    $output = new RecordingOutput;
    $channel = new FakeChannel;

    expect(fn () => notifyWithAwayChannel($output, $channel, new InMemoryRetryQueue)->run())->toThrow(RuntimeException::class, 'At least one channel failed.')
        ->and($channel->sent)->toHaveCount(1)
        ->and(implode("\n", $output->lines))->toContain('on-call')->toContain('failed: The environment variable "KEY"');
});

it('keeps what waits for a channel that cannot be used, and drops what waits for a channel that is gone', function (): void {
    $queue = new InMemoryRetryQueue;
    $clock = new FakeClock;
    $queue->push(new QueuedDelivery('one', 'on-call', Samples::notification([Samples::alert('a')]), 1, $clock->now()));
    $queue->push(new QueuedDelivery('two', 'removed', Samples::notification([Samples::alert('a')]), 1, $clock->now()));
    $queue->push(new QueuedDelivery('three', 'chat', Samples::notification([Samples::alert('a')]), 1, $clock->now()));
    $channel = new FakeChannel;

    notifyWithAwayChannel(new RecordingOutput, $channel, $queue)->retry();

    expect(array_keys($queue->items))->toBe(['one'])->and($channel->sent)->toHaveCount(1);
});
