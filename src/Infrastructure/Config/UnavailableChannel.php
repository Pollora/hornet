<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\Config;

use Pollora\Hornet\Domain\I18n\Message;

/**
 * A channel the settings describe properly, whose secret is not there: it is left out until the secret is back.
 *
 * @internal
 */
final readonly class UnavailableChannel
{
    /**
     * @param  Message  $reason  names the variable, the constant or the option: never a value
     */
    public function __construct(
        public string $name,
        public Message $reason,
    ) {}
}
