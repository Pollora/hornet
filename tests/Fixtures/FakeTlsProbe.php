<?php

declare(strict_types=1);

namespace Pollora\Hornet\Tests\Fixtures;

use Pollora\Hornet\Domain\Tls\TlsAnswer;
use Pollora\Hornet\Domain\Tls\TlsGroup;
use Pollora\Hornet\Domain\Tls\TlsProbe;

final class FakeTlsProbe implements TlsProbe
{
    /** @var list<array{string, int, TlsGroup}> */
    public array $asked = [];

    /** @var list<TlsAnswer> answered in this order */
    public array $answers = [];

    public function offer(string $host, int $port, TlsGroup $group): TlsAnswer
    {
        $this->asked[] = [$host, $port, $group];

        return array_shift($this->answers) ?? TlsAnswer::Unreachable;
    }
}
