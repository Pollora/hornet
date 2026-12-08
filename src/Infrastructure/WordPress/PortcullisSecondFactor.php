<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\WordPress;

/**
 * The second factor of pollora/portcullis, asked through its public `TwoFactor` class (2.3 and later).
 *
 * Hornet does not require the package: it is reached by name, and a site without it, or with an older one, answers no.
 *
 * @internal
 */
final class PortcullisSecondFactor
{
    private const string FACADE = 'Pollora\\Portcullis\\TwoFactor';

    public function enabled(): bool
    {
        return $this->ask('isEnabled') === true;
    }

    public function enrolled(int $userId): bool
    {
        return $this->ask('isEnrolled', $userId) === true;
    }

    /**
     * @return list<string> the roles Portcullis itself requires a second factor from
     */
    public function requiredRoles(): array
    {
        $roles = $this->ask('requiredRoles');

        return is_array($roles) ? array_values(array_filter($roles, is_string(...))) : [];
    }

    public function setupUrl(): string
    {
        $url = $this->ask('setupUrl');

        return is_string($url) ? $url : '';
    }

    private function ask(string $method, int ...$arguments): mixed
    {
        $call = [self::FACADE, $method];

        return class_exists(self::FACADE) && is_callable($call) ? call_user_func_array($call, $arguments) : null;
    }
}
