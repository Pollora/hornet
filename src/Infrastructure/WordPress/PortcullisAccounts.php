<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\WordPress;

/**
 * The account enumeration protection of pollora/portcullis, asked through its public `AccountEnumeration` class (2.5 and later).
 *
 * Hornet does not require the package: it is reached by name, and a site without it, or with an older one, answers no, so that
 * Hornet keeps closing the doors itself.
 *
 * @internal
 */
final class PortcullisAccounts
{
    private const string FACADE = 'Pollora\\Portcullis\\AccountEnumeration';

    /**
     * Whether Portcullis hides the users from visitors: it is booted, not switched off, and its protection is on.
     */
    public function hidden(): bool
    {
        $call = [self::FACADE, 'isProtected'];

        return is_callable($call) && call_user_func($call) === true;
    }
}
