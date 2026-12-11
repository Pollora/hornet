<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Audit;

/**
 * Another piece of software that already does part of the job: Hornet detects it and does not do the work twice.
 *
 * @internal
 */
enum Component: string
{
    /** pollora/portcullis: secret login URL, brute-force lockout, account enumeration. */
    case Portcullis = 'portcullis';

    /** pollora/headless: XML-RPC, head clean-up, REST users, file editor. */
    case Headless = 'headless';

    /** Hornet's own login throttle, the fallback for a site without portcullis. */
    case HornetThrottle = 'hornet-throttle';

    /** The official Two-Factor plugin. */
    case TwoFactor = 'two-factor';

    /** The second factor of pollora/portcullis, turned on. */
    case PortcullisTwoFactor = 'portcullis-two-factor';

    /** The account enumeration protection of pollora/portcullis, turned on: it hides the users from visitors. */
    case PortcullisAccounts = 'portcullis-accounts';
}
