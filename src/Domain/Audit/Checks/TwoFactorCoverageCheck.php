<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Audit\Checks;

use Pollora\Hornet\Domain\Audit\Check;
use Pollora\Hornet\Domain\Audit\Component;
use Pollora\Hornet\Domain\Audit\Environment;
use Pollora\Hornet\Domain\Audit\Finding;
use Pollora\Hornet\Domain\Audit\Severity;
use Pollora\Hornet\Domain\I18n\Message;

/**
 * Asking for a second factor is not having one: an administrator who has not set up a second factor is as exposed as before.
 *
 * It names the accounts by number, never by login or address, because a finding may be sent to a chat.
 *
 * @internal
 */
final readonly class TwoFactorCoverageCheck implements Check
{
    private const int LISTED = 5;

    public function id(): string
    {
        return 'two-factor-coverage';
    }

    public function label(): string
    {
        return Message::mark('Two-factor authentication of administrators');
    }

    public function run(Environment $environment): Finding
    {
        $without = $environment->usersWithoutTwoFactor();

        if ($without === null) {
            return Finding::unknown($this->id(), Message::of('No second factor is asked at sign-in: whether administrators use one cannot be told.'));
        }

        if ($without === []) {
            return Finding::pass($this->id(), Message::of('Every administrator has set up two-factor authentication.'));
        }

        $details = array_map(static fn (int $id): Message => Message::of('user #%d', $id), array_slice($without, 0, self::LISTED));

        if (count($without) > self::LISTED) {
            $details[] = Message::plural('and %d more', 'and %d more', count($without) - self::LISTED, count($without) - self::LISTED);
        }

        return Finding::fail(
            $this->id(),
            Severity::Medium,
            Message::plural('%d administrator has not set up two-factor authentication.', '%d administrators have not set up two-factor authentication.', count($without), count($without)),
            $details,
            $environment->isActive(Component::PortcullisTwoFactor)
                ? Message::of('Ask them to set it up from their profile, or require it for their role in Settings › Secure login.')
                : Message::of("Ask them to set it up in their profile, or turn on Hornet's `two_factor.require_roles` to send them there."),
        );
    }
}
