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
 * A second factor makes a stolen password worthless. Hornet does not write one: Portcullis asks for it, or the official
 * Two-Factor plugin on a site that already has it.
 *
 * @internal
 */
final readonly class TwoFactorCheck implements Check
{
    public function id(): string
    {
        return 'two-factor';
    }

    public function label(): string
    {
        return Message::mark('Two-factor authentication');
    }

    public function run(Environment $environment): Finding
    {
        if ($environment->isActive(Component::PortcullisTwoFactor)) {
            return $this->withPortcullis($environment);
        }

        if ($environment->isActive(Component::TwoFactor)) {
            return Finding::pass($this->id(), Message::of('The Two-Factor plugin is active.'));
        }

        return Finding::fail($this->id(), Severity::Low, Message::of('No second factor is asked at sign-in.'), [], $environment->isActive(Component::Portcullis)
            ? Message::of('Turn on two-factor authentication in Settings › Secure login (pollora/portcullis 2.3 or later).')
            : Message::of('Install pollora/portcullis 2.3 or later, then turn two-factor authentication on in Settings › Secure login.'));
    }

    private function withPortcullis(Environment $environment): Finding
    {
        $roles = $environment->twoFactorRolesRequiredByHornetOnly();

        if ($roles === []) {
            return Finding::pass($this->id(), Message::of('Portcullis asks for a second factor.'));
        }

        return Finding::fail(
            $this->id(),
            Severity::Low,
            Message::of('Some roles are required to use a second factor by Hornet only: %s.', implode(', ', $roles)),
            [],
            Message::of('Require them in Settings › Secure login, then remove `two_factor.require_roles`.'),
        );
    }
}
