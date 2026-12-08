<?php

declare(strict_types=1);

namespace Pollora\Hornet\Infrastructure\WordPress;

/**
 * Who has set up a second factor, asked of Portcullis and of the official Two-Factor plugin: either one protects the account.
 *
 * Enrollment in the plugin is read from the providers the user has enabled (`get_enabled_providers_for_user`), not from
 * `is_user_using_two_factor()`: the latter runs a filter that other plugins use to skip two-factor for trusted addresses,
 * and it would then say that nobody needs to enroll.
 *
 * Both are somebody else's code, so they are reached by name and never required.
 *
 * @internal
 */
final class TwoFactorEnrollment
{
    public function __construct(private readonly PortcullisSecondFactor $portcullis = new PortcullisSecondFactor) {}

    public function available(): bool
    {
        return $this->portcullis->enabled() || (class_exists('Two_Factor_Core') && is_callable(['Two_Factor_Core', 'get_enabled_providers_for_user']));
    }

    public function enrolled(int $userId): bool
    {
        // A second factor Portcullis does not ask for protects nothing
        if ($this->portcullis->enabled() && $this->portcullis->enrolled($userId)) {
            return true;
        }

        $enabled = ['Two_Factor_Core', 'get_enabled_providers_for_user'];

        if (! class_exists('Two_Factor_Core') || ! is_callable($enabled)) {
            return false;
        }

        $providers = call_user_func($enabled, $userId);

        return is_array($providers) && $providers !== [];
    }

    /**
     * What is left to Hornet of the roles it was told to require: Portcullis enforces its own, alone.
     *
     * @param  list<string>  $roles
     * @return list<string>
     */
    public function leftToHornet(array $roles): array
    {
        return $this->portcullis->enabled() ? array_values(array_diff($roles, $this->portcullis->requiredRoles())) : $roles;
    }

    /**
     * @return list<string> the roles Portcullis requires, none while its second factor is off
     */
    public function requiredByPortcullis(): array
    {
        return $this->portcullis->enabled() ? $this->portcullis->requiredRoles() : [];
    }

    /**
     * Where Portcullis lets an account set its second factor up, null while the plugin's profile section is the place.
     */
    public function portcullisSetupUrl(): ?string
    {
        return $this->portcullis->enabled() ? $this->portcullis->setupUrl() : null;
    }
}
