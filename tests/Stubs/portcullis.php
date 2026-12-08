<?php

declare(strict_types=1);

namespace Pollora\Portcullis;

// A stand-in for what Hornet asks of Portcullis: its public TwoFactor class. Off unless a test says otherwise.
if (! class_exists(TwoFactor::class, false)) {
    class TwoFactor
    {
        public static bool $enabled = false;

        /** @var list<int> */
        public static array $enrolled = [];

        /** @var list<string> */
        public static array $requiredRoles = [];

        public static function reset(): void
        {
            self::$enabled = false;
            self::$enrolled = [];
            self::$requiredRoles = [];
        }

        public static function isEnabled(): bool
        {
            return self::$enabled;
        }

        public static function isEnrolled(int $userId): bool
        {
            return in_array($userId, self::$enrolled, true);
        }

        /**
         * @return list<string>
         */
        public static function requiredRoles(): array
        {
            return self::$requiredRoles;
        }

        public static function setupUrl(): string
        {
            return 'https://example.com/wp-login.php?action=portcullis_security';
        }
    }
}
