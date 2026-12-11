<?php

declare(strict_types=1);

namespace Pollora\Portcullis;

// A stand-in for what Hornet asks of Portcullis: its public TwoFactor and AccountEnumeration classes. Off unless a test says otherwise.
if (! class_exists(AccountEnumeration::class, false)) {
    class AccountEnumeration
    {
        /** What Portcullis answers: false when it is switched off (`PORTCULLIS_ENABLED`) or its protection is (`PORTCULLIS_HIDE_ACCOUNTS`). */
        public static bool $protected = false;

        public static function isProtected(): bool
        {
            return self::$protected;
        }
    }
}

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
