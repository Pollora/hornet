<?php

declare(strict_types=1);

/**
 * Signature of the WordPress gettext function as Hornet uses it, for static analysis only.
 *
 * `php-stubs/wordpress-stubs` 7.2 types the strings of the noop array as `literal-string`, which suits code that
 * writes its texts in the call so that a tool can extract them. Hornet translates, at run time, messages that were
 * written (and extracted) where they are built; the function accepts any string, as WordPress itself does.
 */

/**
 * @param  array{singular: string, plural: string, context: string|null, domain: string|null, 0?: string, 1?: string, 2?: string}  $nooped_plural  Array with singular, plural, and context keys.
 * @param  int  $count  Number of objects.
 * @param  string  $domain  Text domain.
 * @return string Either $singular or $plural translated text.
 */
function translate_nooped_plural($nooped_plural, $count, $domain = 'default'): string {}
