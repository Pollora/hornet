<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Scan;

/**
 * PHP has several ways to write the same function, or the same read of the request. This rewrites the tokens of a source in the usual
 * way, so that {@see ScriptRules} has one spelling to know: `"\x73ystem"($x)` and `namespace\system($x)` are `system($x)`,
 * `${'_POST'}`, `$GLOBALS['_POST']` and `filter_input(INPUT_POST, 'x')` are `$_POST`. Only what is written out is read: a name
 * that is computed (`'sys'.'tem'`, `$$name`) is not followed.
 *
 * @internal
 */
final class PlainSource
{
    public const array INPUT = ['$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_FILES'];

    private const array FILTERED_FROM = ['INPUT_GET' => '$_GET', 'INPUT_POST' => '$_POST', 'INPUT_COOKIE' => '$_COOKIE'];

    /** The filters that hand the value over as it was sent. */
    private const array RAW_FILTERS = ['FILTER_DEFAULT', 'FILTER_UNSAFE_RAW'];

    /** What a string in parentheses may follow to be the function that is called, and not the argument of one. */
    private const array BEFORE_AN_EXPRESSION = [';', '{', '}', '=', '@', '.', ',', '(', '[', '?', ':'];

    /**
     * @param  list<array{int|null, string}>  $tokens  without blank space nor comments
     * @return array{list<array{int|null, string}>, bool} the tokens, and whether a name was written between braces
     */
    public static function of(array $tokens): array
    {
        [$tokens, $braced] = self::unbraced(self::plainFunctions($tokens));

        return [self::plainInput($tokens), $braced];
    }

    /**
     * The value of a string written out in one piece, null for any other token.
     *
     * @param  array{int|null, string}  $token
     */
    public static function literal(array $token): ?string
    {
        if ($token[0] !== T_CONSTANT_ENCAPSED_STRING) {
            return null;
        }

        $text = ltrim($token[1], 'bB');
        $body = substr($text, 1, -1);

        if (str_starts_with($text, "'")) {
            return strtr($body, ['\\\\' => '\\', "\\'" => "'"]);
        }

        // The escapes that can spell a name; any other stays as it is written
        return (string) preg_replace_callback(
            '/\\\\(?:x([0-9A-Fa-f]{1,2})|([0-7]{1,3})|u\{([0-9A-Fa-f]{1,6})\}|(["$\\\\]))/',
            static fn (array $escape): string => match (true) {
                isset($escape[4]) => $escape[4],
                isset($escape[3]) => (string) mb_chr((int) hexdec($escape[3]), 'UTF-8'),
                isset($escape[2]) => chr((int) octdec($escape[2]) % 256),
                default => chr((int) hexdec($escape[1])),
            },
            $body,
        );
    }

    /**
     * `\system`, `namespace\system` outside a namespace, an alias of `use function`, and a string that is called.
     *
     * @param  list<array{int|null, string}>  $tokens
     * @return list<array{int|null, string}>
     */
    private static function plainFunctions(array $tokens): array
    {
        $aliases = self::aliases($tokens);
        $namespaced = null;
        $changes = [];

        foreach ($tokens as $i => $token) {
            [$id, $text] = $token;

            if ($id === T_NAME_FULLY_QUALIFIED && strrpos($text, '\\') === 0) {
                // A name written from the root is the same function
                $changes[$i] = [[[T_STRING, substr($text, 1)]], $i];
            } elseif ($id === T_NAME_RELATIVE && ! ($namespaced ??= in_array(T_NAMESPACE, array_column($tokens, 0), true)) && substr_count($text, '\\') === 1) {
                $changes[$i] = [[[T_STRING, substr($text, strlen('namespace\\'))]], $i];
            } elseif ($id === T_STRING && $aliases !== [] && isset($aliases[$name = strtolower($text)]) && ($tokens[$i + 1][1] ?? '') === '(' && ($tokens[$i - 1][0] ?? null) !== T_NEW) {
                $changes[$i] = [[[T_STRING, $aliases[$name]]], $i];
            } elseif ($id === T_CONSTANT_ENCAPSED_STRING && ($tokens[$i + 1][1] ?? '') === '(' && ($name = self::functionName($token)) !== null) {
                $changes[$i] = [[[T_STRING, $name]], $i];
            } elseif ($text === '(' && ($tokens[$i + 2][1] ?? '') === ')' && ($tokens[$i + 3][1] ?? '') === '(' && ($name = self::functionName($tokens[$i + 1])) !== null && self::startsExpression($tokens[$i - 1] ?? null)) {
                $changes[$i] = [[[T_STRING, $name]], $i + 2];
            }
        }

        return self::rewrite($tokens, $changes);
    }

    /**
     * Most files need no change: the list is only built again when one does.
     *
     * @param  list<array{int|null, string}>  $tokens
     * @param  array<int, array{list<array{int|null, string}>, int}>  $changes  by the index of the first token replaced: what replaces it, and the index of the last
     * @return list<array{int|null, string}>
     */
    private static function rewrite(array $tokens, array $changes): array
    {
        if ($changes === []) {
            return $tokens;
        }

        $plain = [];
        $replaced = -1;

        foreach ($tokens as $i => $token) {
            if (isset($changes[$i]) && $i > $replaced) {
                [$read, $replaced] = $changes[$i];
                array_push($plain, ...$read);
            } elseif ($i > $replaced) {
                $plain[] = $token;
            }
        }

        return $plain;
    }

    /**
     * @param  array{int|null, string}  $token
     */
    private static function functionName(array $token): ?string
    {
        $name = ltrim(self::literal($token) ?? '', '\\');

        return preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/D', $name) === 1 ? $name : null;
    }

    /**
     * @param  array{int|null, string}|null  $before
     */
    private static function startsExpression(?array $before): bool
    {
        return $before === null
            || in_array($before[0], [T_OPEN_TAG, T_ECHO, T_PRINT, T_RETURN, T_DOUBLE_ARROW], true)
            || ($before[0] === null && in_array($before[1], self::BEFORE_AN_EXPRESSION, true));
    }

    /**
     * The functions of PHP itself that the file imports under another name: `use function system as x;`.
     *
     * @param  list<array{int|null, string}>  $tokens
     * @return array<string, string> the name of each function, by its alias in lower case
     */
    private static function aliases(array $tokens): array
    {
        $aliases = [];

        foreach ($tokens as $i => [$id]) {
            if ($id !== T_USE || ($tokens[$i + 1][0] ?? null) !== T_FUNCTION) {
                continue;
            }

            for ($at = $i + 2; isset($tokens[$at]); $at++) {
                $name = ltrim($tokens[$at][1], '\\');

                if (($tokens[$at + 1][0] ?? null) === T_AS) {
                    // A function of a namespace (`Vendor\system`) is not the one of PHP, and keeps its alias
                    if (! str_contains($name, '\\')) {
                        $aliases[strtolower($tokens[$at + 2][1] ?? '')] = $name;
                    }

                    $at += 2;
                }

                if (($tokens[++$at][1] ?? '') !== ',') {
                    break;
                }
            }
        }

        return $aliases;
    }

    /**
     * `${"_POST"}` is `$_POST`, and `${'GLOBALS'}` is `$GLOBALS`.
     *
     * @param  list<array{int|null, string}>  $tokens
     * @return array{list<array{int|null, string}>, bool}
     */
    private static function unbraced(array $tokens): array
    {
        $changes = [];

        foreach ($tokens as $i => [, $text]) {
            if ($text !== '$' || ($tokens[$i + 1][1] ?? '') !== '{' || ($tokens[$i + 3][1] ?? '') !== '}') {
                continue;
            }

            $name = '$'.self::literal($tokens[$i + 2]);

            if ($name === '$GLOBALS' || in_array($name, self::INPUT, true)) {
                $changes[$i] = [[[T_VARIABLE, $name]], $i + 3];
            }
        }

        return [self::rewrite($tokens, $changes), $changes !== []];
    }

    /**
     * `$GLOBALS['_GET']`, and `filter_input()` with no filter that changes the value, are the input itself.
     *
     * @param  list<array{int|null, string}>  $tokens
     * @return list<array{int|null, string}>
     */
    private static function plainInput(array $tokens): array
    {
        $changes = [];

        foreach ($tokens as $i => [$id, $text]) {
            if ($id === T_VARIABLE && $text === '$GLOBALS' && ($tokens[$i + 1][1] ?? '') === '[' && ($tokens[$i + 3][1] ?? '') === ']') {
                $key = '$'.self::literal($tokens[$i + 2]);

                if (in_array($key, self::INPUT, true)) {
                    $changes[$i] = [[[T_VARIABLE, $key]], $i + 3];
                }
            } elseif ($id === T_STRING && ($filtered = self::filterInput($tokens, $i)) !== null) {
                $changes[$i] = $filtered;
            }
        }

        return self::rewrite($tokens, $changes);
    }

    /**
     * @param  list<array{int|null, string}>  $tokens
     * @return array{list<array{int|null, string}>, int}|null what the call at `$at` reads, written the usual way, and the index of its `)`
     */
    private static function filterInput(array $tokens, int $at): ?array
    {
        $function = strtolower($tokens[$at][1]);
        $source = self::FILTERED_FROM[$tokens[$at + 2][1] ?? ''] ?? null;

        if (($function !== 'filter_input' && $function !== 'filter_input_array') || $source === null || ($tokens[$at + 1][1] ?? '') !== '('
            || in_array($tokens[$at - 1][0] ?? null, [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION], true)) {
            return null;
        }

        // The arguments after the source, cut at the commas that are theirs
        $arguments = [];
        $depth = 0;

        for ($i = $at + 3; isset($tokens[$i]) && ($depth > 0 || $tokens[$i][1] !== ')'); $i++) {
            if ($depth === 0 && $tokens[$i][1] === ',') {
                $arguments[] = [];

                continue;
            }

            $depth += match ($tokens[$i][1]) {
                '(', '[', '{' => 1,
                ')', ']', '}' => -1,
                default => 0,
            };

            if ($arguments !== []) {
                $arguments[array_key_last($arguments)][] = $tokens[$i];
            }
        }

        $filter = $arguments[$function === 'filter_input' ? 1 : 0] ?? [];

        if ($filter !== [] && ! (count($filter) === 1 && in_array($filter[0][1], self::RAW_FILTERS, true))) {
            return null;
        }

        $read = [[T_VARIABLE, $source]];

        if ($function === 'filter_input') {
            $read = [...$read, [null, '['], ...self::plainInput($arguments[0] ?? []), [null, ']']];
        }

        return [$read, $i];
    }
}
