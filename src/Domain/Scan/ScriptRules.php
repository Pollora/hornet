<?php

declare(strict_types=1);

namespace Pollora\Hornet\Domain\Scan;

use Pollora\Hornet\Domain\I18n\Message;

/**
 * Hornet's own rules for a PHP source that does what a web shell does. They are read from the tokens of the file
 * (`token_get_all`, in PHP itself: no extension, nothing to install), not from a list of known malware: the rules
 * of the known lists are under licences that a MIT package cannot take, and a list is always a step behind.
 *
 * No rule is enough alone: code that is not malware uses `eval`, `base64_decode` or a variable function now and then.
 * Points add up, and a file is reported from {@see ScriptScore::SUSPICIOUS}. The rules only ever read; they never run the code.
 *
 * @internal
 */
final class ScriptRules
{
    private const array EXECUTORS = ['system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec'];

    private const array DECODERS = ['base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'convert_uudecode', 'hex2bin'];

    /**
     * Functions that call what they are given, each with where it takes it: by the name of the parameter, and its position
     * counted from 0. What stands anywhere else is the data they work on. `create_function` runs both of its arguments.
     */
    private const array CALLERS = [
        'assert' => ['assertion' => 0],
        'call_user_func' => ['callback' => 0],
        'call_user_func_array' => ['callback' => 0],
        'forward_static_call' => ['callback' => 0],
        'forward_static_call_array' => ['callback' => 0],
        'register_shutdown_function' => ['callback' => 0],
        'ob_start' => ['callback' => 0],
        'array_map' => ['callback' => 0],
        'array_filter' => ['callback' => 1],
        'array_walk' => ['callback' => 1],
        'usort' => ['callback' => 1],
        'uasort' => ['callback' => 1],
        'uksort' => ['callback' => 1],
        'array_reduce' => ['callback' => 1],
        'preg_replace_callback' => ['callback' => 1],
        'iterator_apply' => ['callback' => 1],
        'create_function' => ['args' => 0, 'code' => 1],
    ];

    /** What is given to these is read as code, not as the name of a function to call. */
    private const array CODE_CALLERS = ['assert', 'create_function'];

    /** What hands over the headers of the request. */
    private const array HEADER_READERS = ['getallheaders', 'apache_request_headers'];

    /** What a callback named by a string runs as a command or as code. */
    private const array DANGEROUS_CALLBACKS = ['assert', 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec', 'eval', 'create_function'];

    /** A blob this long, with no space in it, is not text a person wrote. */
    private const int BLOB = 2000;

    public static function score(string $source): ScriptScore
    {
        $tokens = [];

        foreach (token_get_all($source) as $token) {
            $id = is_array($token) ? $token[0] : null;

            if (in_array($id, [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }

            $tokens[] = is_array($token) ? [$token[0], $token[1]] : [null, $token];
        }

        [$tokens, $braced] = PlainSource::of($tokens);

        $eval = false;
        $backtick = false;
        $blob = false;
        $regex = false;
        $varCall = false;
        $varVar = $braced;
        $input = false;
        $inputCall = false;
        $inputCallback = false;
        $inputInclude = false;
        $executors = [];
        $decoders = [];
        $declared = self::declared($tokens);

        foreach ($tokens as $i => [$id, $text]) {
            $next = $tokens[$i + 1] ?? [null, ''];
            $before = $tokens[$i - 1][0] ?? null;
            $called = $next[1] === '(' && ! isset($declared[$i]) && ! in_array($before, [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION], true);
            $name = strtolower($text);

            if ($id === T_EVAL) {
                $eval = true;
                $input = $input || self::readsRequest($tokens, $i + 2, self::end($tokens, $i + 2, ')', '('));
            } elseif ($id === T_STRING && $called && in_array($name, self::EXECUTORS, true)) {
                $executors[$name] = true;
                $input = $input || self::readsRequest($tokens, $i + 2, self::end($tokens, $i + 2, ')', '('));
            } elseif ($id === T_STRING && $called && in_array($name, self::DECODERS, true)) {
                $decoders[$name] = true;
            } elseif ($id === T_STRING && $called && $name === 'preg_replace' && self::hasEvalModifier($tokens[$i + 2] ?? [null, ''])) {
                $regex = true;
            } elseif ($id === T_STRING && $called && isset(self::CALLERS[$name])) {
                $callbacks = self::callbacks($tokens, $i + 1, self::CALLERS[$name]);
                $inputCallback = $inputCallback || self::handsInputToCallback($tokens, $i + 1, $callbacks);

                // `call_user_func('system', …)` and `array_filter($list, 'system')` run a command as `system(…)` does
                $executors += in_array($name, self::CODE_CALLERS, true) ? [] : self::commands($callbacks);
            } elseif ($id === T_STRING && $next[1] === '(' && $name === 'fromcallable' && self::isStaticCallOf($tokens, $i, 'closure')) {
                $callbacks = self::callbacks($tokens, $i + 1, ['callback' => 0]);
                $inputCallback = $inputCallback || self::handsInputToCallback($tokens, $i + 1, $callbacks);
                $executors += self::commands($callbacks);
            } elseif ($id === T_STRING && $next[1] === '(' && $name === 'reflectionfunction' && $before === T_NEW) {
                // Reflecting a function runs nothing: the request has to choose it and the same expression has to invoke it
                $callbacks = self::callbacks($tokens, $i + 1, ['function' => 0]);
                $inputCallback = $inputCallback || (self::isInvoked($tokens, $i + 1) && self::handsInputToCallback($tokens, $i + 1, $callbacks));
                $executors += self::commands($callbacks);
            } elseif (in_array($id, [T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE], true)) {
                $end = self::endOfStatement($tokens, $i + 1);
                $inputInclude = $inputInclude || self::hasInput($tokens, $i + 1, $end) || self::readsRequest($tokens, $i + 1, $end);
            } elseif ($id === T_VARIABLE) {
                $isInput = in_array($text, PlainSource::INPUT, true);
                $input = $input || $isInput;
                $varCall = $varCall || $next[1] === '(';
                // $_POST['a']($_POST['b']): the name of the function is what the visitor sent
                $inputCall = $inputCall || ($isInput && $next[1] === '[' && ($tokens[self::end($tokens, $i + 2, ']', '[') + 1][1] ?? '') === '(');
            } elseif ($id === null && $text === '`') {
                $backtick = true;
            } elseif ($id === null && $text === '$' && ($next[0] === T_VARIABLE || $next[1] === '$' || $next[1] === '{')) {
                $varVar = true;
            } elseif ($id === T_CONSTANT_ENCAPSED_STRING && self::isBlob($text)) {
                $blob = true;
            }
        }

        $score = 0;
        $reasons = [];
        $add = static function (int $points, string $reason) use (&$score, &$reasons): void {
            $score += $points;
            $reasons[] = $reason;
        };

        if ($inputCall) {
            $add(7, Message::mark('calls a function whose name is request input'));
        }

        if ($inputCallback) {
            $add(7, Message::mark('hands request input to a callback that runs it'));
        }

        if ($inputInclude) {
            $add(7, Message::mark('includes a file named by request input'));
        }

        if ($eval) {
            $add(4, Message::mark('eval()'));
        }

        if ($executors !== []) {
            $add(3, sprintf(Message::mark('runs a command (%s)'), implode(', ', array_keys($executors))));
        }

        if ($backtick) {
            $add(3, Message::mark('runs a command (backticks)'));
        }

        if ($regex) {
            $add(3, Message::mark('preg_replace with the /e modifier'));
        }

        if ($decoders !== []) {
            $add(min(count($decoders), 3), sprintf(Message::mark('decodes hidden data (%s)'), implode(', ', array_keys($decoders))));
        }

        if ($blob) {
            $add(2, Message::mark('a very long string with no space in it'));
        }

        if ($varVar) {
            $add(1, Message::mark('variable variables'));
        }

        if ($varCall) {
            $add(1, Message::mark('calls a function named by a variable'));
        }

        // What a visitor sends reaches something that runs it: the signature of a web shell
        if ($input && ($eval || $executors !== [] || $backtick)) {
            $add(3, Message::mark('passes request input to it'));
        }

        return new ScriptScore($score, $reasons);
    }

    /**
     * Whether a source holds nothing that runs: PHP tags, comments and blank space. The question is put to the tokens of PHP, not to a pattern:
     * `<?php // x ?><?php include $_GET['f'];` is a comment and then code, whatever a regular expression thinks of the comment.
     */
    public static function isSilence(string $source): bool
    {
        foreach (token_get_all($source) as $token) {
            if (! is_array($token)) {
                return false;
            }

            $silent = in_array($token[0], [T_OPEN_TAG, T_CLOSE_TAG, T_COMMENT, T_DOC_COMMENT, T_WHITESPACE], true) || ($token[0] === T_INLINE_HTML && trim($token[1]) === '');

            if (! $silent) {
                return false;
            }
        }

        return true;
    }

    /**
     * The commands that are named by a string where a function is taken.
     *
     * @param  list<list<array{int|null, string}>>  $callbacks
     * @return array<string, true> by the name of each command
     */
    private static function commands(array $callbacks): array
    {
        $commands = [];

        foreach ($callbacks as $callback) {
            $callee = count($callback) === 1 ? self::callbackName($callback[0]) : null;

            if (in_array($callee, self::EXECUTORS, true)) {
                $commands[$callee] = true;
            }
        }

        return $commands;
    }

    /**
     * @param  list<array{int|null, string}>  $tokens
     * @param  int  $at  the index of the name of a method
     */
    private static function isStaticCallOf(array $tokens, int $at, string $class): bool
    {
        return ($tokens[$at - 1][0] ?? null) === T_DOUBLE_COLON && strtolower($tokens[$at - 2][1] ?? '') === $class;
    }

    /**
     * Whether what is built by `new X(…)` is invoked at once: `new X(…)->invoke(…)` or `(new X(…))->invokeArgs(…)`.
     *
     * @param  list<array{int|null, string}>  $tokens
     * @param  int  $open  the index of the `(` that opens the arguments of the constructor
     */
    private static function isInvoked(array $tokens, int $open): bool
    {
        $after = self::end($tokens, $open + 1, ')', '(') + 1;
        $after += ($tokens[$after][1] ?? '') === ')' ? 1 : 0;

        return ($tokens[$after][0] ?? null) === T_OBJECT_OPERATOR && in_array(strtolower($tokens[$after + 1][1] ?? ''), ['invoke', 'invokeargs'], true);
    }

    /**
     * The names that are written before a `(` and call no function: the class of a `new`, a method that returns by reference
     * (`function &exec()`) and the classes of an attribute (`#[A, System(1)]`).
     *
     * @param  list<array{int|null, string}>  $tokens
     * @return array<int, true> by the index of the name
     */
    private static function declared(array $tokens): array
    {
        $declared = [];
        $depth = null;

        foreach ($tokens as $i => [$id, $text]) {
            $before = $tokens[$i - 1] ?? [null, ''];

            if ($before[0] === T_NEW || ($before[1] === '&' && ($tokens[$i - 2][0] ?? null) === T_FUNCTION) || ($depth === 0 && ($before[0] === T_ATTRIBUTE || $before[1] === ','))) {
                $declared[$i] = true;
            }

            // Where this token leaves the list of an attribute: null outside of one
            if ($id === T_ATTRIBUTE) {
                $depth = 0;
            } elseif ($depth !== null && ($text === '(' || $text === '[')) {
                $depth++;
            } elseif ($depth !== null && ($text === ')' || $text === ']')) {
                $depth = $depth === 0 ? null : $depth - 1;
            }
        }

        return $declared;
    }

    /**
     * The index of the token that closes what is open at `$from` (a `;`, or the `]` that matches a `[`), the end of the list when there is none.
     *
     * @param  list<array{int|null, string}>  $stream
     */
    private static function end(array $stream, int $from, string $close, ?string $open = null): int
    {
        $depth = 0;

        for ($i = $from; $i < count($stream); $i++) {
            // The text of a string that interpolates is not punctuation, whatever it holds
            if ($stream[$i][0] === T_ENCAPSED_AND_WHITESPACE) {
                continue;
            }

            if ($open !== null && $stream[$i][1] === $open) {
                $depth++;
            } elseif ($stream[$i][1] === $close) {
                if ($depth === 0) {
                    return $i;
                }

                $depth--;
            }
        }

        return count($stream);
    }

    /**
     * The index of the `;` or of the `?>` that ends a statement written without parentheses, the end of the list when there is none.
     *
     * @param  list<array{int|null, string}>  $tokens
     */
    private static function endOfStatement(array $tokens, int $from): int
    {
        for ($i = $from; $i < count($tokens); $i++) {
            if ($tokens[$i][1] === ';' || $tokens[$i][0] === T_CLOSE_TAG) {
                return $i;
            }
        }

        return count($tokens);
    }

    /**
     * Whether what is between two tokens names the body of the request (`php://input`, in any case, alone or behind a filter) or reads
     * its headers. Webhooks and APIs read them too: this is only asked of what is handed straight to `eval`, a command or an `include`.
     *
     * @param  list<array{int|null, string}>  $tokens
     */
    private static function readsRequest(array $tokens, int $from, int $to): bool
    {
        for ($i = $from; $i < $to && $i < count($tokens); $i++) {
            if (stripos(PlainSource::literal($tokens[$i]) ?? '', 'php://input') !== false) {
                return true;
            }

            if ($tokens[$i][0] === T_STRING && ($tokens[$i + 1][1] ?? '') === '(' && in_array(strtolower($tokens[$i][1]), self::HEADER_READERS, true)
                && ! in_array($tokens[$i - 1][0] ?? null, [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON], true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  array{int|null, string}  $token
     * @return string|null the function a string names, in lower case and without the root
     */
    private static function callbackName(array $token): ?string
    {
        $value = PlainSource::literal($token);

        return $value === null ? null : strtolower(ltrim($value, '\\'));
    }

    /**
     * Whether request input appears between two tokens.
     *
     * @param  list<array{int|null, string}>  $tokens
     */
    private static function hasInput(array $tokens, int $from, int $to): bool
    {
        for ($i = $from; $i < $to && $i < count($tokens); $i++) {
            if ($tokens[$i][0] === T_VARIABLE && in_array($tokens[$i][1], PlainSource::INPUT, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * `call_user_func($_GET['f'])`, `usort($list, $_POST['f'])`, `array_map('assert', $_POST)`: the callee, or the string `assert` runs, is what the visitor
     * sent, or the callback is one that runs code. `array_map('trim', $_POST)`, `array_filter($_POST['ids'])` and `assert(is_int($_GET['id']))` are not
     * that: the input is an argument to something that does not run it.
     *
     * @param  list<array{int|null, string}>  $tokens
     * @param  int  $open  the index of the `(` that opens the arguments
     * @param  list<list<array{int|null, string}>>  $callbacks  the arguments given as callbacks
     */
    private static function handsInputToCallback(array $tokens, int $open, array $callbacks): bool
    {
        if (! self::hasInput($tokens, $open + 1, self::end($tokens, $open + 1, ')', '('))) {
            return false;
        }

        foreach ($callbacks as $callback) {
            $first = $callback[0] ?? [null, ''];

            if (($first[0] === T_VARIABLE && in_array($first[1], PlainSource::INPUT, true)) || in_array(self::callbackName($first), self::DANGEROUS_CALLBACKS, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The arguments of a call that stand where the function takes a callback, named (`callback: $f`) or not.
     *
     * @param  list<array{int|null, string}>  $tokens
     * @param  int  $open  the index of the `(` that opens the arguments
     * @param  array<string, int>  $places  the position of each parameter that takes a callback, by its name
     * @return list<list<array{int|null, string}>>
     */
    private static function callbacks(array $tokens, int $open, array $places): array
    {
        $arguments = [[]];
        $depth = 0;

        for ($i = $open + 1; $i < count($tokens); $i++) {
            // The text of a string that interpolates is not punctuation, whatever it holds
            $text = $tokens[$i][0] === T_ENCAPSED_AND_WHITESPACE ? '' : $tokens[$i][1];

            if ($depth === 0 && $text === ')') {
                break;
            }

            if ($depth === 0 && $text === ',') {
                $arguments[] = [];

                continue;
            }

            $depth += match ($text) {
                '(', '[', '{', '${', '#[' => 1,
                ')', ']', '}' => -1,
                default => 0,
            };
            $arguments[array_key_last($arguments)][] = $tokens[$i];
        }

        $callbacks = [];

        foreach ($arguments as $position => $argument) {
            if (($argument[1][1] ?? '') === ':') {
                if (isset($places[$argument[0][1]])) {
                    $callbacks[] = array_slice($argument, 2);
                }
            } elseif (in_array($position, $places, true)) {
                $callbacks[] = $argument;
            }
        }

        return $callbacks;
    }

    /**
     * @param  array{int|null, string}  $token  the first argument of a preg_replace
     */
    private static function hasEvalModifier(array $token): bool
    {
        if ($token[0] !== T_CONSTANT_ENCAPSED_STRING || strlen($token[1]) < 4) {
            return false;
        }

        $pattern = substr($token[1], 1, -1);
        $delimiter = $pattern[0] ?? '';
        $end = strrpos($pattern, $delimiter);

        return $end !== false && $end > 0 && str_contains(substr($pattern, $end + 1), 'e');
    }

    private static function isBlob(string $literal): bool
    {
        return strlen($literal) >= self::BLOB && preg_match('/\s/', $literal) !== 1 && preg_match('/^.[A-Za-z0-9+\/=_-]+.$/sD', $literal) === 1;
    }
}
