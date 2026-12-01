<?php

declare(strict_types=1);

use Pollora\Hornet\Domain\Scan\ScriptRules;

/*
 * Each function of PHP that calls what it is given takes the callback at its own place. Request input found elsewhere in the
 * call is the data it works on.
 */

const RUNS_INPUT = 'hands request input to a callback that runs it';

it('does not take the data of a function for its callback', function (string $source): void {
    expect(ScriptRules::score('<?php '.$source)->reasons)->toBe([]);
})->with([
    'array_filter with no callback' => 'array_filter($_POST["ids"]);',
    'array_filter' => 'array_filter($_POST["ids"], "intval");',
    'array_walk' => 'array_walk($_GET, "trim");',
    'usort' => 'usort($_POST["items"], "cmp");',
    'uasort' => 'uasort($_POST["items"], "cmp");',
    'uksort' => 'uksort($_POST["items"], $compare);',
    'a method as the callback' => 'usort($_POST["items"], [$this, "compare"]);',
    'the request through $GLOBALS' => 'array_filter($GLOBALS["_POST"]);',
    'filter_input_array' => 'array_filter(filter_input_array(INPUT_POST));',
    'data after another argument of the callback' => 'call_user_func("trim", $_GET["a"]);',
    'data of array_map' => 'array_map("trim", $_POST);',
    'array_reduce' => 'array_reduce($_POST["items"], "sum", 0);',
    'the initial value of array_reduce' => 'array_reduce($a, "sum", $_GET["start"]);',
    'the subject of preg_replace_callback' => 'preg_replace_callback("/x/", [$this, "replace"], $_POST["content"]);',
    'iterator_apply' => 'iterator_apply($it, "step", [$_GET["x"]]);',
    'a named array' => 'array_filter(callback: "intval", array: $_POST["ids"]);',
    'a nested call before the callback' => 'array_filter(array_merge($a, $b), "intval", $_GET["mode"]);',
    'an array with commas before the callback' => 'usort([$a, $_POST["x"]], "cmp");',
]);

it('sees request input given as the callback, at the place each function takes it', function (string $source): void {
    expect(ScriptRules::score('<?php '.$source)->reasons)->toContain(RUNS_INPUT);
})->with([
    'assert' => 'assert($_GET["f"]);',
    'call_user_func' => 'call_user_func($_GET["f"], $a);',
    'call_user_func_array' => 'call_user_func_array($_GET["f"], $a);',
    'forward_static_call' => 'forward_static_call($_GET["f"], $a);',
    'forward_static_call_array' => 'forward_static_call_array($_GET["f"], $a);',
    'register_shutdown_function' => 'register_shutdown_function($_GET["f"]);',
    'array_map' => 'array_map($_GET["f"], $a);',
    'array_filter' => 'array_filter($a, $_GET["f"]);',
    'array_walk' => 'array_walk($a, $_GET["f"]);',
    'usort' => 'usort($a, $_POST["f"]);',
    'uasort' => 'uasort($a, $_POST["f"]);',
    'uksort' => 'uksort($a, $_POST["f"]);',
    'array_reduce' => 'array_reduce($a, $_GET["f"]);',
    'preg_replace_callback' => 'preg_replace_callback("/.*/", $_GET["f"], $s);',
    'iterator_apply' => 'iterator_apply($it, $_GET["f"]);',
    'the arguments of create_function' => 'create_function($_GET["a"], "");',
    'the code of create_function' => 'create_function("", $_GET["c"]);',
    'after a nested call' => 'array_filter(array_merge($a, $b), $_GET["f"]);',
    'after a closure' => 'array_filter(array_map(function ($v) { return [$v, 1]; }, $a), $_GET["f"]);',
    'after a string that interpolates' => 'usort($a["{$k}"]["${k}"], $_GET["f"]);',
    'after a string with a comma and a parenthesis' => 'array_filter("$a)$b,", $_GET["f"]);',
    'a named callback' => 'array_filter(callback: $_GET["f"], array: $a);',
    'a named callback after the data' => 'array_walk($a, callback: $_GET["f"]);',
    'a named assertion' => 'assert(assertion: $_GET["f"]);',
]);

it('sees request input handed to a callback that runs it, wherever the function takes that callback', function (string $source): void {
    expect(ScriptRules::score('<?php '.$source)->reasons)->toContain(RUNS_INPUT);
})->with([
    'array_filter' => 'array_filter($_GET["c"], "system");',
    'array_walk' => 'array_walk($_POST, "assert");',
    'usort' => 'usort($_POST["c"], "system");',
    'preg_replace_callback' => 'preg_replace_callback("/.*/", "system", $_GET["c"]);',
    'array_reduce' => 'array_reduce($_POST["c"], "system");',
    'iterator_apply' => 'iterator_apply($it, "assert", [$_GET["c"]]);',
    'data that is not first' => 'array_walk($a, "system", $_GET["c"]);',
    'array_map' => 'array_map("assert", $_POST);',
]);

it('does not take a dangerous word given as data for the callback', function (): void {
    expect(ScriptRules::score('<?php array_filter("system", "is_int", $_GET["mode"]);')->reasons)->toBe([]);
});

it('counts a command named as the callback, at the place each function takes it', function (string $source): void {
    expect(ScriptRules::score('<?php '.$source)->reasons)->toBe(['runs a command (system)']);
})->with([
    'array_filter' => 'array_filter($commands, "system");',
    'usort' => 'usort($commands, "\\\\system");',
    'preg_replace_callback' => 'preg_replace_callback("/.*/", "system", $s);',
    'array_reduce' => 'array_reduce($commands, "system");',
    'iterator_apply' => 'iterator_apply($it, "system");',
    'a named callback' => 'array_walk(callback: "system", array: $commands);',
]);

it('does not take a command named as data for a callback', function (string $source): void {
    expect(ScriptRules::score('<?php '.$source)->reasons)->toBe([]);
})->with([
    'the first argument of array_filter' => 'array_filter("system");',
    'an argument of the callback' => 'call_user_func("function_exists", "system");',
]);

it('does not take a declaration or a class for a call of the function it is named like', function (string $source): void {
    expect(ScriptRules::score('<?php '.$source.' echo $_GET["a"];')->reasons)->toBe([]);
})->with([
    'a class' => 'new System($x);',
    'a class from the root' => 'new \Exec($x);',
    'a class named like a caller' => 'new Usort($a, $_GET["f"]);',
    'a method that returns by reference' => 'class A { public function &exec() {} }',
    'an attribute' => '#[System($x)] class A {}',
    'a later attribute of the list' => '#[A([1, 2], b: 3), Exec(4)] function f() {}',
    'an attribute after another' => '#[A] #[Passthru] function f() {}',
]);

it('still sees a command next to what only looks like one', function (string $source): void {
    expect(ScriptRules::score('<?php '.$source)->reasons)->toContain('runs a command (system)');
})->with([
    'a reference to what a command returns' => '$a = &system($x);',
    'a bitwise and' => '$a = $flags & system($x);',
    'after an attribute' => '#[A] function f() { system($x); }',
    'after a list in a statement' => '#[A] function f() { return [1, system($x)]; }',
    'in a function that returns by reference' => 'function &run() { system($x); }',
]);
