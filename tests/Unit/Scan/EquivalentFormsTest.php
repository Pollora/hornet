<?php

declare(strict_types=1);

use Pollora\Hornet\Domain\Scan\ScriptRules;

/*
 * Other ways PHP has to write a function, or to read the request, are scored like the usual one.
 */

it('scores another spelling like the usual one', function (string $source, string $usual): void {
    $result = ScriptRules::score('<?php '.$source);
    $expected = ScriptRules::score('<?php '.$usual);

    expect($result->reasons)->toBe($expected->reasons)->and($result->score)->toBe($expected->score)->and($expected->score)->toBeGreaterThanOrEqual(5);
})->with([
    'the request through $GLOBALS' => ['eval($GLOBALS["_POST"]["x"]);', 'eval($_POST["x"]);'],
    'a file named through $GLOBALS' => ["include \$GLOBALS['_GET']['f'];", 'include $_GET["f"];'],
    'a function named through $GLOBALS' => ['$GLOBALS["_GET"]["f"]($a);', '$_GET["f"]($a);'],
    'an escaped key of $GLOBALS' => ['include $GLOBALS["\x5fGET"]["f"];', 'include $_GET["f"];'],
    'an escaped name as a callee' => ['"\x73ystem"($_GET["c"]);', 'system($_GET["c"]);'],
    'a string as a callee' => ["'system'(\$_GET['c']);", 'system($_GET["c"]);'],
    'a string in parentheses as a callee' => ["('system')(\$_GET['c']);", 'system($_GET["c"]);'],
    'a string from the root as a callee' => ["b'\\system'(\$_GET['c']);", 'system($_GET["c"]);'],
    'a string naming a caller' => ["'call_user_func'(\$_GET['f'], 1);", 'call_user_func($_GET["f"], 1);'],
    'an escaped callback in hexadecimal' => ['call_user_func("\x73ystem", $_GET["c"]);', 'call_user_func("system", $_GET["c"]);'],
    'an escaped callback in octal' => ['call_user_func("\163ystem", $_GET["c"]);', 'call_user_func("system", $_GET["c"]);'],
    'an escaped callback in unicode' => ['call_user_func("\u{73}ystem", $_GET["c"]);', 'call_user_func("system", $_GET["c"]);'],
    'a relative name outside a namespace' => ['namespace\system($_GET["c"]);', 'system($_GET["c"]);'],
    'an imported alias' => ['use function system as x; x($_GET["c"]);', 'system($_GET["c"]);'],
    'an imported alias from the root, in a list' => ['use function strlen as l, \System as x; X($_GET["c"]);', 'system($_GET["c"]);'],
    'filter_input' => ['eval(filter_input(INPUT_POST, "x"));', 'eval($_POST["x"]);'],
    'filter_input, a file' => ['include \filter_input(INPUT_GET, "f", FILTER_UNSAFE_RAW);', 'include $_GET["f"];'],
    'filter_input, a callee' => ['call_user_func(filter_input(INPUT_GET, "f", FILTER_DEFAULT), 1);', 'call_user_func($_GET["f"], 1);'],
    'filter_input_array' => ['eval(filter_input_array(INPUT_POST)["x"]);', 'eval($_POST["x"]);'],
    'the body of the request, evaluated' => ["eval(file_get_contents('php://input'));", 'eval($_POST["x"]);'],
    'the headers, evaluated' => ["eval(getallheaders()['X']);", 'eval($_POST["x"]);'],
    'a header, run as a command' => ['system(apache_request_headers()["X"]);', 'system($_GET["c"]);'],
    'the body of the request, included' => ["include 'php://input';", 'include $_GET["f"];'],
    'the body of the request, included with parentheses' => ['include("php://input");', 'include $_GET["f"];'],
    'the body of the request, required with parentheses' => ['require_once("php://input");', 'include $_GET["f"];'],
    'the body of the request, in capitals' => ['include "PHP://INPUT";', 'include $_GET["f"];'],
    'the body of the request, through a filter' => ['include "php://filter/read=string.rot13/resource=php://input";', 'include $_GET["f"];'],
    'the body of the request, read as a stream' => ['eval(stream_get_contents(fopen("php://input", "r")));', 'eval($_POST["x"]);'],
    'the body of the request, read as lines' => ['eval(implode("", file("PHP://input")));', 'eval($_POST["x"]);'],
]);

it('counts a command named as a callback by a string', function (string $source): void {
    expect(ScriptRules::score('<?php '.$source)->reasons)->toContain('runs a command (system)');
})->with([
    'a literal command' => 'call_user_func("system", "id");',
    'a callback of array_map' => 'array_map("\\\\system", $commands);',
]);

it('does not read as the function or the input what only looks like it', function (string $source): void {
    expect(ScriptRules::score('<?php '.$source)->reasons)->toBe([]);
})->with([
    'a nullsafe method' => '$o?->system($_GET["c"]); $s?->exec($q); $x?->base64_decode($a);',
    'a relative name inside a namespace' => 'namespace App; namespace\system($a);',
    'a method written as a string' => '$o->{"system"}($a);',
    'a string handed to what a function returns' => 'factory("x")("system"); strlen("system"); $a["system"] = 1;',
    'a string of another function' => '"strlen"($a); "Vendor\system"($a); \'\x73ystem\'($a);',
    'an alias of a function of a namespace' => 'use function Vendor\system as x; x($a);',
    'a closure that uses a variable' => '$f = function () use ($x) { return strlen($x); };',
    'another key of $GLOBALS' => 'include $GLOBALS["template"]; $GLOBALS["wp_filter"]["a"]($b);',
    'a decoder named as a callback' => 'array_map("base64_decode", $a);',
    'a method that is a caller' => '$o->call_user_func("system", $a);',
    'a string built around a command' => 'call_user_func("system"."_check", $a);',
]);

it('does not take a filtered value, another source or a method for raw input', function (string $source): void {
    expect(ScriptRules::score('<?php exec("ls"); '.$source)->reasons)->toBe(['runs a command (exec)']);
})->with([
    'a filtered value' => '$id = filter_input(INPUT_GET, "id", FILTER_VALIDATE_INT);',
    'filters given for an array' => '$v = filter_input_array(INPUT_POST, $definition);',
    'the server' => '$v = filter_input(INPUT_SERVER, "HTTP_HOST");',
    'a method' => '$v = $request->filter_input(INPUT_GET, "id");',
    'the body of the request, read but not run' => '$body = file_get_contents("php://input"); $h = getallheaders();',
]);

it('does not take the body read elsewhere for a file named by the request', function (): void {
    expect(ScriptRules::score('<?php include "a.php"; $b = file_get_contents("php://input");')->reasons)->toBe([]);
});

it('ends an include at the closing tag, and does not read what the template does next', function (string $source): void {
    expect(ScriptRules::score('<?php '.$source)->reasons)->toBe([]);
})->with([
    'a filtered read of the query' => 'include "header.php" ?><p><?php echo filter_input(INPUT_GET, "tab"); ?>',
    'the query' => 'include "header.php" ?><p><?php echo $_GET["tab"]; ?>',
    'the headers' => 'include "header.php" ?><?php $h = getallheaders(); ?>',
]);

it('still sees a file named by request input before the closing tag', function (): void {
    expect(ScriptRules::score('<?php include $_GET["f"] ?>')->reasons)->toBe(['includes a file named by request input']);
});
