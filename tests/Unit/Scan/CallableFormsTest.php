<?php

declare(strict_types=1);

use Pollora\Hornet\Domain\Scan\ScriptRules;

/*
 * Other ways PHP has to call a function that is named by a string or by the request.
 */

it('reports a command made callable, when the file reads the request', function (string $source): void {
    $result = ScriptRules::score('<?php '.$source);

    expect($result->reasons)->toBe(['runs a command (system)', 'passes request input to it'])->and($result->score)->toBe(6);
})->with([
    'an output buffer handler' => 'ob_start("system"); echo $_GET["c"];',
    'a named output buffer handler' => 'ob_start(chunk_size: 0, callback: "system"); echo $_GET["c"];',
    'a closure made from a name' => 'Closure::fromCallable("system")($_GET["c"]);',
    'a closure from the root, in capitals' => '\CLOSURE::FROMCALLABLE("\\\\system")($_GET["c"]);',
    'a reflected function' => '(new ReflectionFunction("system"))->invoke($_GET["c"]);',
    'a reflected function from the root' => '$f = new \ReflectionFunction(function: "system"); $f->invoke($_GET["c"]);',
]);

it('reports request input made callable', function (string $source): void {
    $result = ScriptRules::score('<?php '.$source);

    expect($result->reasons)->toContain('hands request input to a callback that runs it')->and($result->score)->toBeGreaterThanOrEqual(7);
})->with([
    'as an output buffer handler' => 'ob_start($_GET["f"]); echo "id";',
    'as a closure' => 'Closure::fromCallable($_POST["f"])("id");',
    'as a reflected function that is invoked' => '(new ReflectionFunction($_GET["f"]))->invoke("id");',
    'as a reflected function that is invoked with a list' => '(new \ReflectionFunction($_GET["f"]))->invokeArgs(["id"]);',
    'as a reflected function invoked without parentheses around it' => 'new ReflectionFunction($_GET["f"])->invoke("id");',
]);

it('leaves honest handlers and reflection alone', function (string $source): void {
    expect(ScriptRules::score('<?php '.$source)->reasons)->toBe([]);
})->with([
    'compression of the output' => 'ob_start("ob_gzhandler"); echo $_GET["page"];',
    'a method as an output buffer handler' => 'ob_start([$this, "rewrite"]); echo $_GET["page"];',
    'an output buffer with no handler' => 'ob_start(); echo $_GET["page"];',
    'an output buffer handled by a method of that name' => '$buffer->ob_start("system"); echo $_GET["c"];',
    'a closure of a harmless function' => 'array_map(Closure::fromCallable("trim"), $_POST["ids"]);',
    'the same method of another class' => 'Pipeline::fromCallable("system")($_GET["c"]);',
    'a declaration of fromCallable' => 'class A { public static function fromCallable($system) {} } echo $_GET["a"];',
    'reflection of a harmless function' => '(new ReflectionFunction("trim"))->invoke($_GET["c"]);',
    'the documentation of a function the request names' => 'echo (new ReflectionFunction($_GET["f"]))->getDocComment();',
    'a reflected function of the code, invoked on the request' => '(new ReflectionFunction($callback))->invoke($_GET["c"]);',
]);
