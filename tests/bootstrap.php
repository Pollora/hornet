<?php

declare(strict_types=1);

use Pest\Mutate\Support\StreamWrapper;

/*
 * Bootstrap of the unit suite: Composer's autoloader, and what the process of a mutant (`pest --mutate`) needs.
 *
 * Pest serves a mutated source through a stream wrapper on `file`. That wrapper takes every `flock()` as shared and
 * reports a file nobody may read as absent, and Patchwork, which Brain Monkey loads, replaces it and reads the original.
 * Tests then fail whatever the mutant changes (Pest counts it as caught), or never run the mutant. In such a process
 * only, `file` is given back to PHP, and the mutated source is declared here, before any test, so the autoloader never
 * reads the original.
 *
 * Patchwork is left to Brain Monkey, which loads it at the first test: loaded here, it would also rewrite every test
 * file, and each process of a mutant would take about twice as long. The mutated source is therefore not rewritten by
 * Patchwork: no test redefines a function from inside the sources.
 */
$mutatedSource = getenv('PEST_MUTATION_TESTING');
$mutating = is_string($mutatedSource) && class_exists(StreamWrapper::class);

if ($mutating) {
    // Only the process Pest started has its wrapper on `file`. A process that a test starts inherits the variables above
    // but not the wrapper, and giving `file` back there raises a notice.
    $handle = fopen(__FILE__, 'r');
    $wrapped = (stream_get_meta_data($handle)['wrapper_data'] ?? null) instanceof StreamWrapper;
    fclose($handle);

    if ($wrapped) {
        StreamWrapper::disable();
    }

    unset($handle, $wrapped);
}

require_once dirname(__DIR__).'/vendor/autoload.php';

if ($mutating) {
    /**
     * Declares the mutated version of a source file in place of the original.
     *
     * Pest writes the mutant elsewhere, where `__DIR__` and `__FILE__` (which find the config, the compiled screen and
     * the translations of the package) would point at its folder: they are written out as those of the original, in a
     * temporary copy. A source that PHP has already included (a file listed in `autoload.files`) cannot be replaced: its
     * mutants survive, which the score shows.
     *
     * @param  string  $original  The source file the mutant replaces (`PEST_MUTATION_TESTING`).
     * @param  string  $mutant  The file holding the mutated source (`PEST_MUTATION_FILE`).
     */
    $loadMutant = static function (string $original, string $mutant): void {
        $realOriginal = realpath($original);

        if ($realOriginal === false || in_array($realOriginal, array_map(realpath(...), get_included_files()), true)) {
            return;
        }

        $code = '';
        $rewritten = false;

        foreach (PhpToken::tokenize((string) file_get_contents($mutant)) as $token) {
            $literal = match ($token->id) {
                T_DIR => var_export(dirname($realOriginal), true),
                T_FILE => var_export($realOriginal, true),
                default => null,
            };
            $rewritten = $rewritten || $literal !== null;
            $code .= $literal ?? $token->text;
        }

        if ($rewritten) {
            $mutant = (string) tempnam(sys_get_temp_dir(), 'hornet-mutant-');
            file_put_contents($mutant, $code);
            register_shutdown_function(static function () use ($mutant): void {
                @unlink($mutant);
            });
        }

        require $mutant;
    };

    $loadMutant($mutatedSource, (string) getenv('PEST_MUTATION_FILE'));
}
