<?php

declare(strict_types=1);

/**
 * Runs tests as Pest runs those of a mutant of one source file (see tests/bootstrap.php).
 *
 * @param  string  $source  The source file the mutant replaces, relative to the repository.
 * @param  string  $mutant  The code that stands for it.
 * @param  string  $test  The test file to run, relative to the repository.
 * @param  string  $filter  The tests to run in it.
 * @return array{int, string} The exit code and the output.
 */
function runAsMutant(string $source, string $mutant, string $test, string $filter): array
{
    $root = dirname(__DIR__, 2);
    // A temporary directory of its own, removed with whatever the run leaves in it
    $temporary = sys_get_temp_dir().'/pollora-hornet-mutant-'.bin2hex(random_bytes(8));
    mkdir($temporary, 0700);
    $file = $temporary.'/mutant.php';
    file_put_contents($file, $mutant);

    // Not those of the ParaTest worker this test may run in
    $environment = array_diff_key(getenv(), array_flip(['PARATEST', 'TEST_TOKEN', 'UNIQUE_TEST_TOKEN', 'LARAVEL_PARALLEL_TESTING']));

    try {
        $process = proc_open(
            [PHP_BINARY, 'vendor/bin/pest', $test, '--filter='.$filter],
            [1 => ['pipe', 'w'], 2 => ['redirect', 1]],
            $pipes,
            $root,
            [...$environment, 'TMPDIR' => $temporary, 'PEST_MUTATION_TESTING' => $root.'/'.$source, 'PEST_MUTATION_FILE' => $file],
        );
        $output = (string) stream_get_contents($pipes[1]);

        return [proc_close($process), $output];
    } finally {
        exec('rm -rf '.escapeshellarg($temporary));
    }
}

// The test of a file that nobody may read fails under Pest's stream wrapper, unless the suite runs as root
it('lets the tests pass on unchanged code run as a mutant, and runs the mutant when it is changed', function (): void {
    $source = 'src/Infrastructure/Scan/NativeFileSystem.php';
    $code = (string) file_get_contents(dirname(__DIR__, 2).'/'.$source);
    $test = 'tests/Unit/Scan/ScanInfrastructureTest.php';

    [$status, $output] = runAsMutant($source, $code, $test, 'says a file it cannot read exists');

    expect($status)->toBe(0, $output);

    $mutant = str_replace('return $file !== null && file_exists($file);', 'return false;', $code);

    [$status, $output] = runAsMutant($source, $mutant, $test, 'says a file it cannot read exists');

    expect($mutant)->not->toBe($code)
        ->and($status)->not->toBe(0, $output)
        ->and($output)->toContain('Failed asserting that false is true');
});

// A mutant is written outside the repository: what the source finds from `__DIR__` must not move with it
it('keeps the folder of the original for a mutated source that reads it', function (): void {
    $source = 'src/Infrastructure/WordPress/I18n/WpTranslator.php';
    $code = (string) file_get_contents(dirname(__DIR__, 2).'/'.$source);

    [$status, $output] = runAsMutant($source, $code, 'tests/Unit/Infrastructure/WordPressAdaptersTest.php', 'translat');

    expect($status)->toBe(0, $output);
});
