<?php

declare(strict_types=1);

// WP-CLI takes these for itself before a command sees them: an option with one of these names is never received
const WP_CLI_GLOBAL_PARAMETERS = ['path', 'url', 'ssh', 'http', 'user', 'skip-plugins', 'skip-themes', 'skip-packages', 'require', 'exec', 'context', 'color', 'no-color', 'debug', 'prompt', 'quiet'];

it('declares no option that WP-CLI keeps for itself', function (): void {
    $declared = [];

    foreach (glob(dirname(__DIR__, 3).'/src/Infrastructure/WpCli/*.php') ?: [] as $file) {
        preg_match_all('/^\s*\*\s+\[?--(?:\[no-\])?([a-z0-9-]+)/m', (string) file_get_contents($file), $found);

        foreach ($found[1] as $name) {
            $declared[] = basename($file, '.php').' --'.$name;
        }
    }

    $taken = array_filter($declared, static fn (string $one): bool => in_array(explode(' --', $one)[1], WP_CLI_GLOBAL_PARAMETERS, true));

    expect($declared)->not->toBeEmpty()
        ->and(array_values($taken))->toBe([]);
});
