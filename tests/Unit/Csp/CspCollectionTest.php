<?php

declare(strict_types=1);

use Brain\Monkey\Functions;
use Pollora\Hornet\Application\Csp\CspReportCollector;
use Pollora\Hornet\Application\Csp\CspReports;
use Pollora\Hornet\Application\Journal\FloodGuard;
use Pollora\Hornet\Domain\Csp\CspViolation;
use Pollora\Hornet\Infrastructure\Clock\SystemClock;
use Pollora\Hornet\Infrastructure\Config\Settings;
use Pollora\Hornet\Infrastructure\WordPress\Bootstrap;
use Pollora\Hornet\Infrastructure\WordPress\CspReportEndpoint;
use Pollora\Hornet\Infrastructure\WordPress\CspReportModule;
use Pollora\Hornet\Infrastructure\WordPress\OptionCspReportStore;
use Pollora\Hornet\Infrastructure\WpCli\CspCommand;
use Pollora\Hornet\Tests\Fixtures\AdminSite;
use Pollora\Hornet\Tests\Fixtures\FakeClock;
use Pollora\Hornet\Tests\Fixtures\FakeEnvironment;
use Pollora\Hornet\Tests\Fixtures\FakeSite;
use Pollora\Hornet\Tests\Fixtures\FakeWpdb;
use Pollora\Hornet\Tests\Fixtures\InMemoryWindowCounter;
use Pollora\Hornet\Tests\Fixtures\RecordingHooks;
use Pollora\Hornet\Tests\Fixtures\RecordingOutput;
use Pollora\Hornet\Tests\Fixtures\SentHeaders;

const CSP_BODY = '{"csp-report":{"effective-directive":"script-src","blocked-uri":"https://cdn.example.net/a.js?q=1"}}';

beforeEach(function (): void {
    $this->site = FakeSite::install();
    $this->db = $GLOBALS['wpdb'] = new FakeWpdb;
    $this->dropped = [];
    Functions\when('wp_cache_delete')->alias(function (string $key, string $group = ''): bool {
        $this->dropped[] = $group.':'.$key;

        return true;
    });
    $this->clock = new FakeClock;
    $this->reports = new CspReports(new OptionCspReportStore, $this->clock, 30);
    $this->counter = new InMemoryWindowCounter;
    $this->collector = new CspReportCollector($this->reports, new FloodGuard($this->counter, 60, 600, 600, 'csp-report'));
    $this->read = [];
    $this->take = fn (string $body = CSP_BODY, string $method = 'POST', string $type = 'application/csp-report', ?int $length = null, string $network = '203.0.113.0'): int => $this->collector->collect($method, $type, $length, function (int $max) use ($body): string {
        $this->read[] = $max;

        return substr($body, 0, $max);
    }, static fn (): string => $network);
});

afterEach(function (): void {
    $_GET = [];
    unset($_SERVER['REQUEST_METHOD'], $_SERVER['CONTENT_TYPE'], $_SERVER['CONTENT_LENGTH']);
});

it('counts a report and keeps nothing else of it', function (): void {
    expect(($this->take)())->toBe(204);

    $stored = $this->site->options[OptionCspReportStore::OPTION];

    expect($stored)->toContain('https://cdn.example.net')->not->toContain('a.js')->not->toContain('q=1')->not->toContain('203.0.113')
        ->and($this->site->autoload[OptionCspReportStore::OPTION])->toBeFalse()
        ->and($this->reports->current()->counts()[0]->count)->toBe(1);
});

it('adds to the count that is there', function (): void {
    ($this->take)();
    ($this->take)();

    expect($this->reports->current()->counts()[0]->count)->toBe(2);
});

it('refuses without reading the body nor counting against the limits', function (int $status, string $method, string $type, ?int $length): void {
    expect(($this->take)(CSP_BODY, $method, $type, $length))->toBe($status)
        ->and($this->read)->toBe([])
        ->and($this->counter->counts)->toBe([])
        ->and($this->site->options)->toBe([]);
})->with([
    'a GET' => [405, 'GET', 'application/csp-report', null],
    'a preflight' => [405, 'OPTIONS', 'application/csp-report', null],
    'plain JSON' => [415, 'POST', 'application/json', null],
    'a form' => [415, 'POST', 'application/x-www-form-urlencoded', null],
    'no type' => [415, 'POST', '', null],
    'a length over the cap' => [413, 'POST', 'application/csp-report', 65537],
]);

it('takes a body of the cap, and refuses one byte more, whatever the request announced', function (int $size, ?int $length, int $status): void {
    $body = str_pad(CSP_BODY, $size);

    expect(CspReportCollector::MAX_BODY)->toBe(65536)
        ->and(($this->take)($body, length: $length))->toBe($status)
        ->and($this->read)->toBe([65537]);
})->with([
    'at the cap' => [65536, 65536, 204],
    'at the cap, not announced' => [65536, null, 204],
    'one byte over, not announced' => [65537, null, 413],
    'one byte over, announced as less' => [65537, 10, 413],
]);

it('refuses a body that is too long before it is parsed', function (): void {
    expect(($this->take)(str_repeat('{', 70000)))->toBe(413);
});

it('answers 400 to a body it cannot read and keeps nothing', function (): void {
    expect(($this->take)('{'))->toBe(400)->and($this->site->options)->toBe([]);
});

it('takes a request with nothing to count, and writes nothing', function (): void {
    expect(($this->take)('[]', type: 'application/reports+json'))->toBe(204)->and($this->site->options)->toBe([]);
});

it('takes sixty requests of one network in ten minutes, then refuses without reading', function (): void {
    for ($n = 0; $n < CspReportCollector::PER_NETWORK; $n++) {
        expect(($this->take)())->toBe(204);
    }

    $read = count($this->read);

    expect(CspReportCollector::PER_NETWORK)->toBe(60)->and(CspReportCollector::WINDOW)->toBe(600)
        ->and(($this->take)())->toBe(429)
        ->and(($this->take)())->toBe(429)
        ->and($this->read)->toHaveCount($read)
        ->and($this->reports->current()->counts()[0]->count)->toBe(60)
        ->and(($this->take)(network: '198.51.100.0'))->toBe(204);
});

it('takes six hundred requests an hour from everybody together', function (): void {
    for ($n = 0; $n < CspReportCollector::PER_HOUR; $n++) {
        ($this->take)(network: 'net-'.$n);
    }

    expect(CspReportCollector::PER_HOUR)->toBe(600)
        ->and($this->reports->current()->counts()[0]->count)->toBe(600)
        ->and(($this->take)(network: 'another'))->toBe(429);
});

it('forgets what is older than the retention when the counts are read, and leaves no option behind', function (): void {
    ($this->take)();
    $this->clock->advance('P29DT23H59M59S');

    expect($this->reports->current()->counts())->toHaveCount(1);

    $this->clock->advance('PT1S');

    expect($this->reports->current()->counts())->toBe([])->and($this->site->options)->toBe([]);
});

it('forgets what is older than the retention when a report is written', function (): void {
    ($this->take)();
    $this->clock->advance('P30D');
    ($this->take)();

    expect($this->reports->current()->counts()[0]->count)->toBe(1);
});

it('does not write when reading changes nothing', function (): void {
    ($this->take)();
    $writes = 0;
    Functions\when('update_option')->alias(function () use (&$writes): bool {
        $writes++;

        return true;
    });
    $this->reports->current();

    expect($writes)->toBe(0);
});

it('changes the counts under a lock of the site, on what the database holds', function (): void {
    $this->db->answers = ['1'];
    ($this->take)();
    $lock = "CONCAT('hornet_csp_', MD5(CONCAT(DATABASE(), '.', 'wp_options')))";

    expect($this->db->ran)->toBe(["SELECT GET_LOCK({$lock}, 2)", "SELECT RELEASE_LOCK({$lock})"])
        ->and($this->dropped)->toBe(['options:hornet_csp_reports', 'options:notoptions']);
});

it('counts all the same when the lock cannot be had, and does not let go of what it does not hold', function (mixed $answer): void {
    $this->db->answers = [$answer];

    expect(($this->take)())->toBe(204)
        ->and($this->db->ran)->toHaveCount(1)
        ->and($this->reports->current()->counts())->toHaveCount(1);
})->with(['0', null]);

it('lets go of the lock when the change fails', function (): void {
    $this->db->answers = ['1'];

    expect(fn () => (new OptionCspReportStore)->update(static fn (): never => throw new RuntimeException('no')))->toThrow(RuntimeException::class)
        ->and($this->db->ran[1])->toContain('RELEASE_LOCK');
});

it('reads a damaged option as nothing', function (mixed $stored): void {
    $this->site->options[OptionCspReportStore::OPTION] = $stored;

    expect((new OptionCspReportStore)->load()->isEmpty())->toBeTrue();
})->with(['', '{', 'null', 12, [['entries' => []]]]);

describe('the endpoint', function (): void {
    beforeEach(function (): void {
        $this->answers = [];
        $this->module = fn (bool $on = true): CspReportModule => new CspReportModule(
            $this->reports,
            $on ? $this->collector : null,
            static fn (): string => '203.0.113.0',
            function (int $status): void {
                $this->answers[] = $status;
            },
            static fn (int $max): string => substr(CSP_BODY, 0, $max),
        );
        $this->request = static function (string $method = 'POST', ?string $length = null): void {
            $_GET = [CspReportEndpoint::PARAMETER => '1'];
            $_SERVER['REQUEST_METHOD'] = $method;
            $_SERVER['CONTENT_TYPE'] = 'application/csp-report';

            if ($length !== null) {
                $_SERVER['CONTENT_LENGTH'] = $length;
            }
        };
    });

    it('listens early when collection is on, and only cleans up when it is off', function (): void {
        $on = new RecordingHooks;
        ($this->module)()->register($on);
        $off = new RecordingHooks;
        ($this->module)(false)->register($off);

        expect(array_column($on->registered, 'priority', 'hook'))->toBe(['wp_scheduled_delete' => 10, 'init' => 0])
            ->and(array_column($off->registered, 'hook'))->toBe(['wp_scheduled_delete']);
    });

    it('leaves every other request alone', function (): void {
        ($this->request)();
        $_GET = ['p' => '1'];
        ($this->module)()->receive();

        expect($this->answers)->toBe([])->and($this->site->options)->toBe([]);
    });

    it('does nothing when collection is off', function (): void {
        ($this->request)();
        ($this->module)(false)->receive();

        expect($this->answers)->toBe([])->and($this->site->options)->toBe([]);
    });

    it('counts a report and answers 204', function (): void {
        ($this->request)(length: (string) strlen(CSP_BODY));
        ($this->module)()->receive();

        expect($this->answers)->toBe([204])->and(SentHeaders::$sent)->toBe([])->and($this->reports->current()->counts())->toHaveCount(1);
    });

    it('goes by the announced length', function (): void {
        ($this->request)(length: '65537');
        ($this->module)()->receive();

        expect($this->answers)->toBe([413]);
    });

    it('does not take a length that is not a number', function (): void {
        ($this->request)(length: '-70000x');
        ($this->module)()->receive();

        expect($this->answers)->toBe([204]);
    });

    it('says which method it takes', function (): void {
        ($this->request)('GET');
        ($this->module)()->receive();

        expect($this->answers)->toBe([405])->and(SentHeaders::$sent)->toBe([['Allow: POST', true]]);
    });

    it('refuses a request that says neither method nor type', function (): void {
        $_GET = [CspReportEndpoint::PARAMETER => ''];
        ($this->module)()->receive();

        expect($this->answers)->toBe([405]);
    });

    it('forgets the old counts on the daily clean-up, collection off too', function (): void {
        $this->reports->record([CspViolation::fromReport('img-src', 'inline')]);
        $this->clock->advance('P31D');
        ($this->module)(false)->purge();

        expect($this->site->options)->toBe([]);
    });

    it('is on a path of the home page of the site', function (string $home, ?string $address): void {
        Functions\when('home_url')->justReturn($home);

        expect(CspReportEndpoint::address())->toBe($address);
    })->with([
        'the root' => ['https://example.com/', '/?hornet-csp-report=1'],
        'no path' => ['https://example.com', '/?hornet-csp-report=1'],
        'a site of a network' => ['https://example.com/two/', '/two/?hornet-csp-report=1'],
        'never another host' => ['https://example.com//evil.test/', '/evil.test/?hornet-csp-report=1'],
        'a path that would end the directive' => ['https://example.com/a;b/', null],
        'a path with a quote' => ['https://example.com/a"b/', null],
        'a path with a line break' => ['https://example.com/a b/', null],
    ]);
});

describe('on a site', function (): void {
    beforeEach(function (): void {
        Functions\when('is_admin')->justReturn(false);
        Functions\when('wp_next_scheduled')->justReturn(false);
        Functions\when('wp_doing_cron')->justReturn(false);
        Functions\when('wp_salt')->justReturn('salt');
        $this->hooks = static function (array $config): array {
            $hooks = new RecordingHooks;

            foreach (Bootstrap::modules(Settings::fromArray($config), new FakeEnvironment) as $module) {
                if ($module instanceof CspReportModule) {
                    $module->register($hooks);
                }
            }

            return array_column($hooks->registered, 'hook');
        };
    });

    it('opens the endpoint only when the settings ask for the reports', function (array $config, array $hooks): void {
        expect(($this->hooks)($config))->toBe($hooks);
    })->with([
        'nothing set' => [[], []],
        'other headers' => [['headers' => ['content_type_options' => true]], []],
        'a policy alone: the clean-up only' => [['headers' => ['csp' => ['policy' => "default-src 'self'"]]], ['wp_scheduled_delete']],
        'collection asked' => [['headers' => ['csp' => ['policy' => "default-src 'self'", 'collect_reports' => true]]], ['wp_scheduled_delete', 'init']],
    ]);

    it('opens it on every site of a network', function (): void {
        $this->site->multisite = true;
        Functions\when('is_main_site')->justReturn(false);

        expect(($this->hooks)(['headers' => ['csp' => ['policy' => "default-src 'self'", 'collect_reports' => true]]]))->toContain('init');
    });

    it('counts under the shortened address, with the limits of the reports', function (): void {
        $_SERVER['REMOTE_ADDR'] = '203.0.113.77';
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_SERVER['CONTENT_TYPE'] = 'application/csp-report';
        $_GET = [CspReportEndpoint::PARAMETER => '1'];
        Functions\when('wp_using_ext_object_cache')->justReturn(false);

        $modules = array_values(array_filter(
            Bootstrap::modules(Settings::fromArray(['headers' => ['csp' => ['policy' => "default-src 'self'", 'collect_reports' => true]]]), new FakeEnvironment),
            static fn (object $module): bool => $module instanceof CspReportModule,
        ));
        $guard = new ReflectionProperty(CspReportCollector::class, 'guard');
        $collector = (new ReflectionProperty(CspReportModule::class, 'collector'))->getValue($modules[0]);
        $network = (new ReflectionProperty(CspReportModule::class, 'network'))->getValue($modules[0]);
        $body = (new ReflectionProperty(CspReportModule::class, 'body'))->getValue($modules[0]);
        $used = $guard->getValue($collector);

        expect($network())->toBe('203.0.113.0')
            ->and($body(10))->toBe('')
            ->and([$used->perNetwork(), $used->window(), $used->perHour()])->toBe([60, 600, 600])
            ->and($collector->collect('POST', 'application/csp-report', null, static fn (): string => CSP_BODY, $network))->toBe(204)
            ->and($this->site->transients)->toHaveKeys(['hornet_jr_'.md5('csp-report:hour'), 'hornet_jr_'.md5('csp-report:network:203.0.113.0')]);

        unset($_SERVER['REMOTE_ADDR']);
    });
});

describe('the screen', function (): void {
    beforeEach(function (): void {
        $this->admin = new AdminSite;
        $this->admin->db->answers = [];
    });

    it('is given the counts of the site', function (): void {
        (new CspReports(new OptionCspReportStore, new SystemClock, 7))->record([CspViolation::fromReport('img-src', 'https://img.example.net/x')]);
        $status = $this->admin->backend(['headers' => ['csp' => ['policy' => "default-src 'self'", 'collect_reports' => true, 'report_retention_days' => 7]]])->status();
        $rows = array_column($status['settings'], null, 'key');

        expect($status['csp']['collect'])->toBeTrue()
            ->and($status['csp']['retention_days'])->toBe(7)
            ->and($status['csp']['discarded'])->toBe(0)
            ->and($status['csp']['entries'][0])->toMatchArray(['directive' => 'img-src', 'blocked' => 'https://img.example.net', 'count' => 1])
            ->and($rows['headers.csp.collect_reports']['on'])->toBeTrue()
            ->and($rows['headers.csp.collect_reports']['detail'])->toBe('kept 7 days');
    });

    it('says that collection is off', function (): void {
        $status = $this->admin->backend()->status();
        $rows = array_column($status['settings'], null, 'key');

        expect($status['csp'])->toBe(['collect' => false, 'retention_days' => 30, 'discarded' => 0, 'entries' => []])
            ->and($rows['headers.csp.collect_reports']['on'])->toBeFalse()
            ->and($rows['headers.csp.collect_reports']['detail'])->toBe('');
    });
});

describe('the command', function (): void {
    beforeEach(function (): void {
        $this->output = new RecordingOutput;
        $this->command = fn (bool $collecting = true): CspCommand => new CspCommand(fn (): CspReports => $this->reports, static fn (): bool => $collecting, $this->output);
    });

    it('lists the counts', function (): void {
        ($this->take)();
        ($this->command)()->list();

        expect($this->output->rows)->toBe([['directive' => 'script-src', 'blocked' => 'https://cdn.example.net', 'count' => '1', 'first seen (UTC)' => '2026-11-25 10:00', 'last seen (UTC)' => '2026-11-25 10:00']])
            ->and($this->output->fields)->toBe(['directive', 'blocked', 'count', 'first seen (UTC)', 'last seen (UTC)'])
            ->and($this->output->format)->toBe('table')
            ->and($this->output->warnings)->toBe([]);
    });

    it('says that nothing is counted, and that nothing is collected', function (): void {
        ($this->command)(false)->list();

        expect($this->output->lines)->toBe(['No report is counted.'])
            ->and($this->output->warnings)->toBe(['Reports are not collected: set headers.csp.collect_reports to true.']);
    });

    it('gives a script an empty list and no sentence', function (): void {
        ($this->command)(false)->list([], ['format' => 'json']);

        expect($this->output->format)->toBe('json')->and($this->output->rows)->toBe([])->and($this->output->lines)->toBe([])->and($this->output->warnings)->toBe([]);
    });

    it('says how many reports the full list left out', function (int $kinds, array $warnings): void {
        $this->reports->record(array_map(static fn (int $n): CspViolation => CspViolation::fromReport('img-src', "https://h{$n}.example.com"), range(1, $kinds)));
        ($this->command)()->list();

        expect($this->output->warnings)->toBe($warnings)->and($this->output->rows)->toHaveCount(100);
    })->with([
        'none' => [100, []],
        'one' => [101, ['The list is full. Reports of other kinds left out of it: 1.']],
        'two' => [102, ['The list is full. Reports of other kinds left out of it: 2.']],
    ]);

    it('refuses an unknown format', function (): void {
        ($this->command)()->list([], ['format' => 'xml']);
    })->throws(RuntimeException::class, 'Unknown format "xml": use table, json, csv, yaml.');

    it('forgets the counts only when told twice', function (): void {
        ($this->take)();

        expect(fn () => ($this->command)()->clear())->toThrow(RuntimeException::class, '--yes')
            ->and($this->reports->current()->counts())->toHaveCount(1);

        ($this->command)()->clear([], ['yes' => true]);

        expect($this->site->options)->toBe([])->and($this->output->successes)->toBe(['The counts of the reports were forgotten.']);
    });
});
