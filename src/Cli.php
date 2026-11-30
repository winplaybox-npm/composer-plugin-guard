<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard;

final class Cli
{
    public const USAGE = <<<'TXT'
        Audit the locked Composer plugin set against a reviewed policy (offline, read-only).

        Usage:
          composer-plugin-guard check [options]

        Options:
          --locked                 Audit composer.lock (default; accepted for clarity)
          --working-dir, -d DIR    Project directory [default: .]
          --composer-json FILE     [default: <dir>/composer.json]
          --composer-lock FILE     [default: <dir>/composer.lock]
          --policy FILE            [default: <dir>/.composer-plugin-guard.json if present]
          --baseline FILE          Baseline file (overrides the policy)
          --write-baseline         Record the current locked package types and exit
          --no-dev                 Ignore packages-dev
          --format FMT             text | json | sarif [default: text]
          --output, -o FILE        Write the report to a file
          --fail-on LEVEL          error | warning | note | never [default: error]
          --report-only            Same as --fail-on never
          --help, -h / --version, -V

        Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage or input error.
        TXT;

    /**
     * @param list<string> $argv   arguments without the program name
     * @param resource     $stdout
     * @param resource     $stderr
     */
    public static function main(array $argv, $stdout = STDOUT, $stderr = STDERR): int
    {
        try {
            return self::run($argv, $stdout);
        } catch (GuardException $e) {
            fwrite($stderr, 'error: ' . $e->getMessage() . "\n");

            return 2;
        }
    }

    /**
     * @param list<string> $argv
     * @param resource     $stdout
     */
    private static function run(array $argv, $stdout): int
    {
        $o = ['dir' => '.', 'json' => null, 'lock' => null, 'policy' => null, 'baseline' => null, 'format' => 'text', 'output' => null, 'fail' => 'error', 'write' => false, 'noDev' => false];
        $map = ['--working-dir' => 'dir', '-d' => 'dir', '--composer-json' => 'json', '--composer-lock' => 'lock', '--policy' => 'policy', '--baseline' => 'baseline', '--format' => 'format', '--output' => 'output', '-o' => 'output', '--fail-on' => 'fail'];
        for ($i = 0; $i < count($argv); ++$i) {
            $arg = $argv[$i];
            $inline = null;
            if (str_starts_with($arg, '--') && str_contains($arg, '=')) {
                [$arg, $inline] = explode('=', $arg, 2);
            }
            if (isset($map[$arg])) {
                $value = $inline ?? ($argv[++$i] ?? null);
                if ($value === null) {
                    throw new GuardException("$arg requires a value\n\n" . self::USAGE);
                }
                $o[$map[$arg]] = $value;
                continue;
            }
            match ($arg) {
                '-h', '--help' => $o['help'] = true,
                '-V', '--version' => $o['version'] = true,
                'check', '--locked' => null,
                '--write-baseline' => $o['write'] = true,
                '--no-dev' => $o['noDev'] = true,
                '--report-only' => $o['fail'] = 'never',
                default => throw new GuardException(sprintf("unexpected argument \"%s\"\n\n%s", $arg, self::USAGE)),
            };
        }
        if (isset($o['help'])) {
            fwrite($stdout, self::USAGE . "\n");

            return 0;
        }
        if (isset($o['version'])) {
            fwrite($stdout, Report::TOOL . ' ' . Report::VERSION . "\n");

            return 0;
        }
        if (!in_array($o['format'], ['text', 'json', 'sarif'], true)) {
            throw new GuardException('--format must be text, json or sarif');
        }
        $threshold = match ($o['fail']) {
            'never', 'none' => null,
            'error', 'warning', 'note' => Severity::from($o['fail']),
            default => throw new GuardException('--fail-on must be error, warning, note or never'),
        };
        $dir = rtrim((string) $o['dir'], '/\\');
        $policyPath = $o['policy'] ?? (is_file("$dir/.composer-plugin-guard.json") ? "$dir/.composer-plugin-guard.json" : null);
        $policy = $policyPath !== null ? Policy::fromFile($policyPath) : Policy::implicit();
        if ($o['noDev']) {
            $policy = new Policy($policy->allow, $policy->deny, $policy->wildcards, $policy->baseline, $policy->severity, false, $policy->reportScripts, $policy->reportRepositories, $policy->explicit);
        }
        $json = $o['json'] ?? "$dir/composer.json";
        $lock = $o['lock'] ?? "$dir/composer.lock";
        if ($o['write']) {
            $path = $o['baseline'] ?? $policy->baseline ?? "$dir/.composer-plugin-guard.baseline.json";
            $packages = Audit::lockedPackages(JsonFile::read($lock));
            if (!$policy->includeDev) {
                $packages = array_values(array_filter($packages, static fn(LockedPackage $p): bool => !$p->dev));
            }
            Baseline::fromPackages($packages)->write($path);
            fwrite($stdout, sprintf("wrote baseline for %d package(s) to %s\n", count($packages), $path));

            return 0;
        }
        $baseline = $o['baseline'] !== null ? Baseline::load($o['baseline']) : null;
        if ($o['baseline'] !== null && $baseline === null) {
            throw new GuardException(sprintf('%s: baseline not found', $o['baseline']));
        }
        $report = Audit::run($json, $lock, $policy, $baseline);
        $out = match ($o['format']) {
            'json' => $report->toJson(),
            'sarif' => $report->toSarif(),
            default => $report->toText(),
        };
        if ($o['output'] !== null) {
            if (file_put_contents($o['output'], $out) === false) {
                throw new GuardException(sprintf('%s: cannot write report', $o['output']));
            }
        } else {
            fwrite($stdout, $out);
        }

        return $report->failsAt($threshold) ? 1 : 0;
    }
}
