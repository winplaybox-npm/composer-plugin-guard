<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard;

final class Policy
{
    public const VERSION = 1;
    private const KEYS = ['$schema', 'version', 'allow', 'deny', 'wildcards', 'baseline', 'severity', 'includeDev', 'reportScripts', 'reportRepositories'];

    /**
     * @param list<string>          $allow    exact names or single-vendor wildcards (`acme/*`)
     * @param list<string>          $deny
     * @param 'report'|'deny'|'allow' $wildcards how broad allow-plugins wildcards in composer.json are treated
     * @param array<string, ?Severity> $severity per-rule override; null disables the rule
     */
    public function __construct(
        public readonly array $allow = [],
        public readonly array $deny = [],
        public readonly string $wildcards = 'report',
        public readonly ?string $baseline = null,
        public readonly array $severity = [],
        public readonly bool $includeDev = true,
        public readonly bool $reportScripts = true,
        public readonly bool $reportRepositories = true,
        public readonly bool $explicit = true,
    ) {}

    /** Default used when no policy file exists: unknown plugins are warnings, not errors. */
    public static function implicit(): self
    {
        return new self(severity: [Rule::PLUGIN_NOT_ALLOWED => Severity::Warning], explicit: false);
    }

    public static function fromFile(string $path): self
    {
        $data = JsonFile::read($path, 1024 * 1024);
        $policy = self::fromArray($data, $path);
        if ($policy->baseline !== null && !self::isAbsolute($policy->baseline)) {
            $policy = new self($policy->allow, $policy->deny, $policy->wildcards, dirname($path) . '/' . $policy->baseline, $policy->severity, $policy->includeDev, $policy->reportScripts, $policy->reportRepositories);
        }

        return $policy;
    }

    /** @param array<mixed> $d */
    public static function fromArray(array $d, string $label = 'policy'): self
    {
        $fail = static fn(string $m): GuardException => new GuardException(sprintf('%s: %s', $label, $m));
        foreach (array_keys($d) as $k) {
            if (!in_array($k, self::KEYS, true)) {
                throw $fail(sprintf('unknown key "%s"', (string) $k));
            }
        }
        if (($d['version'] ?? null) !== self::VERSION) {
            throw $fail(sprintf('"version" must be %d', self::VERSION));
        }
        $list = static function (string $key) use ($d, $fail): array {
            $v = $d[$key] ?? [];
            if (!is_array($v) || !array_is_list($v)) {
                throw $fail(sprintf('"%s" must be a list of package names', $key));
            }
            $out = [];
            foreach ($v as $name) {
                if (!is_string($name) || !preg_match('{^[a-z0-9*][a-z0-9_.*-]*/[a-z0-9*][a-z0-9_.*-]*$}i', $name)) {
                    throw $fail(sprintf('"%s" entries must look like vendor/package, got %s', $key, json_encode($name)));
                }
                if (!Pattern::isNarrow($name)) {
                    throw $fail(sprintf('"%s" wildcard "%s" is broader than one vendor', $key, $name));
                }
                $out[] = strtolower($name);
            }
            sort($out);

            return array_values(array_unique($out));
        };
        $allow = $list('allow');
        $deny = $list('deny');
        $wildcards = $d['wildcards'] ?? 'report';
        if (!in_array($wildcards, ['report', 'deny', 'allow'], true)) {
            throw $fail('"wildcards" must be "report", "deny" or "allow"');
        }
        $baseline = $d['baseline'] ?? null;
        if ($baseline !== null && (!is_string($baseline) || $baseline === '')) {
            throw $fail('"baseline" must be a non-empty string');
        }
        $severity = [];
        $sev = $d['severity'] ?? [];
        if (!is_array($sev) || ($sev !== [] && array_is_list($sev))) {
            throw $fail('"severity" must be an object of rule ID to level');
        }
        foreach ($sev as $id => $level) {
            if (!isset(Rule::ALL[$id])) {
                throw $fail(sprintf('unknown rule ID "%s"', (string) $id));
            }
            $severity[(string) $id] = match ($level) {
                'off' => null,
                'note', 'warning', 'error' => Severity::from($level),
                default => throw $fail(sprintf('severity for %s must be off, note, warning or error', (string) $id)),
            };
        }
        $bool = static function (string $key) use ($d, $fail): bool {
            $v = $d[$key] ?? true;
            if (!is_bool($v)) {
                throw $fail(sprintf('"%s" must be a boolean', $key));
            }

            return $v;
        };

        /** @var 'report'|'deny'|'allow' $wildcards */
        return new self($allow, $deny, $wildcards, $baseline, $severity, $bool('includeDev'), $bool('reportScripts'), $bool('reportRepositories'));
    }

    public function isAllowed(string $package): bool
    {
        foreach ($this->allow as $p) {
            if (Pattern::matches($p, $package)) {
                return true;
            }
        }

        return false;
    }

    public function isDenied(string $package): bool
    {
        foreach ($this->deny as $p) {
            if (Pattern::matches($p, $package)) {
                return true;
            }
        }

        return false;
    }

    /** Returns the effective severity, or null when the rule is disabled. */
    public function severityFor(string $ruleId): ?Severity
    {
        if (array_key_exists($ruleId, $this->severity)) {
            return $this->severity[$ruleId];
        }

        return Rule::ALL[$ruleId]['severity'];
    }

    private static function isAbsolute(string $p): bool
    {
        return str_starts_with($p, '/') || str_starts_with($p, '\\') || preg_match('{^[A-Za-z]:[\\\\/]}', $p) === 1;
    }
}
