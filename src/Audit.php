<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard;

/**
 * Compares the locked Composer plugin set with a policy. Reads composer.json
 * and composer.lock as data only: Composer, plugins and scripts never run and
 * no network access happens.
 */
final class Audit
{
    /** @var list<Finding> */
    private array $findings = [];

    private function __construct(private readonly Policy $policy, private readonly string $jsonLabel, private readonly string $lockLabel) {}

    public static function run(string $composerJson, string $composerLock, Policy $policy, ?Baseline $baseline = null): Report
    {
        $root = JsonFile::read($composerJson);
        $lock = JsonFile::read($composerLock);
        if ($baseline === null && $policy->baseline !== null) {
            $baseline = Baseline::load($policy->baseline);
        }

        return self::fromData($root, $lock, $policy, $baseline, basename($composerJson), basename($composerLock));
    }

    /**
     * @param array<mixed> $root
     * @param array<mixed> $lock
     */
    public static function fromData(array $root, array $lock, Policy $policy, ?Baseline $baseline = null, string $jsonLabel = 'composer.json', string $lockLabel = 'composer.lock'): Report
    {
        $audit = new self($policy, $jsonLabel, $lockLabel);
        $packages = self::lockedPackages($lock, $lockLabel);
        if (!$policy->includeDev) {
            $packages = array_values(array_filter($packages, static fn(LockedPackage $p): bool => !$p->dev));
        }
        $plugins = array_values(array_filter($packages, static fn(LockedPackage $p): bool => $p->isPlugin()));
        $audit->checkAllowPlugins($root, $plugins);
        $audit->checkPolicy($plugins);
        $audit->checkBaseline($packages, $plugins, $baseline);
        if ($policy->reportRepositories) {
            $audit->checkRepositories($root);
        }
        if ($policy->reportScripts) {
            $audit->checkScripts($root);
        }
        $findings = $audit->findings;
        usort($findings, static fn(Finding $a, Finding $b): int => strcmp($a->sortKey(), $b->sortKey()));

        return new Report($plugins, $findings, count($packages));
    }

    /**
     * @param array<mixed> $lock
     * @return list<LockedPackage>
     */
    public static function lockedPackages(array $lock, string $label = 'composer.lock'): array
    {
        if (!array_key_exists('packages', $lock) || !is_array($lock['packages'])) {
            throw new GuardException(sprintf('%s: missing "packages" list; not a Composer lock file', $label));
        }
        $out = [];
        foreach (['packages' => false, 'packages-dev' => true] as $key => $dev) {
            $list = $lock[$key] ?? [];
            if (!is_array($list) || !array_is_list($list)) {
                throw new GuardException(sprintf('%s: "%s" must be a list', $label, $key));
            }
            foreach ($list as $i => $p) {
                if (!is_array($p) || !is_string($p['name'] ?? null) || $p['name'] === '' || !is_string($p['version'] ?? null)) {
                    throw new GuardException(sprintf('%s: %s[%d] needs string "name" and "version"', $label, $key, $i));
                }
                $type = $p['type'] ?? 'library';
                if (!is_string($type)) {
                    throw new GuardException(sprintf('%s: %s has a non-string "type"', $label, $p['name']));
                }
                $name = strtolower($p['name']);
                if (isset($out[$name])) {
                    throw new GuardException(sprintf('%s: package %s is locked more than once (ambiguous lock file)', $label, $name));
                }
                $out[$name] = new LockedPackage($name, $p['version'], $type, $dev);
            }
        }
        ksort($out);

        return array_values($out);
    }

    private function add(string $ruleId, string $message, bool $inLock = true, ?LockedPackage $p = null, ?string $package = null): void
    {
        $sev = $this->policy->severityFor($ruleId);
        if ($sev === null) {
            return;
        }
        $this->findings[] = new Finding($ruleId, $sev, $message, $inLock ? $this->lockLabel : $this->jsonLabel, $p->name ?? $package, $p?->version, $p?->type);
    }

    /**
     * @param array<mixed>        $root
     * @param list<LockedPackage> $plugins
     */
    private function checkAllowPlugins(array $root, array $plugins): void
    {
        $config = is_array($root['config'] ?? null) ? $root['config'] : [];
        $ap = $config['allow-plugins'] ?? null;
        if ($ap === true) {
            $this->add(Rule::ALLOW_ALL, 'config.allow-plugins is true: every installed plugin can execute code', false);
            if ($this->policy->wildcards !== 'allow') {
                $this->add(Rule::BROAD_WILDCARD, 'allow-plugins approves all packages', false, package: '*');
            }

            return;
        }
        $decisions = [];
        if (is_array($ap)) {
            foreach ($ap as $pattern => $value) {
                $decisions[strtolower((string) $pattern)] = $value === true;
                if ($value === true && !Pattern::isNarrow((string) $pattern) && $this->policy->wildcards !== 'allow') {
                    $msg = sprintf('allow-plugins entry "%s" approves plugins across vendors', (string) $pattern);
                    if ($this->policy->wildcards === 'deny') {
                        $this->findings[] = new Finding(Rule::BROAD_WILDCARD, Severity::Error, $msg, $this->jsonLabel, (string) $pattern);
                    } else {
                        $this->add(Rule::BROAD_WILDCARD, $msg, false, package: (string) $pattern);
                    }
                }
            }
        }
        $pluginNames = array_map(static fn(LockedPackage $p): string => $p->name, $plugins);
        foreach ($plugins as $p) {
            $decision = null;
            foreach ($decisions as $pattern => $allowed) {
                if (Pattern::matches($pattern, $p->name)) {
                    $decision = $allowed;
                    break;
                }
            }
            if ($decision === null) {
                $this->add(Rule::MISSING_DECISION, sprintf('%s is a locked %s with no allow-plugins decision; Composer will prompt or refuse to run it', $p->name, $p->type), true, $p);
            } elseif ($decision === false) {
                $this->add(Rule::BLOCKED_BY_COMPOSER, sprintf('%s is disabled by allow-plugins (false); it is installed but will not execute', $p->name), true, $p);
            }
        }
        foreach (array_keys($decisions) as $pattern) {
            if (!Pattern::isWildcard($pattern) && !in_array($pattern, $pluginNames, true)) {
                $this->add(Rule::STALE_DECISION, sprintf('allow-plugins names %s, which is not a locked plugin', $pattern), false, package: $pattern);
            }
        }
    }

    /** @param list<LockedPackage> $plugins */
    private function checkPolicy(array $plugins): void
    {
        foreach ($plugins as $p) {
            if ($p->type === 'composer-installer') {
                $this->add(Rule::LEGACY_INSTALLER, sprintf('%s uses the legacy composer-installer type', $p->name), true, $p);
            }
            if ($this->policy->isDenied($p->name)) {
                $this->add(Rule::PLUGIN_DENIED, sprintf('%s is denied by policy', $p->name), true, $p);
            } elseif (!$this->policy->isAllowed($p->name)) {
                $why = $this->policy->explicit ? 'is not in the policy allowlist' : 'has not been reviewed (no policy file)';
                $this->add(Rule::PLUGIN_NOT_ALLOWED, sprintf('%s %s %s', $p->name, $p->dev ? '(dev)' : '', $why), true, $p);
            }
        }
        $names = array_map(static fn(LockedPackage $p): string => $p->name, $plugins);
        foreach ($this->policy->allow as $entry) {
            if (!Pattern::isWildcard($entry) && !in_array($entry, $names, true)) {
                $this->add(Rule::STALE_DECISION, sprintf('policy allows %s, which is not a locked plugin', $entry), true, package: $entry);
            }
        }
    }

    /**
     * @param list<LockedPackage> $packages
     * @param list<LockedPackage> $plugins
     */
    private function checkBaseline(array $packages, array $plugins, ?Baseline $baseline): void
    {
        if ($baseline === null) {
            if ($this->policy->baseline !== null) {
                $this->add(Rule::BASELINE_MISSING, sprintf('baseline %s not found; run with --write-baseline', basename($this->policy->baseline)));
            }

            return;
        }
        foreach ($plugins as $p) {
            $prev = $baseline->packages[$p->name] ?? null;
            if ($prev === null) {
                $this->add(Rule::NEW_PLUGIN, sprintf('%s is a new %s since the baseline', $p->name, $p->type), true, $p);
            } elseif (!in_array($prev['type'], LockedPackage::PLUGIN_TYPES, true)) {
                $this->add(Rule::TYPE_CHANGED, sprintf('%s changed type from "%s" (%s) to "%s" (%s) and can now execute during Composer runs', $p->name, $prev['type'], $prev['version'], $p->type, $p->version), true, $p);
            }
        }
        $current = [];
        foreach ($packages as $p) {
            $current[$p->name] = $p;
        }
        foreach ($baseline->packages as $name => $prev) {
            if (in_array($prev['type'], LockedPackage::PLUGIN_TYPES, true) && !($current[$name] ?? null)?->isPlugin()) {
                $this->add(Rule::PLUGIN_REMOVED, sprintf('%s is no longer a locked plugin', $name), true, $current[$name] ?? null, $name);
            }
        }
    }

    /** @param array<mixed> $root */
    private function checkRepositories(array $root): void
    {
        $repos = $root['repositories'] ?? [];
        if (!is_array($repos)) {
            return;
        }
        foreach ($repos as $key => $repo) {
            if (!is_array($repo)) {
                if ($repo === false && is_string($key) && strtolower($key) === 'packagist.org') {
                    $this->add(Rule::CUSTOM_REPOSITORY, 'packagist.org is disabled; all packages come from custom repositories', false);
                }
                continue;
            }
            $type = is_string($repo['type'] ?? null) ? $repo['type'] : 'unknown';
            $url = is_string($repo['url'] ?? null) ? self::redactUrl($repo['url']) : null;
            if ($type === 'composer' && $url !== null && preg_match('{^https?://(repo\.)?packagist\.org/?$}i', $url)) {
                continue;
            }
            $this->add(Rule::CUSTOM_REPOSITORY, sprintf('%s repository%s can supply package code; review its source', $type, $url !== null ? ' ' . $url : ''), false);
        }
    }

    /** @param array<mixed> $root */
    private function checkScripts(array $root): void
    {
        $scripts = $root['scripts'] ?? [];
        if (!is_array($scripts)) {
            return;
        }
        foreach ($scripts as $event => $commands) {
            $n = is_array($commands) ? count($commands) : 1;
            $when = preg_match('{^(pre|post)-}', (string) $event) === 1
                ? 'runs automatically on this Composer event'
                : 'runs only when invoked as a custom command';
            $this->add(Rule::ROOT_SCRIPT, sprintf('root script "%s" defines %d command(s) and %s; root scripts are your own code, unlike dependency plugins', (string) $event, $n, $when), false);
        }
    }

    private static function redactUrl(string $url): string
    {
        return preg_replace('{(://)[^/@]*@}', '$1***@', $url) ?? $url;
    }
}
