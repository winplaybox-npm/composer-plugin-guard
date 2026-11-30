<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard;

/** Stable rule IDs. IDs are never reused or renumbered. */
final class Rule
{
    public const PLUGIN_NOT_ALLOWED = 'CPG001';
    public const PLUGIN_DENIED = 'CPG002';
    public const TYPE_CHANGED = 'CPG003';
    public const NEW_PLUGIN = 'CPG004';
    public const ALLOW_ALL = 'CPG005';
    public const BROAD_WILDCARD = 'CPG006';
    public const MISSING_DECISION = 'CPG007';
    public const BLOCKED_BY_COMPOSER = 'CPG008';
    public const CUSTOM_REPOSITORY = 'CPG009';
    public const ROOT_SCRIPT = 'CPG010';
    public const LEGACY_INSTALLER = 'CPG011';
    public const BASELINE_MISSING = 'CPG012';
    public const STALE_DECISION = 'CPG013';
    public const PLUGIN_REMOVED = 'CPG014';

    /** @var array<string, array{name: string, severity: Severity, category: string, help: string}> */
    public const ALL = [
        self::PLUGIN_NOT_ALLOWED => ['name' => 'plugin-not-allowed', 'severity' => Severity::Error, 'category' => 'dependency-plugin', 'help' => 'A locked Composer plugin is not in the policy allowlist.'],
        self::PLUGIN_DENIED => ['name' => 'plugin-denied', 'severity' => Severity::Error, 'category' => 'dependency-plugin', 'help' => 'A locked Composer plugin matches a policy deny rule.'],
        self::TYPE_CHANGED => ['name' => 'plugin-type-changed', 'severity' => Severity::Error, 'category' => 'dependency-plugin', 'help' => 'A package changed from a regular library to a Composer plugin since the baseline.'],
        self::NEW_PLUGIN => ['name' => 'new-plugin', 'severity' => Severity::Warning, 'category' => 'dependency-plugin', 'help' => 'A Composer plugin is locked that is not in the baseline.'],
        self::ALLOW_ALL => ['name' => 'allow-plugins-true', 'severity' => Severity::Error, 'category' => 'configuration', 'help' => 'composer.json sets config.allow-plugins to true, so every plugin may run.'],
        self::BROAD_WILDCARD => ['name' => 'broad-wildcard', 'severity' => Severity::Warning, 'category' => 'configuration', 'help' => 'An allow-plugins entry approves plugins by a wildcard broader than one vendor.'],
        self::MISSING_DECISION => ['name' => 'missing-decision', 'severity' => Severity::Warning, 'category' => 'configuration', 'help' => 'A locked plugin has no explicit allow-plugins decision in composer.json.'],
        self::BLOCKED_BY_COMPOSER => ['name' => 'blocked-by-composer', 'severity' => Severity::Note, 'category' => 'configuration', 'help' => 'composer.json explicitly disables this plugin (allow-plugins: false).'],
        self::CUSTOM_REPOSITORY => ['name' => 'custom-repository', 'severity' => Severity::Note, 'category' => 'repository', 'help' => 'A non-Packagist repository (vcs, path, artifact, package, custom composer) can supply code; review it.'],
        self::ROOT_SCRIPT => ['name' => 'root-script', 'severity' => Severity::Note, 'category' => 'root-script', 'help' => 'The root package defines Composer scripts. They run on install/update; this is a review note, not a verdict.'],
        self::LEGACY_INSTALLER => ['name' => 'legacy-installer', 'severity' => Severity::Warning, 'category' => 'dependency-plugin', 'help' => 'A locked package uses the legacy composer-installer type.'],
        self::BASELINE_MISSING => ['name' => 'baseline-missing', 'severity' => Severity::Note, 'category' => 'configuration', 'help' => 'The configured baseline file does not exist yet.'],
        self::STALE_DECISION => ['name' => 'stale-decision', 'severity' => Severity::Note, 'category' => 'configuration', 'help' => 'An exact allow-plugins or policy entry names a package that is not a locked plugin.'],
        self::PLUGIN_REMOVED => ['name' => 'plugin-removed', 'severity' => Severity::Note, 'category' => 'dependency-plugin', 'help' => 'A plugin in the baseline is no longer locked as a plugin.'],
    ];
}
