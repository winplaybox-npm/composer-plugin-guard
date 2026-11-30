<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard;

final class Report
{
    public const TOOL = 'composer-plugin-guard';
    public const VERSION = '0.1.0';

    /**
     * @param list<LockedPackage> $plugins
     * @param list<Finding>       $findings
     */
    public function __construct(public readonly array $plugins, public readonly array $findings, public readonly int $packageCount) {}

    public function count(Severity $s): int
    {
        return count(array_filter($this->findings, static fn(Finding $f): bool => $f->severity === $s));
    }

    public function failsAt(?Severity $threshold): bool
    {
        if ($threshold === null) {
            return false;
        }
        foreach ($this->findings as $f) {
            if ($f->severity->rank() >= $threshold->rank()) {
                return true;
            }
        }

        return false;
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [
            'tool' => self::TOOL,
            'version' => self::VERSION,
            'policyVersion' => Policy::VERSION,
            'lockedPackages' => $this->packageCount,
            'plugins' => array_map(static fn(LockedPackage $p): array => ['name' => $p->name, 'version' => $p->version, 'type' => $p->type, 'dev' => $p->dev], $this->plugins),
            'findings' => array_map(static fn(Finding $f): array => $f->toArray(), $this->findings),
            'summary' => ['error' => $this->count(Severity::Error), 'warning' => $this->count(Severity::Warning), 'note' => $this->count(Severity::Note)],
        ];
    }

    public function toJson(): string
    {
        return json_encode($this->toArray(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
    }

    public function toText(): string
    {
        $lines = [sprintf('%d locked package(s), %d plugin(s)', $this->packageCount, count($this->plugins))];
        foreach ($this->plugins as $p) {
            $lines[] = sprintf('  plugin %s %s (%s%s)', $p->name, $p->version, $p->type, $p->dev ? ', dev' : '');
        }
        foreach ($this->findings as $f) {
            $lines[] = sprintf('%s[%s] %s: %s: %s', $f->severity->value, $f->ruleId, $f->category(), $f->file, $f->message);
        }
        $lines[] = sprintf('%d error(s), %d warning(s), %d note(s)', $this->count(Severity::Error), $this->count(Severity::Warning), $this->count(Severity::Note));

        return implode("\n", $lines) . "\n";
    }

    public function toSarif(): string
    {
        $ids = array_keys(Rule::ALL);
        $rules = [];
        foreach (Rule::ALL as $id => $r) {
            $rules[] = [
                'id' => $id,
                'name' => $r['name'],
                'shortDescription' => ['text' => $r['help']],
                'defaultConfiguration' => ['level' => $r['severity']->value],
                'properties' => ['category' => $r['category']],
            ];
        }
        $results = [];
        foreach ($this->findings as $f) {
            $results[] = [
                'ruleId' => $f->ruleId,
                'ruleIndex' => (int) array_search($f->ruleId, $ids, true),
                'level' => $f->severity->value,
                'message' => ['text' => $f->message],
                'locations' => [['physicalLocation' => ['artifactLocation' => ['uri' => $f->file, 'uriBaseId' => '%SRCROOT%']]]],
                'properties' => array_filter(['category' => $f->category(), 'package' => $f->package, 'version' => $f->version, 'type' => $f->type], static fn($v): bool => $v !== null),
            ];
        }
        $doc = [
            '$schema' => 'https://json.schemastore.org/sarif-2.1.0.json',
            'version' => '2.1.0',
            'runs' => [[
                'tool' => ['driver' => ['name' => self::TOOL, 'version' => self::VERSION, 'informationUri' => 'https://github.com/winplaybox-npm/composer-plugin-guard', 'rules' => $rules]],
                'results' => $results,
            ]],
        ];

        return json_encode($doc, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
    }
}
