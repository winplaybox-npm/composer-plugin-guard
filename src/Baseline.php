<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard;

/** Committed snapshot of locked package types, used to detect new plugins and type changes. */
final class Baseline
{
    /** @param array<string, array{type: string, version: string}> $packages */
    public function __construct(public readonly array $packages) {}

    public static function load(string $path): ?self
    {
        if (!is_file($path)) {
            return null;
        }
        $d = JsonFile::read($path);
        if (($d['version'] ?? null) !== 1 || !is_array($d['packages'] ?? null)) {
            throw new GuardException(sprintf('%s: not a composer-plugin-guard baseline (version 1)', $path));
        }
        $out = [];
        foreach ($d['packages'] as $name => $info) {
            if (!is_string($name) || !is_array($info) || !is_string($info['type'] ?? null)) {
                throw new GuardException(sprintf('%s: malformed baseline entry', $path));
            }
            $out[strtolower($name)] = ['type' => $info['type'], 'version' => is_string($info['version'] ?? null) ? $info['version'] : ''];
        }

        return new self($out);
    }

    /** @param list<LockedPackage> $packages */
    public static function fromPackages(array $packages): self
    {
        $out = [];
        foreach ($packages as $p) {
            $out[$p->name] = ['type' => $p->type, 'version' => $p->version];
        }
        ksort($out);

        return new self($out);
    }

    public function write(string $path): void
    {
        $dir = dirname($path);
        if (!is_dir($dir) && !mkdir($dir, 0777, true) && !is_dir($dir)) {
            throw new GuardException(sprintf('%s: cannot create directory', $dir));
        }
        $json = json_encode(['version' => 1, 'packages' => $this->packages], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        if (file_put_contents($path, $json . "\n") === false) {
            throw new GuardException(sprintf('%s: cannot write baseline', $path));
        }
    }
}
