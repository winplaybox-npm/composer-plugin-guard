<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard;

final class LockedPackage
{
    public const PLUGIN_TYPES = ['composer-plugin', 'composer-installer'];

    public function __construct(
        public readonly string $name,
        public readonly string $version,
        public readonly string $type,
        public readonly bool $dev,
    ) {}

    public function isPlugin(): bool
    {
        return in_array($this->type, self::PLUGIN_TYPES, true);
    }
}
