<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard;

enum Severity: string
{
    case Note = 'note';
    case Warning = 'warning';
    case Error = 'error';

    public function rank(): int
    {
        return match ($this) {
            self::Note => 1,
            self::Warning => 2,
            self::Error => 3,
        };
    }
}
