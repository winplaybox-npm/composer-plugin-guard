<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard;

/** Package-name patterns with Composer allow-plugins semantics: `*` matches any characters. */
final class Pattern
{
    public static function matches(string $pattern, string $package): bool
    {
        $regex = '{^' . str_replace('\\*', '.*', preg_quote(strtolower($pattern), '{')) . '$}D';

        return preg_match($regex, strtolower($package)) === 1;
    }

    public static function isWildcard(string $pattern): bool
    {
        return str_contains($pattern, '*');
    }

    /** True when the wildcard is confined to a single, literal vendor (`acme/*`, `acme/composer-*`). */
    public static function isNarrow(string $pattern): bool
    {
        if (!self::isWildcard($pattern)) {
            return true;
        }
        $slash = strpos($pattern, '/');
        if ($slash === false || $slash === 0) {
            return false;
        }

        return !str_contains(substr($pattern, 0, $slash), '*');
    }
}
