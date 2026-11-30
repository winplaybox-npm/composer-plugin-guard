<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard;

/** Bounded, strict JSON reading. Files are parsed as data only. */
final class JsonFile
{
    public const MAX_BYTES = 32 * 1024 * 1024;
    public const MAX_DEPTH = 64;

    /** @return array<mixed> */
    public static function read(string $path, int $maxBytes = self::MAX_BYTES): array
    {
        if (!is_file($path)) {
            throw new GuardException(sprintf('%s: file not found', $path));
        }
        $size = filesize($path);
        if ($size === false || $size > $maxBytes) {
            throw new GuardException(sprintf('%s: larger than %d bytes', $path, $maxBytes));
        }
        $text = file_get_contents($path);
        if ($text === false) {
            throw new GuardException(sprintf('%s: cannot read file', $path));
        }

        return self::decode($text, $path);
    }

    /** @return array<mixed> */
    public static function decode(string $text, string $label): array
    {
        try {
            $data = json_decode($text, true, self::MAX_DEPTH, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (\JsonException $e) {
            throw new GuardException(sprintf('%s: invalid JSON (%s)', $label, $e->getMessage()), 0, $e);
        }
        if (!is_array($data) || ($data !== [] && array_is_list($data))) {
            throw new GuardException(sprintf('%s: top-level JSON value must be an object', $label));
        }

        return $data;
    }
}
