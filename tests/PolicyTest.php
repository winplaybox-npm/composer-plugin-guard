<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Winplaybox\ComposerPluginGuard\GuardException;
use Winplaybox\ComposerPluginGuard\Pattern;
use Winplaybox\ComposerPluginGuard\Policy;
use Winplaybox\ComposerPluginGuard\Severity;

final class PolicyTest extends TestCase
{
    public function testParsesFullPolicy(): void
    {
        $p = Policy::fromArray(['version' => 1, 'allow' => ['B/x', 'a/*', 'a/*'], 'deny' => ['evil/*'], 'wildcards' => 'deny', 'baseline' => 'b.json', 'severity' => ['CPG004' => 'error', 'CPG010' => 'off'], 'includeDev' => false]);
        self::assertSame(['a/*', 'b/x'], $p->allow);
        self::assertTrue($p->isAllowed('A/anything'));
        self::assertTrue($p->isDenied('evil/x'));
        self::assertSame(Severity::Error, $p->severityFor('CPG004'));
        self::assertNull($p->severityFor('CPG010'));
        self::assertSame(Severity::Note, $p->severityFor('CPG009'));
        self::assertFalse($p->includeDev);
    }

    public function testBaselineIsRelativeToPolicyFile(): void
    {
        $dir = sys_get_temp_dir() . '/cpg-' . bin2hex(random_bytes(4));
        mkdir($dir);
        file_put_contents("$dir/p.json", '{"version": 1, "baseline": "base.json"}');
        self::assertSame("$dir/base.json", Policy::fromFile("$dir/p.json")->baseline);
    }

    /** @return iterable<string, array{array<mixed>, string}> */
    public static function invalid(): iterable
    {
        yield 'version' => [['version' => 2], '"version" must be 1'];
        yield 'unknown key' => [['version' => 1, 'allowPlugins' => []], 'unknown key "allowPlugins"'];
        yield 'global wildcard' => [['version' => 1, 'allow' => ['*']], 'vendor/package'];
        yield 'cross-vendor wildcard' => [['version' => 1, 'allow' => ['*/installer']], 'broader than one vendor'];
        yield 'not a list' => [['version' => 1, 'deny' => 'a/b'], 'must be a list'];
        yield 'bad severity' => [['version' => 1, 'severity' => ['CPG001' => 'fatal']], 'must be off, note, warning or error'];
        yield 'unknown rule' => [['version' => 1, 'severity' => ['CPG999' => 'off']], 'unknown rule ID'];
        yield 'wildcards' => [['version' => 1, 'wildcards' => 'yes'], '"wildcards"'];
        yield 'bool' => [['version' => 1, 'includeDev' => 'no'], '"includeDev" must be a boolean'];
    }

    /** @param array<mixed> $data */
    #[DataProvider('invalid')]
    public function testRejectsInvalidPolicy(array $data, string $message): void
    {
        $this->expectException(GuardException::class);
        $this->expectExceptionMessage($message);
        Policy::fromArray($data);
    }

    public function testPatterns(): void
    {
        self::assertTrue(Pattern::matches('acme/*', 'ACME/plugin'));
        self::assertTrue(Pattern::matches('acme/composer-*', 'acme/composer-x'));
        self::assertFalse(Pattern::matches('acme/*', 'acmex/plugin'));
        self::assertFalse(Pattern::matches('a.b/c', 'axb/c'));
        self::assertTrue(Pattern::isNarrow('acme/*'));
        self::assertFalse(Pattern::isNarrow('*'));
        self::assertFalse(Pattern::isNarrow('ac*/x'));
    }
}
