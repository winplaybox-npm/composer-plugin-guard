<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard\Tests;

use PHPUnit\Framework\TestCase;
use Winplaybox\ComposerPluginGuard\Audit;
use Winplaybox\ComposerPluginGuard\Baseline;
use Winplaybox\ComposerPluginGuard\GuardException;
use Winplaybox\ComposerPluginGuard\Policy;
use Winplaybox\ComposerPluginGuard\Report;
use Winplaybox\ComposerPluginGuard\Severity;

final class AuditTest extends TestCase
{
    /** @param array<string, mixed> $extra */
    private static function pkg(string $name, string $type = 'library', string $version = '1.0.0', array $extra = []): array
    {
        return ['name' => $name, 'version' => $version, 'type' => $type] + $extra;
    }

    /**
     * @param list<array<string, mixed>> $packages
     * @param list<array<string, mixed>> $dev
     * @return array<string, mixed>
     */
    private static function lock(array $packages, array $dev = []): array
    {
        return ['_readme' => ['x'], 'content-hash' => 'abc', 'packages' => $packages, 'packages-dev' => $dev, 'plugin-api-version' => '2.6.0'];
    }

    /** @return list<string> */
    private static function ids(Report $r): array
    {
        return array_map(static fn($f) => $f->ruleId . ':' . ($f->package ?? ''), $r->findings);
    }

    public function testIdentifiesDirectTransitiveAndDevPlugins(): void
    {
        $lock = self::lock([
            self::pkg('acme/app-lib'),
            self::pkg('Php-Http/Discovery', 'composer-plugin', '1.20.0'),
            self::pkg('composer/installers', 'composer-plugin', '2.3.0'),
        ], [self::pkg('phpstan/extension-installer', 'composer-plugin')]);
        $root = ['config' => ['allow-plugins' => ['php-http/discovery' => true, 'composer/installers' => true, 'phpstan/extension-installer' => true]]];
        $policy = Policy::fromArray(['version' => 1, 'allow' => ['php-http/discovery', 'composer/installers', 'phpstan/*']]);
        $r = Audit::fromData($root, $lock, $policy);
        self::assertSame(['composer/installers', 'php-http/discovery', 'phpstan/extension-installer'], array_map(static fn($p) => $p->name, $r->plugins));
        self::assertTrue($r->plugins[2]->dev);
        self::assertSame([], $r->findings);
        self::assertSame(4, $r->packageCount);

        $noDev = new Policy(allow: ['php-http/discovery', 'composer/installers'], includeDev: false);
        self::assertCount(2, Audit::fromData($root, $lock, $noDev)->plugins);
    }

    public function testUnknownDeniedAndLegacyPlugins(): void
    {
        $lock = self::lock([self::pkg('evil/plugin', 'composer-plugin'), self::pkg('new/plugin', 'composer-plugin'), self::pkg('old/installer', 'composer-installer')]);
        $root = ['config' => ['allow-plugins' => ['evil/plugin' => true, 'new/plugin' => true, 'old/installer' => true]]];
        $policy = Policy::fromArray(['version' => 1, 'allow' => ['old/installer', 'evil/*'], 'deny' => ['evil/plugin']]);
        $r = Audit::fromData($root, $lock, $policy);
        self::assertSame(['CPG002:evil/plugin', 'CPG001:new/plugin', 'CPG011:old/installer'], self::ids($r));
        self::assertTrue($r->failsAt(Severity::Error));
    }

    public function testNoPolicyFileDowngradesUnknownPluginsToWarnings(): void
    {
        $r = Audit::fromData(['config' => ['allow-plugins' => ['a/p' => true]]], self::lock([self::pkg('a/p', 'composer-plugin')]), Policy::implicit());
        self::assertSame(['CPG001:a/p'], self::ids($r));
        self::assertSame(Severity::Warning, $r->findings[0]->severity);
        self::assertStringContainsString('no policy file', $r->findings[0]->message);
        self::assertFalse($r->failsAt(Severity::Error));
    }

    public function testAllowPluginsTrueAndBroadWildcards(): void
    {
        $lock = self::lock([self::pkg('a/p', 'composer-plugin')]);
        $policy = new Policy(allow: ['a/p']);
        $r = Audit::fromData(['config' => ['allow-plugins' => true]], $lock, $policy);
        self::assertSame(['CPG006:*', 'CPG005:'], self::ids($r));
        self::assertSame(Severity::Error, $r->findings[1]->severity);

        $root = ['config' => ['allow-plugins' => ['*' => true, '*/installer' => true, 'a/*' => true, 'b/*' => false]]];
        $r = Audit::fromData($root, $lock, $policy);
        self::assertSame(['CPG006:*/installer', 'CPG006:*'], self::ids($r));
        self::assertSame(Severity::Warning, $r->findings[0]->severity);

        $deny = new Policy(allow: ['a/p'], wildcards: 'deny');
        self::assertSame(Severity::Error, Audit::fromData($root, $lock, $deny)->findings[0]->severity);
        self::assertSame([], Audit::fromData($root, $lock, new Policy(allow: ['a/p'], wildcards: 'allow'))->findings);
    }

    public function testMissingBlockedAndStaleDecisions(): void
    {
        $lock = self::lock([self::pkg('a/p', 'composer-plugin'), self::pkg('b/p', 'composer-plugin')]);
        $root = ['config' => ['allow-plugins' => ['b/p' => false, 'gone/plugin' => true]]];
        $r = Audit::fromData($root, $lock, new Policy(allow: ['a/p', 'b/p', 'old/x']));
        self::assertSame(['CPG013:gone/plugin', 'CPG007:a/p', 'CPG008:b/p', 'CPG013:old/x'], self::ids($r));

        $r = Audit::fromData([], $lock, new Policy(allow: ['a/p', 'b/p']));
        self::assertSame(['CPG007:a/p', 'CPG007:b/p'], self::ids($r));
    }

    public function testTypeChangeAndBaselineDrift(): void
    {
        $baseline = new Baseline([
            'a/lib' => ['type' => 'library', 'version' => '1.0.0'],
            'old/plugin' => ['type' => 'composer-plugin', 'version' => '1.0.0'],
            'still/plugin' => ['type' => 'composer-plugin', 'version' => '1.0.0'],
        ]);
        $lock = self::lock([
            self::pkg('a/lib', 'composer-plugin', '1.1.0'),
            self::pkg('fresh/plugin', 'composer-plugin'),
            self::pkg('old/plugin', 'library', '2.0.0'),
            self::pkg('still/plugin', 'composer-plugin'),
        ]);
        $root = ['config' => ['allow-plugins' => ['a/lib' => true, 'fresh/plugin' => true, 'still/plugin' => true]]];
        $policy = new Policy(allow: ['a/lib', 'fresh/plugin', 'still/plugin']);
        $r = Audit::fromData($root, $lock, $policy, $baseline);
        self::assertSame(['CPG003:a/lib', 'CPG004:fresh/plugin', 'CPG014:old/plugin'], self::ids($r));
        self::assertSame(Severity::Error, $r->findings[0]->severity);
        self::assertStringContainsString('from "library" (1.0.0) to "composer-plugin" (1.1.0)', $r->findings[0]->message);
    }

    public function testBaselineRoundTripAndMissingBaseline(): void
    {
        $dir = sys_get_temp_dir() . '/cpg-' . bin2hex(random_bytes(4));
        $packages = Audit::lockedPackages(self::lock([self::pkg('b/p', 'composer-plugin'), self::pkg('a/lib')]));
        Baseline::fromPackages($packages)->write("$dir/sub/base.json");
        $loaded = Baseline::load("$dir/sub/base.json");
        self::assertNotNull($loaded);
        self::assertSame(['a/lib', 'b/p'], array_keys($loaded->packages));
        self::assertNull(Baseline::load("$dir/none.json"));

        $r = Audit::fromData([], self::lock([]), new Policy(baseline: "$dir/none.json"));
        self::assertSame(['CPG012:'], self::ids($r));
    }

    public function testRootScriptsAndRepositoriesAreSeparateCategories(): void
    {
        $root = [
            'scripts' => ['post-install-cmd' => ['@php artisan secret:dump TOKEN=hunter2'], 'test' => 'phpunit'],
            'repositories' => [
                ['type' => 'vcs', 'url' => 'https://user:hunter2@git.example.com/x.git'],
                ['type' => 'path', 'url' => '../local'],
                ['type' => 'composer', 'url' => 'https://repo.packagist.org'],
                'packagist.org' => false,
            ],
        ];
        $lock = self::lock([self::pkg('a/p', 'composer-plugin')]);
        $r = Audit::fromData($root + ['config' => ['allow-plugins' => ['a/p' => true]]], $lock, new Policy(allow: ['a/p']));
        $cats = array_map(static fn($f) => $f->ruleId . '/' . $f->category(), $r->findings);
        self::assertSame(['CPG009/repository', 'CPG009/repository', 'CPG009/repository', 'CPG010/root-script', 'CPG010/root-script'], $cats);
        $json = $r->toJson();
        self::assertStringNotContainsString('hunter2', $json);
        self::assertStringNotContainsString('artisan', $json);
        self::assertStringContainsString('https://***@git.example.com/x.git', $json);

        $quiet = new Policy(allow: ['a/p'], reportScripts: false, reportRepositories: false);
        self::assertSame([], Audit::fromData($root + ['config' => ['allow-plugins' => ['a/p' => true]]], $lock, $quiet)->findings);
    }

    public function testSeverityOverridesAndOff(): void
    {
        $policy = Policy::fromArray(['version' => 1, 'severity' => ['CPG001' => 'off', 'CPG007' => 'error']]);
        $r = Audit::fromData([], self::lock([self::pkg('a/p', 'composer-plugin')]), $policy);
        self::assertSame(['CPG007:a/p'], self::ids($r));
        self::assertSame(Severity::Error, $r->findings[0]->severity);
    }

    public function testComposer22And210LockFixtures(): void
    {
        // php-http/discovery was a plain library in 1.14 and became a plugin in 1.15+.
        $expected = ['composer-2.2' => ['composer/installers'], 'composer-2.10' => ['composer/installers', 'php-http/discovery']];
        foreach ($expected as $fixture => $plugins) {
            $dir = __DIR__ . '/fixtures/' . $fixture;
            $policy = Policy::fromFile("$dir/.composer-plugin-guard.json");
            $r = Audit::run("$dir/composer.json", "$dir/composer.lock", $policy);
            self::assertSame($plugins, array_map(static fn($p) => $p->name, $r->plugins), $fixture);
            self::assertSame([], $r->findings, $fixture);
        }
        $old = Baseline::fromPackages(Audit::lockedPackages(\Winplaybox\ComposerPluginGuard\JsonFile::read(__DIR__ . '/fixtures/composer-2.2/composer.lock')));
        $dir = __DIR__ . '/fixtures/composer-2.10';
        $r = Audit::run("$dir/composer.json", "$dir/composer.lock", Policy::fromFile("$dir/.composer-plugin-guard.json"), $old);
        self::assertSame(['CPG003:php-http/discovery'], self::ids($r));
    }

    /** @return iterable<string, array{array<mixed>, string}> */
    public static function malformedLocks(): iterable
    {
        yield 'no packages' => [['content-hash' => 'x'], 'missing "packages"'];
        yield 'packages object' => [['packages' => ['a' => 1]], '"packages" must be a list'];
        yield 'missing name' => [['packages' => [['version' => '1']]], 'needs string "name"'];
        yield 'duplicate' => [['packages' => [self::pkg('a/b')], 'packages-dev' => [self::pkg('A/B')]], 'locked more than once'];
        yield 'bad type' => [['packages' => [['name' => 'a/b', 'version' => '1', 'type' => 3]]], 'non-string "type"'];
    }

    /** @param array<mixed> $lock */
    #[\PHPUnit\Framework\Attributes\DataProvider('malformedLocks')]
    public function testRejectsMalformedOrAmbiguousLocks(array $lock, string $message): void
    {
        $this->expectException(GuardException::class);
        $this->expectExceptionMessage($message);
        Audit::fromData([], $lock, new Policy());
    }

    public function testMissingAndInvalidFiles(): void
    {
        $dir = sys_get_temp_dir() . '/cpg-' . bin2hex(random_bytes(4));
        mkdir($dir);
        file_put_contents("$dir/composer.json", '{}');
        try {
            Audit::run("$dir/composer.json", "$dir/composer.lock", new Policy());
            self::fail('expected missing lock error');
        } catch (GuardException $e) {
            self::assertStringContainsString('file not found', $e->getMessage());
        }
        file_put_contents("$dir/composer.lock", '{"packages": [');
        $this->expectExceptionMessage('invalid JSON');
        Audit::run("$dir/composer.json", "$dir/composer.lock", new Policy());
    }

    public function testRejectsTooDeepJson(): void
    {
        $this->expectExceptionMessage('invalid JSON');
        \Winplaybox\ComposerPluginGuard\JsonFile::decode(str_repeat('{"a":', 100) . '1' . str_repeat('}', 100), 'deep');
    }

    public function testOutputIsDeterministic(): void
    {
        $a = self::lock([self::pkg('z/p', 'composer-plugin'), self::pkg('a/p', 'composer-plugin')]);
        $b = self::lock([self::pkg('a/p', 'composer-plugin'), self::pkg('z/p', 'composer-plugin')]);
        self::assertSame(Audit::fromData([], $a, new Policy())->toSarif(), Audit::fromData([], $b, new Policy())->toSarif());
    }
}
