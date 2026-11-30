<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard\Tests;

use PHPUnit\Framework\TestCase;
use Winplaybox\ComposerPluginGuard\Cli;

final class CliTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/cpg-cli-' . bin2hex(random_bytes(4));
        mkdir($this->dir);
        file_put_contents("$this->dir/composer.json", json_encode(['config' => ['allow-plugins' => ['a/p' => true, 'b/p' => true]]]));
        file_put_contents("$this->dir/composer.lock", json_encode(['packages' => [
            ['name' => 'a/p', 'version' => '1.0.0', 'type' => 'composer-plugin'],
            ['name' => 'b/p', 'version' => '1.0.0', 'type' => 'composer-plugin'],
        ]]));
    }

    /**
     * @param list<string> $args
     * @return array{int, string, string}
     */
    private function cli(array $args): array
    {
        $out = fopen('php://memory', 'w+');
        $err = fopen('php://memory', 'w+');
        self::assertIsResource($out);
        self::assertIsResource($err);
        $code = Cli::main($args, $out, $err);
        rewind($out);
        rewind($err);

        return [$code, (string) stream_get_contents($out), (string) stream_get_contents($err)];
    }

    public function testExitCodesAndFormats(): void
    {
        [$code, $out] = $this->cli(['check', '--locked', '-d', $this->dir]);
        self::assertSame(0, $code, 'no policy file: unknown plugins are warnings');
        self::assertStringContainsString('warning[CPG001] dependency-plugin: composer.lock: a/p', $out);

        file_put_contents("$this->dir/.composer-plugin-guard.json", '{"version": 1, "allow": ["a/p"]}');
        [$code, $out] = $this->cli(['check', '-d', $this->dir]);
        self::assertSame(1, $code);
        self::assertStringContainsString('error[CPG001]', $out);
        self::assertStringContainsString('1 error(s), 0 warning(s), 0 note(s)', $out);

        self::assertSame(0, $this->cli(['check', '-d', $this->dir, '--report-only'])[0]);

        [$code, $out] = $this->cli(['check', '-d', $this->dir, '--format=json']);
        $json = json_decode($out, true);
        self::assertIsArray($json);
        self::assertSame(['error' => 1, 'warning' => 0, 'note' => 0], $json['summary']);

        $this->cli(['check', '-d', $this->dir, '--format', 'sarif', '-o', "$this->dir/r.sarif"]);
        $sarif = json_decode((string) file_get_contents("$this->dir/r.sarif"), true);
        self::assertIsArray($sarif);
        self::assertSame('2.1.0', $sarif['version']);
        self::assertSame('CPG001', $sarif['runs'][0]['results'][0]['ruleId']);
    }

    public function testWriteBaselineThenDetectNewPlugin(): void
    {
        file_put_contents("$this->dir/.composer-plugin-guard.json", '{"version": 1, "allow": ["a/*", "b/*"], "baseline": ".composer-plugin-guard.baseline.json"}');
        [$code, $out] = $this->cli(['check', '-d', $this->dir, '--write-baseline']);
        self::assertSame(0, $code);
        self::assertStringContainsString('wrote baseline for 2 package(s)', $out);
        self::assertSame(0, $this->cli(['check', '-d', $this->dir])[0]);

        $lock = json_decode((string) file_get_contents("$this->dir/composer.lock"), true);
        self::assertIsArray($lock);
        $lock['packages'][] = ['name' => 'a/new', 'version' => '1.0.0', 'type' => 'composer-plugin'];
        file_put_contents("$this->dir/composer.lock", json_encode($lock));
        [$code, $out] = $this->cli(['check', '-d', $this->dir, '--fail-on', 'warning']);
        self::assertSame(1, $code);
        self::assertStringContainsString('CPG004', $out);
    }

    public function testUsageErrors(): void
    {
        self::assertSame(2, $this->cli(['--bogus'])[0]);
        self::assertSame(2, $this->cli(['--format', 'xml', '-d', $this->dir])[0]);
        self::assertSame(2, $this->cli(['--fail-on', 'x', '-d', $this->dir])[0]);
        self::assertSame(2, $this->cli(['--policy'])[0]);
        [$code, , $err] = $this->cli(['-d', "$this->dir/missing"]);
        self::assertSame(2, $code);
        self::assertStringContainsString('file not found', $err);
        self::assertStringContainsString('composer-plugin-guard 0.1.0', $this->cli(['--version'])[1]);
        self::assertStringContainsString('Usage:', $this->cli(['--help'])[1]);
    }
}
