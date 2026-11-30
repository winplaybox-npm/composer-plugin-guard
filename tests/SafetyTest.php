<?php

declare(strict_types=1);

namespace Winplaybox\ComposerPluginGuard\Tests;

use PHPUnit\Framework\TestCase;

/** The library must never start processes or open network connections. */
final class SafetyTest extends TestCase
{
    public function testSourceUsesNoProcessOrNetworkFunctions(): void
    {
        $forbidden = ['exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen', 'pcntl_exec', 'fsockopen', 'pfsockopen', 'stream_socket_client', 'curl_init', 'curl_exec', 'socket_create', 'eval', 'mail', 'putenv', 'getenv'];
        $files = glob(dirname(__DIR__) . '/src/*.php') ?: [];
        $files[] = dirname(__DIR__) . '/bin/composer-plugin-guard';
        self::assertGreaterThan(5, count($files));
        foreach ($files as $file) {
            $tokens = \PhpToken::tokenize((string) file_get_contents($file));
            foreach ($tokens as $i => $t) {
                if ($t->is(T_EVAL) || $t->text === '`') {
                    self::fail("$file uses eval or backticks");
                }
                if ($t->is(T_STRING) && in_array(strtolower($t->text), $forbidden, true)) {
                    $next = $tokens[$i + 1] ?? null;
                    $prev = $tokens[$i - 1] ?? null;
                    if ($next !== null && $next->text === '(' && !($prev !== null && in_array($prev->text, ['->', '::', 'function'], true))) {
                        self::fail(sprintf('%s calls %s()', basename($file), $t->text));
                    }
                }
            }
            self::assertDoesNotMatchRegularExpression('{(https?|ftp|php)://(?!github\.com/winplaybox-npm|json\.schemastore\.org|repo\.packagist|\(repo)}', (string) file_get_contents($file), basename($file) . ' opens URLs');
        }
    }
}
