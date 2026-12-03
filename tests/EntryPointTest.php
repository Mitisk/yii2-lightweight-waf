<?php

declare(strict_types=1);

namespace Mitisk\Waf\Tests;

/**
 * LightweightWaf::run() как в web/index.php: отдельный процесс PHP, потому что блокировка — это exit.
 */
final class EntryPointTest extends WafTestCase
{
    public function testCleanRequestReachesApplication(): void
    {
        self::assertSame('APP', $this->runIndex('/catalog/'));
    }

    public function testScannerRequestNeverReachesApplication(): void
    {
        $output = $this->runIndex('/wp-login.php');

        self::assertStringContainsString('Доступ временно ограничен', $output);
        self::assertStringNotContainsString('APP', $output);
        self::assertStringContainsString('временно ограничен', $this->runIndex('/'), 'Следующий запрос тоже закрыт');
    }

    public function testOldStyleConfigStillWorks(): void
    {
        $config = "['runtimePath' => \$argv[2], 'badPatterns' => ['/secret'], 'blockDuration' => 60, 'permanentBlock' => false, "
            . "'trustedHeaders' => [], 'trustedProxies' => [], 'captchaMaxAttempts' => 5, 'captchaWindow' => 600]";

        self::assertSame('APP', $this->runIndex('/wp-login.php', $config));
        self::assertStringContainsString('ограничен', $this->runIndex('/secret', $config));
    }

    public function testStorageDirIsKnownAfterRun(): void
    {
        $output = $this->runIndex('/', null, 'echo \Mitisk\Waf\LightweightWaf::storageDir();');

        self::assertStringEndsWith('waf_blocks', $output);
    }

    public function testDistinctApplication404sBlockTheNextRequest(): void
    {
        $config = "['runtimePath' => \$argv[2], 'notFoundThreshold' => 3]";
        $notFound = "http_response_code(404); echo 'APP 404';";

        self::assertSame('APP 404', $this->runIndex('/missing-1', $config, $notFound));
        self::assertSame('APP 404', $this->runIndex('/missing-1?page=2', $config, $notFound));
        self::assertSame('APP', $this->runIndex('/existing', $config));
        self::assertSame('APP 404', $this->runIndex('/missing-2', $config, $notFound));
        self::assertSame('APP 404', $this->runIndex('/missing-3?token=private', $config, $notFound));
        $block = $this->storage()->findBlock(self::IP, time());
        self::assertSame('not_found', $block['reason'] ?? null);
        self::assertSame([
            'count' => 3,
            'window' => 60,
            'paths' => ['/missing-1', '/missing-2', '/missing-3'],
        ], $block['not_found']);
        $event = $this->storage()->events()[0];
        self::assertSame($block['not_found'], $event['not_found']);
        self::assertSame('/missing-3', $event['uri']);
        self::assertStringContainsString('Доступ временно ограничен', $this->runIndex('/', $config));
    }

    public function testNotFoundBlockingIsDisabledByDefault(): void
    {
        for ($i = 1; $i <= 5; $i++) {
            $this->runIndex('/missing-' . $i, null, 'http_response_code(404);');
        }

        self::assertSame('APP', $this->runIndex('/'));
        self::assertDirectoryDoesNotExist($this->storage()->dir);
    }

    private function runIndex(string $uri, ?string $config = null, string $app = "echo 'APP';"): string
    {
        $config ??= "['runtimePath' => \$argv[2]]";
        $script = $this->runtime . '/index.php';
        file_put_contents($script, '<?php'
            . ' require ' . var_export(__DIR__ . '/bootstrap.php', true) . ';'
            . ' $_SERVER["REMOTE_ADDR"] = "198.51.100.7"; $_SERVER["REQUEST_METHOD"] = "GET";'
            . ' $_SERVER["REQUEST_URI"] = $argv[1];'
            . ' \Mitisk\Waf\LightweightWaf::run(' . $config . ');'
            . ' ' . $app);

        $output = [];
        exec(
            escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script) . ' ' . escapeshellarg($uri) . ' ' . escapeshellarg($this->runtime),
            $output
        );

        return implode("\n", $output);
    }
}
