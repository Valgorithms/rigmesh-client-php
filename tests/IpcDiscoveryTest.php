<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Client\Tests;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use Valgorithms\Rigmesh\Client\Discovery\IpcDiscovery;
use Valgorithms\Rigmesh\Client\Discovery\IpcEndpoint;

final class IpcDiscoveryTest extends TestCase
{
    /** @var list<string> */
    private array $tempDirs = [];

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            if (!is_dir($dir)) {
                continue;
            }
            foreach (glob($dir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($dir);
        }
        $this->tempDirs = [];
    }

    public function testValidDiscoveryAndRedactedDebugInfo(): void
    {
        $dir = $this->makeTempDir();
        $token = str_repeat('ab', 32);
        file_put_contents($dir . DIRECTORY_SEPARATOR . 'ipc-token', $token . "\n");
        file_put_contents($dir . DIRECTORY_SEPARATOR . 'ipc.json', json_encode([
            'schema' => IpcEndpoint::SCHEMA,
            'host' => '127.0.0.1',
            'port' => 45123,
            'pid' => 1234,
            'php_version' => PHP_VERSION,
            'started_unix' => 1000,
            'token_file' => 'ipc-token',
        ], JSON_THROW_ON_ERROR));

        $ep = IpcDiscovery::tryDiscover($dir);
        self::assertNotNull($ep);
        self::assertSame('tcp://127.0.0.1:45123', $ep->uri());
        self::assertSame($token, $ep->token);
        self::assertSame('[REDACTED]', $ep->toSanitizedArray()['token']);
        self::assertSame('[REDACTED]', $ep->__debugInfo()['token']);
    }

    public function testMissingDirReturnsNull(): void
    {
        $missing = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-missing-' . bin2hex(random_bytes(6));
        self::assertNull(IpcDiscovery::tryDiscover($missing));
    }

    public function testRejectsNonLoopbackHost(): void
    {
        $dir = $this->makeTempDir();
        file_put_contents($dir . DIRECTORY_SEPARATOR . 'ipc-token', str_repeat('cd', 32));
        file_put_contents($dir . DIRECTORY_SEPARATOR . 'ipc.json', json_encode([
            'schema' => IpcEndpoint::SCHEMA,
            'host' => '0.0.0.0',
            'port' => 45123,
            'pid' => 100,
            'token_file' => 'ipc-token',
        ], JSON_THROW_ON_ERROR));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('loopback');
        IpcDiscovery::tryDiscover($dir);
    }

    public function testRejectsTraversalTokenFile(): void
    {
        $dir = $this->makeTempDir();
        file_put_contents($dir . DIRECTORY_SEPARATOR . 'ipc.json', json_encode([
            'schema' => IpcEndpoint::SCHEMA,
            'host' => '127.0.0.1',
            'port' => 45123,
            'pid' => 100,
            'token_file' => '../secret-token',
        ], JSON_THROW_ON_ERROR));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('token_file');
        IpcDiscovery::tryDiscover($dir);
    }

    public function testRejectsBadTokenFormat(): void
    {
        $dir = $this->makeTempDir();
        file_put_contents($dir . DIRECTORY_SEPARATOR . 'ipc-token', 'not-a-hex-token');
        file_put_contents($dir . DIRECTORY_SEPARATOR . 'ipc.json', json_encode([
            'schema' => IpcEndpoint::SCHEMA,
            'host' => '127.0.0.1',
            'port' => 45123,
            'pid' => 100,
            'token_file' => 'ipc-token',
        ], JSON_THROW_ON_ERROR));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('64-character hex');
        IpcDiscovery::tryDiscover($dir);
    }

    public function testSymlinkRefusal(): void
    {
        $dir = $this->makeTempDir();
        $real = $dir . DIRECTORY_SEPARATOR . 'real.json';
        file_put_contents($real, '{}');
        $link = $dir . DIRECTORY_SEPARATOR . 'ipc.json';
        if (!@symlink($real, $link)) {
            self::markTestSkipped('Symlink creation is not permitted in this environment.');
        }

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('symlink');
        IpcDiscovery::tryDiscover($dir);
    }

    private function makeTempDir(): string
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-disc-test-' . bin2hex(random_bytes(6));
        mkdir($dir, 0700, true);
        $this->tempDirs[] = $dir;

        return $dir;
    }
}
