<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Client\Tests;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use Valgorithms\Rigmesh\Client\Audit\HashChainAuditTrail;
use Valgorithms\Rigmesh\Client\Backup\JsonStateBackup;
use Valgorithms\Rigmesh\Client\Config\ClientConfig;
use Valgorithms\Rigmesh\Client\Diagnostics\ClientSelfTest;
use Valgorithms\Rigmesh\Client\Sanitizer\PrivacyRedactor;

final class ClientConfigAuditBackupTest extends TestCase
{
    /** @var list<string> */
    private array $tempDirs = [];

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            $this->removeDir($dir);
        }
        $this->tempDirs = [];
    }

    public function testConfigAndPrivacyRedactor(): void
    {
        $cfg = ClientConfig::fromArray([
            'enabled' => 'true',
            'owner_ids' => ['12345'],
            'allowed_scopes' => ['observe', 'compute'],
        ], ['RIGMESH_STATE_DIR' => '/tmp/state']);

        self::assertTrue($cfg->enabled);
        self::assertTrue($cfg->isOwnerAuthorized('12345', 'compute'));
        self::assertFalse($cfg->isOwnerAuthorized('12345', 'control'));
        self::assertFalse($cfg->isOwnerAuthorized('99999', 'observe'));
        self::assertSame('[REDACTED]', $cfg->toSanitizedArray()['state_dir']);

        $fakeIp = implode('.', [192, 0, 2, 55]);
        $clean = PrivacyRedactor::sanitizeString("user /home/alice/x.json from {$fakeIp} loopback 127.0.0.1 token=mysecret123");
        self::assertStringNotContainsString('alice', $clean);
        self::assertStringNotContainsString($fakeIp, $clean);
        self::assertStringNotContainsString('mysecret123', $clean);
        self::assertStringContainsString('127.0.0.1', $clean);
    }

    public function testAuditTrailChainAndTamperDetection(): void
    {
        $dir = $this->makeTempDir();
        $log = $dir . DIRECTORY_SEPARATOR . 'audit.jsonl';
        $audit = new HashChainAuditTrail($log);

        $audit->record('owner-1', 'job.submit', ['api_key' => 'secret'], nowUnix: 100);
        $audit->record('owner-1', 'job.cancel', ['job_id' => 'job_1'], nowUnix: 105);

        $ok = $audit->verify();
        self::assertTrue($ok['ok']);
        self::assertSame(2, $ok['entries']);

        $raw = (string) file_get_contents($log);
        file_put_contents($log, str_replace('job_1', 'job_2', $raw));

        $bad = $audit->verify();
        self::assertFalse($bad['ok']);
        self::assertStringContainsString('hash mismatch', (string) $bad['error']);
    }

    public function testJsonStateBackupVerifyRestoreAndCorruption(): void
    {
        $dir = $this->makeTempDir();
        $src = $dir . DIRECTORY_SEPARATOR . 'inv_1.json';
        $restored = $dir . DIRECTORY_SEPARATOR . 'restored' . DIRECTORY_SEPARATOR . 'inv_1.json';
        file_put_contents($src, '{"cards":{"a":2}}');

        $backup = new JsonStateBackup($dir . DIRECTORY_SEPARATOR . 'backups');
        $manifest = $backup->backup(['inv_1' => $src], 'ckpt-01', nowUnix: 200);
        self::assertSame('ckpt-01', $manifest['checkpoint_id']);
        self::assertSame(['ckpt-01'], $backup->listCheckpoints());
        self::assertTrue($backup->verifyCheckpoint('ckpt-01')['ok']);

        $res = $backup->restoreCheckpoint('ckpt-01', ['inv_1' => $restored]);
        self::assertSame(1, $res['restored']);
        self::assertSame('{"cards":{"a":2}}', file_get_contents($restored));

        // Corrupt the stored blob and confirm verify + restore fail.
        file_put_contents($dir . DIRECTORY_SEPARATOR . 'backups' . DIRECTORY_SEPARATOR . 'ckpt-01' . DIRECTORY_SEPARATOR . 'inv_1.blob', '{"cards":{}}');
        self::assertFalse($backup->verifyCheckpoint('ckpt-01')['ok']);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('verification failed');
        $backup->restoreCheckpoint('ckpt-01', ['inv_1' => $restored]);
    }

    public function testClientSelfTest(): void
    {
        $missing = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-selftest-absent-' . bin2hex(random_bytes(6));
        $report = ClientSelfTest::run($missing);
        self::assertSame(ClientSelfTest::SCHEMA, $report['schema']);
        self::assertTrue($report['ok']);
        self::assertTrue($report['checks']['codec']['ok']);
        self::assertTrue($report['checks']['audit']['ok']);
        self::assertTrue($report['checks']['backup']['ok']);
        self::assertSame('untested', $report['checks']['live_probe']['provenance']);
    }

    private function makeTempDir(): string
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-client-test-' . bin2hex(random_bytes(6));
        mkdir($dir, 0700, true);
        $this->tempDirs[] = $dir;

        return $dir;
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = @scandir($dir);
        if (is_array($items)) {
            foreach ($items as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }
                $path = $dir . DIRECTORY_SEPARATOR . $item;
                if (is_dir($path) && !is_link($path)) {
                    $this->removeDir($path);
                } else {
                    @unlink($path);
                }
            }
        }
        @rmdir($dir);
    }
}
