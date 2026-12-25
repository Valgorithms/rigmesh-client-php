<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Client\Diagnostics;

use Valgorithms\Rigmesh\Client\Audit\HashChainAuditTrail;
use Valgorithms\Rigmesh\Client\Backup\JsonStateBackup;
use Valgorithms\Rigmesh\Client\Discovery\IpcDiscovery;
use Valgorithms\Rigmesh\Client\Protocol\Rm01Codec;
use Valgorithms\Rigmesh\Client\Protocol\Rm01Frame;
use Valgorithms\Rigmesh\Client\RigmeshIpcClient;

/**
 * Offline + optional live diagnostic self-test returning `rigmesh.client.selftest.v1`
 * with honest provenance.
 */
final class ClientSelfTest
{
    public const SCHEMA = 'rigmesh.client.selftest.v1';

    /**
     * @return array<string, mixed>
     */
    public static function run(?string $stateDir = null): array
    {
        $checks = [];
        $allOk = true;

        // 1. RM01 codec round-trip.
        $codec = new Rm01Codec();
        $sample = new Rm01Frame(['op' => 'ping', 'seq' => 1], 'hello');
        $decoded = $codec->decodeSingle($codec->encode($sample));
        $codecOk = ($decoded->header['op'] ?? null) === 'ping' && $decoded->payload === 'hello';
        $checks['codec'] = ['ok' => $codecOk, 'provenance' => 'measured'];
        $allOk = $allOk && $codecOk;

        // 2. Audit trail & Backup inside an isolated temp dir.
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-client-selftest-' . bin2hex(random_bytes(6));
        @mkdir($tmpDir, 0700, true);
        try {
            $audit = new HashChainAuditTrail($tmpDir . DIRECTORY_SEPARATOR . 'audit.jsonl');
            $audit->record('selftest', 'check', ['ok' => true]);
            $auditOk = $audit->verify()['ok'];
            $checks['audit'] = ['ok' => $auditOk, 'provenance' => 'measured'];
            $allOk = $allOk && $auditOk;

            $src = $tmpDir . DIRECTORY_SEPARATOR . 'sample.json';
            file_put_contents($src, '{"k":1}');
            $backup = new JsonStateBackup($tmpDir . DIRECTORY_SEPARATOR . 'backups');
            $manifest = $backup->backup(['sample' => $src], 'selftest-ckpt');
            $backupOk = $backup->verifyCheckpoint((string) $manifest['checkpoint_id'])['ok'];
            $checks['backup'] = ['ok' => $backupOk, 'provenance' => 'measured'];
            $allOk = $allOk && $backupOk;
        } finally {
            self::removeDir($tmpDir);
        }

        // 3. Discovery check.
        $dir = $stateDir ?? IpcDiscovery::defaultStateDir();
        $endpoint = null;
        try {
            $endpoint = IpcDiscovery::tryDiscover($dir);
            $checks['discovery'] = [
                'ok' => true,
                'configured' => $endpoint !== null,
                'provenance' => 'measured',
            ];
        } catch (\Throwable $e) {
            $checks['discovery'] = [
                'ok' => false,
                'configured' => false,
                'error' => $e->getMessage(),
                'provenance' => 'measured',
            ];
            $allOk = false;
        }

        // 4. Optional live loopback TCP probe.
        if ($endpoint !== null) {
            $client = new RigmeshIpcClient($endpoint);
            $reachable = $client->probeAvailable(0.3);
            $checks['live_probe'] = [
                'ok' => $reachable,
                'provenance' => $reachable ? 'measured' : 'untested',
            ];
        } else {
            $checks['live_probe'] = [
                'ok' => true,
                'skipped' => true,
                'provenance' => 'untested',
            ];
        }

        return [
            'schema' => self::SCHEMA,
            'ok' => $allOk,
            'php_version' => PHP_VERSION,
            'checks' => $checks,
        ];
    }

    private static function removeDir(string $dir): void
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
                    self::removeDir($path);
                } else {
                    @unlink($path);
                }
            }
        }
        @rmdir($dir);
    }
}
