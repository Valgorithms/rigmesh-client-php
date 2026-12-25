<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Client\Backup;

use InvalidArgumentException;
use JsonException;
use RuntimeException;

/**
 * Confined, symlink-safe SHA-256 checkpoint backup and atomic restore helper
 * for JSON/data files (e.g., player collections, bot state, config snapshots).
 */
final class JsonStateBackup
{
    public const MANIFEST_SCHEMA = 'rigmesh.client.backup.v1';
    public const MANIFEST_FILE = 'manifest.json';
    private const CHECKPOINT_ID_PATTERN = '/^[A-Za-z0-9._-]{1,64}$/D';
    private const KEY_PATTERN = '/^[A-Za-z0-9._-]{1,128}$/D';

    public function __construct(private readonly string $backupDir)
    {
        $trimmed = rtrim($this->backupDir, '\\/');
        if ($trimmed === '' || str_contains($trimmed, "\0")) {
            throw new InvalidArgumentException('Backup directory must not be empty.');
        }
        if (is_link($trimmed)) {
            throw new RuntimeException('Refusing symlinked backup directory.');
        }
    }

    public function backupDir(): string
    {
        return $this->backupDir;
    }

    /**
     * Snapshot a map of logicalName => localFilePath into an immutable checkpoint directory.
     *
     * @param array<string, string> $sourceMap
     * @return array<string, mixed>
     */
    public function backup(array $sourceMap, ?string $checkpointId = null, ?int $nowUnix = null): array
    {
        $id = $checkpointId !== null && $checkpointId !== ''
            ? self::validateCheckpointId($checkpointId)
            : 'ckpt-' . gmdate('Ymd-His', $nowUnix ?? time()) . '-' . bin2hex(random_bytes(3));

        $ckptDir = $this->backupDir . DIRECTORY_SEPARATOR . $id;
        if (file_exists($ckptDir) || is_link($ckptDir)) {
            throw new RuntimeException("Checkpoint '{$id}' already exists.");
        }
        if (!@mkdir($ckptDir, 0700, true) && !is_dir($ckptDir)) {
            throw new RuntimeException('Unable to create checkpoint directory.');
        }

        $files = [];
        $totalBytes = 0;

        foreach ($sourceMap as $logicalName => $sourcePath) {
            if (!is_string($logicalName) || preg_match(self::KEY_PATTERN, $logicalName) !== 1 || str_contains($logicalName, '..')) {
                throw new InvalidArgumentException("Invalid backup logical name: '{$logicalName}'.");
            }
            if (is_link($sourcePath)) {
                throw new RuntimeException("Refusing symlinked backup source for '{$logicalName}'.");
            }
            if (!is_file($sourcePath)) {
                continue;
            }
            $data = @file_get_contents($sourcePath);
            if ($data === false) {
                throw new RuntimeException("Unable to read backup source for '{$logicalName}'.");
            }
            $storedName = $logicalName . '.blob';
            $dest = $ckptDir . DIRECTORY_SEPARATOR . $storedName;
            self::atomicWrite($dest, $data);

            $bytes = strlen($data);
            $totalBytes += $bytes;
            $files[$logicalName] = [
                'file' => $storedName,
                'bytes' => $bytes,
                'sha256' => hash('sha256', $data),
            ];
        }

        ksort($files);
        $manifest = [
            'schema' => self::MANIFEST_SCHEMA,
            'checkpoint_id' => $id,
            'created_at_unix' => $nowUnix ?? time(),
            'files_count' => count($files),
            'total_bytes' => $totalBytes,
            'files' => $files,
        ];
        self::atomicWrite(
            $ckptDir . DIRECTORY_SEPARATOR . self::MANIFEST_FILE,
            json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n",
        );

        return $manifest;
    }

    /**
     * @return list<string>
     */
    public function listCheckpoints(): array
    {
        if (!is_dir($this->backupDir)) {
            return [];
        }
        $entries = @scandir($this->backupDir);
        if (!is_array($entries)) {
            return [];
        }
        $ids = [];
        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $manifest = $this->backupDir . DIRECTORY_SEPARATOR . $entry . DIRECTORY_SEPARATOR . self::MANIFEST_FILE;
            if (!is_link($this->backupDir . DIRECTORY_SEPARATOR . $entry) && is_file($manifest)) {
                $ids[] = $entry;
            }
        }
        sort($ids);

        return $ids;
    }

    /**
     * Verify every file recorded in a checkpoint manifest against its SHA-256 digest.
     *
     * @return array{ok: bool, checkpoint_id: string, verified: int, error: ?string}
     */
    public function verifyCheckpoint(string $checkpointId): array
    {
        $id = self::validateCheckpointId($checkpointId);
        $ckptDir = $this->backupDir . DIRECTORY_SEPARATOR . $id;
        if (is_link($ckptDir) || !is_dir($ckptDir)) {
            return ['ok' => false, 'checkpoint_id' => $id, 'verified' => 0, 'error' => 'checkpoint not found'];
        }

        try {
            $manifest = $this->readManifest($ckptDir);
        } catch (RuntimeException $e) {
            return ['ok' => false, 'checkpoint_id' => $id, 'verified' => 0, 'error' => $e->getMessage()];
        }

        $verified = 0;
        foreach ($manifest['files'] as $logicalName => $meta) {
            if (!is_array($meta) || !is_string($meta['file'] ?? null) || !is_string($meta['sha256'] ?? null)) {
                return ['ok' => false, 'checkpoint_id' => $id, 'verified' => $verified, 'error' => "invalid manifest entry for '{$logicalName}'"];
            }
            $fileName = $meta['file'];
            if (basename($fileName) !== $fileName || str_contains($fileName, '..')) {
                return ['ok' => false, 'checkpoint_id' => $id, 'verified' => $verified, 'error' => "unsafe filename for '{$logicalName}'"];
            }
            $path = $ckptDir . DIRECTORY_SEPARATOR . $fileName;
            if (is_link($path) || !is_file($path)) {
                return ['ok' => false, 'checkpoint_id' => $id, 'verified' => $verified, 'error' => "missing blob for '{$logicalName}'"];
            }
            $actual = hash_file('sha256', $path);
            if ($actual === false || !hash_equals($meta['sha256'], $actual)) {
                return ['ok' => false, 'checkpoint_id' => $id, 'verified' => $verified, 'error' => "sha256 mismatch for '{$logicalName}'"];
            }
            $verified++;
        }

        return ['ok' => true, 'checkpoint_id' => $id, 'verified' => $verified, 'error' => null];
    }

    /**
     * Restore files from a verified checkpoint into the specified target map atomically.
     *
     * @param array<string, string> $targetMap logicalName => destinationFilePath
     * @return array{ok: bool, checkpoint_id: string, restored: int}
     */
    public function restoreCheckpoint(string $checkpointId, array $targetMap): array
    {
        $check = $this->verifyCheckpoint($checkpointId);
        if (!$check['ok']) {
            throw new RuntimeException('Checkpoint verification failed: ' . ($check['error'] ?? 'unknown error'));
        }

        $ckptDir = $this->backupDir . DIRECTORY_SEPARATOR . $checkpointId;
        $manifest = $this->readManifest($ckptDir);
        $restored = 0;

        foreach ($targetMap as $logicalName => $destPath) {
            if (!isset($manifest['files'][$logicalName])) {
                continue;
            }
            if (is_link($destPath)) {
                throw new RuntimeException("Refusing symlinked restore target for '{$logicalName}'.");
            }
            $dir = dirname($destPath);
            if (!is_dir($dir)) {
                if (!@mkdir($dir, 0700, true) && !is_dir($dir)) {
                    throw new RuntimeException("Unable to create restore directory for '{$logicalName}'.");
                }
            }
            $src = $ckptDir . DIRECTORY_SEPARATOR . $manifest['files'][$logicalName]['file'];
            $data = @file_get_contents($src);
            if ($data === false) {
                throw new RuntimeException("Unable to read checkpoint blob for '{$logicalName}'.");
            }
            self::atomicWrite($destPath, $data);
            $restored++;
        }

        return ['ok' => true, 'checkpoint_id' => $checkpointId, 'restored' => $restored];
    }

    /**
     * @return array<string, mixed>
     */
    private function readManifest(string $ckptDir): array
    {
        $manifestPath = $ckptDir . DIRECTORY_SEPARATOR . self::MANIFEST_FILE;
        if (is_link($manifestPath) || !is_file($manifestPath)) {
            throw new RuntimeException('missing manifest.json');
        }
        $raw = @file_get_contents($manifestPath);
        if ($raw === false) {
            throw new RuntimeException('unable to read manifest.json');
        }
        try {
            $data = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new RuntimeException('invalid JSON in manifest.json');
        }
        if (!is_array($data) || ($data['schema'] ?? null) !== self::MANIFEST_SCHEMA || !is_array($data['files'] ?? null)) {
            throw new RuntimeException('unsupported backup manifest schema');
        }

        return $data;
    }

    private static function atomicWrite(string $path, string $data): void
    {
        $tmp = $path . '.' . bin2hex(random_bytes(6)) . '.tmp';
        if (@file_put_contents($tmp, $data) !== strlen($data)) {
            @unlink($tmp);

            throw new RuntimeException('Unable to write temporary file.');
        }
        if (!@rename($tmp, $path)) {
            @unlink($tmp);

            throw new RuntimeException('Unable to atomically replace target file.');
        }
    }

    private static function validateCheckpointId(string $id): string
    {
        $trimmed = trim($id);
        if ($trimmed === '.' || $trimmed === '..' || str_contains($trimmed, '..') || preg_match(self::CHECKPOINT_ID_PATTERN, $trimmed) !== 1) {
            throw new InvalidArgumentException("Invalid checkpoint_id: '{$id}'.");
        }

        return $trimmed;
    }
}
