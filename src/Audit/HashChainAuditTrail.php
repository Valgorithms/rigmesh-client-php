<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Client\Audit;

use JsonException;
use RuntimeException;
use Valgorithms\Rigmesh\Client\Sanitizer\PrivacyRedactor;

/**
 * Append-only sanitized JSONL audit trail with SHA-256 hash chaining.
 * Refuses symlinks on the log file and its parent directory.
 */
final class HashChainAuditTrail
{
    public const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

    public function __construct(private readonly string $logPath)
    {
        self::assertNotSymlinkPath($this->logPath);
    }

    public function logPath(): string
    {
        return $this->logPath;
    }

    /**
     * @param array<string, mixed> $details
     * @return array<string, mixed>
     */
    public function record(string $actor, string $action, array $details = [], string $outcome = 'ok', ?int $nowUnix = null): array
    {
        $dir = dirname($this->logPath);
        if (!is_dir($dir)) {
            if (is_link($dir)) {
                throw new RuntimeException('Refusing symlinked audit log directory.');
            }
            if (!@mkdir($dir, 0700, true) && !is_dir($dir)) {
                throw new RuntimeException('Unable to create audit log directory.');
            }
        }
        self::assertNotSymlinkPath($this->logPath);

        $fh = @fopen($this->logPath, 'c+b');
        if (!is_resource($fh)) {
            throw new RuntimeException('Unable to open audit log file.');
        }

        try {
            if (!@flock($fh, LOCK_EX)) {
                throw new RuntimeException('Unable to lock audit log file.');
            }

            $prevHash = $this->readLastHash($fh);
            $entry = [
                'ts_unix' => $nowUnix ?? time(),
                'actor' => PrivacyRedactor::sanitizeString($actor),
                'action' => PrivacyRedactor::sanitizeString($action),
                'outcome' => PrivacyRedactor::sanitizeString($outcome),
                'details' => PrivacyRedactor::sanitizeArray($details),
                'prev_hash' => $prevHash,
            ];
            $entry['hash'] = self::computeHash($entry);

            $line = json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
            fseek($fh, 0, SEEK_END);
            if (@fwrite($fh, $line) !== strlen($line)) {
                throw new RuntimeException('Failed to append audit log entry.');
            }
            @fflush($fh);

            return $entry;
        } finally {
            @flock($fh, LOCK_UN);
            fclose($fh);
        }
    }

    /**
     * Verify every entry in the audit log hash chain.
     *
     * @return array{ok: bool, entries: int, last_hash: string, error: ?string}
     */
    public function verify(): array
    {
        self::assertNotSymlinkPath($this->logPath);
        if (!file_exists($this->logPath)) {
            return ['ok' => true, 'entries' => 0, 'last_hash' => self::GENESIS_HASH, 'error' => null];
        }

        $fh = @fopen($this->logPath, 'rb');
        if (!is_resource($fh)) {
            return ['ok' => false, 'entries' => 0, 'last_hash' => self::GENESIS_HASH, 'error' => 'unable to open audit log'];
        }

        try {
            $expectedPrev = self::GENESIS_HASH;
            $count = 0;
            while (($line = fgets($fh)) !== false) {
                $trimmed = trim($line);
                if ($trimmed === '') {
                    continue;
                }
                try {
                    $entry = json_decode($trimmed, true, 32, JSON_THROW_ON_ERROR);
                } catch (JsonException) {
                    return ['ok' => false, 'entries' => $count, 'last_hash' => $expectedPrev, 'error' => "invalid JSON at entry {$count}"];
                }
                if (!is_array($entry)) {
                    return ['ok' => false, 'entries' => $count, 'last_hash' => $expectedPrev, 'error' => "non-object entry at {$count}"];
                }
                if (($entry['prev_hash'] ?? null) !== $expectedPrev) {
                    return ['ok' => false, 'entries' => $count, 'last_hash' => $expectedPrev, 'error' => "prev_hash mismatch at entry {$count}"];
                }
                $recordedHash = $entry['hash'] ?? null;
                $computed = self::computeHash($entry);
                if (!is_string($recordedHash) || !hash_equals($computed, $recordedHash)) {
                    return ['ok' => false, 'entries' => $count, 'last_hash' => $expectedPrev, 'error' => "hash mismatch at entry {$count}"];
                }
                $expectedPrev = $recordedHash;
                $count++;
            }

            return ['ok' => true, 'entries' => $count, 'last_hash' => $expectedPrev, 'error' => null];
        } finally {
            fclose($fh);
        }
    }

    /**
     * @return array{ok: bool, entries: int, last_hash: string, error: ?string}
     */
    public function summary(): array
    {
        return $this->verify();
    }

    /**
     * @param array<string, mixed> $entry
     */
    private static function computeHash(array $entry): string
    {
        $payload = $entry;
        unset($payload['hash']);
        $canonical = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);

        return hash('sha256', $canonical);
    }

    /**
     * Reads only the trailing non-empty JSONL entry in O(1) amortized I/O and refuses to
     * silently reset a corrupted non-empty hash chain to GENESIS_HASH.
     *
     * @param resource $fh
     */
    private function readLastHash($fh): string
    {
        $stat = fstat($fh);
        $size = is_array($stat) ? (int) ($stat['size'] ?? 0) : 0;
        if ($size <= 0) {
            return self::GENESIS_HASH;
        }

        $window = min($size, 8192);
        $lastLine = '';
        while (true) {
            if (fseek($fh, -$window, SEEK_END) !== 0) {
                throw new RuntimeException('Failed to seek audit trail tail.');
            }
            $chunk = stream_get_contents($fh);
            if (!is_string($chunk)) {
                throw new RuntimeException('Failed to read audit trail tail.');
            }
            $trimmedChunk = rtrim($chunk, "\r\n");
            if ($trimmedChunk === '') {
                if ($window >= $size) {
                    return self::GENESIS_HASH;
                }
                $window = min($size, $window * 2);
                continue;
            }
            $nlPos = strrpos($trimmedChunk, "\n");
            if ($nlPos !== false) {
                $lastLine = trim(substr($trimmedChunk, $nlPos + 1));
                break;
            }
            if ($window >= $size) {
                $lastLine = trim($trimmedChunk);
                break;
            }
            $window = min($size, $window * 2);
        }

        if ($lastLine === '') {
            return self::GENESIS_HASH;
        }

        $decoded = json_decode($lastLine, true);
        if (is_array($decoded) && is_string($decoded['hash'] ?? null) && preg_match('/^[a-f0-9]{64}$/D', $decoded['hash']) === 1) {
            return $decoded['hash'];
        }

        throw new RuntimeException('Corrupted tail entry in hash-chain audit trail.');
    }

    private static function assertNotSymlinkPath(string $path): void
    {
        $trimmed = rtrim($path, '\\/');
        if ($trimmed === '' || str_contains($trimmed, "\0")) {
            throw new RuntimeException('Audit log path must not be empty.');
        }
        if (is_link($trimmed)) {
            throw new RuntimeException('Refusing symlinked audit log file.');
        }
        $parent = dirname($trimmed);
        if ($parent !== '' && $parent !== $trimmed && is_link($parent)) {
            throw new RuntimeException('Refusing symlinked audit log parent directory.');
        }
    }
}
