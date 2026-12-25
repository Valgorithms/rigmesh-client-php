<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Client\Discovery;

use JsonException;
use RuntimeException;

/**
 * Discovers and validates a local Rigmesh node from `<stateDir>/ipc.json` (`rigmesh.ipc.v1`)
 * and its referenced 64-hex `ipc-token` file, with strict loopback, size, and symlink checks.
 */
final class IpcDiscovery
{
    public const INFO_FILE = 'ipc.json';
    public const TOKEN_FILE = 'ipc-token';
    public const MAX_INFO_BYTES = 16384;
    public const MAX_TOKEN_BYTES = 256;

    /**
     * Return the default per-user Rigmesh state directory for the current OS.
     *
     * @param array<string, mixed> $env
     */
    public static function defaultStateDir(array $env = []): string
    {
        $source = $env !== [] ? $env : (getenv() ?: []);
        if (PHP_OS_FAMILY === 'Windows') {
            $localAppData = isset($source['LOCALAPPDATA']) && is_string($source['LOCALAPPDATA']) && $source['LOCALAPPDATA'] !== ''
                ? rtrim($source['LOCALAPPDATA'], '\\/')
                : '';
            if ($localAppData !== '') {
                return $localAppData . DIRECTORY_SEPARATOR . 'rigmesh';
            }
        }

        $xdg = isset($source['XDG_STATE_HOME']) && is_string($source['XDG_STATE_HOME']) && $source['XDG_STATE_HOME'] !== ''
            ? rtrim($source['XDG_STATE_HOME'], '\\/')
            : '';
        if ($xdg !== '') {
            return $xdg . DIRECTORY_SEPARATOR . 'rigmesh';
        }

        $home = isset($source['HOME']) && is_string($source['HOME']) && $source['HOME'] !== ''
            ? rtrim($source['HOME'], '\\/')
            : '';
        if ($home !== '') {
            return $home . DIRECTORY_SEPARATOR . '.local' . DIRECTORY_SEPARATOR . 'state' . DIRECTORY_SEPARATOR . 'rigmesh';
        }

        return sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh';
    }

    /**
     * Return null when `<stateDir>` or `<stateDir>/ipc.json` does not exist so callers remain opt-in.
     * Throws RuntimeException when discovery files exist but fail validation or symlink checks.
     */
    public static function tryDiscover(string $stateDir): ?IpcEndpoint
    {
        $trimmed = self::normalizeStateDir($stateDir);
        if (is_link($trimmed)) {
            throw new RuntimeException('Refusing symlinked Rigmesh IPC state directory.');
        }
        if (!is_dir($trimmed)) {
            return null;
        }
        $infoPath = $trimmed . DIRECTORY_SEPARATOR . self::INFO_FILE;
        if (!file_exists($infoPath) && !is_link($infoPath)) {
            return null;
        }

        return self::discover($trimmed);
    }

    /**
     * Discover and strictly validate `<stateDir>/ipc.json` and its token file.
     */
    public static function discover(string $stateDir): IpcEndpoint
    {
        $trimmed = self::normalizeStateDir($stateDir);
        if (is_link($trimmed)) {
            throw new RuntimeException('Refusing symlinked Rigmesh IPC state directory.');
        }
        if (!is_dir($trimmed)) {
            throw new RuntimeException('Rigmesh IPC state directory does not exist.');
        }

        $realDir = realpath($trimmed);
        if ($realDir === false) {
            throw new RuntimeException('Unable to resolve Rigmesh IPC state directory.');
        }

        $infoPath = $realDir . DIRECTORY_SEPARATOR . self::INFO_FILE;
        self::assertRegularNonSymlink($infoPath, 'ipc.json', self::MAX_INFO_BYTES);

        $rawInfo = @file_get_contents($infoPath);
        if ($rawInfo === false) {
            throw new RuntimeException('Unable to read ipc.json.');
        }

        try {
            $info = json_decode($rawInfo, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new RuntimeException('Invalid JSON in ipc.json.', 0, $e);
        }

        if (!is_array($info)) {
            throw new RuntimeException('ipc.json must contain a JSON object.');
        }
        if (($info['schema'] ?? null) !== IpcEndpoint::SCHEMA) {
            throw new RuntimeException('Unsupported ipc.json schema.');
        }

        $host = $info['host'] ?? null;
        if ($host !== IpcEndpoint::LOOPBACK_HOST) {
            throw new RuntimeException('Refusing non-loopback IPC host in ipc.json.');
        }

        $port = $info['port'] ?? null;
        if (!is_int($port) || $port < 1 || $port > 65535) {
            throw new RuntimeException('Invalid IPC port in ipc.json.');
        }

        $pid = $info['pid'] ?? null;
        if (!is_int($pid) || $pid <= 0) {
            throw new RuntimeException('Invalid IPC pid in ipc.json.');
        }

        $tokenFile = $info['token_file'] ?? self::TOKEN_FILE;
        if (
            !is_string($tokenFile)
            || $tokenFile === ''
            || basename($tokenFile) !== $tokenFile
            || str_contains($tokenFile, '..')
            || str_contains($tokenFile, '/')
            || str_contains($tokenFile, '\\')
            || str_contains($tokenFile, "\0")
        ) {
            throw new RuntimeException('Invalid token_file in ipc.json.');
        }

        $tokenPath = $realDir . DIRECTORY_SEPARATOR . $tokenFile;
        self::assertRegularNonSymlink($tokenPath, 'ipc token file', self::MAX_TOKEN_BYTES);

        $rawToken = @file_get_contents($tokenPath);
        if ($rawToken === false) {
            throw new RuntimeException('Unable to read IPC token file.');
        }
        $token = trim($rawToken);
        if (preg_match('/^[a-fA-F0-9]{64}$/D', $token) !== 1) {
            throw new RuntimeException('IPC token file must contain a 64-character hex token.');
        }

        $phpVersion = isset($info['php_version']) && is_string($info['php_version']) ? $info['php_version'] : '';
        $startedUnix = isset($info['started_unix']) && is_int($info['started_unix']) ? $info['started_unix'] : 0;

        return new IpcEndpoint(
            host: $host,
            port: $port,
            token: $token,
            pid: $pid,
            phpVersion: $phpVersion,
            startedUnix: $startedUnix,
            tokenFile: $tokenFile,
        );
    }

    private static function normalizeStateDir(string $stateDir): string
    {
        if ($stateDir === '' || str_contains($stateDir, "\0")) {
            throw new RuntimeException('Rigmesh IPC state directory must not be empty.');
        }
        $trimmed = rtrim($stateDir, '\\/');
        if ($trimmed === '') {
            throw new RuntimeException('Rigmesh IPC state directory must not be a filesystem root.');
        }

        return $trimmed;
    }

    private static function assertRegularNonSymlink(string $path, string $label, int $maxBytes): void
    {
        if (is_link($path)) {
            throw new RuntimeException("Refusing symlinked {$label}.");
        }
        if (!is_file($path)) {
            throw new RuntimeException("Missing {$label}.");
        }
        $size = @filesize($path);
        if ($size === false || $size <= 0 || $size > $maxBytes) {
            throw new RuntimeException("Invalid {$label} size.");
        }
    }
}
