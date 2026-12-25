<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Client\Discovery;

use InvalidArgumentException;
use Valgorithms\Rigmesh\Client\Sanitizer\PrivacyRedactor;

/**
 * Validated loopback `rigmesh.ipc.v1` connection endpoint.
 * Never exposes the authentication token in `__debugInfo()` or `toSanitizedArray()`.
 */
final readonly class IpcEndpoint
{
    public const LOOPBACK_HOST = '127.0.0.1';
    public const SCHEMA = 'rigmesh.ipc.v1';

    public function __construct(
        public string $host,
        public int $port,
        public string $token,
        public int $pid = 0,
        public string $phpVersion = '',
        public int $startedUnix = 0,
        public string $tokenFile = 'ipc-token',
    ) {
        if ($this->host !== self::LOOPBACK_HOST) {
            throw new InvalidArgumentException('Rigmesh IPC host must be strictly 127.0.0.1.');
        }
        if ($this->port < 1 || $this->port > 65535) {
            throw new InvalidArgumentException('Rigmesh IPC port must be between 1 and 65535.');
        }
        if (preg_match('/^[a-fA-F0-9]{64}$/D', $this->token) !== 1) {
            throw new InvalidArgumentException('Rigmesh IPC token must be 64 hexadecimal characters.');
        }
        if ($this->tokenFile === '' || basename($this->tokenFile) !== $this->tokenFile || str_contains($this->tokenFile, '..')) {
            throw new InvalidArgumentException('Rigmesh IPC token_file must be a basename.');
        }
    }

    public function uri(): string
    {
        return sprintf('tcp://%s:%d', $this->host, $this->port);
    }

    /**
     * @return array<string, mixed>
     */
    public function toSanitizedArray(): array
    {
        return [
            'schema' => self::SCHEMA,
            'host' => $this->host,
            'port' => $this->port,
            'pid' => $this->pid,
            'php_version' => $this->phpVersion,
            'started_unix' => $this->startedUnix,
            'token_file' => $this->tokenFile,
            'token' => PrivacyRedactor::REDACTED,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return $this->toSanitizedArray();
    }
}
