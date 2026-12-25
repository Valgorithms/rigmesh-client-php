<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Client\Config;

use InvalidArgumentException;
use Valgorithms\Rigmesh\Client\Discovery\IpcDiscovery;
use Valgorithms\Rigmesh\Client\Sanitizer\PrivacyRedactor;

/**
 * Standardized opt-in client configuration shared across bots and PHP applications.
 */
final readonly class ClientConfig
{
    /**
     * @param list<string> $ownerIds
     * @param list<string> $allowedScopes
     */
    public function __construct(
        public bool $enabled = false,
        public string $stateDir = '',
        public float $timeoutSeconds = 5.0,
        public ?string $backupDir = null,
        public ?string $auditLogPath = null,
        public array $ownerIds = [],
        public array $allowedScopes = ['observe'],
    ) {
        if (!is_finite($this->timeoutSeconds) || $this->timeoutSeconds <= 0.0) {
            throw new InvalidArgumentException('timeoutSeconds must be a positive finite number.');
        }
    }

    /**
     * @param array<string, mixed> $data
     * @param array<string, mixed> $env
     */
    public static function fromArray(array $data, array $env = []): self
    {
        $enabled = self::toBool($data['enabled'] ?? ($env['RIGMESH_ENABLED'] ?? false));
        $stateDir = isset($data['state_dir']) && is_string($data['state_dir']) && $data['state_dir'] !== ''
            ? $data['state_dir']
            : (isset($env['RIGMESH_STATE_DIR']) && is_string($env['RIGMESH_STATE_DIR']) && $env['RIGMESH_STATE_DIR'] !== ''
                ? $env['RIGMESH_STATE_DIR']
                : IpcDiscovery::defaultStateDir($env));

        $timeout = isset($data['timeout_seconds']) && (is_float($data['timeout_seconds']) || is_int($data['timeout_seconds']))
            ? (float) $data['timeout_seconds']
            : 5.0;

        $backupDir = isset($data['backup_dir']) && is_string($data['backup_dir']) && $data['backup_dir'] !== ''
            ? $data['backup_dir']
            : null;
        $auditLogPath = isset($data['audit_log_path']) && is_string($data['audit_log_path']) && $data['audit_log_path'] !== ''
            ? $data['audit_log_path']
            : null;

        $ownerIds = [];
        if (isset($data['owner_ids']) && is_array($data['owner_ids'])) {
            foreach ($data['owner_ids'] as $id) {
                if (is_string($id) && trim($id) !== '') {
                    $ownerIds[] = trim($id);
                }
            }
        }

        $allowedScopes = [];
        if (isset($data['allowed_scopes']) && is_array($data['allowed_scopes'])) {
            foreach ($data['allowed_scopes'] as $scope) {
                if (is_string($scope) && trim($scope) !== '') {
                    $allowedScopes[] = strtolower(trim($scope));
                }
            }
        }
        if ($allowedScopes === []) {
            $allowedScopes = ['observe'];
        }

        return new self(
            enabled: $enabled,
            stateDir: $stateDir,
            timeoutSeconds: $timeout,
            backupDir: $backupDir,
            auditLogPath: $auditLogPath,
            ownerIds: $ownerIds,
            allowedScopes: $allowedScopes,
        );
    }

    public function isOwnerAuthorized(string $userId, string $scope): bool
    {
        if ($userId === '' || !in_array($userId, $this->ownerIds, true)) {
            return false;
        }

        return in_array(strtolower(trim($scope)), $this->allowedScopes, true);
    }

    /**
     * @return array<string, mixed>
     */
    public function toSanitizedArray(): array
    {
        return [
            'enabled' => $this->enabled,
            'state_dir' => $this->stateDir !== '' ? PrivacyRedactor::REDACTED : '',
            'timeout_seconds' => $this->timeoutSeconds,
            'backup_dir' => $this->backupDir !== null ? PrivacyRedactor::REDACTED : null,
            'audit_log_path' => $this->auditLogPath !== null ? PrivacyRedactor::REDACTED : null,
            'owner_count' => count($this->ownerIds),
            'allowed_scopes' => $this->allowedScopes,
        ];
    }

    private static function toBool(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }
        if (is_int($value)) {
            return $value !== 0;
        }
        if (is_string($value)) {
            return in_array(strtolower(trim($value)), ['1', 'true', 'yes', 'on'], true);
        }

        return false;
    }
}
