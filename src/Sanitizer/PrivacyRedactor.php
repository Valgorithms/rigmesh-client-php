<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Client\Sanitizer;

/**
 * Redacts secrets, non-loopback IP addresses, and local home-directory usernames/paths
 * before logs, errors, or telemetry leave a client process.
 */
final class PrivacyRedactor
{
    public const REDACTED = '[REDACTED]';
    public const REDACTED_IP = '[REDACTED_IP]';
    public const REDACTED_USER = '[REDACTED_USER]';

    private const SENSITIVE_KEYS = [
        'token',
        'ipc_token',
        'auth_token',
        'api_key',
        'apikey',
        'password',
        'secret',
        'secret_token',
        'private_key',
        'authorization',
        'cookie',
        'discord_token',
        'bssid',
        'ssid',
        'mac',
        'mac_address',
        'local_path',
        'host_path',
        'root_path',
        'absolute_path',
        'file_path',
        'state_file',
    ];

    public static function sanitizeString(string $text): string
    {
        if ($text === '') {
            return '';
        }

        // Redact Bearer tokens and explicit key=value secrets.
        $out = (string) preg_replace('/(Bearer\s+)[A-Za-z0-9._\-~+\/=]{8,}/i', '$1' . self::REDACTED, $text);
        $out = (string) preg_replace('/\b([A-Za-z0-9_]*(?:token|secret|password|api_?key)[A-Za-z0-9_]*)\s*[:=]\s*["\']?[^\s"\',;]+["\']?/i', '$1=' . self::REDACTED, $out);

        // Redact 64-hex IPC tokens when appearing standalone.
        $out = (string) preg_replace('/\b[a-f0-9]{64}\b/i', self::REDACTED, $out);

        // Redact Windows and POSIX home directory usernames.
        $out = (string) preg_replace('/([A-Za-z]:\\\\Users\\\\)[^\\\\\/\s"\']+/i', '$1' . self::REDACTED_USER, $out);
        $out = (string) preg_replace('/(\/home\/|\/Users\/)[^\/\s"\']+/i', '$1' . self::REDACTED_USER, $out);

        // Redact non-loopback IPv4 addresses (preserve 127.0.0.1).
        $out = (string) preg_replace_callback(
            '/\b(?:\d{1,3}\.){3}\d{1,3}\b/',
            static function (array $m): string {
                $ip = $m[0];
                if ($ip === '127.0.0.1' || $ip === '0.0.0.0') {
                    return $ip;
                }
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
                    return $ip;
                }

                return self::REDACTED_IP;
            },
            $out,
        );

        // Redact MAC addresses.
        $out = (string) preg_replace('/\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/', self::REDACTED, $out);

        return $out;
    }

    /**
     * @param array<array-key, mixed> $data
     * @return array<array-key, mixed>
     */
    public static function sanitizeArray(array $data): array
    {
        $clean = [];
        foreach ($data as $k => $v) {
            if (is_string($k) && self::isSensitiveKey($k)) {
                $clean[$k] = self::REDACTED;
                continue;
            }
            if (is_string($v)) {
                $clean[$k] = self::sanitizeString($v);
            } elseif (is_array($v)) {
                $clean[$k] = self::sanitizeArray($v);
            } else {
                $clean[$k] = $v;
            }
        }

        return $clean;
    }

    private static function isSensitiveKey(string $key): bool
    {
        $lower = strtolower(trim($key));
        if (in_array($lower, self::SENSITIVE_KEYS, true)) {
            return true;
        }

        return str_contains($lower, 'token')
            || str_contains($lower, 'secret')
            || str_contains($lower, 'password')
            || str_contains($lower, 'api_key')
            || str_contains($lower, 'private_key');
    }
}
