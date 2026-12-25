# rigmesh-client-php

Reusable **PHP 8.2+** async RM01 loopback IPC client SDK for **rigmesh**. Designed to replace duplicated per-bot `Mesh/` wrappers and ad-hoc IPC clients across both PHP 8.2–8.3 applications (`Civilizationbot`, `Verifier-server`, `AI-Router`) and PHP 8.6 Discord bots (`DiscordPHP-MTG`, `DiscordPHP-Newsletter`, `DiscordPHP-NHA`, `DiscordPHP-BridgeBot`, `DiscordPHP-Sabacc`, `PS13-Bot`).

## Features

- **`Rm01Frame` & `Rm01Codec`**: Zero-dependency binary RM01 framing (`RM01` + uint32BE header length + uint32BE payload length + UTF-8 JSON header + raw payload) with strict size bounds.
- **`IpcEndpoint` & `IpcDiscovery`**: Validates `rigmesh.ipc.v1` discovery (`ipc.json` + 64-hex `ipc-token`), enforces strict loopback (`127.0.0.1`), symlink refusal, basename-only `token_file`, and never leaks auth tokens in errors or `__debugInfo()`.
- **`RigmeshIpcClient`**: Async ReactPHP loopback client (`dns => false`) with injectable transport support for offline tests and convenience helpers for node status/metrics/inventory, job lifecycle (`jobSubmit`, `jobStatus`, `jobLogs`, `jobCancel`, `jobArtifacts`, `jobWorkloads`, `waitForJob`), storage/RAM ops, and BSM allowlisted ops.
- **`PrivacyRedactor`**: Redacts tokens/secrets, non-loopback IPv4/IPv6 addresses (preserving `127.0.0.1` / `::1`), home-directory usernames, and sensitive path keys.
- **`ClientConfig`**: Standardized opt-in configuration DTO with owner/scope checks.
- **`HashChainAuditTrail`**: Append-only sanitized JSONL audit log with SHA-256 hash chaining and integrity verification.
- **`JsonStateBackup`**: Confined, symlink-safe JSON state checkpoint backup, verification, and atomic temp+rename restore.
- **`ClientSelfTest`**: Offline/live diagnostic self-test returning `rigmesh.client.selftest.v1` with honest `provenance`.

## Compatibility

Intentionally requires `"php": "^8.2"` with zero dependency on `rigmesh-protocol` or other PHP 8.6-only packages, tested in CI across PHP **8.2**, **8.3**, and **8.6** on both Ubuntu and Windows.

## Usage

```php
use Valgorithms\Rigmesh\Client\RigmeshIpcClient;

$client = RigmeshIpcClient::fromStateDir('/path/to/rigmesh-state');
if ($client !== null) {
    $client->jobSubmit('byond.check')->then(function (array $res) use ($client): void {
        $jobId = $res['job']['job_id'];
        $client->waitForJob($jobId)->then(fn (array $done) => var_dump($done));
    });
}
```

## Verification

```bash
composer install
composer test
```

## License

MIT — see [LICENSE](LICENSE).
