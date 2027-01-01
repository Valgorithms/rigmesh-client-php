<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Client;

use Closure;
use InvalidArgumentException;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\EventLoop\TimerInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\ConnectorInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Client\Discovery\IpcDiscovery;
use Valgorithms\Rigmesh\Client\Discovery\IpcEndpoint;
use Valgorithms\Rigmesh\Client\Protocol\Rm01Codec;
use Valgorithms\Rigmesh\Client\Protocol\Rm01Frame;
use Valgorithms\Rigmesh\Client\Sanitizer\PrivacyRedactor;

use function React\Promise\reject;
use function React\Promise\resolve;

/**
 * Opt-in async RM01 loopback IPC client for PHP 8.2–8.6 consumers.
 * Connects strictly to `127.0.0.1` with DNS disabled, supports injectable mock
 * transports for offline unit tests, and never leaks auth tokens in errors or logs.
 */
final class RigmeshIpcClient
{
    public const DEFAULT_TIMEOUT_SECONDS = 5.0;

    private readonly LoopInterface $loop;
    private readonly ConnectorInterface $connector;
    private readonly Rm01Codec $codec;
    /** @var (Closure(Rm01Frame, IpcEndpoint, float): (Rm01Frame|PromiseInterface<Rm01Frame>))|null */
    private readonly ?Closure $transport;

    /**
     * @param (callable(Rm01Frame, IpcEndpoint, float): (Rm01Frame|PromiseInterface<Rm01Frame>))|null $transport
     */
    public function __construct(
        private readonly IpcEndpoint $endpoint,
        ?LoopInterface $loop = null,
        ?ConnectorInterface $connector = null,
        ?callable $transport = null,
        private readonly float $timeoutSeconds = self::DEFAULT_TIMEOUT_SECONDS,
        int $maxHeaderBytes = Rm01Codec::DEFAULT_MAX_HEADER_BYTES,
        int $maxPayloadBytes = Rm01Codec::DEFAULT_MAX_PAYLOAD_BYTES,
    ) {
        if (!is_finite($this->timeoutSeconds) || $this->timeoutSeconds <= 0.0) {
            throw new InvalidArgumentException('Rigmesh IPC timeout must be a positive finite number.');
        }

        $this->loop = $loop ?? Loop::get();
        $this->connector = $connector ?? new Connector([
            'tcp' => true,
            'tls' => false,
            'unix' => false,
            'dns' => false,
            'timeout' => $this->timeoutSeconds,
        ], $this->loop);
        $this->codec = new Rm01Codec($maxHeaderBytes, $maxPayloadBytes);
        $this->transport = $transport !== null
            ? ($transport instanceof Closure ? $transport : Closure::fromCallable($transport))
            : null;
    }

    /**
     * Opt-in factory from `<stateDir>/ipc.json` + token file.
     * Returns null when the directory or `ipc.json` is absent.
     *
     * @param (callable(Rm01Frame, IpcEndpoint, float): (Rm01Frame|PromiseInterface<Rm01Frame>))|null $transport
     */
    public static function fromStateDir(
        string $stateDir,
        ?LoopInterface $loop = null,
        ?ConnectorInterface $connector = null,
        ?callable $transport = null,
        float $timeoutSeconds = self::DEFAULT_TIMEOUT_SECONDS,
    ): ?self {
        $endpoint = IpcDiscovery::tryDiscover($stateDir);
        if ($endpoint === null) {
            return null;
        }

        return new self($endpoint, $loop, $connector, $transport, $timeoutSeconds);
    }

    public function endpoint(): IpcEndpoint
    {
        return $this->endpoint;
    }

    /**
     * Non-invasive TCP reachability probe on literal loopback.
     */
    public function probeAvailable(float $timeoutSeconds = 0.5): bool
    {
        if ($this->transport !== null) {
            return true;
        }
        $errno = 0;
        $errstr = '';
        $fp = @stream_socket_client(
            $this->endpoint->uri(),
            $errno,
            $errstr,
            max(0.05, $timeoutSeconds),
        );
        if (is_resource($fp)) {
            fclose($fp);

            return true;
        }

        return false;
    }

    /**
     * Send an authenticated RM01 frame and resolve with the reply Rm01Frame.
     *
     * @param array<string, mixed> $header
     * @return PromiseInterface<Rm01Frame>
     */
    public function request(
        string $op,
        array $header = [],
        string $payload = '',
        ?float $timeoutSeconds = null,
    ): PromiseInterface {
        $opName = trim($op);
        if ($opName === '') {
            return reject(new InvalidArgumentException('IPC op must not be empty.'));
        }

        $effectiveTimeout = $timeoutSeconds ?? $this->timeoutSeconds;
        if (!is_finite($effectiveTimeout) || $effectiveTimeout <= 0.0) {
            return reject(new InvalidArgumentException('Request timeout must be a positive finite number.'));
        }

        $frameHeader = $header;
        $frameHeader['op'] = $opName;
        $frameHeader['token'] = $this->endpoint->token;
        $frame = new Rm01Frame($frameHeader, $payload);

        if ($this->transport !== null) {
            try {
                $res = ($this->transport)($frame, $this->endpoint, $effectiveTimeout);
            } catch (Throwable $e) {
                return reject(new RuntimeException($this->sanitizeError($e->getMessage()), (int) $e->getCode()));
            }
            if ($res instanceof PromiseInterface) {
                return $res->then(
                    fn (Rm01Frame $reply): Rm01Frame => $reply,
                    fn (Throwable $e) => reject(new RuntimeException($this->sanitizeError($e->getMessage()), (int) $e->getCode())),
                );
            }
            if ($res instanceof Rm01Frame) {
                return resolve($res);
            }

            return reject(new RuntimeException('Mock IPC transport must return an Rm01Frame or PromiseInterface.'));
        }

        try {
            $wire = $this->codec->encode($frame);
        } catch (Throwable $e) {
            return reject(new RuntimeException($this->sanitizeError($e->getMessage())));
        }

        $deferred = new Deferred();
        $settled = false;
        /** @var ConnectionInterface|null $conn */
        $conn = null;

        $timer = $this->loop->addTimer($effectiveTimeout, function () use (&$settled, &$conn, $deferred, $opName): void {
            if ($settled) {
                return;
            }
            $settled = true;
            if ($conn !== null) {
                $conn->close();
            }
            $deferred->reject(new RuntimeException("Rigmesh IPC request '{$opName}' timed out."));
        });

        $fail = function (string $message) use (&$settled, &$conn, $timer, $deferred): void {
            if ($settled) {
                return;
            }
            $settled = true;
            $this->loop->cancelTimer($timer);
            if ($conn !== null) {
                $conn->close();
            }
            $deferred->reject(new RuntimeException($this->sanitizeError($message)));
        };

        $this->connector->connect($this->endpoint->uri())->then(
            function (ConnectionInterface $connection) use (&$conn, &$settled, $timer, $wire, $deferred, $fail): void {
                if ($settled) {
                    $connection->close();

                    return;
                }
                $conn = $connection;
                $buffer = '';

                $connection->on('data', function (string $chunk) use (&$buffer, &$settled, $timer, $connection, $deferred, $fail): void {
                    if ($settled) {
                        return;
                    }
                    $buffer .= $chunk;
                    try {
                        $frames = $this->codec->drain($buffer);
                    } catch (Throwable $e) {
                        $fail($e->getMessage());

                        return;
                    }
                    if ($frames === []) {
                        return;
                    }
                    $settled = true;
                    $this->loop->cancelTimer($timer);
                    $connection->close();
                    $deferred->resolve($frames[0]);
                });

                $connection->on('error', static function (Throwable $e) use ($fail): void {
                    $fail($e->getMessage());
                });

                $connection->on('close', static function () use (&$settled, $fail): void {
                    if (!$settled) {
                        $fail('Rigmesh IPC connection closed before response.');
                    }
                });

                $connection->write($wire);
            },
            static function (Throwable $e) use ($fail): void {
                $fail('Rigmesh IPC connect failed: ' . $e->getMessage());
            },
        );

        return $deferred->promise();
    }

    /**
     * Send an IPC request and resolve with its decoded header array (rejecting on `error` header).
     *
     * @param array<string, mixed> $header
     * @return PromiseInterface<array<string, mixed>>
     */
    public function requestHeader(string $op, array $header = [], string $payload = '', ?float $timeoutSeconds = null): PromiseInterface
    {
        return $this->request($op, $header, $payload, $timeoutSeconds)->then(
            function (Rm01Frame $reply): array {
                if (isset($reply->header['error']) && is_string($reply->header['error']) && $reply->header['error'] !== '') {
                    throw new RuntimeException($this->sanitizeError($reply->header['error']));
                }

                return $reply->header;
            },
        );
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function status(): PromiseInterface
    {
        return $this->requestHeader('status');
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function inventory(): PromiseInterface
    {
        return $this->requestHeader('inventory');
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function metrics(?string $peer = null): PromiseInterface
    {
        $hdr = $peer !== null && $peer !== '' ? ['peer' => $peer] : [];

        return $this->requestHeader('metrics', $hdr);
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function doctor(): PromiseInterface
    {
        return $this->requestHeader('doctor');
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function capabilities(): PromiseInterface
    {
        return $this->requestHeader('capabilities');
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function updateCheck(): PromiseInterface
    {
        return $this->requestHeader('update-check');
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function peers(): PromiseInterface
    {
        return $this->requestHeader('pool');
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function ramPool(): PromiseInterface
    {
        return $this->requestHeader('ram-pool');
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function storageShares(): PromiseInterface
    {
        return $this->requestHeader('storage-shares');
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function storagePool(): PromiseInterface
    {
        return $this->requestHeader('storage-pool');
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function storageList(string $share, string $path = ''): PromiseInterface
    {
        return $this->requestHeader('storage-list', ['share_id' => $share, 'path' => $path]);
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function storageStat(string $share, string $path, bool $includeHash = false): PromiseInterface
    {
        return $this->requestHeader('storage-stat', [
            'share_id' => $share,
            'path' => $path,
            'include_hash' => $includeHash,
        ]);
    }

    /** @return PromiseInterface<Rm01Frame> */
    public function storageRead(string $share, string $path, int $offset = 0, int $length = 65536): PromiseInterface
    {
        return $this->request('storage-read', [
            'share_id' => $share,
            'path' => $path,
            'offset' => $offset,
            'length' => $length,
        ]);
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function storageWrite(string $share, string $path, string $data, int $offset = 0, bool $truncate = false): PromiseInterface
    {
        return $this->requestHeader('storage-write', [
            'share_id' => $share,
            'path' => $path,
            'offset' => $offset,
            'truncate' => $truncate,
        ], $data);
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function storageDelete(string $share, string $path, bool $recursive = false): PromiseInterface
    {
        return $this->requestHeader('storage-delete', [
            'share_id' => $share,
            'path' => $path,
            'recursive' => $recursive,
        ]);
    }

    /**
     * @param array<string, mixed> $params
     * @return PromiseInterface<array<string, mixed>>
     */
    public function jobSubmit(
        string $workloadId,
        array $params = [],
        ?string $jobId = null,
        ?int $timeoutSeconds = null,
        ?string $targetPeer = null,
    ): PromiseInterface {
        $hdr = [
            'workload_id' => $workloadId,
            'params' => $params,
        ];
        if ($jobId !== null && $jobId !== '') {
            $hdr['job_id'] = $jobId;
        }
        if ($timeoutSeconds !== null) {
            $hdr['timeout_seconds'] = $timeoutSeconds;
        }
        if ($targetPeer !== null && $targetPeer !== '') {
            $hdr['target_peer'] = $targetPeer;
        }

        return $this->requestHeader('job.submit', $hdr);
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function jobStatus(?string $jobId = null, ?string $state = null, int $limit = 20): PromiseInterface
    {
        $hdr = ['limit' => $limit];
        if ($jobId !== null && $jobId !== '') {
            $hdr['job_id'] = $jobId;
        }
        if ($state !== null && $state !== '') {
            $hdr['state'] = $state;
        }

        return $this->requestHeader('job.status', $hdr);
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function jobLogs(string $jobId, int $limit = 50, int $offset = 0): PromiseInterface
    {
        return $this->requestHeader('job.logs', [
            'job_id' => $jobId,
            'limit' => $limit,
            'offset' => $offset,
        ]);
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function jobCancel(string $jobId, string $reason = 'canceled'): PromiseInterface
    {
        return $this->requestHeader('job.cancel', [
            'job_id' => $jobId,
            'reason' => $reason,
        ]);
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function jobArtifacts(string $jobId): PromiseInterface
    {
        return $this->requestHeader('job.artifacts', ['job_id' => $jobId]);
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function jobWorkloads(): PromiseInterface
    {
        return $this->requestHeader('job.workloads');
    }

    /**
     * Poll `job.status` until a job reaches a terminal state or `$maxWaitSeconds` elapses.
     *
     * @return PromiseInterface<array<string, mixed>>
     */
    public function waitForJob(
        string $jobId,
        float $pollIntervalSeconds = 0.25,
        float $maxWaitSeconds = 300.0,
    ): PromiseInterface {
        $terminal = ['succeeded', 'failed', 'canceled', 'timed_out'];
        $deferred = new Deferred();
        $settled = false;
        $inFlight = false;
        /** @var TimerInterface|null $pollTimer */
        $pollTimer = null;
        /** @var TimerInterface|null $deadlineTimer */
        $deadlineTimer = null;

        $cleanup = function () use (&$pollTimer, &$deadlineTimer): void {
            if ($pollTimer !== null) {
                $this->loop->cancelTimer($pollTimer);
                $pollTimer = null;
            }
            if ($deadlineTimer !== null) {
                $this->loop->cancelTimer($deadlineTimer);
                $deadlineTimer = null;
            }
        };

        $deadlineTimer = $this->loop->addTimer(max(0.05, $maxWaitSeconds), static function () use (&$settled, $cleanup, $deferred, $jobId): void {
            if ($settled) {
                return;
            }
            $settled = true;
            $cleanup();
            $deferred->reject(new RuntimeException("Timed out waiting for job '{$jobId}'."));
        });

        $check = function () use (&$settled, &$inFlight, $jobId, $terminal, $cleanup, $deferred): void {
            if ($settled || $inFlight) {
                return;
            }
            $inFlight = true;
            $this->jobStatus($jobId)->then(
                static function (array $res) use (&$settled, &$inFlight, $terminal, $cleanup, $deferred): void {
                    $inFlight = false;
                    if ($settled) {
                        return;
                    }
                    $job = is_array($res['job'] ?? null) ? $res['job'] : null;
                    $state = is_string($job['state'] ?? null) ? $job['state'] : '';
                    if ($job !== null && in_array($state, $terminal, true)) {
                        $settled = true;
                        $cleanup();
                        $deferred->resolve($job);
                    }
                },
                static function (Throwable $e) use (&$settled, &$inFlight, $cleanup, $deferred): void {
                    $inFlight = false;
                    if ($settled) {
                        return;
                    }
                    $settled = true;
                    $cleanup();
                    $deferred->reject($e);
                },
            );
        };

        $pollTimer = $this->loop->addPeriodicTimer(max(0.02, $pollIntervalSeconds), $check);
        $this->loop->futureTick($check);

        return $deferred->promise();
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function bsmSnapshot(): PromiseInterface
    {
        return $this->requestHeader('bsm.panel.snapshot');
    }

    /**
     * @param array<string, mixed> $params
     * @return PromiseInterface<array<string, mixed>>
     */
    public function bsmAction(string $action, array $params = []): PromiseInterface
    {
        return $this->requestHeader('bsm.panel.action', [
            'action' => $action,
            ...$params,
        ]);
    }

    /** @return PromiseInterface<array<string, mixed>> */
    public function bsmBuildDelegate(string $project, string $target, ?string $peer = null, ?int $timeoutMs = null): PromiseInterface
    {
        $hdr = [
            'project' => $project,
            'target' => $target,
            'artifacts_scope' => 'builds',
        ];
        if ($peer !== null && $peer !== '') {
            $hdr['peer'] = $peer;
        }
        if ($timeoutMs !== null) {
            $hdr['timeout_ms'] = $timeoutMs;
        }

        return $this->requestHeader('bsm.build.delegate', $hdr);
    }

    private function sanitizeError(string $message): string
    {
        $redacted = str_replace($this->endpoint->token, PrivacyRedactor::REDACTED, $message);

        return PrivacyRedactor::sanitizeString($redacted);
    }
}
