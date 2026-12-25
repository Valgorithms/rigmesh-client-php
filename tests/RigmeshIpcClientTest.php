<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Client\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use Throwable;
use Valgorithms\Rigmesh\Client\Discovery\IpcEndpoint;
use Valgorithms\Rigmesh\Client\Protocol\Rm01Codec;
use Valgorithms\Rigmesh\Client\Protocol\Rm01Frame;
use Valgorithms\Rigmesh\Client\RigmeshIpcClient;

final class RigmeshIpcClientTest extends TestCase
{
    public function testLoopbackServerRoundTripAndWaitForJob(): void
    {
        $loop = new StreamSelectLoop();
        $codec = new Rm01Codec();
        $token = str_repeat('ef', 32);
        $polls = 0;

        $server = new SocketServer('127.0.0.1:0', [], $loop);
        $server->on('connection', static function (ConnectionInterface $conn) use ($codec, $token, &$polls): void {
            $buffer = '';
            $conn->on('data', static function (string $chunk) use ($conn, &$buffer, $codec, $token, &$polls): void {
                $buffer .= $chunk;
                $frames = $codec->drain($buffer);
                if ($frames === []) {
                    return;
                }
                $req = $frames[0];
                if (!hash_equals($token, (string) ($req->header['token'] ?? ''))) {
                    $conn->end($codec->encode(new Rm01Frame(['error' => 'unauthorized'])));

                    return;
                }
                $op = (string) ($req->header['op'] ?? '');
                if ($op === 'status') {
                    $reply = new Rm01Frame(['ok' => true, 'schema' => 'rigmesh.node.status.v1']);
                } elseif ($op === 'job.submit') {
                    $reply = new Rm01Frame([
                        'ok' => true,
                        'job' => [
                            'job_id' => 'job_mock_1',
                            'workload_id' => $req->header['workload_id'] ?? '',
                            'state' => 'queued',
                            'target_peer' => $req->header['target_peer'] ?? null,
                        ],
                    ]);
                } elseif ($op === 'job.status') {
                    $polls++;
                    $reply = new Rm01Frame([
                        'ok' => true,
                        'job' => [
                            'job_id' => 'job_mock_1',
                            'state' => $polls >= 2 ? 'succeeded' : 'running',
                            'result_summary' => $polls >= 2 ? ['exit_code' => 0] : null,
                        ],
                    ]);
                } elseif ($op === 'job.logs') {
                    $reply = new Rm01Frame(['ok' => true, 'lines' => [['message' => 'done', 'level' => 'info']]]);
                } elseif ($op === 'job.cancel') {
                    $reply = new Rm01Frame(['ok' => true, 'job' => ['job_id' => 'job_mock_1', 'state' => 'canceled']]);
                } elseif ($op === 'job.workloads') {
                    $reply = new Rm01Frame(['ok' => true, 'workloads' => ['demo.check']]);
                } elseif ($op === 'storage-shares') {
                    $reply = new Rm01Frame(['ok' => true, 'shares' => ['backups']]);
                } elseif ($op === 'bsm.build.delegate') {
                    $reply = new Rm01Frame(['ok' => true, 'project' => $req->header['project'] ?? '', 'status' => 'queued']);
                } elseif ($op === 'echo.leak') {
                    $reply = new Rm01Frame(['error' => "bad request with {$token}"]);
                } else {
                    $reply = new Rm01Frame(['error' => "unknown op: {$op}"]);
                }
                $conn->end($codec->encode($reply));
            });
        });

        $uri = (string) $server->getAddress();
        $port = (int) parse_url($uri, PHP_URL_PORT);
        $ep = new IpcEndpoint('127.0.0.1', $port, $token);
        $client = new RigmeshIpcClient($ep, $loop, timeoutSeconds: 3.0);

        self::assertTrue($client->probeAvailable(0.5));

        $results = [];
        $leakError = null;
        $client->status()
            ->then(static function (array $r) use (&$results, $client) {
                $results['status'] = $r;

                return $client->jobWorkloads();
            })
            ->then(static function (array $r) use (&$results, $client) {
                $results['workloads'] = $r;

                return $client->jobSubmit('demo.check', ['a' => 1], targetPeer: 'peer_16x');
            })
            ->then(static function (array $r) use (&$results, $client) {
                $results['submit'] = $r;

                return $client->waitForJob('job_mock_1', pollIntervalSeconds: 0.02, maxWaitSeconds: 2.0);
            })
            ->then(static function (array $r) use (&$results, $client) {
                $results['waited'] = $r;

                return $client->jobLogs('job_mock_1');
            })
            ->then(static function (array $r) use (&$results, $client) {
                $results['logs'] = $r;

                return $client->storageShares();
            })
            ->then(static function (array $r) use (&$results, $client) {
                $results['shares'] = $r;

                return $client->bsmBuildDelegate('pocket-stronghold-13', 'dm');
            })
            ->then(static function (array $r) use (&$results, $client) {
                $results['bsm'] = $r;

                return $client->requestHeader('echo.leak');
            })
            ->then(null, static function (Throwable $e) use (&$leakError): void {
                $leakError = $e;
            })
            ->finally(static function () use ($server, $loop): void {
                $server->close();
                $loop->stop();
            });

        $loop->addTimer(5.0, static function () use ($server, $loop): void {
            $server->close();
            $loop->stop();
        });
        $loop->run();

        self::assertSame('rigmesh.node.status.v1', $results['status']['schema'] ?? null);
        self::assertSame(['demo.check'], $results['workloads']['workloads'] ?? null);
        self::assertSame('peer_16x', $results['submit']['job']['target_peer'] ?? null);
        self::assertSame('succeeded', $results['waited']['state'] ?? null);
        self::assertSame(['backups'], $results['shares']['shares'] ?? null);
        self::assertSame('pocket-stronghold-13', $results['bsm']['project'] ?? null);
        self::assertNotNull($leakError);
        self::assertStringNotContainsString($token, $leakError->getMessage());
        self::assertStringContainsString('[REDACTED]', $leakError->getMessage());
    }

    public function testInjectableMockTransport(): void
    {
        $loop = new StreamSelectLoop();
        $ep = new IpcEndpoint('127.0.0.1', 45999, str_repeat('12', 32));
        $client = new RigmeshIpcClient(
            $ep,
            $loop,
            transport: static fn (Rm01Frame $frame): Rm01Frame => new Rm01Frame([
                'ok' => true,
                'echo_op' => $frame->header['op'],
            ]),
        );

        $out = null;
        $client->jobCancel('job_9', 'stop')->then(static function (array $r) use (&$out): void {
            $out = $r;
        });
        $loop->run();

        self::assertSame('job.cancel', $out['echo_op'] ?? null);
    }
}
