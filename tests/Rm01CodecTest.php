<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Client\Tests;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use Valgorithms\Rigmesh\Client\Protocol\Rm01Codec;
use Valgorithms\Rigmesh\Client\Protocol\Rm01Frame;

final class Rm01CodecTest extends TestCase
{
    public function testRoundTripAndPartialChunkDrain(): void
    {
        $codec = new Rm01Codec();
        $f1 = new Rm01Frame(['op' => 'status', 'seq' => 1], 'payload-one');
        $f2 = new Rm01Frame(['op' => 'job.submit', 'workload_id' => 'demo.work'], "\x00\x01\x02");

        $wire = $codec->encode($f1) . $codec->encode($f2);
        $buffer = '';

        $first = substr($wire, 0, 7);
        $buffer .= $first;
        self::assertSame([], $codec->drain($buffer));

        $buffer .= substr($wire, 7, 25);
        $drained = $codec->drain($buffer);
        self::assertLessThanOrEqual(1, count($drained));

        $buffer .= substr($wire, 32);
        $rest = $codec->drain($buffer);
        $all = array_merge($drained, $rest);

        self::assertCount(2, $all);
        self::assertSame('', $buffer);
        self::assertSame('status', $all[0]->header['op']);
        self::assertSame('payload-one', $all[0]->payload);
        self::assertSame('job.submit', $all[1]->header['op']);
        self::assertSame("\x00\x01\x02", $all[1]->payload);
    }

    public function testRejectsBadMagic(): void
    {
        $codec = new Rm01Codec();
        $buffer = 'NOPE' . pack('NN', 2, 0) . '{}';
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('magic');
        $codec->drain($buffer);
    }

    public function testRejectsOversizedHeaderAndPayload(): void
    {
        $codec = new Rm01Codec(maxHeaderBytes: 64, maxPayloadBytes: 16);
        $this->expectException(RuntimeException::class);
        $codec->encode(new Rm01Frame(['big' => str_repeat('a', 100)]));
    }

    public function testDecodeSingleRejectsTrailingBytes(): void
    {
        $codec = new Rm01Codec();
        $wire = $codec->encode(new Rm01Frame(['op' => 'ping'])) . 'extra';
        $this->expectException(RuntimeException::class);
        $codec->decodeSingle($wire);
    }
}
