<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Client\Protocol;

use InvalidArgumentException;
use JsonException;
use RuntimeException;

/**
 * Binary RM01 frame codec: `"RM01"` + uint32BE header length + uint32BE payload length
 * + UTF-8 JSON header + raw payload bytes.
 */
final class Rm01Codec
{
    public const MAGIC = 'RM01';
    public const PREFIX_BYTES = 12;
    public const DEFAULT_MAX_HEADER_BYTES = 262144;
    public const DEFAULT_MAX_PAYLOAD_BYTES = 16777216;

    public function __construct(
        private readonly int $maxHeaderBytes = self::DEFAULT_MAX_HEADER_BYTES,
        private readonly int $maxPayloadBytes = self::DEFAULT_MAX_PAYLOAD_BYTES,
    ) {
        if ($this->maxHeaderBytes <= 0 || $this->maxHeaderBytes > self::DEFAULT_MAX_HEADER_BYTES) {
            throw new InvalidArgumentException('maxHeaderBytes must be between 1 and ' . self::DEFAULT_MAX_HEADER_BYTES . '.');
        }
        if ($this->maxPayloadBytes < 0 || $this->maxPayloadBytes > self::DEFAULT_MAX_PAYLOAD_BYTES) {
            throw new InvalidArgumentException('maxPayloadBytes must be between 0 and ' . self::DEFAULT_MAX_PAYLOAD_BYTES . '.');
        }
    }

    public function encode(Rm01Frame $frame): string
    {
        try {
            $headerJson = json_encode($frame->header, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (JsonException $e) {
            throw new RuntimeException('Failed to encode RM01 header JSON.', 0, $e);
        }

        $headerLen = strlen($headerJson);
        $payloadLen = strlen($frame->payload);

        if ($headerLen > $this->maxHeaderBytes) {
            throw new RuntimeException("RM01 header exceeds maximum size ({$headerLen} > {$this->maxHeaderBytes}).");
        }
        if ($payloadLen > $this->maxPayloadBytes) {
            throw new RuntimeException("RM01 payload exceeds maximum size ({$payloadLen} > {$this->maxPayloadBytes}).");
        }

        return self::MAGIC . pack('NN', $headerLen, $payloadLen) . $headerJson . $frame->payload;
    }

    /**
     * Drain all complete RM01 frames from a streaming byte buffer.
     *
     * @return list<Rm01Frame>
     */
    public function drain(string &$buffer): array
    {
        $frames = [];
        $offset = 0;
        $total = strlen($buffer);

        while (($total - $offset) >= self::PREFIX_BYTES) {
            $magic = substr($buffer, $offset, 4);
            if ($magic !== self::MAGIC) {
                throw new RuntimeException('Invalid RM01 frame magic.');
            }

            /** @var array{h: int, p: int}|false $lengths */
            $lengths = unpack('Nh/Np', substr($buffer, $offset + 4, 8));
            if ($lengths === false) {
                throw new RuntimeException('Failed to unpack RM01 frame lengths.');
            }

            $headerLen = $lengths['h'];
            $payloadLen = $lengths['p'];

            if ($headerLen <= 0 || $headerLen > $this->maxHeaderBytes) {
                throw new RuntimeException("Invalid RM01 header length: {$headerLen}.");
            }
            if ($payloadLen < 0 || $payloadLen > $this->maxPayloadBytes) {
                throw new RuntimeException("Invalid RM01 payload length: {$payloadLen}.");
            }

            $frameLen = self::PREFIX_BYTES + $headerLen + $payloadLen;
            if (($total - $offset) < $frameLen) {
                break;
            }

            $headerRaw = substr($buffer, $offset + self::PREFIX_BYTES, $headerLen);
            $payload = $payloadLen > 0
                ? substr($buffer, $offset + self::PREFIX_BYTES + $headerLen, $payloadLen)
                : '';

            try {
                $header = json_decode($headerRaw, true, 64, JSON_THROW_ON_ERROR);
            } catch (JsonException $e) {
                throw new RuntimeException('Failed to decode RM01 header JSON.', 0, $e);
            }

            if (!is_array($header)) {
                throw new RuntimeException('RM01 header must decode to a JSON object.');
            }

            $frames[] = new Rm01Frame($header, $payload);
            $offset += $frameLen;
        }

        if ($offset > 0) {
            $buffer = substr($buffer, $offset);
        }

        return $frames;
    }

    public function decodeSingle(string $bytes): Rm01Frame
    {
        $buffer = $bytes;
        $frames = $this->drain($buffer);
        if (count($frames) !== 1 || $buffer !== '') {
            throw new RuntimeException('Expected exactly one complete RM01 frame.');
        }

        return $frames[0];
    }
}
