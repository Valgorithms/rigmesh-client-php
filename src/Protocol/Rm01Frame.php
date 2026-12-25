<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Client\Protocol;

/**
 * Immutable RM01 wire frame containing a JSON-serializable header array and raw binary payload.
 */
final readonly class Rm01Frame
{
    /**
     * @param array<string, mixed> $header
     */
    public function __construct(
        public array $header,
        public string $payload = '',
    ) {
    }
}
