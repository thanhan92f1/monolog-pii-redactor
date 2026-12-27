<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Mask;

use InvalidArgumentException;

/**
 * Masks every letter and digit except the last N, keeping separators:
 * "4111 1111 1111 1111" becomes "**** **** **** 1111".
 *
 * Values with no more than 2 * N letters and digits are masked completely, so short secrets are never
 * revealed in full or in large part.
 */
final class KeepLastMask implements Masker
{
    public function __construct(
        private readonly int $keep = 4,
        private readonly string $character = '*',
    ) {
        if ($keep < 0) {
            throw new InvalidArgumentException('The number of visible characters cannot be negative.');
        }
        if ($character === '') {
            throw new InvalidArgumentException('The mask character cannot be empty.');
        }
    }

    public function mask(string $value, string $rule): string
    {
        $total = preg_match_all('/[A-Za-z0-9]/', $value);
        if ($total === false || $total === 0) {
            return str_repeat($this->character, max(1, strlen($value)));
        }

        $visible = $total > 2 * $this->keep ? $this->keep : 0;
        $toMask = $total - $visible;

        $result = '';
        $length = strlen($value);
        for ($i = 0; $i < $length; $i++) {
            $char = $value[$i];
            if ($toMask > 0 && ctype_alnum($char)) {
                $result .= $this->character;
                $toMask--;
                continue;
            }
            $result .= $char;
        }

        return $result;
    }
}
