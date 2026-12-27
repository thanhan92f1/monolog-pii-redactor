<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Mask;

/**
 * Turns a sensitive value into its redacted representation.
 */
interface Masker
{
    /**
     * @param string $value The sensitive fragment (or the string form of a value under a sensitive key).
     * @param string $rule  Name of the rule that matched, or "key" for key-based redaction.
     */
    public function mask(string $value, string $rule): string;
}
