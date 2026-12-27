<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Mask;

/**
 * Replaces the value with a fixed string. "{rule}" in the replacement is substituted with the rule name,
 * e.g. "[REDACTED:{rule}]" gives "[REDACTED:email]".
 */
final class ReplaceMask implements Masker
{
    public const DEFAULT = '[REDACTED]';

    public function __construct(private readonly string $replacement = self::DEFAULT)
    {
    }

    public function mask(string $value, string $rule): string
    {
        return str_replace('{rule}', $rule, $this->replacement);
    }
}
