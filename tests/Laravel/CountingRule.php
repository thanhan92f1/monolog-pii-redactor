<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Laravel;

use MonologPiiRedactor\Rule\Rule;

/**
 * Counts how often redaction runs, to detect a processor attached twice.
 */
final class CountingRule implements Rule
{
    public static int $calls = 0;

    public function name(): string
    {
        return 'counting';
    }

    public function redact(string $text, callable $mask): string
    {
        self::$calls++;

        return $text;
    }
}
