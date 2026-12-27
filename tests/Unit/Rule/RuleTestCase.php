<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Unit\Rule;

use MonologPiiRedactor\Rule\BuiltinRules;
use PHPUnit\Framework\TestCase;

abstract class RuleTestCase extends TestCase
{
    abstract protected function ruleName(): string;

    protected function redact(string $text): string
    {
        return BuiltinRules::byName($this->ruleName())->redact($text, static fn (string $match): string => '[X]');
    }

    protected function assertRedacted(string $input, string $expected): void
    {
        self::assertSame($expected, $this->redact($input));
    }

    protected function assertUntouched(string $input): void
    {
        self::assertSame($input, $this->redact($input), 'Expected no redaction for: ' . $input);
    }
}
