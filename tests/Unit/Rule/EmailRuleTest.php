<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Unit\Rule;

use MonologPiiRedactor\Rule\BuiltinRules;
use PHPUnit\Framework\Attributes\DataProvider;

final class EmailRuleTest extends RuleTestCase
{
    protected function ruleName(): string
    {
        return BuiltinRules::EMAIL;
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function redacted(): iterable
    {
        yield 'plain' => ['contact jane@example.com now', 'contact [X] now'];
        yield 'plus tag and dots' => ['first.last+tag@mail.example.co.uk', '[X]'];
        yield 'in angle brackets' => ['From: Jane <jane@example.org>', 'From: Jane <[X]>'];
        yield 'two addresses' => ['a@example.com,b@example.net', '[X],[X]'];
        yield 'json value' => ['{"email":"jane@example.com"}', '{"email":"[X]"}'];
        yield 'uppercase' => ['JANE@EXAMPLE.COM', '[X]'];
        yield 'subdomain with dash' => ['ops@mail-gw.example.io', '[X]'];
    }

    #[DataProvider('redacted')]
    public function testRedacts(string $input, string $expected): void
    {
        $this->assertRedacted($input, $expected);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function untouched(): iterable
    {
        yield 'mention' => ['ping @jane about it'];
        yield 'no tld' => ['user@localhost'];
        yield 'at sign alone' => ['price @ 5 EUR'];
        yield 'decorator' => ['@Route("/users")'];
        yield 'numeric tld' => ['root@192.168.0.1'];
    }

    #[DataProvider('untouched')]
    public function testLeavesLookAlikes(string $input): void
    {
        $this->assertUntouched($input);
    }
}
