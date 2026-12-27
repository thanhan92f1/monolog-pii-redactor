<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Unit\Rule;

use MonologPiiRedactor\Rule\BuiltinRules;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PhoneAndIpRuleTest extends TestCase
{
    private static function apply(string $rule, string $text): string
    {
        return BuiltinRules::byName($rule)->redact($text, static fn (string $match): string => '[X]');
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function phones(): iterable
    {
        yield 'e164' => ['call +14155552671 now', 'call [X] now'];
        yield 'spaced' => ['+44 20 7946 0958', '[X]'];
        yield 'dashes and parentheses' => ['tel: +1 (415) 555-2671', 'tel: [X]'];
        yield 'dots' => ['+33.1.23.45.67.89', '[X]'];
        yield 'vietnam' => ['SĐT +84 912 345 678', 'SĐT [X]'];
    }

    #[DataProvider('phones')]
    public function testRedactsInternationalNumbers(string $input, string $expected): void
    {
        self::assertSame($expected, self::apply(BuiltinRules::PHONE, $input));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function notPhones(): iterable
    {
        yield 'short' => ['+1234567'];
        yield 'too long' => ['+1234567890123456'];
        yield 'arithmetic' => ['x = a +12 b'];
        yield 'timezone' => ['2026-12-27T10:00:00+07:00'];
        yield 'national format is not detected' => ['0912 345 678'];
        yield 'version bump' => ['v1.2.3+20261227'];
        yield 'plus zero' => ['+0123456789'];
    }

    #[DataProvider('notPhones')]
    public function testLeavesNonPhones(string $input): void
    {
        self::assertSame($input, self::apply(BuiltinRules::PHONE, $input));
    }

    public function testIpAddressesAreRedactedWhenEnabled(): void
    {
        self::assertSame('client [X] via [X]', self::apply(BuiltinRules::IP_ADDRESS, 'client 192.0.2.10 via 2001:db8::1'));
        self::assertSame('[X]', self::apply(BuiltinRules::IP_ADDRESS, '198.51.100.255'));
        self::assertSame('lo [X]', self::apply(BuiltinRules::IP_ADDRESS, 'lo ::1'));
    }

    public function testIpLookAlikesAreLeftAlone(): void
    {
        $texts = [
            'at 12:30:45',
            'mac 00:1A:2B:3C:4D:5E',
            'App\\Foo::bar()',
            'DateTime::createFromFormat',
            '999.1.1.1',
            '1.2.3.4.5',
        ];

        foreach ($texts as $text) {
            self::assertSame($text, self::apply(BuiltinRules::IP_ADDRESS, $text));
        }
    }

    public function testIpRuleIsNotInTheDefaultSet(): void
    {
        self::assertNotContains(BuiltinRules::IP_ADDRESS, BuiltinRules::DEFAULTS);
        self::assertContains(BuiltinRules::IP_ADDRESS, BuiltinRules::ALL);
    }
}
