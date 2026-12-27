<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Unit\Rule;

use MonologPiiRedactor\Rule\BuiltinRules;
use PHPUnit\Framework\Attributes\DataProvider;

final class CreditCardRuleTest extends RuleTestCase
{
    protected function ruleName(): string
    {
        return BuiltinRules::CREDIT_CARD;
    }

    /**
     * Public test numbers published by card networks and payment providers.
     *
     * @return iterable<string, array{string}>
     */
    public static function cardNumbers(): iterable
    {
        yield 'visa' => ['4111111111111111'];
        yield 'visa 2' => ['4012888888881881'];
        yield 'visa 13 digits' => ['4222222222222'];
        yield 'mastercard' => ['5555555555554444'];
        yield 'mastercard 2' => ['5105105105105100'];
        yield 'mastercard 2-series' => ['2223003122003222'];
        yield 'amex' => ['378282246310005'];
        yield 'amex 2' => ['371449635398431'];
        yield 'discover' => ['6011111111111117'];
        yield 'discover 2' => ['6011000990139424'];
        yield 'jcb' => ['3530111333300000'];
        yield 'jcb 2' => ['3566002020360505'];
        yield 'diners 14 digits' => ['30569309025904'];
        yield 'diners 2' => ['38520000023237'];
        yield 'unionpay' => ['6200000000000005'];
    }

    #[DataProvider('cardNumbers')]
    public function testRedactsKnownTestNumbers(string $card): void
    {
        $this->assertRedacted('card=' . $card . ';', 'card=[X];');
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function formatted(): iterable
    {
        yield 'spaces' => ['paid with 4111 1111 1111 1111.', 'paid with [X].'];
        yield 'dashes' => ['4111-1111-1111-1111', '[X]'];
        yield 'amex grouping' => ['3782 822463 10005', '[X]'];
        yield 'inside json' => ['{"pan":"5555555555554444"}', '{"pan":"[X]"}'];
        yield 'two cards' => ['4111111111111111 / 5555555555554444', '[X] / [X]'];
    }

    #[DataProvider('formatted')]
    public function testRedactsFormattedNumbers(string $input, string $expected): void
    {
        $this->assertRedacted($input, $expected);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function lookAlikes(): iterable
    {
        yield 'order number failing luhn' => ['Order 4111111111111112 shipped'];
        yield 'luhn valid but unknown issuer' => ['Ref 9111111111111111'];
        yield 'millisecond timestamp' => ['ts=1735300000000'];
        yield 'isbn-13' => ['ISBN 9780306406157'];
        yield 'order id with prefix' => ['ORD-2026-000123456'];
        yield 'invoice number with letters glued' => ['INV4111111111111111'];
        yield 'longer digit run' => ['41111111111111111111111'];
        yield 'twelve digits' => ['411111111111'];
        yield 'inconsistent grouping' => ['4111 11111111 1111'];
        yield 'mixed separators' => ['4111-1111 1111-1111'];
        yield 'all zeros' => ['0000000000000000'];
        yield 'repeated digit' => ['4444444444444444'];
        yield 'uuid' => ['550e8400-e29b-41d4-a716-446655440000'];
        yield 'phone' => ['+1 415 555 2671'];
        yield 'iban digits' => ['DE89370400440532013000'];
    }

    #[DataProvider('lookAlikes')]
    public function testLeavesLookAlikes(string $input): void
    {
        $this->assertUntouched($input);
    }
}
