<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Unit\Rule;

use MonologPiiRedactor\Rule\Validators;
use PHPUnit\Framework\TestCase;

final class ValidatorsTest extends TestCase
{
    public function testLuhn(): void
    {
        self::assertTrue(Validators::luhn('79927398713'));
        self::assertFalse(Validators::luhn('79927398710'));
        self::assertFalse(Validators::luhn(''));
        self::assertFalse(Validators::luhn('7992-7398-713'));
    }

    public function testCreditCardRequiresKnownIssuerAndChecksum(): void
    {
        self::assertTrue(Validators::creditCard('4111111111111111'));
        self::assertTrue(Validators::creditCard('4111 1111 1111 1111'));
        self::assertFalse(Validators::creditCard('79927398713'));
        self::assertFalse(Validators::creditCard('4111111111111112'));
        self::assertFalse(Validators::creditCard('4111 1111 1111 111 1'));
    }

    public function testIban(): void
    {
        self::assertTrue(Validators::iban('GB82WEST12345698765432'));
        self::assertTrue(Validators::iban('gb82 west 1234 5698 7654 32'));
        self::assertFalse(Validators::iban('GB82WEST12345698765433'));
        self::assertFalse(Validators::iban('GB82WEST1234569876543'));
        self::assertFalse(Validators::iban('ZZ82WEST12345698765432'));
        self::assertFalse(Validators::iban('GB8!WEST12345698765432'));
    }

    public function testPhoneDigitCount(): void
    {
        self::assertTrue(Validators::phone('+1 415 555 2671'));
        self::assertFalse(Validators::phone('+1 555 26'));
        self::assertFalse(Validators::phone('+0 415 555 2671'));
    }

    public function testIpv6(): void
    {
        self::assertTrue(Validators::ipv6('2001:db8::1'));
        self::assertFalse(Validators::ipv6('12:30:45'));
    }
}
