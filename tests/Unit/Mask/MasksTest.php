<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Unit\Mask;

use InvalidArgumentException;
use MonologPiiRedactor\Mask\HmacMask;
use MonologPiiRedactor\Mask\KeepLastMask;
use MonologPiiRedactor\Mask\PartialEmailMask;
use MonologPiiRedactor\Mask\ReplaceMask;
use PHPUnit\Framework\TestCase;

final class MasksTest extends TestCase
{
    private const KEY = 'aaaaaaaaaaaaaaaaaaaaaaaa';

    public function testReplaceMaskUsesPlaceholder(): void
    {
        self::assertSame('[REDACTED]', (new ReplaceMask())->mask('jane@example.com', 'email'));
        self::assertSame('<email>', (new ReplaceMask('<{rule}>'))->mask('jane@example.com', 'email'));
    }

    public function testKeepLastKeepsSeparators(): void
    {
        $mask = new KeepLastMask(4);

        self::assertSame('**** **** **** 1111', $mask->mask('4111 1111 1111 1111', 'credit_card'));
        self::assertSame('************4444', $mask->mask('5555555555554444', 'credit_card'));
        self::assertSame('******************3000', $mask->mask('DE89370400440532013000', 'iban'));
    }

    public function testKeepLastMasksShortValuesCompletely(): void
    {
        $mask = new KeepLastMask(4);

        self::assertSame('********', $mask->mask('hunter22', 'key'));
        self::assertSame('***', $mask->mask('abc', 'key'));
        self::assertSame('***', $mask->mask('---', 'key'));
    }

    public function testKeepLastCustomCharacter(): void
    {
        self::assertSame('xxxxxx7890', (new KeepLastMask(4, 'x'))->mask('1234567890', 'phone'));
    }

    public function testKeepLastValidatesArguments(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new KeepLastMask(-1);
    }

    public function testPartialEmail(): void
    {
        $mask = new PartialEmailMask();

        self::assertSame('j***@example.com', $mask->mask('jane.doe@example.com', 'email'));
        self::assertSame('[REDACTED]', $mask->mask('not-an-email', 'email'));
        self::assertSame('[REDACTED]', $mask->mask('@example.com', 'email'));
    }

    public function testHmacIsDeterministicAndKeyed(): void
    {
        $mask = new HmacMask(self::KEY);
        $other = new HmacMask(self::KEY . '-other');

        $first = $mask->mask('jane@example.com', 'email');

        self::assertMatchesRegularExpression('/^\[email:[0-9a-f]{16}\]$/', $first);
        self::assertSame($first, $mask->mask('jane@example.com', 'email'));
        self::assertNotSame($first, $mask->mask('john@example.com', 'email'));
        self::assertNotSame($first, $other->mask('jane@example.com', 'email'));
        self::assertStringNotContainsString(substr(hash('sha256', 'jane@example.com'), 0, 16), $first);
    }

    public function testHmacCaseInsensitiveOption(): void
    {
        $mask = new HmacMask(self::KEY, 12, '{hash}', false);

        self::assertSame($mask->mask('Jane@Example.com', 'email'), $mask->mask('jane@example.com', 'email'));
        self::assertSame(12, strlen($mask->mask('x', 'email')));
    }

    public function testHmacRejectsShortKeys(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new HmacMask('short');
    }

    public function testHmacDoesNotExposeKeyInDumps(): void
    {
        ob_start();
        var_dump(new HmacMask(self::KEY));
        $dump = (string) ob_get_clean();

        self::assertStringNotContainsString(self::KEY, $dump);
        self::assertStringContainsString('[hidden]', $dump);
    }
}
