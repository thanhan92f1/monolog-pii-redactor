<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Unit;

use InvalidArgumentException;
use MonologPiiRedactor\KeyMatcher;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class KeyMatcherTest extends TestCase
{
    /**
     * @return iterable<string, array{string}>
     */
    public static function sensitive(): iterable
    {
        $keys = [
            'password', 'Password', 'PASSWORD', 'api_key', 'Api-Key', 'apiKey', 'X-Api-Key', 'Authorization',
            'set-cookie', 'access_token', 'db_password', 'stripeSecret', 'csrf_token', 'aws_credentials',
            'password_confirmation', 'cvv',
        ];

        foreach ($keys as $key) {
            yield $key => [$key];
        }
    }

    #[DataProvider('sensitive')]
    public function testDefaultSensitiveKeys(string $key): void
    {
        self::assertTrue((new KeyMatcher())->matches($key));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function harmless(): iterable
    {
        $keys = [
            'user_id', 'email_verified', 'token_count_total', 'passenger', 'keyboard', 'id', 'status',
            'tokenizer', 'secretary_name',
        ];

        foreach ($keys as $key) {
            yield $key => [$key];
        }
    }

    #[DataProvider('harmless')]
    public function testHarmlessKeys(string $key): void
    {
        self::assertFalse((new KeyMatcher())->matches($key));
    }

    public function testCustomKeysAndPatterns(): void
    {
        $matcher = new KeyMatcher(['national_id'], ['/^card_/']);

        self::assertTrue($matcher->matches('National-ID'));
        self::assertTrue($matcher->matches('card_holder'));
        self::assertFalse($matcher->matches('password'));
    }

    public function testNoneNeverMatches(): void
    {
        self::assertFalse(KeyMatcher::none()->matches('password'));
    }

    public function testInvalidPatternIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new KeyMatcher([], ['/(unclosed/']);
    }

    public function testNormalise(): void
    {
        self::assertSame('xapikey', KeyMatcher::normalise('X-Api_Key'));
    }
}
