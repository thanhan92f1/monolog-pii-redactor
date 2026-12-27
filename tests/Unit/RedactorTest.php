<?php

declare(strict_types=1);

namespace MonologPiiRedactor\Tests\Unit;

use ArrayObject;
use DateTimeImmutable;
use InvalidArgumentException;
use JsonSerializable;
use LogicException;
use MonologPiiRedactor\KeyMatcher;
use MonologPiiRedactor\Mask\HmacMask;
use MonologPiiRedactor\Mask\KeepLastMask;
use MonologPiiRedactor\Mask\ReplaceMask;
use MonologPiiRedactor\Redactor;
use MonologPiiRedactor\Rule\BuiltinRules;
use MonologPiiRedactor\Rule\PatternRule;
use MonologPiiRedactor\Rule\Rule;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Stringable;

final class RedactorTest extends TestCase
{
    public function testRedactsStringsWithAllDefaultRules(): void
    {
        $redactor = Redactor::withDefaults();

        self::assertSame(
            'user [REDACTED] paid with [REDACTED] from [REDACTED]',
            $redactor->redactString('user jane@example.com paid with 4111 1111 1111 1111 from DE89370400440532013000'),
        );
    }

    public function testLeavesOrdinaryTextAlone(): void
    {
        $text = 'Order ORD-2026-000123 for customer #4211 shipped at 2026-12-27 10:00:00 (v1.2.3)';

        self::assertSame($text, Redactor::withDefaults()->redactString($text));
    }

    public function testRecursesIntoNestedArraysAndRedactsSensitiveKeys(): void
    {
        $input = [
            'user' => [
                'id' => 42,
                'email' => 'jane@example.com',
                'password' => 'hunter2',
                'profile' => ['phone' => '+44 20 7946 0958', 'note' => 'likes tea'],
            ],
            'headers' => [
                'Authorization' => ['Bearer abc.def.ghi'],
                'Accept' => 'application/json',
            ],
            'flags' => [true, null, 1.5],
        ];

        self::assertSame(
            [
                'user' => [
                    'id' => 42,
                    'email' => '[REDACTED]',
                    'password' => '[REDACTED]',
                    'profile' => ['phone' => '[REDACTED]', 'note' => 'likes tea'],
                ],
                'headers' => [
                    'Authorization' => '[REDACTED]',
                    'Accept' => 'application/json',
                ],
                'flags' => [true, null, 1.5],
            ],
            Redactor::withDefaults()->redactArray($input),
        );
    }

    public function testNullAndBooleanValuesUnderSensitiveKeysAreKept(): void
    {
        self::assertSame(
            ['password' => null, 'token' => false],
            Redactor::withDefaults()->redactArray(['password' => null, 'token' => false]),
        );
    }

    public function testSensitiveKeyMaskCanBeConfigured(): void
    {
        $redactor = new Redactor([], new KeyMatcher(), null, [Redactor::KEY_RULE => new KeepLastMask(2)]);

        self::assertSame(['api_key' => '********90'], $redactor->redactArray(['api_key' => 'abcdef7890']));
    }

    public function testNestedStructureUnderSensitiveKeyIsReplacedEntirely(): void
    {
        $redactor = new Redactor([], new KeyMatcher(), new ReplaceMask('***'));

        self::assertSame(['credentials' => '***'], $redactor->redactArray(['credentials' => ['user' => 'a', 'pass' => 'b']]));
    }

    public function testNestedStructureWithNonReplaceMaskFallsBackToPlaceholder(): void
    {
        $redactor = new Redactor([], new KeyMatcher(), new HmacMask(str_repeat('k', 32)));

        self::assertSame(['secret' => ReplaceMask::DEFAULT], $redactor->redactArray(['secret' => ['nested' => 1]]));
    }

    public function testStringKeysAreRedactedToo(): void
    {
        $result = Redactor::withDefaults()->redactArray([
            'jane@example.com' => 'opened',
            'john@example.com' => 'clicked',
            'plain' => 'x',
        ]);

        self::assertSame(['[REDACTED]' => 'opened', '[REDACTED]#2' => 'clicked', 'plain' => 'x'], $result);
    }

    public function testLargeIntegersAreScanned(): void
    {
        $result = Redactor::withDefaults()->redactArray([
            'pan' => 4111111111111111,
            'order_id' => 4111111111111112,
            'count' => 12,
        ]);

        self::assertSame(['pan' => '[REDACTED]', 'order_id' => 4111111111111112, 'count' => 12], $result);
    }

    public function testPerRuleMasks(): void
    {
        $redactor = new Redactor(
            BuiltinRules::defaults(),
            new KeyMatcher(),
            null,
            [BuiltinRules::CREDIT_CARD => new KeepLastMask(4), BuiltinRules::EMAIL => new ReplaceMask('<{rule}>')],
        );

        self::assertSame(
            'card **** **** **** 1111 owner <email>',
            $redactor->redactString('card 4111 1111 1111 1111 owner jane@example.com'),
        );
    }

    public function testDepthLimitReplacesDeeperLevels(): void
    {
        $redactor = new Redactor([], KeyMatcher::none(), null, [], 2);

        self::assertSame(
            ['a' => ['b' => Redactor::DEPTH_MARKER]],
            $redactor->redactArray(['a' => ['b' => ['c' => 'secret stuff']]]),
        );
    }

    public function testItemLimitDropsTheRest(): void
    {
        $redactor = new Redactor([], KeyMatcher::none(), null, [], 8, 65536, 3);

        self::assertSame(
            [1, 2, 3, Redactor::OVERFLOW_KEY => '[2 more items removed]'],
            $redactor->redactArray([1, 2, 3, 4, 5]),
        );
    }

    public function testLongStringsAreTruncatedBeforeScanning(): void
    {
        $redactor = new Redactor(BuiltinRules::defaults(), new KeyMatcher(), null, [], 8, 30);

        $result = $redactor->redactString('mail jane@example.com ' . str_repeat('x', 100));

        self::assertSame('mail [REDACTED] ' . str_repeat('x', 8) . '...[truncated 92 bytes]', $result);
    }

    public function testTruncationDoesNotSplitMultibyteCharacters(): void
    {
        $redactor = new Redactor([], KeyMatcher::none(), null, [], 8, 4);

        $result = $redactor->redactString('ééé');

        self::assertSame('éé...[truncated 2 bytes]', $result);
    }

    public function testObjectsAreNormalisedAndRedacted(): void
    {
        $json = new class () implements JsonSerializable {
            public function jsonSerialize(): mixed
            {
                return ['email' => 'jane@example.com', 'token' => 't'];
            }
        };
        $stringable = new class () implements Stringable {
            public function __toString(): string
            {
                return 'call +14155552671';
            }
        };
        $plain = new ArrayObject();
        $dto = new class () {
            public string $email = 'jane@example.com';
            public string $name = 'Jane';
        };

        $result = Redactor::withDefaults()->redactArray([
            'json' => $json,
            'stringable' => $stringable,
            'dto' => $dto,
            'plain' => $plain,
        ]);

        self::assertSame(['email' => '[REDACTED]', 'token' => '[REDACTED]'], array_values($result['json'])[0]);
        self::assertSame('call [REDACTED]', array_values($result['stringable'])[0]);
        self::assertSame(['email' => '[REDACTED]', 'name' => 'Jane'], array_values($result['dto'])[0]);
        self::assertSame([ArrayObject::class => []], $result['plain']);
    }

    public function testDatesEnumsAndExceptionsAreLeftAsObjects(): void
    {
        $date = new DateTimeImmutable('2026-12-27');
        $exception = new LogicException('failed for jane@example.com');

        $result = Redactor::withDefaults()->redactArray(['at' => $date, 'exception' => $exception]);

        self::assertSame($date, $result['at']);
        self::assertSame($exception, $result['exception']);
    }

    public function testFailingRuleMasksTheWholeString(): void
    {
        $failing = new class () implements Rule {
            public function name(): string
            {
                return 'failing';
            }

            public function redact(string $text, callable $mask): string
            {
                throw new RuntimeException('backtrack limit');
            }
        };

        $redactor = new Redactor([$failing], KeyMatcher::none());

        self::assertSame('[REDACTED]', $redactor->redactString('anything'));
    }

    public function testCustomPatternRuleWithSecretGroup(): void
    {
        $rule = new PatternRule('order_ref', '/ref:(?<secret>[A-Z]{3}\d{4})/');
        $redactor = new Redactor([$rule], KeyMatcher::none(), new ReplaceMask('#'));

        self::assertSame('ref:# and ref:# ok', $redactor->redactString('ref:ABC1234 and ref:XYZ9876 ok'));
    }

    public function testInvalidLimitsAreRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new Redactor([], KeyMatcher::none(), null, [], 0);
    }

    public function testInvalidPatternIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new PatternRule('broken', '/(unclosed/');
    }

    public function testRedactAcceptsAnyValue(): void
    {
        $redactor = Redactor::withDefaults();

        self::assertSame('[REDACTED]', $redactor->redact('jane@example.com'));
        self::assertSame(3.14, $redactor->redact(3.14));
        self::assertNull($redactor->redact(null));
    }
}
